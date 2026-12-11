from struct import iter_unpack, unpack_from
from typing import Iterator
from reccmp.formats.pdb.common import read_pascal_string, read_sz_string
from reccmp.formats.pdb.dbi import read_dbi, read_modules
from reccmp.formats.pdb.msf import PDBStreams
from .cvinfo import CvdumpTypeKey
from .parser import GdataEntry, PublicsEntry
from .symbols import LdataEntry, StackOrRegisterSymbol, SymbolsEntry


class SymbolType:
    """Reference: SYM_ENUM_e, cvinfo.h"""

    S_REGISTER_16t = 0x0002
    S_END = 0x0006
    S_BPREL32_16t = 0x0200
    S_LDATA32_16t = 0x0201
    S_GDATA32_16t = 0x0202
    S_PUB32_16t = 0x0203
    S_LPROC32_16t = 0x0204
    S_GPROC32_16t = 0x0205
    S_THUNK32_ST = 0x0206
    S_BLOCK32_ST = 0x0207

    TI16_MAX = 0x1000
    """Record types lower than this value use 16-bit type indices.
    Record types higher than this value 32-bit type indices."""

    S_REGISTER_ST = 0x1001
    S_BPREL32_ST = 0x1006
    S_LDATA32_ST = 0x1007
    S_GDATA32_ST = 0x1008
    S_PUB32_ST = 0x1009
    S_LPROC32_ST = 0x100A
    S_GPROC32_ST = 0x100B

    ST_MAX = 0x1100
    """Record types lower than this value use pascal strings.
    Record types higher than this value use null-terminated strings."""

    S_THUNK32 = 0x1102
    S_BLOCK32 = 0x1103
    S_REGISTER = 0x1106
    S_BPREL32 = 0x110B
    S_LDATA32 = 0x110C
    S_GDATA32 = 0x110D
    S_PUB32 = 0x110E
    S_LPROC32 = 0x110F
    S_GPROC32 = 0x1110


_GLOBAL_DATA_TYPES = {
    SymbolType.S_GDATA32_16t,
    SymbolType.S_GDATA32_ST,
    SymbolType.S_GDATA32,
}

_LOCAL_DATA_TYPES = {
    SymbolType.S_LDATA32_16t,
    SymbolType.S_LDATA32_ST,
    SymbolType.S_LDATA32,
}
_GLOBAL_PROC_TYPES = {
    SymbolType.S_GPROC32_16t,
    SymbolType.S_GPROC32_ST,
    SymbolType.S_GPROC32,
}
_LOCAL_PROC_TYPES = {
    SymbolType.S_LPROC32_16t,
    SymbolType.S_LPROC32_ST,
    SymbolType.S_LPROC32,
}
_BPREL_TYPES = {
    SymbolType.S_BPREL32_16t,
    SymbolType.S_BPREL32_ST,
    SymbolType.S_BPREL32,
}
_REGISTER_TYPES = {
    SymbolType.S_REGISTER_16t,
    SymbolType.S_REGISTER_ST,
    SymbolType.S_REGISTER,
}
_BLOCK_TYPES = {
    SymbolType.S_BLOCK32_ST,
    SymbolType.S_BLOCK32,
}
_THUNK_TYPES = {
    SymbolType.S_THUNK32_ST,
    SymbolType.S_THUNK32,
}


_PARENT_TYPES = _GLOBAL_PROC_TYPES | _LOCAL_PROC_TYPES | _BLOCK_TYPES | _THUNK_TYPES
"""Record types that may contain child records."""


_REGISTER_NAMES_X86 = {
    1: "al",
    2: "cl",
    3: "dl",
    4: "bl",
    5: "ah",
    6: "ch",
    7: "dh",
    8: "bh",
    9: "ax",
    10: "cx",
    11: "dx",
    12: "bx",
    13: "sp",
    14: "bp",
    15: "si",
    16: "di",
    17: "eax",
    18: "ecx",
    19: "edx",
    20: "ebx",
    21: "esp",
    22: "ebp",
    23: "esi",
    24: "edi",
    128: "st(0)",
    129: "st(1)",
    130: "st(2)",
    131: "st(3)",
    132: "st(4)",
    133: "st(5)",
    134: "st(6)",
    135: "st(7)",
}
"""CV_HREG_e, cvconst.h. x86 registers only."""


def _register_name(reg: int) -> str:
    if reg > 0xFF:
        # 16t records may use `dx:ax` format instead of `eax`.
        return f"{_register_name(reg >> 8)}:{_register_name(reg & 0xFF)}"

    return _REGISTER_NAMES_X86.get(reg, f"reg{reg}")


def _read_name(data: bytes, offset: int, record_type: int) -> str:
    if record_type < SymbolType.ST_MAX:
        name, _ = read_pascal_string(data, offset)
    else:
        name, _ = read_sz_string(data, offset)
    return name


def _read_data_sym(
    data: bytes, offset: int, record_type: int
) -> tuple[int, int, int, str]:
    """Read the S_GDATA32, S_LDATA32, or S_PUB32 record.
    Returns (section, offset, type or flags, name)."""
    if record_type < SymbolType.TI16_MAX:
        off, seg, typ = unpack_from("<4xIHH", data, offset=offset)
        name_offset = offset + 12
    else:
        typ, off, seg = unpack_from("<4xIIH", data, offset=offset)
        name_offset = offset + 14

    return (seg, off, typ, _read_name(data, name_offset, record_type))


def _read_proc_sym(
    data: bytes, offset: int, record_type: int
) -> tuple[int, int, int, int, int, str]:
    """Read the S_GPROC32 or S_LPROC32 record.
    Returns (section, offset, size, type, flags, name)."""
    if record_type < SymbolType.TI16_MAX:
        size, off, seg, typ, flags = unpack_from("<16xI8xIHHB", data, offset=offset)
        name_offset = offset + 37
    else:
        size, typ, off, seg, flags = unpack_from("<16xI8xIIHB", data, offset=offset)
        name_offset = offset + 39

    return (seg, off, size, typ, flags, _read_name(data, name_offset, record_type))


def _get_child_extent(data: bytes, offset: int) -> tuple[int, int]:
    """Return the start and end offsets into `data` for the block of
    child records that begins with the parent record at `offset`."""
    size, _, end_offset = unpack_from("<2H4xI", data, offset=offset)
    return (offset + size + 2, end_offset)


def _iter_symbol_records(
    data: bytes, start: int, end: int
) -> Iterator[tuple[int, int]]:
    """Walk symbol leaves between offsets `start` and `end` and yield (type, offset)
    for each record on the same nesting level as the leaf at `start`."""
    offset = start
    while offset < end:
        size, record_type = unpack_from("<2H", data, offset=offset)
        if size == 0:
            break

        yield (record_type, offset)

        # Reported size does not include the size bytes, so add 2.
        if record_type in _PARENT_TYPES:
            # Do not descend here. Skip past child leaves.
            _, end_offset = _get_child_extent(data, offset)
            (end_size,) = unpack_from("<H", data, offset=end_offset)
            offset = end_offset + end_size + 2
        else:
            offset += size + 2


def _read_scope(data: bytes, scope_offset: int, function: SymbolsEntry) -> None:
    """For child records from `data` with parent leaf at `scope_offset`,
    add their variables to `function`. If there are nested blocks that represent
    local scopes (e.g. `for` or `if` blocks), call _read_scope recursively."""
    start, end = _get_child_extent(data, scope_offset)
    for rtype, record_offset in _iter_symbol_records(data, start, end):
        if rtype in _BPREL_TYPES:
            if rtype < SymbolType.TI16_MAX:
                off, typ = unpack_from("<4xiH", data, offset=record_offset)
                name_offset = record_offset + 10
            else:
                off, typ = unpack_from("<4xiI", data, offset=record_offset)
                name_offset = record_offset + 12

            function.symbols.append(
                StackOrRegisterSymbol(
                    symbol_type="S_BPREL32",
                    location=f"[{off & 0xFFFFFFFF:08x}]",
                    data_type=CvdumpTypeKey(typ),
                    name=_read_name(data, name_offset, rtype),
                )
            )

        elif rtype in _REGISTER_TYPES:
            if rtype < SymbolType.TI16_MAX:
                typ, reg = unpack_from("<4xHH", data, offset=record_offset)
                name_offset = record_offset + 8
            else:
                typ, reg = unpack_from("<4xIH", data, offset=record_offset)
                name_offset = record_offset + 10

            function.symbols.append(
                StackOrRegisterSymbol(
                    symbol_type="S_REGISTER",
                    location=_register_name(reg),
                    data_type=CvdumpTypeKey(typ),
                    name=_read_name(data, name_offset, rtype),
                )
            )

        elif rtype in _BLOCK_TYPES:
            _read_scope(data, record_offset, function)

        elif rtype in _LOCAL_DATA_TYPES:
            section, offset, typ, name = _read_data_sym(data, record_offset, rtype)
            # Switch jump tables have an S_LDATA32 record with no name.
            # The regex in CvdumpSymbolsParser does not match these.
            if not name:
                continue
            function.static_variables.append(
                LdataEntry(
                    section=section,
                    offset=offset,
                    type=CvdumpTypeKey(typ),
                    name=name,
                )
            )


def _read_proc(data: bytes, proc_offset: int, rtype: int) -> SymbolsEntry:
    section, offset, size, typ, flags, name = _read_proc_sym(data, proc_offset, rtype)
    function = SymbolsEntry(
        type="S_GPROC32" if rtype in _GLOBAL_PROC_TYPES else "S_LPROC32",
        section=section,
        offset=offset,
        size=size,
        func_type=CvdumpTypeKey(typ),
        name=name,
        # CV_PFLAG_NOFPO
        frame_pointer_present=bool(flags & 1),
    )
    _read_scope(data, proc_offset, function)
    return function


def read_module_symbols(stream: bytes, symbol_size: int) -> Iterator[SymbolsEntry]:
    for rtype, offset in _iter_symbol_records(stream, 4, symbol_size):
        if rtype in _GLOBAL_PROC_TYPES or rtype in _LOCAL_PROC_TYPES:
            yield _read_proc(stream, offset, rtype)


def read_symbols(pdb: PDBStreams) -> list[SymbolsEntry]:
    """Reads all symbol records from all modules."""
    return [
        symbol
        for module in read_modules(pdb)
        if module.stream_id != -1
        for symbol in read_module_symbols(
            pdb.get_stream(module.stream_id), module.symbol_size
        )
    ]


def _iter_gsi_records(
    symbol_records: bytes, hash_data: bytes
) -> Iterator[tuple[int, int]]:
    """Walk the hash buckets in the GSI hash table and yield (record type, offset) for each symbol record."""
    if hash_data[:4] == b"\xff\xff\xff\xff":
        # struct GSIHashHdr
        (hr_size,) = unpack_from("<8xI", hash_data)
        hr_data = hash_data[16:][:hr_size]
    else:
        # Reference: iphrHash, gsi.cpp
        hr_data = hash_data[: len(hash_data) - 4 * 4097]

    # Reference: HRFile, gsi.h.
    for off, _ in iter_unpack("<2i", hr_data):
        # Convert 0-based offsets to 1-based. Reference: fixSymRecs, gsi.cpp.
        (rtype,) = unpack_from("<2xH", symbol_records, offset=off - 1)
        yield (rtype, off - 1)


def read_publics(pdb: PDBStreams) -> list[PublicsEntry]:
    dbi = read_dbi(pdb)
    if dbi is None:
        return []

    header, _ = dbi
    symbol_records = pdb.get_stream(header.symbol_stream_id)
    data = pdb.get_stream(header.public_stream_id)

    # Reference: PSGSIHDR, gsi.h
    (sym_hash_size,) = unpack_from("<I", data)
    hash_data = data[28:][:sym_hash_size]

    return [
        PublicsEntry("S_PUB32", *_read_data_sym(symbol_records, offset, rtype))
        for rtype, offset in _iter_gsi_records(symbol_records, hash_data)
    ]


def read_globals(pdb: PDBStreams) -> list[GdataEntry]:
    dbi = read_dbi(pdb)
    if dbi is None:
        return []

    header, _ = dbi
    symbol_records = pdb.get_stream(header.symbol_stream_id)
    hash_data = pdb.get_stream(header.global_stream_id)

    output = []
    for rtype, record_offset in _iter_gsi_records(symbol_records, hash_data):
        if rtype not in _GLOBAL_DATA_TYPES and rtype not in _LOCAL_DATA_TYPES:
            continue

        section, offset, typ, name = _read_data_sym(
            symbol_records, record_offset, rtype
        )
        output.append(
            GdataEntry(
                section=section,
                offset=offset,
                type=CvdumpTypeKey(typ),
                name=name,
                is_global=rtype in _GLOBAL_DATA_TYPES,
            )
        )

    return output
