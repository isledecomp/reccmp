from pathlib import PureWindowsPath
from struct import iter_unpack, unpack_from
from typing import Iterator
from reccmp.formats.pdb.common import align_to, read_pascal_string, read_sz_string
from reccmp.formats.pdb.dbi import read_modules
from reccmp.formats.pdb.msf import PDBStreams, StreamIndex
from reccmp.formats.pdb.names import NameTable
from .parser import LineValue


class DebugSubsectionType:
    """Reference: DEBUG_S_SUBSECTION_TYPE, cvinfo.h"""

    LINES = 0xF2
    FILECHKSMS = 0xF4


_IGNORED_LINE_NUMBERS = (0xFEEFEE, 0xF00F00)
"""Special values that tell the debugger where not to step into."""


class PDBVersion:
    VC98 = 19970604


def read_c11_lines(
    data: bytes, is_sz_format: bool
) -> Iterator[tuple[PureWindowsPath, list[LineValue]]]:
    """Reference: sstSrcModule, CodeView 4 spec."""
    if not data:
        return

    (n_files,) = unpack_from("<H", data)
    file_offsets = unpack_from(f"<{n_files}I", data, offset=4)

    for file_offset in file_offsets:
        (n_segs,) = unpack_from("<H", data, offset=file_offset)
        line_offsets = unpack_from(f"<{n_segs}I", data, offset=file_offset + 4)
        name_offset = file_offset + 4 + 12 * n_segs
        if is_sz_format:
            filename, _ = read_sz_string(data, name_offset)
        else:
            filename, _ = read_pascal_string(data, name_offset)

        lines: list[LineValue] = []
        for line_offset in line_offsets:
            section, n_pairs = unpack_from("<2H", data, offset=line_offset)
            addr_start = line_offset + 4
            line_start = addr_start + 4 * n_pairs
            addrs = unpack_from(f"<{n_pairs}I", data, offset=addr_start)
            line_nos = unpack_from(f"<{n_pairs}H", data, offset=line_start)
            lines.extend(
                LineValue(line_no, section, addr)
                for addr, line_no in zip(addrs, line_nos)
            )

        yield (PureWindowsPath(filename), lines)


def _iter_c13_subsections(data: bytes) -> Iterator[tuple[int, bytes]]:
    offset = 0
    while offset < len(data):
        kind, size = unpack_from("<2I", data, offset=offset)
        offset += 8
        yield (kind, data[offset : offset + size])
        offset = align_to(offset + size, 4)


def read_c13_lines(
    data: bytes, names: NameTable
) -> Iterator[tuple[PureWindowsPath, list[LineValue]]]:
    """Reference: DumpPdbLines, dumppdb.cpp"""
    subsections = list(_iter_c13_subsections(data))

    # Pull out checksums before reading lines so that we can look up filenames.
    checksums = next(
        (sub for kind, sub in subsections if kind == DebugSubsectionType.FILECHKSMS),
        b"",
    )

    for kind, sub in subsections:
        if kind != DebugSubsectionType.LINES:
            continue

        # Reference: CV_DebugSLinesHeader_t, cvinfo.h
        offset_base, section = unpack_from("<IH", sub)
        offset = 12
        while offset < len(sub):
            # Reference: CV_DebugSLinesFileBlockHeader_t, cvinfo.h
            # The file id is an offset into the DEBUG_S_FILECHKSMS subsection.
            file_id, n_lines, block_size = unpack_from("<3I", sub, offset=offset)
            (name_index,) = unpack_from("<I", checksums, offset=file_id)

            # Reference: CV_Line_t, cvinfo.h.
            lines = [
                LineValue(line_no, section, offset_base + line_offset)
                for line_offset, line_flags in iter_unpack(
                    "<2I", sub[offset + 12 :][: 8 * n_lines]
                )
                if (line_no := line_flags & 0xFFFFFF) not in _IGNORED_LINE_NUMBERS
            ]
            yield (PureWindowsPath(names.read_from(name_index)), lines)
            offset += block_size


def read_lines(pdb: PDBStreams) -> dict[PureWindowsPath, list[LineValue]]:
    modules = read_modules(pdb)
    if not modules:
        return {}

    # Reference: PDB1::fIsSZPDB, pdb1.h
    (impv,) = unpack_from("<I", pdb.get_stream(StreamIndex.PDB))
    is_sz_format = impv > PDBVersion.VC98

    names: NameTable | None = None

    lines: dict[PureWindowsPath, list[LineValue]] = {}
    for module in modules:
        if module.stream_id == -1:
            continue

        stream = pdb.get_stream(module.stream_id)
        if module.c13_lines_size > 0:
            if names is None:
                names = NameTable(pdb)
            c13_lines = stream[module.symbol_size + module.c11_lines_size :][
                : module.c13_lines_size
            ]
            file_blocks = read_c13_lines(c13_lines, names)
        else:
            c11_lines = stream[module.symbol_size :][: module.c11_lines_size]
            file_blocks = read_c11_lines(c11_lines, is_sz_format)

        for path, file_lines in file_blocks:
            if file_lines:
                lines.setdefault(path, []).extend(file_lines)

    return lines
