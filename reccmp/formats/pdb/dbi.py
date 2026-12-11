from dataclasses import dataclass
from struct import unpack_from
from .common import align_to, read_sz_string
from .msf import PDBStreams, StreamIndex


class DBIVersion:
    V60 = 19970606


@dataclass(frozen=True)
class DBIHeader:
    # pylint: disable=too-many-instance-attributes
    version: int
    global_stream_id: int
    public_stream_id: int
    symbol_stream_id: int
    module_info_size: int
    section_contribution_size: int
    section_map_size: int
    source_info_size: int

    @property
    def header_size(self) -> int:
        return 24 if self.version == 0 else 64

    @classmethod
    def from_bytes(cls, data: bytes) -> "DBIHeader":
        (hdr_signature,) = unpack_from("<i", data)
        if hdr_signature == -1:
            # New style header: NewDBIHdr
            return cls(*unpack_from("<I4xh2xh2xh2x4I", data, offset=4))

        # Old style header: DBIHdr
        return cls(0, *unpack_from("<3h2x4I", data))


@dataclass(frozen=True)
class ModuleInfo:
    stream_id: int
    symbol_size: int
    c11_lines_size: int
    c13_lines_size: int
    name: str
    obj_name: str


def read_dbi(pdb: PDBStreams) -> tuple[DBIHeader, bytes] | None:
    try:
        data = pdb.get_stream(StreamIndex.DBI)
    except KeyError:
        return None

    if not data:
        return None

    return (DBIHeader.from_bytes(data), data)


def read_modules(pdb: PDBStreams) -> list[ModuleInfo]:
    dbi = read_dbi(pdb)
    if dbi is None:
        return []

    header, data = dbi
    offset = header.header_size
    modi_end = offset + header.module_info_size

    modules = []
    while offset < modi_end:
        if header.version >= DBIVersion.V60:
            # MODI_60_Persist
            stream_id, symbol_size, c11_lines_size, c13_lines_size = unpack_from(
                "<34xh3I", data, offset=offset
            )
            offset += 64
        else:
            # MODI50
            stream_id, symbol_size, c11_lines_size = unpack_from(
                "<26xh2I", data, offset=offset
            )
            c13_lines_size = 0
            offset += 48

        name, offset = read_sz_string(data, offset)
        obj_name, offset = read_sz_string(data, offset)

        # Module records (both versions) are padded to 4-byte alignment.
        offset = align_to(offset, 4)
        modules.append(
            ModuleInfo(
                stream_id, symbol_size, c11_lines_size, c13_lines_size, name, obj_name
            )
        )

    return modules
