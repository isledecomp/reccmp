from struct import unpack_from
from .common import read_map, read_sz_string
from .msf import PDBStreams, StreamIndex


def _read_buffer(data: bytes, offset: int) -> tuple[bytes, int]:
    """Read buffer that begins with 4-byte size."""
    (size,) = unpack_from("<i", data, offset=offset)
    offset += 4
    return (data[offset : offset + size], offset + size)


def _read_named_streams(data: bytes) -> dict[str, int]:
    """Read the map of names to stream ids from the PDB stream."""
    (impv,) = unpack_from("<I", data)
    # Reference: PDBImpvVC70Dep, pdb.h.
    offset = 28 if impv > 19990604 else 12

    strings, offset = _read_buffer(data, offset)

    return {
        read_sz_string(strings, string_offset)[0]: stream
        for string_offset, stream in read_map(data, offset)
    }


class NameTable:
    """The /names stream contains pooled strings used in any other section.
    Indexed by byte offset (name index) not by a numeric index.
    Reference: nmt.h"""

    def __init__(self, pdb: PDBStreams) -> None:
        named_streams = _read_named_streams(pdb.get_stream(StreamIndex.PDB))
        data = pdb.get_stream(named_streams["/names"])

        magic, version = unpack_from("<2I", data)
        # Reference: nmt.h
        offset = 8 if magic == 0xEFFEEFFE and version != 0 else 0
        self._strings, _ = _read_buffer(data, offset)

    def read_from(self, offset: int) -> str:
        return read_sz_string(self._strings, offset)[0]
