from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from struct import unpack_from
from .common import read_map
from .msf import PDBStreams, StreamIndex
from .names import NameTable


class TPIVersion:
    VC2 = 920924
    V40 = 19950410
    V41 = 19951122
    V50 = 19961031
    V70 = 19990903
    V80 = 20040203


class PropAttr:
    """CV_prop_t, cvinfo.h"""

    FWDREF = 0x0080
    """Type leaf is a forward reference."""

    SCOPED = 0x0100
    """Type is defined in a function (local scope)."""


CALL_TYPE_NAMES = (
    "C Near",
    "C Far",
    "Pascal Near",
    "Pascal Far",
    "Fast Near",
    "Fast Far",
    "???",
    "STD Near",
    "STD Far",
    "SYS Near",
    "SYS Far",
    "ThisCall",
    "MIPS CALL",
    "Generic",
    "Alpha Call",
    "PPC Call",
    "SH Call",
    "ARM Call",
    "AM33 Call",
    "TriCore Call",
    "SH5 Call",
    "M32R Call",
    "CLR Call",
    "No callconv; always Inlined",
    "Vector Near",
)
"""Taken from `rgszCallConventionNames`, cvdump type7.cpp"""


@dataclass(frozen=True)
class TPIHeader:
    # pylint: disable=too-many-instance-attributes
    version: int
    id_start: int
    id_end: int
    size: int
    header_size: int
    # TpiHash, tpi.h. Only in the MSVC 5+ header.
    hash_stream: int | None = None
    hash_adj_offset: int = 0
    hash_adj_size: int = 0

    @classmethod
    def from_bytes(cls, data: bytes) -> "TPIHeader":
        (version,) = unpack_from("<I", data)
        match version:
            # n.b. The TPI stream in a real PDB 1.00 file has no version data.
            # This is mocked by PDB100File.
            case TPIVersion.VC2:
                id_start, id_end, size = unpack_from("<HHI", data, offset=4)
                return cls(version, id_start, id_end, size, header_size=12)

            # MSVC 4.0+
            case TPIVersion.V40 | TPIVersion.V41:
                id_start, id_end, size = unpack_from("<HHI", data, offset=4)
                return cls(version, id_start, id_end, size, header_size=16)

            # MSVC 5+. impv50, impv70, impv80 in tpi.h
            case TPIVersion.V50 | TPIVersion.V70 | TPIVersion.V80:
                header_size, id_start, id_end, size = unpack_from(
                    "<IIII", data, offset=4
                )
                (hash_stream,) = unpack_from("<H", data, offset=20)
                hash_adj_offset, hash_adj_size = unpack_from("<ii", data, offset=48)
                return cls(
                    version,
                    id_start,
                    id_end,
                    size,
                    header_size=header_size,
                    hash_stream=hash_stream,
                    hash_adj_offset=hash_adj_offset,
                    hash_adj_size=hash_adj_size,
                )

            case _:
                raise ValueError("TPI header format not supported")


def _strip_record_prefixes(leaves: bytes) -> Iterator[bytes]:
    """Skip 16-bit hash in PDB 1.00 type records (struct RTPDB10HASHEDTI)."""
    offset = 0
    while offset < len(leaves):
        (size,) = unpack_from("<H", leaves, offset=offset + 2)
        yield leaves[offset + 2 : offset + 4 + size]
        offset += 4 + size


def _split_records(leaves: bytes) -> Iterator[bytes]:
    offset = 0
    while offset < len(leaves):
        (size,) = unpack_from("<H", leaves, offset=offset)
        if size == 0:
            break

        # Add the two bytes used for the size.
        size += 2
        yield leaves[offset : offset + size]
        offset += size


class TypeLookup(Mapping[int, bytes]):
    def __init__(self, data: bytes) -> None:
        self.header = TPIHeader.from_bytes(data)
        leaves = data[self.header.header_size :][: self.header.size]
        if self.header.version == TPIVersion.VC2:
            self._leaves = tuple(_strip_record_prefixes(leaves))
        else:
            self._leaves = tuple(_split_records(leaves))

    def __getitem__(self, ti: int) -> bytes:
        if not self.header.id_start <= ti < self.header.id_start + len(self._leaves):
            raise KeyError(ti)
        return self._leaves[ti - self.header.id_start]

    def __iter__(self) -> Iterator[int]:
        return iter(range(self.header.id_start, self.header.id_start + len(self)))

    def __len__(self) -> int:
        return len(self._leaves)


def read_hash_heads(pdb: PDBStreams) -> dict[str, int]:
    """Map UDT name to the type index the linker put at the head of its hash chain.
    TPI1::fInitHashToPchnMap, tpi.cpp"""
    header = TPIHeader.from_bytes(pdb.get_stream(StreamIndex.TPI))
    if header.hash_stream is None or header.hash_adj_size <= 0:
        return {}

    hash_data = pdb.get_stream(header.hash_stream)
    adjusters = read_map(hash_data, header.hash_adj_offset)

    names = NameTable(pdb)
    return {names.read_from(ni): ti for ni, ti in adjusters}
