from struct import calcsize, iter_unpack, unpack_from

PACKED_VALUE_MAP = {
    0x8000: "<b",  # LF_CHAR
    0x8001: "<h",  # LF_SHORT
    0x8002: "<H",  # LF_USHORT
    0x8003: "<l",  # LF_LONG
    0x8004: "<L",  # LF_ULONG
    0x8005: "<f",  # LF_REAL32
    0x8006: "<d",  # LF_REAL64
}


def align_to(offset: int, align: int = 4) -> int:
    return offset + (-offset % align)


def read_packed_value(data: bytes, offset: int) -> tuple[int, int]:
    """Reference: PrintNumeric() in dumpsym7.cpp.
    Returns (value, new_offset)"""
    (x,) = unpack_from("<H", data, offset=offset)
    offset += 2
    if x & 0x8000 == 0:
        return (x, offset)

    assert x in PACKED_VALUE_MAP, "Variable length fail"
    fmt = PACKED_VALUE_MAP[x]
    (x,) = unpack_from(fmt, data, offset=offset)
    return (x, offset + calcsize(fmt))


def read_pascal_string(data: bytes, offset: int) -> tuple[str, int]:
    strlen = data[offset]
    value = data[offset + 1 : offset + 1 + strlen].decode("ascii", errors="ignore")
    return (value, offset + strlen + 1)


def read_map(data: bytes, offset: int = 0) -> list[tuple[int, int]]:
    """Read the (key, value) pairs of a Map with 32-bit keys and values.
    Reference: map.h"""
    (count,) = unpack_from("<I", data, offset=offset)

    # Skip hash table size.
    offset += 8

    # Skip the isetPresent and isetDeleted bit vectors (Reference: iset.h).
    for _ in range(2):
        (n_words,) = unpack_from("<I", data, offset=offset)
        offset += 4 + 4 * n_words

    pairs = data[offset : offset + 8 * count]
    return list(iter_unpack("<2I", pairs))


def read_sz_string(data: bytes, offset: int) -> tuple[str, int]:
    end = data.index(0, offset)

    # TODO: Working around bad data for `iforce2.lib`, but differently than cvdump.exe.
    return (data[offset:end].decode("ascii", errors="ignore"), end + 1)
