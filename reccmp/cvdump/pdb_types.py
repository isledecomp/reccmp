import logging
from struct import calcsize, unpack_from
from typing import Mapping
from reccmp.formats.pdb.common import read_packed_value
from reccmp.formats.pdb.leaf import LeafEnum, MethodProp, read_leaf_name
from reccmp.formats.pdb.msf import PDBStreams, StreamIndex
from reccmp.formats.pdb.tpi import (
    CALL_TYPE_NAMES,
    PropAttr,
    TypeLookup,
    read_hash_heads,
)
from .cvinfo import CvdumpTypeKey, PointerMode
from .type_leaves import (
    CvdumpParsedType,
    EnumItem,
    FieldListItem,
    TypeLeafString,
    VirtualBaseClass,
    VirtualBasePointer,
)
from .types import (
    CvdumpKeyError,
    UdtProps,
)

logger = logging.getLogger(__name__)


def _read_enum(data: bytes, is32: bool) -> CvdumpParsedType:
    """lfEnum_16t / lfEnum."""
    (raw_type,) = unpack_from("<2xH", data)
    if is32:
        fmt = "<6xH2I"
        prop, utype, field = unpack_from(fmt, data)
    else:
        fmt = "<6x3H"
        utype, field, prop = unpack_from(fmt, data)

    name, _ = read_leaf_name(data, calcsize(fmt), raw_type)

    obj: CvdumpParsedType = {
        "type": TypeLeafString.ENUM,
        "name": name,
        "underlying_type": CvdumpTypeKey(utype),
        "field_list_type": CvdumpTypeKey(field),
    }

    if prop & PropAttr.FWDREF:
        obj["is_forward_ref"] = True

    return obj


def _read_fieldlist(data: bytes) -> CvdumpParsedType:
    """lfFieldList_16t / lfFieldList."""
    obj: CvdumpParsedType = {"type": TypeLeafString.FIELDLIST}
    members: list[FieldListItem] = []
    super_classes: dict[CvdumpTypeKey, int] = {}
    vbases: list[VirtualBaseClass] = []
    vboffset: int | None = None
    variants: list[EnumItem] = []

    offset = 4
    while offset < len(data):
        # LF_PAD1 through LF_PAD15: skip this many bytes.
        if data[offset] > 0xF0:
            offset += data[offset] & 0x0F
            continue

        (sub_type,) = unpack_from("<H", data, offset=offset)
        is32 = sub_type & 0x1000 == 0x1000
        offset += 2

        match sub_type:
            case LeafEnum.LF_BCLASS_16t | LeafEnum.LF_BCLASS:
                fmt = "<2xI" if is32 else "<H2x"
                (index,) = unpack_from(fmt, data, offset=offset)
                base_offset, offset = read_packed_value(data, offset + calcsize(fmt))
                super_classes[CvdumpTypeKey(index)] = base_offset

            case (
                LeafEnum.LF_VBCLASS_16t
                | LeafEnum.LF_IVBCLASS_16t
                | LeafEnum.LF_VBCLASS
                | LeafEnum.LF_IVBCLASS
            ):
                fmt = "<2xI4x" if is32 else "<H4x"
                (index,) = unpack_from(fmt, data, offset=offset)
                vbpoff, offset = read_packed_value(data, offset + calcsize(fmt))
                vbind, offset = read_packed_value(data, offset)
                if vboffset is None:
                    vboffset = vbpoff
                direct = sub_type in (LeafEnum.LF_VBCLASS_16t, LeafEnum.LF_VBCLASS)
                vbases.append(
                    VirtualBaseClass(
                        type=CvdumpTypeKey(index), index=vbind, direct=direct
                    )
                )

            case LeafEnum.LF_ENUMERATE_ST | LeafEnum.LF_ENUMERATE:
                value, offset = read_packed_value(data, offset + 2)
                name, offset = read_leaf_name(data, offset, sub_type)
                variants.append(EnumItem(name=name, value=value))

            case LeafEnum.LF_MEMBER_16t | LeafEnum.LF_MEMBER_ST | LeafEnum.LF_MEMBER:
                fmt = "<2xI" if is32 else "<H2x"
                (index,) = unpack_from(fmt, data, offset=offset)
                field_offset, offset = read_packed_value(data, offset + calcsize(fmt))
                name, offset = read_leaf_name(data, offset, sub_type)
                members.append(
                    FieldListItem(
                        offset=field_offset, name=name, type=CvdumpTypeKey(index)
                    )
                )

            case (
                LeafEnum.LF_STMEMBER_16t
                | LeafEnum.LF_STMEMBER_ST
                | LeafEnum.LF_STMEMBER
            ):
                # attr, index
                offset += 6 if is32 else 4
                _, offset = read_leaf_name(data, offset, sub_type)

            case LeafEnum.LF_METHOD_16t | LeafEnum.LF_METHOD_ST | LeafEnum.LF_METHOD:
                # count, mlist
                offset += 6 if is32 else 4
                _, offset = read_leaf_name(data, offset, sub_type)

            case (
                LeafEnum.LF_NESTTYPE_16t
                | LeafEnum.LF_NESTTYPE_ST
                | LeafEnum.LF_NESTTYPE
            ):
                # (pad), index
                offset += 6 if is32 else 2
                _, offset = read_leaf_name(data, offset, sub_type)

            case LeafEnum.LF_VFUNCTAB_16t | LeafEnum.LF_VFUNCTAB:
                fmt = "<2xI" if is32 else "<H"
                (index,) = unpack_from(fmt, data, offset=offset)
                obj["vftable_type"] = CvdumpTypeKey(index)
                offset += calcsize(fmt)

            case (
                LeafEnum.LF_ONEMETHOD_16t
                | LeafEnum.LF_ONEMETHOD_ST
                | LeafEnum.LF_ONEMETHOD
            ):
                fmt = "<H4x" if is32 else "<H2x"
                (attr,) = unpack_from(fmt, data, offset=offset)
                offset += calcsize(fmt)
                # Introducing virtual and pure introducing virtual methods
                # have the vtable offset.
                if (attr >> 2) & 7 in (
                    MethodProp.INTRODUCING_VIRTUAL,
                    MethodProp.PURE_INTRO,
                ):
                    offset += 4
                _, offset = read_leaf_name(data, offset, sub_type)

            case _:
                logger.error("Unhandled field list leaf type %#x", sub_type)
                break

    if members:
        obj["members"] = members

    if super_classes:
        obj["super"] = super_classes

    if vboffset is not None:
        obj["vbase"] = VirtualBasePointer(
            vboffset=vboffset, bases=sorted(vbases, key=lambda base: base.index)
        )

    if variants:
        obj["variants"] = variants

    return obj


def _read_modifier(data: bytes, is32: bool) -> CvdumpParsedType:
    """lfModifier_16t / lfModifier."""
    (index,) = unpack_from("<I" if is32 else "<2xH", data, offset=4)
    return {
        "type": TypeLeafString.MODIFIER,
        "is_forward_ref": True,  # TODO: #574
        "modifies": CvdumpTypeKey(index),
    }


POINTER_MODES = {
    0x00: PointerMode.NEAR,
    0x01: PointerMode.FAR,
    0x02: PointerMode.HUGE,
    0x0A: PointerMode.NEAR32,
    0x0B: PointerMode.FAR32,
    0x0C: PointerMode.PTR64,
}


def _read_pointer(data: bytes, is32: bool) -> CvdumpParsedType:
    """lfPointer_16t / lfPointer."""
    if is32:
        index, attr = unpack_from("<II", data, offset=4)
    else:
        attr, index = unpack_from("<HH", data, offset=4)

    return {
        "type": TypeLeafString.POINTER,
        "element_type": CvdumpTypeKey(index),
        "pointer_mode": POINTER_MODES[attr & 0x1F],
    }


def _read_array(data: bytes, is32: bool) -> CvdumpParsedType:
    """lfArray_16t / lfArray."""
    fmt = "<4xI4x" if is32 else "<4xH2x"
    (elemtype,) = unpack_from(fmt, data)
    size, _ = read_packed_value(data, calcsize(fmt))
    return {
        "type": TypeLeafString.ARRAY,
        "array_type": CvdumpTypeKey(elemtype),
        "size": size,
    }


def _read_class(data: bytes, leaf_type: TypeLeafString, is32: bool) -> CvdumpParsedType:
    """lfClass_16t / lfClass. We always read the fieldlist so we
    skip the redundant data here. e.g. `count`, `vshape`, `derived`."""
    (raw_type,) = unpack_from("<2xH", data)
    if is32:
        fmt = "<6xHI8x"
        prop, field = unpack_from(fmt, data)
    else:
        fmt = "<6x2H4x"
        field, prop = unpack_from(fmt, data)

    size, offset = read_packed_value(data, calcsize(fmt))
    name, _ = read_leaf_name(data, offset, raw_type)
    obj: CvdumpParsedType = {"type": leaf_type, "name": name, "size": size}

    if prop & PropAttr.FWDREF:
        obj["is_forward_ref"] = True
    else:
        obj["field_list_type"] = CvdumpTypeKey(field)

    return obj


def _read_union(data: bytes, is32: bool) -> CvdumpParsedType:
    """lfUnion_16t / lfUnion."""
    (raw_type,) = unpack_from("<2xH", data)
    if is32:
        fmt = "<6xHI"
        prop, field = unpack_from(fmt, data)
    else:
        fmt = "<6x2H"
        field, prop = unpack_from(fmt, data)

    size, offset = read_packed_value(data, calcsize(fmt))
    name, _ = read_leaf_name(data, offset, raw_type)
    obj: CvdumpParsedType = {"type": TypeLeafString.UNION, "name": name, "size": size}

    if prop & PropAttr.FWDREF:
        obj["is_forward_ref"] = True
    else:
        obj["field_list_type"] = CvdumpTypeKey(field)

    return obj


def _read_procedure(data: bytes, is32: bool) -> CvdumpParsedType:
    """lfProc_16t / lfProc. Skips `parmcount` because we read the arg list.
    `funcattr` doesn't appear to be useful."""
    fmt = "<IB3xI" if is32 else "<HB3xH"
    return_type, call_type, arglist = unpack_from(fmt, data, offset=4)
    return {
        "type": TypeLeafString.PROCEDURE,
        "return_type": CvdumpTypeKey(return_type),
        "call_type": CALL_TYPE_NAMES[call_type],
        "arg_list_type": CvdumpTypeKey(arglist),
    }


def _read_mfunction(data: bytes, is32: bool) -> CvdumpParsedType:
    """lfMFunc_16t / lfMFunc. Skips `parmcount` because we read the arg list.
    `thistype` points to the parent class and may be useful later.
    `funcattr` doesn't appear to be useful."""
    fmt = "<2I4xB3xII" if is32 else "<2H2xB3xHI"
    return_type, class_type, call_type, arglist, this_adjust = unpack_from(
        fmt, data, offset=4
    )
    return {
        "type": TypeLeafString.MFUNCTION,
        "return_type": CvdumpTypeKey(return_type),
        "class_type": CvdumpTypeKey(class_type),
        "call_type": CALL_TYPE_NAMES[call_type],
        "arg_list_type": CvdumpTypeKey(arglist),
        "this_adjust": this_adjust,
    }


def _read_arglist(data: bytes, is32: bool) -> CvdumpParsedType:
    """lfArgList_16t / lfArgList."""
    if is32:
        (count,) = unpack_from("<I", data, offset=4)
        args = unpack_from(f"<{count}I", data, offset=8)
    else:
        (count,) = unpack_from("<H", data, offset=4)
        args = unpack_from(f"<{count}H", data, offset=6)

    obj: CvdumpParsedType = {"type": TypeLeafString.ARGLIST, "argcount": count}
    if args:
        obj["args"] = [CvdumpTypeKey(arg) for arg in args]
    return obj


def _read_bitfield(data: bytes, is32: bool) -> CvdumpParsedType:
    """lfBitfield_16t / lfBitfield. Reads only the `type` member.
    The goal is to resolve fieldlist members. In a bitfield, these will all
    share an offset, so we just need to know the underlying primitive type."""
    (bit_type,) = unpack_from("<I" if is32 else "<2xH", data, offset=4)
    return {
        "type": TypeLeafString.BITFIELD,
        "bit_type": CvdumpTypeKey(bit_type),
    }


def _read_leaf(data: bytes) -> CvdumpParsedType | None:
    (leaf_type,) = unpack_from("<H", data, offset=2)
    is32 = leaf_type & 0x1000 == 0x1000
    obj: CvdumpParsedType

    match leaf_type:
        case LeafEnum.LF_MODIFIER_16t | LeafEnum.LF_MODIFIER:
            obj = _read_modifier(data, is32)

        case LeafEnum.LF_POINTER_16t | LeafEnum.LF_POINTER:
            obj = _read_pointer(data, is32)

        case LeafEnum.LF_ARRAY_16t | LeafEnum.LF_ARRAY_ST | LeafEnum.LF_ARRAY:
            obj = _read_array(data, is32)

        case LeafEnum.LF_CLASS_16t | LeafEnum.LF_CLASS_ST | LeafEnum.LF_CLASS:
            obj = _read_class(data, TypeLeafString.CLASS, is32)

        case (
            LeafEnum.LF_STRUCTURE_16t | LeafEnum.LF_STRUCTURE_ST | LeafEnum.LF_STRUCTURE
        ):
            obj = _read_class(data, TypeLeafString.STRUCTURE, is32)

        case LeafEnum.LF_UNION_16t | LeafEnum.LF_UNION_ST | LeafEnum.LF_UNION:
            obj = _read_union(data, is32)

        case LeafEnum.LF_ENUM_16t | LeafEnum.LF_ENUM_ST | LeafEnum.LF_ENUM:
            obj = _read_enum(data, is32)

        case LeafEnum.LF_PROCEDURE_16t | LeafEnum.LF_PROCEDURE:
            obj = _read_procedure(data, is32)

        case LeafEnum.LF_MFUNCTION_16t | LeafEnum.LF_MFUNCTION:
            obj = _read_mfunction(data, is32)

        case LeafEnum.LF_ARGLIST_16t | LeafEnum.LF_ARGLIST:
            obj = _read_arglist(data, is32)

        case LeafEnum.LF_FIELDLIST_16t | LeafEnum.LF_FIELDLIST:
            obj = _read_fieldlist(data)

        case LeafEnum.LF_BITFIELD_16t | LeafEnum.LF_BITFIELD:
            obj = _read_bitfield(data, is32)

        case _:
            return None

    return obj


def read_udt_props(
    types: Mapping[int, bytes], hash_heads: Mapping[str, int]
) -> dict[CvdumpTypeKey, UdtProps]:
    """Read the props of each class, struct, union, and enum leaf.
    The hash head for the name is the `udt` value."""
    udts: dict[CvdumpTypeKey, UdtProps] = {}

    for ti, data in types.items():
        (leaf_type,) = unpack_from("<H", data, offset=2)
        is32 = leaf_type & 0x1000 == 0x1000

        match leaf_type:
            case (
                LeafEnum.LF_CLASS_16t
                | LeafEnum.LF_CLASS_ST
                | LeafEnum.LF_CLASS
                | LeafEnum.LF_STRUCTURE_16t
                | LeafEnum.LF_STRUCTURE_ST
                | LeafEnum.LF_STRUCTURE
            ):
                prop_offset = 6 if is32 else 8
                _, name_offset = read_packed_value(data, 20 if is32 else 14)
            case LeafEnum.LF_UNION_16t | LeafEnum.LF_UNION_ST | LeafEnum.LF_UNION:
                prop_offset = 6 if is32 else 8
                _, name_offset = read_packed_value(data, 12 if is32 else 10)
            case LeafEnum.LF_ENUM_16t | LeafEnum.LF_ENUM_ST | LeafEnum.LF_ENUM:
                prop_offset = 6 if is32 else 10
                name_offset = 16 if is32 else 12
            case _:
                continue

        (prop,) = unpack_from("<H", data, offset=prop_offset)
        name, _ = read_leaf_name(data, name_offset, leaf_type)
        is_scoped = bool(prop & PropAttr.SCOPED)
        hash_head = None if is_scoped else hash_heads.get(name)
        udts[CvdumpTypeKey(ti)] = UdtProps(
            name=name,
            is_forward_ref=bool(prop & PropAttr.FWDREF),
            is_scoped=is_scoped,
            resolved_key=CvdumpTypeKey(hash_head) if hash_head is not None else None,
        )

    return udts


class PdbTypes:
    def __init__(self, pdb: PDBStreams) -> None:
        self._types = TypeLookup(pdb.get_stream(StreamIndex.TPI))
        self._hash_heads = read_hash_heads(pdb)

    def keys(self) -> list[CvdumpTypeKey]:
        return [CvdumpTypeKey(ti) for ti in self._types]

    def read_udt_props(self) -> dict[CvdumpTypeKey, UdtProps]:
        return read_udt_props(self._types, self._hash_heads)

    def read_leaf(self, key: CvdumpTypeKey) -> CvdumpParsedType:
        try:
            data = self._types[key]
        except KeyError as ex:
            raise CvdumpKeyError(key) from ex

        leaf = _read_leaf(data)
        if leaf is None:
            raise CvdumpKeyError(key)

        return leaf
