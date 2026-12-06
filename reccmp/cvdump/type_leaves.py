"""Parsers for LF (leaf) text from the cvdump TYPES section."""

from dataclasses import dataclass
import re
import logging
from enum import Enum
from typing import NamedTuple
from typing_extensions import NotRequired, TypedDict
from .cvinfo import CvdumpTypeKey, PointerMode

logger = logging.getLogger(__name__)


class FieldListItem(NamedTuple):
    """Member of a class or structure"""

    offset: int
    name: str
    type: CvdumpTypeKey


class EnumItem(NamedTuple):
    name: str
    value: int


@dataclass
class VirtualBaseClass:
    type: CvdumpTypeKey
    index: int
    direct: bool


@dataclass
class VirtualBasePointer:
    vboffset: int
    bases: list[VirtualBaseClass]


class CvdumpParsedType(TypedDict):
    type: str  # leaf type

    # Used by many leaf types
    name: NotRequired[str]
    size: NotRequired[int]
    is_forward_ref: NotRequired[bool]
    field_list_type: NotRequired[CvdumpTypeKey]
    udt: NotRequired[CvdumpTypeKey]

    # LF_ARRAY
    array_type: NotRequired[CvdumpTypeKey]

    # LF_ENUM
    is_nested: NotRequired[bool]
    num_members: NotRequired[int]
    underlying_type: NotRequired[CvdumpTypeKey]

    # LF_MODIFIER
    modifies: NotRequired[CvdumpTypeKey]
    modification: NotRequired[str]

    # LF_FIELDLIST
    vftable_type: NotRequired[CvdumpTypeKey]
    super: NotRequired[dict[CvdumpTypeKey, int]]
    vbase: NotRequired[VirtualBasePointer]
    members: NotRequired[list[FieldListItem]]
    variants: NotRequired[list[EnumItem]]

    # LF_ARGLIST
    argcount: NotRequired[int]
    args: NotRequired[list[CvdumpTypeKey]]

    # LF_POINTER
    element_type: NotRequired[CvdumpTypeKey]
    containing_class: NotRequired[CvdumpTypeKey]
    pointer_type: NotRequired[str]
    pointer_mode: NotRequired[PointerMode]

    # LF_PROCEDURE / LF_MFUNCTION
    return_type: NotRequired[CvdumpTypeKey]
    call_type: NotRequired[str]
    class_type: NotRequired[CvdumpTypeKey]
    this_type: NotRequired[CvdumpTypeKey]
    func_attr: NotRequired[str]
    num_params: NotRequired[int]
    arg_list_type: NotRequired[CvdumpTypeKey]
    this_adjust: NotRequired[int]

    # LF_BITFIELD
    bit_start: NotRequired[int]
    bit_count: NotRequired[int]
    bit_type: NotRequired[CvdumpTypeKey]


class TypeLeafString(str, Enum):
    ARGLIST = "LF_ARGLIST"
    ARRAY = "LF_ARRAY"
    BITFIELD = "LF_BITFIELD"
    CLASS = "LF_CLASS"
    ENUM = "LF_ENUM"
    FIELDLIST = "LF_FIELDLIST"
    MFUNCTION = "LF_MFUNCTION"
    MODIFIER = "LF_MODIFIER"
    POINTER = "LF_POINTER"
    PROCEDURE = "LF_PROCEDURE"
    STRUCTURE = "LF_STRUCTURE"
    UNION = "LF_UNION"


# LF_FIELDLIST class/struct member
LIST_RE = re.compile(
    r"list\[\d+\] = LF_MEMBER, (?P<scope>\w+), type = (?P<type>[^,]*), offset = (?P<offset>[^,\n]+)\s+member name = '(?P<name>[^']*)'"
)

# LF_FIELDLIST vtable indicator
VTABLE_RE = re.compile(r"list\[\d+\] = LF_VFUNCTAB, type = (?P<type>[^,\n]+)")

# LF_FIELDLIST superclass indicator
SUPERCLASS_RE = re.compile(
    r"list\[\d+\] = LF_BCLASS, (?P<scope>\w+), type = (?P<type>[^,]*), offset = (?P<offset>[^,\n]+)"
)

# LF_FIELDLIST virtual direct/indirect base pointer
VBCLASS_RE = re.compile(
    r"list\[\d+\] = LF_(?P<indirect>I?)VBCLASS, .* base type = (?P<type>[^,]*)\n\s+virtual base ptr = [^,]+, vbpoff = (?P<vboffset>[^,\n]+), vbind = (?P<vbindex>[^,\n]+)"
)

LF_FIELDLIST_ENUMERATE = re.compile(
    r"list\[\d+\] = LF_ENUMERATE,.*value = (?P<value>[^,\n]+), name = '(?P<name>[^']+)'"
)

LF_ARRAY_RE = re.compile(
    r"\s+Element type = (?P<type>[^\n,]+)\n\s+Index type = [^\n]+\n\s+length = (?P<length>[^,\n]+)\n"
)

# LF_CLASS/LF_STRUCTURE field list reference
CLASS_FIELD_RE = re.compile(
    r"\s+# members = \d+,  field list type (?P<field_type>0x\w+),"
)

# LF_CLASS/LF_STRUCTURE name and other info
CLASS_NAME_RE = re.compile(r"\s+Size = (?P<size>[^,\n]+), class name = ")

# LF_MODIFIER, type being modified
MODIFIES_RE = re.compile(r"\n\s+(?P<modification>.+?), modifies type (?P<type>[^\n,]*)")

# LF_ARGLIST number of entries
LF_ARGLIST_ARGCOUNT = re.compile(r".*argument count = (?P<argcount>\d+)")

# LF_ARGLIST list entry
LF_ARGLIST_ENTRY = re.compile(r"list\[(?P<index>\d+)\] = (?P<arg_type>[?\w()]+)")

LF_POINTER_RE = re.compile(
    r"\s+(?P<type>.+\S) \((?P<mode>\w+)\)(?:, Size: \d+)?\n\s+Element type : (?P<element_type>[^\n,]+)(?:, Containing class = (?P<containing_class>[^,]+),)?[\n,]"
)

LF_POINTER_TYPE_RE = re.compile(
    r"(?:volatile )?(?:const )?(?:__unaligned )?(?:__restrict )?"
    r"(?:Pointer|L-value Reference|Pointer to member|Pointer to member function|R-value Reference)"
)

POINTER_MODES = {
    "__near": PointerMode.NEAR,
    "__far": PointerMode.FAR,
    "__huge": PointerMode.HUGE,
    "NEAR32": PointerMode.NEAR32,
    "FAR32": PointerMode.FAR32,
    "__ptr64": PointerMode.PTR64,
}

LF_PROCEDURE_RE = re.compile(
    (
        r"\s+Return type = (?P<return_type>[^,]+), Call type = (?P<call_type>[^\n]+)\n"
        r"\s+Func attr = (?P<func_attr>[^\n]+)\n"
        r"\s+# Parms = (?P<num_params>\d+), Arg list type = (?P<arg_list_type>\w+)"  # codespell:ignore
    )
)

LF_MFUNCTION_RE = re.compile(
    (
        r"\s+Return type = (?P<return_type>[^,]+), Class type = (?P<class_type>[^,]+), This type = (?P<this_type>[^,]+),\s*\n"
        r"\s+Call type = (?P<call_type>[^,]+), Func attr = (?P<func_attr>[^\n,]+)\n"
        r"\s+Parms = (?P<num_params>\d+), Arg list type = (?P<arg_list_type>\w+), This adjust = (?P<this_adjust>[0-9a-f]+)"  # codespell:ignore
    )
)

LF_ENUM_RE = re.compile(
    r"\s+# members = (?P<num_members>\d+),  type = (?P<underlying_type>\S+) field list type (?P<field_type>0x\w+)\n"
    r"(?P<flags>.*?)\s*enum name = "
)

LF_UNION_LINE = re.compile(
    r"\s+field list type (?P<field_type>0x\w+),.*Size = (?P<size>[^,\n]+),class name = "
)

LF_BITFIELD_LINE = re.compile(
    r"bits = (?P<bitcount>[1-9][0-9]*), starting position = (?P<start>[0-9]*), Type = (?P<type>[^\n,]+)"
)


def read_numeric(text: str) -> int:
    """Convert the text of a numeric value to int.
    Some values (negative or larger than 0x7FFF) have an LF_ prefix representing a packed value.
    e.g. "(LF_ULONG) 100000" or "(LF_CHAR) -1(0xFF)".
    See also: PrintNumeric() in dumpsym7.cpp."""
    text = text.strip()
    if text.startswith("("):
        text = text[text.index(" ") + 1 :]

    # Remove hex suffix if present.
    if (suffix := text.find("(")) != -1:
        text = text[:suffix]

    return int(text)


def read_udt_name(leaf: str) -> tuple[str, str | None]:
    """Extract the name and UDT (User-Defined Type) id from the
    LF_CLASS, LF_STRUCTURE, LF_UNION, or LF_ENUM leaf."""
    start = leaf.index(" name = ") + 8
    end = leaf.find("\n", start)
    text = leaf[start:end] if end != -1 else leaf[start:]

    udt = None
    # If the UDT appears, it is the last element in the leaf text: ", UDT(0x%08x)".
    if text[-17:-9] == ", UDT(0x":
        udt = text[-11:-1]
        text = text[:-17]

    # If a unique (mangled) name also appears, crop it out.
    if (unique := text.find(", unique name = ")) != -1:
        text = text[:unique]

    return text, udt


def read_modifier(leaf: str, leaf_type: str) -> CvdumpParsedType:
    match = MODIFIES_RE.search(leaf)
    assert match is not None

    # For convenience, because this is essentially the same thing
    # as an LF_CLASS forward ref.
    return {
        "type": leaf_type,
        "is_forward_ref": True,
        "modifies": CvdumpTypeKey.from_str(match.group("type")),
        "modification": match.group("modification"),
    }


def read_array(leaf: str, leaf_type: str) -> CvdumpParsedType:
    match = LF_ARRAY_RE.search(leaf)
    assert match is not None

    return {
        "type": leaf_type,
        "array_type": CvdumpTypeKey.from_str(match.group("type")),
        "size": read_numeric(match.group("length")),
    }


def read_fieldlist(leaf: str, leaf_type: str) -> CvdumpParsedType:
    obj: CvdumpParsedType = {"type": leaf_type}
    members: list[FieldListItem] = []

    if (match := VTABLE_RE.search(leaf)) is not None:
        obj["vftable_type"] = CvdumpTypeKey.from_str(match.group("type"))

    # Superclass is set here in the fieldlist rather than in LF_CLASS
    for match in SUPERCLASS_RE.finditer(leaf):
        superclass_list: dict[CvdumpTypeKey, int] = obj.setdefault("super", {})
        superclass_list[CvdumpTypeKey.from_str(match.group("type"))] = read_numeric(
            match.group("offset")
        )

    # virtual base class (direct or indirect)
    for match in VBCLASS_RE.finditer(leaf):
        virtual_base_pointer = obj.setdefault(
            "vbase",
            VirtualBasePointer(
                vboffset=-1,  # default to -1 until we parse the correct value
                bases=[],
            ),
        )
        assert isinstance(virtual_base_pointer, VirtualBasePointer)  # type checker only

        virtual_base_pointer.bases.append(
            VirtualBaseClass(
                type=CvdumpTypeKey.from_str(match.group("type")),
                index=-1,  # default to -1 until we parse the correct value
                direct=match.group("indirect") != "I",
            )
        )

        vboffset = read_numeric(match.group("vboffset"))

        if virtual_base_pointer.vboffset == -1:
            # default value
            virtual_base_pointer.vboffset = vboffset
        elif virtual_base_pointer.vboffset != vboffset:
            # vboffset is always equal to 4 in our examples. We are not sure if there can be multiple
            # virtual base pointers, and if so, how the layout is supposed to look.
            # We therefore assume that there is always only one virtual base pointer.
            logger.error(
                "Unhandled: Found multiple virtual base pointers at offsets %d and %d",
                virtual_base_pointer.vboffset,
                vboffset,
            )

        virtual_base_pointer.bases[-1].index = read_numeric(match.group("vbindex"))
        # these come out of order, and the lists are so short that it's fine to sort them every time
        virtual_base_pointer.bases.sort(key=lambda x: x.index)

    members += [
        FieldListItem(
            offset=read_numeric(offset),
            type=CvdumpTypeKey.from_str(type_),
            name=name,
        )
        for (_, type_, offset, name) in LIST_RE.findall(leaf)
    ]

    if members:
        obj["members"] = members

    variants = [
        EnumItem(name=name, value=read_numeric(value))
        for value, name in LF_FIELDLIST_ENUMERATE.findall(leaf)
    ]
    if variants:
        obj["variants"] = variants

    return obj


def read_class_or_struct(leaf: str, leaf_type: str) -> CvdumpParsedType:
    obj: CvdumpParsedType = {"type": leaf_type}
    # Match the reference to the associated LF_FIELDLIST
    match = CLASS_FIELD_RE.search(leaf)
    assert match is not None
    if match.group("field_type") == "0x0000":
        # Not redundant. UDT might not match the key.
        # These cases get reported as UDT mismatch.
        obj["is_forward_ref"] = True
    else:
        field_list_type = CvdumpTypeKey.from_str(match.group("field_type"))
        obj["field_list_type"] = field_list_type

    match = CLASS_NAME_RE.search(leaf)
    assert match is not None
    # Last line has the vital information.
    # If this is a FORWARD REF, we need to follow the UDT pointer
    # to get the actual class details.
    name, udt = read_udt_name(leaf)
    obj["name"] = name
    if udt is not None:
        obj["udt"] = CvdumpTypeKey.from_str(udt)

    obj["size"] = read_numeric(match.group("size"))

    return obj


def read_arglist(leaf: str, leaf_type: str) -> CvdumpParsedType:
    match = LF_ARGLIST_ARGCOUNT.match(leaf)
    assert match is not None
    argcount = int(match.group("argcount"))

    arglist = [
        CvdumpTypeKey.from_str(arg_type)
        for (_, arg_type) in LF_ARGLIST_ENTRY.findall(leaf)
    ]
    assert len(arglist) == argcount

    obj: CvdumpParsedType = {"type": leaf_type, "argcount": argcount}
    # Set the arglist only when argcount > 0
    if arglist:
        obj["args"] = arglist

    return obj


def read_pointer(leaf: str, leaf_type: str) -> CvdumpParsedType:
    match = LF_POINTER_RE.search(leaf)
    assert match is not None

    # We don't use the pointer type, but we still want to check for exhaustiveness
    # in case we missed some relevant data
    assert LF_POINTER_TYPE_RE.fullmatch(match.group("type")) is not None

    obj: CvdumpParsedType = {
        "type": leaf_type,
        "element_type": CvdumpTypeKey.from_str(match.group("element_type")),
        "pointer_type": match.group("type"),
        "pointer_mode": POINTER_MODES[match.group("mode")],
    }

    # `containing_class` is unset if not present
    if match.group("containing_class") is not None:
        obj["containing_class"] = CvdumpTypeKey.from_str(
            match.group("containing_class")
        )

    return obj


def read_mfunction(leaf: str, leaf_type: str) -> CvdumpParsedType:
    match = LF_MFUNCTION_RE.search(leaf)
    assert match is not None
    return {
        "type": leaf_type,
        "return_type": CvdumpTypeKey.from_str(match.group("return_type")),
        "class_type": CvdumpTypeKey.from_str(match.group("class_type")),
        "this_type": CvdumpTypeKey.from_str(match.group("this_type")),
        "call_type": match.group("call_type"),
        "func_attr": match.group("func_attr"),
        "num_params": int(match.group("num_params")),
        "arg_list_type": CvdumpTypeKey.from_str(match.group("arg_list_type")),
        "this_adjust": int(match.group("this_adjust"), 16),
    }


def read_procedure(leaf: str, leaf_type: str) -> CvdumpParsedType:
    match = LF_PROCEDURE_RE.search(leaf)
    assert match is not None
    return {
        "type": leaf_type,
        "return_type": CvdumpTypeKey.from_str(match.group("return_type")),
        "call_type": match.group("call_type"),
        "func_attr": match.group("func_attr"),
        "num_params": int(match.group("num_params")),
        "arg_list_type": CvdumpTypeKey.from_str(match.group("arg_list_type")),
    }


def read_enum(leaf: str, leaf_type: str) -> CvdumpParsedType:
    match = LF_ENUM_RE.search(leaf)
    assert match is not None

    name, udt = read_udt_name(leaf)
    obj: CvdumpParsedType = {
        "type": leaf_type,
        "num_members": int(match.group("num_members")),
        "underlying_type": CvdumpTypeKey.from_str(match.group("underlying_type")),
        "field_list_type": CvdumpTypeKey.from_str(match.group("field_type")),
        "name": name,
    }
    if udt is not None:
        obj["udt"] = CvdumpTypeKey.from_str(udt)

    # Flags before the name, e.g. "NESTED, FORWARD REF, \tenum name = ..."
    for flag in match.group("flags").split(","):
        flag = flag.strip()
        if flag == "NESTED":
            obj["is_nested"] = True
        elif flag == "FORWARD REF":
            obj["is_forward_ref"] = True
        elif flag == "LOCAL":
            # Present as early as MSVC 7.00; not sure what is significance is and/or if we need it for anything
            pass
        elif flag:
            logger.error("Unknown attribute in enum: %s", flag)

    return obj


def read_union(leaf: str, leaf_type: str) -> CvdumpParsedType:
    match = LF_UNION_LINE.search(leaf)
    assert match is not None

    name, udt = read_udt_name(leaf)
    obj: CvdumpParsedType = {"type": leaf_type, "name": name}

    if match.group("field_type") == "0x0000":
        obj["is_forward_ref"] = True
    else:
        field_list_type = CvdumpTypeKey.from_str(match.group("field_type"))
        obj["field_list_type"] = field_list_type

    if udt is not None:
        obj["udt"] = CvdumpTypeKey.from_str(udt)

    obj["size"] = read_numeric(match.group("size"))

    return obj


def read_bitfield(leaf: str, leaf_type: str) -> CvdumpParsedType:
    match = LF_BITFIELD_LINE.search(leaf)
    assert match is not None

    obj: CvdumpParsedType = {
        "type": leaf_type,
        "bit_start": int(match.group("start")),
        "bit_count": int(match.group("bitcount")),
        "bit_type": CvdumpTypeKey.from_str(match.group("type")),
    }

    return obj
