import enum
import re
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterator
from reccmp.analysis.xref import FunctionXrefMap, Xref, get_function_xrefs
from reccmp.formats import Image
from reccmp.types import ImageId
from reccmp.compare.db import EntityDb


class CrtStartupArrayType(enum.Enum):
    C_INIT = enum.auto()
    CPP_INIT = enum.auto()
    C_PRE_TERM = enum.auto()
    C_TERM = enum.auto()


_CRT_STARTUP_ARRAY_BOUNDARIES = {
    CrtStartupArrayType.C_INIT: ("___xi_a", "___xi_z"),
    CrtStartupArrayType.CPP_INIT: ("___xc_a", "___xc_z"),
    CrtStartupArrayType.C_PRE_TERM: ("___xp_a", "___xp_z"),
    CrtStartupArrayType.C_TERM: ("___xt_a", "___xt_z"),
}

_CRT_STARTUP_ARRAY_LABELS = [
    label for pair in _CRT_STARTUP_ARRAY_BOUNDARIES.values() for label in pair
]

_ATEXIT_FUNCTION_NAMES = ("_atexit", "__onexit")
"""CRT functions that register a function to be called at exit."""

_CRT_LABELS = [*_CRT_STARTUP_ARRAY_LABELS, *_ATEXIT_FUNCTION_NAMES]


_CRT_FUNCTION_NAMES = {
    CrtStartupArrayType.C_INIT: "$CRT_C_Initializer",
    CrtStartupArrayType.CPP_INIT: "$CRT_CPP_Initializer",
    CrtStartupArrayType.C_PRE_TERM: "$CRT_C_Pre-Terminator",
    CrtStartupArrayType.C_TERM: "$CRT_C_Terminator",
}


def get_crt_function_name(type_: CrtStartupArrayType) -> str:
    return _CRT_FUNCTION_NAMES[type_]


@dataclass
class CrtStartupArray:
    """Result from analyzing functions in a CRT startup array.
    The functions within are called either before startup or during shutdown.
    For example: addresses of C++ initializer functions are between
    the labels ___xc_a and ___xc_z."""

    entries: list[int] = field(default_factory=list)
    """The addresses in the array."""

    function_set: dict[int, tuple[int, ...]] = field(default_factory=dict)
    """Maps the array entry address to the addresses of related functions."""

    xrefs: FunctionXrefMap = field(default_factory=dict)
    """Maps the array entry to a list of xrefs: addresses used in the function set."""

    destructors: dict[int, int] = field(default_factory=dict)
    """Maps the array entry to the address of the destructor that its initializer
    registers with atexit, if any."""


def read_crt_array(binfile: Image, span: range) -> Iterator[int]:
    """Read 4-byte (dword) pointers from the specified range.
    Excludes the first element, a zero."""
    try:
        for (addr,) in struct.iter_unpack("<I", binfile.read(span.start, len(span))):
            if addr != 0:
                yield addr
    except struct.error:
        # Don't crash on bad user input: the start or end addrs are incorrect
        pass


def find_crt_startup_labels(db: EntityDb, image_id: ImageId) -> dict[str, int]:
    found = {}

    for ent in db.all(image_id):
        name = ent.get("name")
        if name is not None and name in _CRT_LABELS:
            addr = ent.addr(image_id)
            assert isinstance(addr, int)
            found[name] = addr

            if len(found) == len(_CRT_LABELS):
                break

    return found


JMP_THUNKS = {b"\xe9\x00\x00\x00\x00", b"\xe9\x0b\x00\x00\x00"}
"""Observed thunk patterns for C++ init: jump to a single function, located
either directly after the thunk or at the next 16-byte boundary."""

CALL_JMP_THUNKS = {b"\xe8\x05\x00\x00\x00\xe9", b"\xe8\x0b\x00\x00\x00\xe9"}
"""Observed thunk patterns for C++ init: call the first function, then jump to
the second. The position of the second function depends on the size of the first,
so its displacement is not part of the pattern."""


def read_function_set(binfile: Image, addr: int) -> tuple[int, ...]:
    """For the given address of a function in a CRT startup array, return the list of
    connected functions that follow specific patterns. For example, in the C++ initializer
    array, we have observed two thunk patterns that point to:
    1. JMP only:    Initializer function
    2. CALL + JMP:  Initializer function, atexit destructor setter function"""
    data = binfile.read(addr, 10)
    first_disp, second_disp = struct.unpack("<xixi", data)

    if data[:5] in JMP_THUNKS:
        return (addr + 5 + first_disp,)

    # In the CALL + JMP pattern, we cannot predict the JMP operand value because
    # the displacement depends on the size of the function in the CALL instruction.
    # However, the trend is that the three functions are in sequence, so allow
    # a forward jump only.
    if data[:6] in CALL_JMP_THUNKS and second_disp >= 0:
        return (addr + 5 + first_disp, addr + 10 + second_disp)

    return ()


ATEXIT_PATTERN = re.compile(
    rb"(?:\xb9.{4}\xe8.{4})?\x68(.{4})\xe8(.{4})\x59\xc3", re.DOTALL
)
"""Observed patterns for registering a global object's destructor with atexit:
1. Atexit setter:    PUSH <destructor>; CALL _atexit; POP ECX; RET
2. Initializer:      MOV ECX, <object>; CALL <constructor>; followed by (1)
The setter is the second function of the CALL + JMP thunk. Without a thunk,
the initializer constructs the object and registers the destructor itself."""


def read_atexit_call(binfile: Image, addr: int) -> tuple[int, int] | None:
    """If the function at the given address matches one of the atexit patterns,
    return the address of the function it pushes (the destructor) and the target
    of the call that follows. The pattern alone does not prove that the call target
    is atexit: see select_atexit_destructors()."""
    view, _ = binfile.seek(addr)
    match = ATEXIT_PATTERN.match(view)
    if match is None:
        return None

    (destructor,) = struct.unpack("<I", match.group(1))
    if not binfile.is_valid_vaddr(destructor):
        return None

    # The call displacement is relative to the end of the instruction,
    # which is also the end of its operand.
    (displacement,) = struct.unpack("<i", match.group(2))
    target = addr + match.end(2) + displacement

    return (destructor, target)


def select_atexit_destructors(
    calls: dict[int, tuple[int, int]], atexit_addrs: set[int]
) -> dict[int, int]:
    """Given a map of array entries to the (destructor, call target) pairs read by
    read_atexit_call(), return the map of entries to destructors whose call
    target is atexit.
    If we know where atexit is (`atexit_addrs`), keep only the calls to it.
    Otherwise, assume atexit is the call target shared by most of the calls,
    and keep nothing if there is a tie."""
    if atexit_addrs:
        return {
            entry: destructor
            for entry, (destructor, target) in calls.items()
            if target in atexit_addrs
        }

    counts = Counter(target for (_, target) in calls.values()).most_common(2)
    if not counts or (len(counts) > 1 and counts[0][1] == counts[1][1]):
        return {}

    atexit_addr = counts[0][0]
    return {
        entry: destructor
        for entry, (destructor, target) in calls.items()
        if target == atexit_addr
    }


def read_crt_functions(
    binfile: Image, span: range, atexit_addrs: set[int] | None = None
) -> CrtStartupArray:
    """Create the CRT array structure using the given range of addresses.
    For each function in the array that matches a known thunk pattern,
    "unwrap" the indirection and add the related functions to the list.
    `atexit_addrs` are the known addresses of the CRT functions that register
    a destructor (atexit, _onexit), if any."""
    array = CrtStartupArray()
    atexit_calls = {}
    # n.b. The first value in the array is zero. It was excluded by read_crt_array.
    for addr in read_crt_array(binfile, span):
        array.entries.append(addr)
        function_set = read_function_set(binfile, addr)
        if function_set:
            array.function_set[addr] = function_set

        # The destructor is registered by the last function in the set
        # (the atexit setter, or the initializer if there is no setter).
        # If the entry is not a thunk, the entry itself is the initializer.
        call = read_atexit_call(binfile, function_set[-1] if function_set else addr)
        if call is not None:
            atexit_calls[addr] = call

    array.destructors = select_atexit_destructors(atexit_calls, atexit_addrs or set())
    return array


def collect_crt_xrefs(
    db: EntityDb, image_id: ImageId, binfile: Image, array: CrtStartupArray
):
    """Update the CRT array structure with the xrefs of each function."""
    xrefs: dict[int, tuple[Xref, ...]] = {}
    for entry in array.entries:
        # If the entry in the array is a thunk for a function set, sample the functions
        # from the set instead.
        sampled_funcs = array.function_set.get(entry, (entry,))

        # Xrefs are pooled together for all functions in the set.
        entry_xrefs = tuple(
            xref
            for addr in sampled_funcs
            for xref in get_function_xrefs(db, image_id, binfile, addr)
        )

        if entry_xrefs:
            xrefs[entry] = entry_xrefs

    array.xrefs = xrefs


def iter_crt_array_ranges(
    labels: dict[str, int],
) -> Iterator[tuple[CrtStartupArrayType, range]]:
    """For each CRT array whose start and end labels are known, return the array type and address range."""
    for array_type, (label_start, label_end) in _CRT_STARTUP_ARRAY_BOUNDARIES.items():
        if label_start in labels and label_end in labels:
            array_range = range(labels[label_start], labels[label_end])
            yield (array_type, array_range)


def detect_crt_startup_arrays(
    db: EntityDb, image_id: ImageId, binfile: Image
) -> dict[CrtStartupArrayType, CrtStartupArray]:
    """Return a map of CRT startup array types to each list of functions."""
    labels = find_crt_startup_labels(db, image_id)
    atexit_addrs = {labels[name] for name in _ATEXIT_FUNCTION_NAMES if name in labels}
    return {
        array_type: read_crt_functions(binfile, array_range, atexit_addrs)
        for array_type, array_range in iter_crt_array_ranges(labels)
    }


def match_function_sets(
    orig_array: CrtStartupArray,
    recomp_array: CrtStartupArray,
    pairs: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Return a list of matches between functions in the two CRT startup arrays.
    The input list `pairs` contains the array entry addresses matched by xref.
    Expand the list so that members of the function sets are matched."""
    matches: list[tuple[int, int]] = []
    for orig_entry, recomp_entry in pairs:
        assert orig_entry in orig_array.entries
        assert recomp_entry in recomp_array.entries

        # Check whether the arrays have a function set for this entry.
        orig_set = orig_array.function_set.get(orig_entry, ())
        recomp_set = recomp_array.function_set.get(recomp_entry, ())

        if orig_set and recomp_set:
            # Both arrays used a thunk for this entry.
            # If one side used the JMP pattern and the other used CALL + JMP,
            # match the first function in the set only.
            matches.extend(zip(orig_set, recomp_set))
            matches.append((orig_entry, recomp_entry))

        # If one of the arrays has a thunk pattern but the other does not, we assume
        # (following the C++ init pattern) that the non-thunk function is the initializer.
        # Therefore: match the thunked initializer (first function) to the non-thunk in
        # the other array. The thunk on only one side is not matched.
        elif orig_set:
            matches.append((orig_set[0], recomp_entry))

        elif recomp_set:
            matches.append((orig_entry, recomp_set[0]))

        else:
            # Neither side used a thunk pattern, just match the entries directly.
            matches.append((orig_entry, recomp_entry))

    return matches


def match_destructors(
    orig_array: CrtStartupArray,
    recomp_array: CrtStartupArray,
    pairs: list[tuple[int, int]],
) -> list[tuple[int, int]]:
    """Return a list of matches between the atexit destructors registered by the
    matched CRT array entries in `pairs`. An entry pair contributes a match only if
    both initializers register a destructor."""
    return [
        (orig_array.destructors[orig_entry], recomp_array.destructors[recomp_entry])
        for orig_entry, recomp_entry in pairs
        if orig_entry in orig_array.destructors
        and recomp_entry in recomp_array.destructors
    ]
