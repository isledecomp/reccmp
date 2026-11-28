"""For collating the results from parsing cvdump.exe into a more directly useful format."""

import re
import string
from dataclasses import dataclass
from typing import Iterable
from pathlib import PureWindowsPath
from reccmp.formats import Image
from reccmp.formats.exceptions import InvalidVirtualAddressError, SectionNotFoundError
from reccmp.types import EntityType
from .demangler import demangle_vtable, msvc_demangle
from .parser import CvdumpParser, LineValue
from .symbols import SymbolsEntry
from .types import (
    CvdumpKeyError,
    CvdumpTypesParser,
    TypeInfo,
)

# C function names decorated for __stdcall (_Name@N), __fastcall (@Name@N),
# or __vectorcall (Name@@N), where N is the parameter list size in bytes.
# __cdecl names are ambiguous without knowing the section, so they are not matched.
# Exception-handling records also end in @N (e.g. __CT??_R0H@84),
# but their names contain a question mark, which none of these allow.
# See: https://learn.microsoft.com/en-us/cpp/build/reference/decorated-names?view=msvc-170#FormatC
_c_decorated_function_regex = re.compile(r"[_@][^@?]+@\d+|[^@?]+@@\d+")

_static_variable_regex = re.compile(r"`(?P<function>.+)'::`\d+'::(?P<variable>[^:]+)$")
"""The demangled name of a function-scoped static variable.
e.g: int `public: void __thiscall IsleApp::Tick(int)'::`2'::g_startupDelay
The number in the center is the scope id. The text after is the variable name.
The text before the scope will match the demangled function name."""


def get_size_from_float_symbol(symbol: str) -> int | None:
    """Get the size for the floating point constant from its symbol that resembles:
    1. __real@X@... where X being 4 or 8 indicates the length in bytes.
    2. __real@..... using the length of the hex string following the prefix.
    See GH #328 for more context.
    """
    prefix, delim, suffix = symbol.partition("__real@")

    # Make sure the string was split as we expect.
    if prefix or not delim:
        return None

    # Pattern #1.
    # We have only seen __real@4@ and __real@8@. This is probably overkill, but
    # we should protect against typos in symbols imported from user metadata.
    if "@" in suffix:
        if suffix.startswith("4@"):
            return 4

        if suffix.startswith("8@"):
            return 8

        return None

    # Pattern #2.
    # Make sure the hex string is valid and has the expected size.
    if len(suffix) in (8, 16) and set(suffix).issubset(set(string.hexdigits)):
        return len(suffix) // 2

    return None


@dataclass
class CvdumpNode:
    # pylint: disable=too-many-instance-attributes
    # These two are required and allow us to identify the symbol
    section: int
    offset: int
    addr: int
    # aka the mangled name from the PUBLICS section
    decorated_name: str | None = None
    # optional "nicer" name (e.g. of a function from SYMBOLS section)
    friendly_name: str | None = None
    # To be determined by context after inserting data, unless the decorated
    # name makes this obvious. (i.e. string constants or vtables)
    node_type: EntityType | None = None
    # Function size can be read from the LINES section so use this over any
    # other value if we have it.
    # TYPES section can tell us the size of structs and other complex types.
    confirmed_size: int | None = None
    # Estimated by reading the distance between this symbol and the one that
    # follows in the same section.
    # If this is the last symbol in the section, we cannot estimate a size.
    estimated_size: int | None = None
    # Size as reported by SECTION CONTRIBUTIONS section. Not guaranteed to be
    # accurate.
    section_contribution: int | None = None
    symbol_entry: SymbolsEntry | None = None
    # Preliminary - only used for non-static variables at the moment
    data_type: TypeInfo | None = None
    # True for static local variables with function scope.
    static_fn_var: bool = False
    # The address of the function where the static variable is declared, if known.
    parent_function: int | None = None

    def set_decorated(self, name: str):
        self.decorated_name = name

        if self.decorated_name.startswith("??_7"):
            self.node_type = EntityType.VTABLE
            self.friendly_name = demangle_vtable(self.decorated_name)

        elif self.decorated_name.startswith("??_8"):
            # This is the `vbtable' symbol for virtual inheritance.
            # Should be okay to reuse demangle_vtable. We still want to
            # remove things like "const" from the output.
            self.node_type = EntityType.DATA
            self.friendly_name = demangle_vtable(self.decorated_name)

        elif self.decorated_name.startswith("??_C@_0"):
            self.node_type = EntityType.STRING

        elif self.decorated_name.startswith("??_C@_1"):
            self.node_type = EntityType.WIDECHAR

        elif self.decorated_name.startswith("__real@"):
            # Set the type and size for this float constant only if it
            # matches the expected patterns.
            size = get_size_from_float_symbol(self.decorated_name)

            if size is not None:
                self.node_type = EntityType.FLOAT
                self.confirmed_size = size

        elif _c_decorated_function_regex.fullmatch(self.decorated_name):
            self.node_type = EntityType.FUNCTION

    def name(self) -> str | None:
        """Prefer "friendly" name if we have it.
        This is what we have been using to match functions."""
        return (
            self.friendly_name
            if self.friendly_name is not None
            else self.decorated_name
        )

    def size(self) -> int | None:
        if self.confirmed_size is not None:
            return self.confirmed_size

        # Better to undershoot the size because we can identify a comparison gap easily
        if self.estimated_size is not None and self.section_contribution is not None:
            return min(self.estimated_size, self.section_contribution)

        # Return whichever one we have, or neither
        return self.estimated_size or self.section_contribution


def _set_static_variables_from_publics(nodes: Iterable[CvdumpNode]):
    """Demangle all public symbols in the PDB and look for cases where the demangled
    text follows the static variable pattern. We can find the function that declared
    the variable because its demangled name is a substring of the variable name."""
    demangled_publics: dict[str, int] = {}
    static_publics: list[tuple[CvdumpNode, str, str]] = []

    for node in nodes:
        # C++ functions begin with '?'. Skip the others.
        if node.decorated_name is None or not node.decorated_name.startswith("?"):
            continue

        demangled = msvc_demangle(node.decorated_name)
        if not demangled:
            continue

        demangled_publics[demangled] = node.addr
        match = _static_variable_regex.search(demangled)
        if match is not None:
            static_publics.append(
                (node, match.group("function"), match.group("variable"))
            )

    for node, function_name, variable_name in static_publics:
        node.node_type = EntityType.DATA
        node.friendly_name = variable_name
        node.static_fn_var = True
        node.parent_function = demangled_publics.get(function_name)


class CvdumpAnalysis:
    """Collects the results from CvdumpParser into a list of nodes (i.e. symbols).
    These can then be analyzed by a downstream tool."""

    parser: CvdumpParser
    lines: dict[PureWindowsPath, list[LineValue]]

    @property
    def truncate_symbols(self) -> bool:
        """Whether symbol names in this PDB are truncated to 255 characters.

        MSVC 4.x-era PDBs truncate long symbol names (see C4786). Later
        toolchains don't, and truncating their names anyway can make
        different long symbols collide and match incorrectly. If the TYPES
        section was not dumped, we can't tell the PDB version, so assume
        truncation, which matches the old behavior."""
        return self.parser.is_16bit_type_pool is not False

    def __init__(self, parser: CvdumpParser, image: Image):
        """Read in as much information as we have from the parser.
        The more sections we have, the better our information will be."""
        self.parser = parser
        addrs: dict[tuple[int, int], int | None] = {}
        node_dict: dict[int, CvdumpNode] = {}
        self._function_symbols: dict[int, SymbolsEntry] = {}

        def get_addr(section: int, offset: int) -> int | None:
            key = (section, offset)
            if key not in addrs:
                try:
                    addrs[key] = image.get_abs_addr(section, offset)
                except (SectionNotFoundError, InvalidVirtualAddressError):
                    # The PDB might contain sections that do not line up with the
                    # actual binary. The symbol "__except_list" is one example.
                    addrs[key] = None

            return addrs[key]

        # PUBLICS is our roadmap for everything that follows.
        for pub in parser.publics:
            key = get_addr(pub.section, pub.offset)
            if key is None:
                continue

            if key not in node_dict:
                node_dict[key] = CvdumpNode(pub.section, pub.offset, key)

            node_dict[key].set_decorated(pub.name)

        _set_static_variables_from_publics(node_dict.values())

        for sizeref in parser.sizerefs:
            key = get_addr(sizeref.section, sizeref.offset)
            if key is None:
                continue

            if key not in node_dict:
                node_dict[key] = CvdumpNode(sizeref.section, sizeref.offset, key)

            node_dict[key].section_contribution = sizeref.size

        for glo in parser.globals:
            key = get_addr(glo.section, glo.offset)
            if key is None:
                continue

            if key not in node_dict:
                # S_GDATA32 leaves from GLOBALS should have a corresponding leaf
                # at the same [section:offset] in PUBLICS. If we are here, there is
                # no PUBLICS entry for this S_GDATA32 leaf, so we should skip it.
                # It's not entirely clear why this happens but it has been seen
                # for an extern and an uninitialized variable with the same name.
                if glo.is_global:
                    continue

                node_dict[key] = CvdumpNode(glo.section, glo.offset, key)

            # If the variable does not have a name yet, add this one.
            # Replace an existing name only if the data type size is larger.
            node_dict[key].node_type = EntityType.DATA
            if node_dict[key].friendly_name is None:
                node_dict[key].friendly_name = glo.name

            try:
                # Check our types database for type information.
                # If we did not parse the TYPES section, we can only
                # get information for built-in "T_" types.
                g_info = parser.types.get(glo.type)

                # mypy coercion.
                current_size = node_dict[key].confirmed_size or 0
                new_size = g_info.size or 0

                if new_size >= current_size:
                    # Replace variable name with the GLOBALS
                    # entry that has the largest type.
                    node_dict[key].friendly_name = glo.name
                    node_dict[key].confirmed_size = g_info.size
                    node_dict[key].data_type = g_info

            except CvdumpKeyError:
                # We can still create the variable entity without type information.
                pass

        self.lines = parser.lines

        for sym in parser.symbols:
            func_key = get_addr(sym.section, sym.offset)
            if func_key is None:
                continue

            if func_key not in node_dict:
                node_dict[func_key] = CvdumpNode(sym.section, sym.offset, func_key)

            if sym.type in ("S_GPROC32", "S_LPROC32"):
                if (
                    sym.type == "S_LPROC32"
                    and node_dict[func_key].symbol_entry is not None
                ):
                    continue
                self._function_symbols[func_key] = sym
                node_dict[func_key].friendly_name = sym.name
                node_dict[func_key].confirmed_size = sym.size
                node_dict[func_key].node_type = EntityType.FUNCTION
                node_dict[func_key].symbol_entry = sym

                for v in sym.static_variables:
                    key = get_addr(v.section, v.offset)
                    if key is None:
                        continue

                    if key not in node_dict:
                        node_dict[key] = CvdumpNode(v.section, v.offset, key)
                    node_dict[key].node_type = EntityType.DATA
                    node_dict[key].friendly_name = v.name
                    node_dict[key].static_fn_var = True
                    node_dict[key].parent_function = func_key
                    try:
                        v_info = parser.types.get(v.type)
                        node_dict[key].confirmed_size = v_info.size
                        node_dict[key].data_type = v_info
                    except CvdumpKeyError:
                        # No big deal if we don't have complete type information.
                        pass

        self.nodes: list[CvdumpNode] = [
            v for _, v in dict(sorted(node_dict.items())).items()
        ]
        self._estimate_size()

    @property
    def types(self) -> CvdumpTypesParser:
        return self.parser.types

    def get_function_symbol(self, addr: int) -> SymbolsEntry | None:
        """The S_GPROC32 or S_LPROC32 entry for the function at this address."""
        return self._function_symbols.get(addr)

    def _estimate_size(self):
        """Get the distance between one section:offset value and the next one
        in the same section. This gives a rough estimate of the size of the symbol.
        If we have information from SECTION CONTRIBUTIONS, take whichever one is
        less to get the best approximate size."""
        for i in range(len(self.nodes) - 1):
            this_node = self.nodes[i]
            next_node = self.nodes[i + 1]

            # If they are in different sections, we can't compare them
            if this_node.section != next_node.section:
                continue

            this_node.estimated_size = next_node.offset - this_node.offset
