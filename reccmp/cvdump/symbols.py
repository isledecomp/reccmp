from dataclasses import dataclass, field
import logging
import re
from re import Match
from typing import NamedTuple
from reccmp.cvdump.types import CvdumpTypeKey

logger = logging.getLogger(__name__)


class StackOrRegisterSymbol(NamedTuple):
    symbol_type: str
    location: str
    """Should always be set/converted to lowercase."""
    data_type: CvdumpTypeKey
    name: str


class LdataEntry(NamedTuple):
    """local static variables"""

    section: int
    offset: int
    type: CvdumpTypeKey
    name: str


# S_GPROC32 = functions
@dataclass
class SymbolsEntry:
    # pylint: disable=too-many-instance-attributes
    type: str
    section: int
    offset: int
    size: int
    func_type: CvdumpTypeKey
    name: str
    symbols: list[StackOrRegisterSymbol] = field(default_factory=list)
    static_variables: list[LdataEntry] = field(default_factory=list)
    frame_pointer_present: bool = False
    addr: int | None = None  # Absolute address. Will be set later, if at all


class CvdumpSymbolsParser:
    _symbol_line_generic_regex = re.compile(
        r"\(\w+\)\s+(?P<symbol_type>[^\s:]+)(?::\s+(?P<second_part>\S.*))?|(?::)$"
    )
    """
    Parses the first part, e.g. `(00008C) S_GPROC32`, and splits off the second part after the colon (if it exists).
    There are three cases:
    - no colon, e.g. `(000350) S_END`
    - colon but no data, e.g. `(000370) S_COMPILE:`
    - colon and data, e.g. `(000304)  S_REGISTER: esi, Type:             0x1E14, this``
    """

    _symbol_line_function_regex = re.compile(
        r"\[(?P<section>\w{4}):(?P<offset>\w{8})\], Cb: (?P<size>\w+), Type:\s+(?P<func_type>[^\s,]+), (?P<name>.+)"
    )
    """
    Parses the second part of a function symbol, e.g.
    `[0001:00034E90], Cb: 00000007, Type:             0x1024, ViewROI::IntrinsicImportance`
    """

    # the second part of e.g.
    _stack_register_symbol_regex = re.compile(
        r"(?P<location>\S+), Type:\s+(?P<data_type>[\w()]+), (?P<name>.+)$"
    )
    """
    Parses the second part of a stack or register symbol, e.g.
    `esi, Type:             0x1E14, this`
    """

    _debug_start_end_regex = re.compile(
        r"^\s*Debug start: (?P<debug_start>\w+), Debug end: (?P<debug_end>\w+)$"
    )

    _parent_end_next_regex = re.compile(
        r"\s*Parent: (?P<parent_addr>\w+), End: (?P<end_addr>\w+), Next: (?P<next_addr>\w+)$"
    )

    _module_start_regex = re.compile(
        r'\*\* Module: "(?P<module>[^"]+)"(?: from "(?P<from>[^"]*)")?$'
    )

    _compile_key_value = re.compile(
        r"\s{9}(?P<key>[^:=]+)(?::|\s=)(?:\s(?P<value>.+))?$"
    )
    """
    For lines like
    `         Target processor: 80486`
    within an `S_COMPILE` symbol.
    """

    _flags_frame_pointer_regex = re.compile(r"\s*Flags: Frame Ptr Present")
    """Frame Ptr is first when the flag is set. Reference: PrintProcFlags, dumpsym7.cpp"""

    _register_stack_symbols = ["S_BPREL32", "S_REGISTER"]

    """
    Parse the second part of static variable, e.g.
    `S_LDATA32: [0003:000004A4], Type:   T_32PRCHAR(0470), set`
    """
    _ldata32_regex = re.compile(
        r"\[(?P<section>\w{4}):(?P<offset>\w{8})\], Type:\s*(?P<type>\S+), (?P<name>.+)"
    )

    # List the unhandled types so we can check exhaustiveness
    _unhandled_symbols = [
        "S_COMPILE",
        "S_COMPILE2",
        "S_CONSTANT",
        "S_OBJNAME",
        "S_THUNK32",
        "S_LABEL32",
        "S_REGREL32",  # TODO: Seen as early as MSVC 7.00; might be relevant to Ghidra and/or stackcmp
        "S_UDT",
        "S_FRAMEPROC",
    ]

    """Parser for cvdump output, SYMBOLS section."""

    def __init__(self):
        self.symbols: list[SymbolsEntry] = []
        self.current_function: SymbolsEntry | None = None
        # If we read an S_BLOCK32 node, increment this level.
        # This is so we do not end the proc early by reading an S_END
        # that indicates the end of the block.
        self.block_level: int = 0
        self.alerted_types: set[str] = set()
        self.unhandled_lines: list[str] = []

    def read_line(self, line: str):
        if len(line) == 0:
            pass
        elif (match := self._symbol_line_generic_regex.match(line)) is not None:
            self._parse_generic_case(line, match)
        elif (match := self._parent_end_next_regex.match(line)) is not None:
            # We do not need this info at the moment, might be useful in the future
            pass
        elif (match := self._debug_start_end_regex.match(line)) is not None:
            # We do not need this info at the moment, might be useful in the future
            pass
        elif (match := self._flags_frame_pointer_regex.match(line)) is not None:
            if self.current_function is None:
                logger.error(
                    "Found a `Flags: Frame Ptr Present` but self.current_function is None"
                )
                return
            self.current_function.frame_pointer_present = True
        elif (match := self._module_start_regex.match(line)) is not None:
            # We do not need this info at the moment, might be useful in the future
            pass
        elif (match := self._compile_key_value.match(line)) is not None:
            # We do not need this info at the moment, might be useful in the future
            pass
        else:
            if line not in self.unhandled_lines:
                self.unhandled_lines.append(line)
                logger.debug("Unhandled line: %s", line)

    def _parse_generic_case(self, line, line_match: Match[str]):
        symbol_type: str = line_match.group("symbol_type")
        second_part: str | None = line_match.group("second_part")

        if symbol_type in ("S_GPROC32", "S_LPROC32"):
            assert second_part is not None
            if (match := self._symbol_line_function_regex.match(second_part)) is None:
                logger.error("Invalid function symbol: %s", line[:-1])
                return
            self.current_function = SymbolsEntry(
                type=symbol_type,
                section=int(match.group("section"), 16),
                offset=int(match.group("offset"), 16),
                size=int(match.group("size"), 16),
                func_type=CvdumpTypeKey.from_str(match.group("func_type")),
                name=match.group("name"),
            )
            self.symbols.append(self.current_function)

        elif symbol_type in self._register_stack_symbols:
            assert second_part is not None
            if self.current_function is None:
                logger.error("Found stack/register outside of function: %s", line[:-1])
                return
            if (match := self._stack_register_symbol_regex.match(second_part)) is None:
                logger.error("Invalid stack/register symbol: %s", line[:-1])
                return

            new_symbol = StackOrRegisterSymbol(
                symbol_type=symbol_type,
                location=match.group("location").lower(),
                data_type=CvdumpTypeKey.from_str(match.group("data_type")),
                name=match.group("name"),
            )
            self.current_function.symbols.append(new_symbol)

        elif symbol_type == "S_BLOCK32":
            self.block_level += 1
        elif symbol_type == "S_END":
            if self.block_level > 0:
                self.block_level -= 1
                assert self.block_level >= 0
            else:
                self.current_function = None
        elif symbol_type == "S_LDATA32":
            assert second_part is not None
            if (match := self._ldata32_regex.match(second_part)) is not None:
                new_var = LdataEntry(
                    section=int(match.group("section"), 16),
                    offset=int(match.group("offset"), 16),
                    type=CvdumpTypeKey.from_str(match.group("type")),
                    name=match.group("name"),
                )

                # An S_LDATA32 that appears between S_GPROC32 and S_END blocks then
                # we consider it to be a static variable from the enclosing function.
                # If S_LDATA32 appears outside a function, ignore it.
                if self.current_function is not None:
                    self.current_function.static_variables.append(new_var)

        elif symbol_type in self._unhandled_symbols:
            return
        else:
            if symbol_type not in self.alerted_types:
                self.alerted_types.add(symbol_type)
                logger.info("Unhandled symbol type: %s", symbol_type)
