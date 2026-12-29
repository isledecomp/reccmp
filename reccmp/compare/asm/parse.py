"""Converts x86 machine code into text (i.e. assembly). The end goal is to
compare the code in the original and recomp binaries, using longest common
subsequence (LCS), i.e. difflib.SequenceMatcher.
The capstone library takes the raw bytes and gives us the mnemonic
and operand(s) for each instruction. We need to "sanitize" the text further
so that virtual addresses are replaced by symbol name or a generic
placeholder string."""

import re
from dataclasses import dataclass
from enum import Enum, auto
from typing import Iterator
from .const import JUMP_MNEMONICS
from .instgen import InstructGen, SectionType
from .replacement import AddrTestProtocol, NameReplacementProtocol, OperandType

AsmExcerpt = tuple[list[int], list[str]]

lcall_regex = re.compile(r"((?:0x)?[0-9a-f]{1,4}), ((?:0x)?[0-9a-f]{1,4})")


class RefContext(Enum):
    """The way that a potential reference appears in the instruction."""

    POINTER = auto()
    INDIRECT_POINTER = auto()
    DISPLACEMENT = auto()
    IMMEDIATE = auto()
    COMPARE_IMMEDIATE = auto()
    CALL = auto()
    JMP = auto()
    FAR_CALL = auto()
    CODE_SEGMENT = auto()


class RefType(Enum):
    READ = auto()
    WRITE = auto()
    CALL = auto()
    JUMP = auto()


Reference = tuple[int, int, RefContext, RefType]
"""The (instruction address, value, context, type) for a (potential) reference to an entity."""

TextSpan = tuple[int, int, int]
"""The index into `lines`, and the start:end substring for a possible reference."""


@dataclass
class Disassembly:
    """Instruction text for a function, along with
    operand values that are potential entity addresses."""

    addrs: list[int]
    """The address of each instruction."""
    lines: list[str]
    """Instruction text."""
    possible_refs: list[Reference]
    """Select values from instruction operands."""
    _spans: list[TextSpan]
    """Positions of text in `lines` that correspond to the possible references."""

    def format(self, names: list[str | None]) -> AsmExcerpt:
        """If names[i] is not None, replace possible_refs[i] with the text,
        using the position from _spans[i]."""
        lines = self.lines.copy()
        for (row, start, end), name in zip(
            reversed(self._spans), reversed(names), strict=True
        ):
            if name is not None:
                line = lines[row]
                prefix = line[:start]
                if prefix.endswith(" - "):
                    # Signed 16-bit value was converted to unsigned. Flip sign to match.
                    prefix = prefix[:-3] + " + "

                lines[row] = prefix + name + line[end:]

        return self.addrs, lines


def is_memory_ref(line: str, start: int, is_32bit: bool) -> bool:
    """`line[start:]` is a bracketed value in an operand. Is this a potential reference?"""
    # Ignore addresses into SEH segments.
    if line.startswith(("fs:", "gs:"), start - 4):
        return False

    if is_32bit:
        # Negative displacement not used in 32-bit code.
        return line[start - 2] != "-"

    # Drop stack frame references. We assume `bp` is the frame pointer.
    return " [bp" not in line


def get_memory_context(
    mnemonic: str, line: str, start: int, is_32bit: bool
) -> RefContext:
    """`line[start:]` is a potential reference in an operand. Return its context."""
    if not is_32bit and "cs:[" in line:
        return RefContext.CODE_SEGMENT

    if line[start - 2] in "+-":
        # the operand is: ptr [register + (value)]
        return RefContext.DISPLACEMENT

    if mnemonic == "call":
        # Special handling for absolute indirect CALL.
        return RefContext.INDIRECT_POINTER

    return RefContext.POINTER


def find_line_refs(
    mnemonic: str, line: str, is_32bit: bool
) -> Iterator[tuple[int, RefContext, int, int]]:
    """Find references on this instruction line.
    Yields (value, context, and start:end substring indices)."""
    # `line` contains the complete instruction. Cut out the operand string.
    op_start = len(mnemonic) + 1

    if mnemonic == "lcall" and (match := lcall_regex.search(line, op_start)):
        # Combine segment and offset to get the full address.
        value = (int(match.group(1), 16) << 16) + int(match.group(2), 16)
        yield value, RefContext.FAR_CALL, match.start(), match.end()
        return

    # If the operand string starts with a digit, there is only one operand
    # and it is either decimal or hex.
    if mnemonic in ("call", "push") and line[op_start].isdigit():
        context = RefContext.CALL if mnemonic == "call" else RefContext.IMMEDIATE
        value = int(line[op_start:], 16)
        yield value, context, op_start, len(line)
        return

    # If this is a pointer or displacement operand:
    end = line.find("]", op_start)
    if (
        end != -1
        and (start := line.rfind("0x", op_start, end)) != -1
        and is_memory_ref(line, start, is_32bit)
    ):
        value = int(line[start:end], 16)
        if line[start - 2] == "-":
            # Convert signed 16-bit value to unsigned.
            value = -value & 0xFFFF

        yield value, get_memory_context(mnemonic, line, start, is_32bit), start, end

    # The last of 2+ operands can be an immediate value.
    if (start := line.rfind(", 0x", op_start)) != -1:
        start += 2  # skip past the comma
        context = (
            RefContext.COMPARE_IMMEDIATE if mnemonic == "cmp" else RefContext.IMMEDIATE
        )
        yield int(line[start:], 16), context, start, len(line)


def get_ref_type(mnemonic: str, line: str, start: int) -> RefType:
    """Decide how the reference at `line[start:]` is used by the instruction."""
    if mnemonic in JUMP_MNEMONICS:
        # TODO: In the future, jumps into another function will have RefType.CALL.
        # All other jumps are not references at all. This is needed in the meantime
        # because we do short reads on CRT functions and we don't have a reliable way to
        # tell whether a jump leads outside the current function.
        return RefType.JUMP

    if mnemonic in ("call", "lcall"):
        return RefType.CALL

    # Check whether this is the first operand.
    if mnemonic in ("mov", "fstp") and ", " not in line[:start]:
        return RefType.WRITE

    return RefType.READ


def disassemble(data: bytes, start_addr: int, is_32bit: bool = True) -> Disassembly:
    # pylint: disable=too-many-nested-blocks
    addrs: list[int] = []
    lines: list[str] = []
    refs: list[Reference] = []
    spans: list[TextSpan] = []

    ig = InstructGen(data, start_addr, is_32bit)

    for section in ig.sections:
        if section.type == SectionType.CODE:
            for inst_address, inst_size, inst_mnemonic, inst_op_str in section.contents:
                is_jump = inst_mnemonic in JUMP_MNEMONICS

                if not inst_op_str:
                    line = inst_mnemonic

                elif is_jump and inst_op_str[0].isdigit():
                    target = int(inst_op_str, 16)
                    # Show the jump offset rather than the absolute address
                    jump_displacement = target - (inst_address + inst_size)
                    line = f"{inst_mnemonic} {hex(jump_displacement)}"
                    if inst_mnemonic == "jmp":
                        refs.append(
                            (inst_address, target, RefContext.JMP, RefType.JUMP)
                        )
                        spans.append((len(lines), 4, len(line)))

                else:
                    line = f"{inst_mnemonic} {inst_op_str}"

                    # Skip instructions that clearly don't have a reference.
                    # A 32-bit pointer cannot fit in an instruction smaller than 5 bytes.
                    if "0x" in inst_op_str and (
                        inst_size > 4 or is_jump or not is_32bit
                    ):
                        for value, context, start, end in find_line_refs(
                            inst_mnemonic, line, is_32bit
                        ):
                            if context == RefContext.CODE_SEGMENT:
                                value += inst_address & 0xFFFF0000

                            ref_type = get_ref_type(inst_mnemonic, line, start)
                            refs.append((inst_address, value, context, ref_type))
                            spans.append((len(lines), start, end))

                addrs.append(inst_address)
                lines.append(line)

        elif section.type == SectionType.ADDR_TAB:
            pointer_mnemonic = "dd" if is_32bit else "dw"
            for ofs, target in section.contents:
                # Jumps in jump tables are absolute, which can lead to false positives
                # when the function does not have the same address in orig and recomp.
                # Therefore, we compute where the jump will go relative to the start of the function.
                target_relative_to_function_start = target - start_addr
                addrs.append(ofs)
                lines.append(
                    f"{pointer_mnemonic} start + 0x{(target_relative_to_function_start):x}"
                )

        elif section.type == SectionType.DATA_TAB:
            for ofs, b in section.contents:
                addrs.append(ofs)
                lines.append(f"db {hex(b)}")

    return Disassembly(addrs, lines, refs, spans)


class ParseAsm:
    def __init__(
        self,
        addr_test: AddrTestProtocol | None = None,
        name_lookup: NameReplacementProtocol | None = None,
    ) -> None:
        self.addr_test = addr_test
        self.name_lookup = name_lookup

        self.replacements: dict[int, str] = {}
        self.indirect_replacements: dict[int, str] = {}
        self.number_placeholders = True

    def reset(self):
        self.replacements = {}
        self.indirect_replacements = {}

    def is_addr(self, value: int, operand: OperandType) -> bool:
        """Wrapper for user-provided address test"""
        if callable(self.addr_test):
            return self.addr_test(value, operand)

        return False

    def lookup(
        self, addr: int, exact: bool = False, indirect: bool = False
    ) -> str | None:
        """Wrapper for user-provided name lookup"""
        if callable(self.name_lookup):
            return self.name_lookup(addr, exact=exact, indirect=indirect)

        return None

    def _next_placeholder(self) -> str:
        """The placeholder number corresponds to the number of addresses we have
        already replaced. This is so the number will be consistent across the diff
        if we can replace some symbols with actual names in recomp but not orig."""
        number = len(self.replacements) + len(self.indirect_replacements) + 1
        return f"<OFFSET{number}>" if self.number_placeholders else "<OFFSET>"

    def replace(self, addr: int, exact: bool = False) -> str:
        """Provide a replacement name for the given address."""
        if addr in self.replacements:
            return self.replacements[addr]

        if (name := self.lookup(addr, exact=exact)) is not None:
            self.replacements[addr] = name
            return name

        placeholder = self._next_placeholder()
        self.replacements[addr] = placeholder
        return placeholder

    def indirect_replace(self, addr: int) -> str:
        if addr in self.indirect_replacements:
            return self.indirect_replacements[addr]

        if (name := self.lookup(addr, exact=True, indirect=True)) is not None:
            self.indirect_replacements[addr] = name
            return name

        placeholder = self._next_placeholder()
        self.indirect_replacements[addr] = placeholder
        return placeholder

    def resolve(self, value: int, context: RefContext) -> str | None:
        """Returns the name or placeholder string that replaces all or part of an operand.
        Returns None if no replacement occurs."""
        name = None

        match context:
            case RefContext.DISPLACEMENT:
                # Replaced if address is likely pointer.
                if self.is_addr(value, OperandType.DISPLACEMENT):
                    name = self.replace(value)

            case RefContext.IMMEDIATE:
                # Replaced if address is confirmed pointer.
                if self.is_addr(value, OperandType.IMMEDIATE):
                    name = self.replace(value)

            case RefContext.CALL | RefContext.FAR_CALL:
                # Always replaced. Named if address is an entity.
                name = self.replace(value, exact=True)

            case RefContext.POINTER | RefContext.CODE_SEGMENT:
                # Always replaced. Named if address overlaps an entity.
                name = self.replace(value)

            case RefContext.INDIRECT_POINTER:
                # Always replaced. Uses different pool of names than direct call.
                name = self.indirect_replace(value)

            case RefContext.COMPARE_IMMEDIATE:
                # Replaced only if the name is known.
                name = self.lookup(value)

            case RefContext.JMP:
                # Replaced only if the jmp destination is an exact entity address.
                name = self.lookup(value, exact=True)

        return name

    def symbolicate(self, dis: Disassembly) -> AsmExcerpt:
        """Returns instruction text with addresses replaced by entity names."""
        self.reset()
        names = [
            self.resolve(value, context) for _, value, context, _ in dis.possible_refs
        ]
        return dis.format(names)
