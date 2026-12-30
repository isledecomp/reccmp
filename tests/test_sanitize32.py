"""Tests for asm sanitize, 32-bit pointers."""

from unittest.mock import Mock
import pytest
from reccmp.compare.asm.parse import ParseAsm, RefContext, RefType, disassemble
from reccmp.compare.asm.replacement import (
    AddrTestProtocol,
    NameReplacementProtocol,
    OperandType,
)


def parse_asm(
    p: ParseAsm, code: bytes, start: int, is_32bit: bool = True
) -> list[tuple[int, str]]:
    """Refactor bridge: Wrapper that zips `ParseAsm` result."""
    addrs, lines = p.symbolicate(disassemble(code, start, is_32bit))
    return list(zip(addrs, lines))


def sanitize(p: ParseAsm, code: bytes) -> str:
    """Disassemble and symbolicate in one pass.
    This is a bridge to a refactored symbolication (sanitization) step that does not use strings as input.
    """
    dis = disassemble(code, 0x1000)
    names = [p.resolve(value, context) for _, value, context, _ in dis.possible_refs]
    _, [line] = dis.format(names)
    _, _, op_str = line.partition(" ")
    return op_str


REGISTER_ONLY_INSTRUCTIONS = (
    # No operands
    pytest.param(b"\xfb", "", id="sti"),
    pytest.param(b"\xc3", "", id="ret"),
    # One operand
    pytest.param(b"\x50", "eax", id="push eax"),
    pytest.param(b"\xff\xd0", "eax", id="call eax"),
    # Two operands
    pytest.param(b"\x39\xd0", "eax, edx", id="cmp eax, edx"),
)


@pytest.mark.parametrize("code, expected", REGISTER_ONLY_INSTRUCTIONS)
def test_nothing_to_replace(code: bytes, expected: str):
    """There's no pointer or address value in these instructions,
    so your operand string should not be manipulated."""
    p = ParseAsm()
    op_str = sanitize(p, code)
    assert op_str == expected


# There is one pointer in these instructions and we always replace it.
POINTER_INSTRUCTIONS = (
    # One operand
    pytest.param(b"\xfe\x05\x34\x12\x00\x00", id="inc byte ptr [0x1234]"),
    pytest.param(b"\x66\xff\x05\x34\x12\x00\x00", id="inc word ptr [0x1234]"),
    pytest.param(b"\xff\x05\x34\x12\x00\x00", id="inc dword ptr [0x1234]"),
    pytest.param(b"\xdd\x05\x34\x12\x00\x00", id="fld qword ptr [0x1234]"),
    # Two operands
    pytest.param(b"\xa1\x34\x12\x00\x00", id="mov eax, dword ptr [0x1234]"),
    pytest.param(b"\xa3\x34\x12\x00\x00", id="mov dword ptr [0x1234], eax"),
)


@pytest.mark.parametrize("code", POINTER_INSTRUCTIONS)
def test_pointer_instructions(code: bytes):
    """Can identify the pointer and insert a placeholder, regardless of the size
    of the pointed-at-item or the operand position."""
    addr_test = Mock(spec=AddrTestProtocol, return_value=False)
    p = ParseAsm(addr_test=addr_test)
    op_str = sanitize(p, code)

    # We always replace pointers. No need to verify the address.
    addr_test.assert_not_called()
    assert "[0x1234]" not in op_str
    assert "[<OFFSET1>]" in op_str


@pytest.mark.parametrize("code", POINTER_INSTRUCTIONS)
def test_pointer_instructions_deterministic(code: bytes):
    """Calling sanitize() twice on the same instruction should give the same result.
    i.e. we use the same placeholder for the same address."""
    p = ParseAsm()
    op_str1 = sanitize(p, code)
    op_str2 = sanitize(p, code)
    assert op_str1 == op_str2


@pytest.mark.parametrize("code", POINTER_INSTRUCTIONS)
def test_pointer_instructions_with_name(code: bytes):
    """Same as above, but using name lookup and substitution."""
    name_lookup = Mock(spec=NameReplacementProtocol, return_value="Hello")
    p = ParseAsm(name_lookup=name_lookup)
    op_str = sanitize(p, code)

    # Using sample instructions where exact match is not required
    name_lookup.assert_called_with(0x1234, exact=False, indirect=False)
    assert "[0x1234]" not in op_str
    assert "[Hello]" in op_str


SEGMENT_OFFSET_INSTRUCTIONS = (
    pytest.param(b"\x64\xa1\x2c\x00\x00\x00", id="mov eax, dword ptr fs:[0x2c]"),
    pytest.param(b"\x65\xa1\x2c\x00\x00\x00", id="mov eax, dword ptr gs:[0x2c]"),
)


@pytest.mark.parametrize("code", SEGMENT_OFFSET_INSTRUCTIONS)
def test_segment_offset_is_not_pointer(code: bytes):
    """Do not replace the address for a pointer to the FS or GS segments."""
    assert not disassemble(code, 0).possible_refs


DISPLACE_INSTRUCTIONS = (
    # One operand
    pytest.param(b"\xfe\x80\x34\x12\x00\x00", id="inc byte ptr [eax + 0x1234]"),
    # Two operands
    pytest.param(b"\x8b\x81\x34\x12\x00\x00", id="mov eax, dword ptr [ecx + 0x1234]"),
    pytest.param(b"\x89\x81\x34\x12\x00\x00", id="mov dword ptr [ecx + 0x1234], eax"),
    pytest.param(
        b"\x89\x34\x85\x34\x12\x00\x00", id="mov dword ptr [eax*4 + 0x1234], esi"
    ),
    pytest.param(
        b"\x8b\x34\x85\x34\x12\x00\x00", id="mov esi, dword ptr [eax*4 + 0x1234]"
    ),
    # Jump table
    pytest.param(b"\xff\x24\x85\x34\x12\x00\x00", id="jmp dword ptr [eax*4 + 0x1234]"),
    # Call through a table of function pointers
    pytest.param(b"\xff\x14\x95\x34\x12\x00\x00", id="call dword ptr [edx*4 + 0x1234]"),
    pytest.param(b"\xff\x91\x34\x12\x00\x00", id="call dword ptr [ecx + 0x1234]"),
)


@pytest.mark.parametrize("code", DISPLACE_INSTRUCTIONS)
def test_displacement_without_addr_verify(code: bytes):
    """Can identify displacement operand (i.e. register plus address)
    but we only replace the value if it passes the address test."""
    p = ParseAsm()
    op_str = sanitize(p, code)
    # No address test function provided, should not replace.
    assert "0x1234]" in op_str
    assert "<OFFSET1>]" not in op_str


@pytest.mark.parametrize("code", DISPLACE_INSTRUCTIONS)
def test_displacement_with_addr_verify(code: bytes):
    """Same test as above, but with the address test function provided."""
    addr_test = Mock(spec=AddrTestProtocol, return_value=True)
    p = ParseAsm(addr_test=addr_test)
    op_str = sanitize(p, code)

    addr_test.assert_called_with(0x1234, OperandType.DISPLACEMENT)
    assert "0x1234]" not in op_str
    assert "<OFFSET1>]" in op_str


@pytest.mark.parametrize("code", DISPLACE_INSTRUCTIONS)
def test_displacement_with_name(code: bytes):
    """Same as above, but using name lookup and substitution."""
    addr_test = Mock(spec=AddrTestProtocol, return_value=True)
    name_lookup = Mock(spec=NameReplacementProtocol, return_value="Hello")
    p = ParseAsm(addr_test=addr_test, name_lookup=name_lookup)
    op_str = sanitize(p, code)

    name_lookup.assert_called_with(0x1234, exact=False, indirect=False)
    assert "0x1234]" not in op_str
    assert "Hello]" in op_str


SMALL_DISPLACE_INSTRUCTIONS = (
    pytest.param(b"\xfe\x80\x04\x00\x00\x00", id="inc byte ptr [eax + 4]"),
    pytest.param(b"\x8b\x81\x04\x00\x00\x00", id="mov eax, dword ptr [ecx + 4]"),
    pytest.param(b"\x89\x81\x04\x00\x00\x00", id="mov dword ptr [ecx + 4], eax"),
    pytest.param(b"\x89\x34\x85\x04\x00\x00\x00", id="mov dword ptr [eax*4 + 4], esi"),
    pytest.param(b"\x8b\x34\x85\x04\x00\x00\x00", id="mov esi, dword ptr [eax*4 + 4]"),
    pytest.param(b"\xff\x24\x85\x04\x00\x00\x00", id="jmp dword ptr [eax*4 + 4]"),
    pytest.param(b"\xff\x14\x95\x04\x00\x00\x00", id="call dword ptr [edx*4 + 4]"),
    pytest.param(b"\xff\x91\x04\x00\x00\x00", id="call dword ptr [ecx + 4]"),
)


@pytest.mark.xfail(reason="Known issue.")
@pytest.mark.parametrize("code", SMALL_DISPLACE_INSTRUCTIONS)
def test_small_displacement_with_addr_verify(code: bytes):
    """Small displacement values should be tested as a potential reference."""
    assert disassemble(code, 0).possible_refs


IMMEDIATE_VALUE_INSTRUCTIONS = (
    # One operand
    pytest.param(b"\x68\x34\x12\x00\x00", id="push 0x1234"),
    # Two operands
    pytest.param(b"\xb8\x34\x12\x00\x00", id="mov eax, 0x1234"),
)


@pytest.mark.parametrize("code", IMMEDIATE_VALUE_INSTRUCTIONS)
def test_immediate_without_addr_verify(code: bytes):
    """If an operand is just a number, we will substitute the name
    or placeholder if it passes the address test."""
    p = ParseAsm()
    op_str = sanitize(p, code)
    # No address test function provided, should not replace.
    assert "0x1234" in op_str
    assert "<OFFSET1>" not in op_str


@pytest.mark.parametrize("code", IMMEDIATE_VALUE_INSTRUCTIONS)
def test_immediate_with_addr_verify(code: bytes):
    """Same test as above, but with the address test function provided."""
    addr_test = Mock(spec=AddrTestProtocol, return_value=True)
    p = ParseAsm(addr_test=addr_test)
    op_str = sanitize(p, code)

    addr_test.assert_called_with(0x1234, OperandType.IMMEDIATE)
    assert "0x1234" not in op_str
    assert "<OFFSET1>" in op_str


def test_pointer_and_immediate_is_not_addr():
    """Can handle instructions where two replacements are possible.
    In this case, we assume 0x5555 is not an address"""
    addr_test = Mock(spec=AddrTestProtocol, return_value=False)
    p = ParseAsm(addr_test=addr_test)
    # mov dword ptr [0x1234], 0x5555
    code = b"\xc7\x05\x34\x12\x00\x00\x55\x55\x00\x00"

    op_str = sanitize(p, code)

    # We only verify the immediate address
    addr_test.assert_called_once()
    addr_test.assert_called_with(0x5555, OperandType.IMMEDIATE)

    # Assumes 0x5555 is not an address. Don't replace it.
    assert op_str == "dword ptr [<OFFSET1>], 0x5555"


def test_pointer_and_immediate_is_addr():
    """Same test as above, assumes 0x5555 is a valid address."""
    addr_test = Mock(spec=AddrTestProtocol, return_value=True)
    p = ParseAsm(addr_test=addr_test)
    # mov dword ptr [0x1234], 0x5555
    code = b"\xc7\x05\x34\x12\x00\x00\x55\x55\x00\x00"

    op_str = sanitize(p, code)
    assert op_str == "dword ptr [<OFFSET1>], <OFFSET2>"


JUMP_SAMPLES = (
    pytest.param(b"\xe9\xa7\x00\x00\x00", "0xa7", id="jmp 0x10ac"),
    pytest.param(b"\xe9\x00\xf8\xff\xff", "-0x800", id="jmp 0x805"),
    pytest.param(b"\x74\x04", "0x4", id="je 0x1006"),
    pytest.param(b"\x74\xfe", "-0x2", id="je 0x1000"),
    pytest.param(b"\xe2\x7f", "0x7f", id="loop 0x1081"),
    pytest.param(b"\xe1\x04", "0x4", id="loope 0x1006"),
    pytest.param(b"\xe0\xfe", "-0x2", id="loopne 0x1000"),
)


@pytest.mark.parametrize("code, expected", JUMP_SAMPLES)
def test_jump_displacement(code: bytes, expected: str):
    """Jump instructions use a displacement value as their operand.
    Meaning: the jump destination is the jump instruction's address
    plus the instruction size plus the operand value.
    capstone calculates the absolute address, but it is more helpful to the
    reader to see the raw displacement so you know whether the jump is up or down."""
    p = ParseAsm()
    op_str = sanitize(p, code)
    assert op_str == expected


SMALL_INSTRUCTIONS = (
    pytest.param(b"\xfb", id="sti"),
    pytest.param(b"\x53", id="push ebx"),
    pytest.param(b"\xc3", id="ret"),
    pytest.param(b"\xc2\x04\x00", id="ret 0x4"),
    pytest.param(b"\x66\x3d\x00\x01", id="cmp ax, 0x100"),
)


@pytest.mark.parametrize("code", SMALL_INSTRUCTIONS)
def test_skip_small_instructions(code: bytes):
    """One of our optimizations is to skip small (in bytes) instructions that
    we know could not contain an address.
    For 32-bit PE binaries, the starting virtual address is either 0x10000000
    or 0x4000000, so the instruction must be at least 5 bytes.
    (1 for the opcode, 4 for the operand)"""
    assert not disassemble(code, 0).possible_refs


@pytest.mark.xfail(reason="Known issue.")
def test_should_skip_regardless_of_register():
    """Known limitation of the above optimization: using a different register
    changes the size of the instruction. Ideally we are consistent."""
    ax_dis = disassemble(b"\x66\x3d\x00\x01", 0)  # cmp ax, 0x100
    cx_dis = disassemble(b"\x66\x81\xf9\x00\x01", 0)  # cmp cx, 0x100
    assert not ax_dis.possible_refs
    assert not cx_dis.possible_refs


# codespell:ignore-begin
def test_no_placeholder_for_jumps():
    """Some JMP instructions point at the start of another function (e.g. destructors
    called in the SEH Unwind section.) These would be candidates for a placeholder
    but doing this would cause the placeholder number to vary with annotation
    coverage. The compromise is to use the name if we have it, but not use a
    placeholder OR bump the placeholder number."""
    # codespell:ignore-end
    p = ParseAsm()
    op_str = sanitize(p, b"\xe9\xfb\x0f\x00\x00")  # jmp 0x2000

    # We don't have the name, so don't use a placeholder.
    assert op_str != "<OFFSET1>"


def test_jmp_ignore_placeholder():
    """Do not use a cached placeholder value for a JMP instruction."""
    p = ParseAsm()

    # Establish placeholder for 0x2000
    sanitize(p, b"\xe8\xfb\x0f\x00\x00")  # call 0x2000
    assert 0x2000 in p.replacements

    op_str = sanitize(p, b"\xe9\xfb\x0f\x00\x00")  # jmp 0x2000

    # Do not use the existing placeholder
    assert op_str != "<OFFSET1>"


def test_jmp_with_name_lookup():
    """Exact match required for JMP destination. This should be either the start of
    a function or an asm label"""
    name_lookup = Mock(spec=NameReplacementProtocol, return_value="Hello")
    p = ParseAsm(name_lookup=name_lookup)

    op_str = sanitize(p, b"\xe9\xfb\x0f\x00\x00")  # jmp 0x2000

    name_lookup.assert_called_with(0x2000, exact=True, indirect=False)
    assert op_str == "Hello"


def test_cmp_without_name_lookup():
    """We intentionally do not use a placeholder for CMP instructions with an immediate value
    because it can hide a diff. Loops on an array of structs can use an arbitrary address
    past the end of the array for the range check. We want to see when this happens
    because it suggests that some variables are out of order."""
    addr_test = Mock(spec=AddrTestProtocol, return_value=False)
    p = ParseAsm(addr_test=addr_test)
    code = b"\x3d\x00\x20\x00\x00"  # cmp eax, 0x2000

    op_str = sanitize(p, code)

    addr_test.assert_not_called()
    assert op_str == "eax, 0x2000"


def test_cmp_ignore_placeholder():
    """Do not use a cached placeholder value for an address in a CMP instruction.
    Always call the name lookup function."""
    p = ParseAsm()

    # Establish placeholder for 0x2000
    sanitize(p, b"\xe8\xfb\x0f\x00\x00")  # call 0x2000
    assert 0x2000 in p.replacements

    code = b"\x3d\x00\x20\x00\x00"  # cmp eax, 0x2000

    op_str = sanitize(p, code)

    # Do not use the existing placeholder
    assert op_str == "eax, 0x2000"


def test_cmp_with_name_lookup():
    """We will replace the value in a CMP instruction if we have a name for the address."""
    name_lookup = Mock(spec=NameReplacementProtocol, return_value="Hello")
    p = ParseAsm(name_lookup=name_lookup)
    code = b"\x3d\x00\x20\x00\x00"  # cmp eax, 0x2000

    op_str = sanitize(p, code)

    name_lookup.assert_called_with(0x2000, exact=False, indirect=False)
    assert op_str == "eax, Hello"


def test_call_without_name_lookup():
    """CALL 0x____ instructions always use a placeholder."""
    addr_test = Mock(spec=AddrTestProtocol, return_value=False)
    p = ParseAsm(addr_test=addr_test)
    code = b"\xe8\x2f\x02\x00\x00"  # call 0x1234

    op_str = sanitize(p, code)

    # Always replaced. Do not verify address.
    addr_test.assert_not_called()
    assert op_str == "<OFFSET1>"


def test_call_with_name_lookup():
    """CALL instructions require exact addr match"""
    name_lookup = Mock(spec=NameReplacementProtocol, return_value="Hello")
    p = ParseAsm(name_lookup=name_lookup)
    code = b"\xe8\x2f\x02\x00\x00"  # call 0x1234

    op_str = sanitize(p, code)

    name_lookup.assert_called_with(0x1234, exact=True, indirect=False)
    assert op_str == "Hello"


def test_replacement_numbering():
    """If we can use the name lookup for the first address but not the second,
    the second replacement should be <OFFSET2> not <OFFSET1>."""

    def substitute_1234(addr: int, **_) -> str | None:
        return "Hello" if addr == 0x1234 else None

    substitute_1234_mock = Mock(side_effect=substitute_1234)

    p = ParseAsm(name_lookup=substitute_1234_mock)

    op_str = sanitize(p, b"\xff\x05\x34\x12\x00\x00")  # inc dword ptr [0x1234]
    assert op_str == "dword ptr [Hello]"

    op_str = sanitize(p, b"\xff\x05\x55\x55\x00\x00")  # inc dword ptr [0x5555]
    assert op_str == "dword ptr [<OFFSET2>]"


def test_absolute_indirect():
    """Read the given pointer and replace its value with a name or placeholder.
    Previously we handled reading from the binary inside the sanitize function.
    This is now delegated to the name lookup function, so we just need to check
    that it was called with the indirect parameter set."""
    name_lookup = Mock(spec=NameReplacementProtocol, return_value=None)
    p = ParseAsm(name_lookup=name_lookup)
    code = b"\xff\x15\x34\x12\x00\x00"  # call dword ptr [0x1234]

    op_str = sanitize(p, code)

    name_lookup.assert_called_with(0x1234, exact=True, indirect=True)
    assert op_str == "dword ptr [<OFFSET1>]"


def test_direct_and_indirect_different_names():
    """Indirect pointers should not collide with
    cached lookups on direct pointers and vice versa"""

    # Create a lookup that checks indirect access
    def lookup(_, indirect: bool = False, **__) -> str:
        return "Indirect" if indirect else "Direct"

    lookup_mock = Mock(side_effect=lookup)

    indirect_inst = b"\xff\x15\x34\x12\x00\x00"  # call dword ptr [0x1234]
    direct_inst = b"\xa1\x34\x12\x00\x00"  # mov eax, dword ptr [0x1234]

    # Indirect first
    p = ParseAsm(name_lookup=lookup_mock)
    op_str = sanitize(p, indirect_inst)
    assert op_str == "dword ptr [Indirect]"

    op_str = sanitize(p, direct_inst)
    assert op_str == "eax, dword ptr [Direct]"

    # Direct first
    p = ParseAsm(name_lookup=lookup_mock)
    op_str = sanitize(p, direct_inst)
    assert op_str == "eax, dword ptr [Direct]"

    op_str = sanitize(p, indirect_inst)
    assert op_str == "dword ptr [Indirect]"

    # Now verify that we use cached values for each
    name_lookup = Mock(spec=NameReplacementProtocol, return_value=None)
    p.name_lookup = name_lookup
    op_str = sanitize(p, indirect_inst)
    assert op_str == "dword ptr [Indirect]"

    op_str = sanitize(p, direct_inst)
    assert op_str == "eax, dword ptr [Direct]"

    name_lookup.assert_not_called()


def test_direct_and_indirect_placeholders():
    """If no addresses are known, placeholders for direct and indirect lookup must be distinct"""
    indirect_inst = b"\xff\x15\x34\x12\x00\x00"  # call dword ptr [0x1234]
    direct_inst = b"\xa1\x34\x12\x00\x00"  # mov eax, dword ptr [0x1234]

    name_lookup = Mock(spec=NameReplacementProtocol, return_value=None)
    p = ParseAsm(name_lookup=name_lookup)

    indirect_op_str = sanitize(p, indirect_inst)
    direct_op_str = sanitize(p, direct_inst)

    # Must use two different placeholders
    assert indirect_op_str != direct_op_str


def test_consistent_numbering():
    """In previous versions of reccmp, offset number would vary
    depending on annotation coverage. The reason is that JMP destinations
    and CMP immediate values are set only if the name is known, and the
    placeholder offset number would increase when these were replaced.
    The number should be consistent regardless of whether we replace
    a value in these two kinds of instructions."""
    code = (
        # call 0x1000
        b"\xe8\xfb\x0f\x00\x00"
        # jmp 0x8000
        b"\xe9\xf6\x7f\x00\x00"
        # mov eax, dword ptr [0x1234]
        b"\xa1\x34\x12\x00\x00"
        # cmp eax, 0x5555
        b"\x3d\x55\x55\x00\x00"
        # inc dword ptr [0x2000]
        b"\xff\x05\x00\x20\x00\x00"
    )

    # Run without name lookup
    p = ParseAsm()
    parse_asm(p, code, 0)
    assert p.replacements[0x1000] == "<OFFSET1>"
    assert p.replacements[0x1234] == "<OFFSET2>"
    assert p.replacements[0x2000] == "<OFFSET3>"

    # Assume only the JMP and CMP addresses are known so we can test
    # the placeholder string for the other values.
    def name_lookup(addr: int, *_, **__) -> str | None:
        return {0x5555: "Test", 0x8000: "Hello"}.get(addr)

    # Must be empty before starting
    p = ParseAsm(name_lookup=name_lookup)
    assert len(p.replacements) == 0

    # Expect the two addresses to get the same placeholder
    parse_asm(p, code, 0)
    assert p.replacements[0x1000] == "<OFFSET1>"
    assert p.replacements[0x1234] == "<OFFSET2>"
    assert p.replacements[0x2000] == "<OFFSET3>"


def test_16bit_mode():
    """Demonstrating the difference in asm output."""
    code = b"\xe8\xbb\x00\xd1\xe3"

    # Interpreted as CALL to 32-bit pointer
    p = ParseAsm()
    assert parse_asm(p, code, 0x1000) == [
        (0x1000, "call <OFFSET1>"),
    ]

    # Interpreted as CALL to cs:offset
    p = ParseAsm()
    assert parse_asm(p, code, 0x1000, is_32bit=False) == [
        (0x1000, "call <OFFSET1>"),
        (0x1003, "shl bx, 1"),
    ]


def test_16bit_calls():
    """Should sanitize near and far calls."""
    code = (
        # call 0x20
        b"\xe8\x1d\x00"
        # lcall 0x1000, 0x10
        b"\x9a\x10\x00\x00\x10"
    )

    start = 0x10000000
    p = ParseAsm()
    # Placeholders used for both.
    assert parse_asm(p, code, start, is_32bit=False) == [
        (start, "call <OFFSET1>"),
        (start + 3, "lcall <OFFSET2>"),
    ]

    # Demonstrate address replacement.
    def name_lookup(addr: int, *_, **__) -> str | None:
        return {0x10000010: "Test", 0x10000020: "Hello"}.get(addr)

    p = ParseAsm(name_lookup=name_lookup)
    # Near call uses code seg to get full address.
    # It also adds the instruction size to the raw value, similar to jumps.
    # Capstone makes these adjustments automatically.
    assert parse_asm(p, code, start, is_32bit=False) == [
        (start, "call Hello"),
        (start + 3, "lcall Test"),
    ]


def test_16bit_code_segment():
    """A reference to the current code segment uses the full address."""
    # mov ax, word ptr cs:[bx + 0x1234]
    dis = disassemble(b"\x2e\x8b\x87\x34\x12", 0x10001000, is_32bit=False)
    assert dis.possible_refs == [
        (0x10001000, 0x10001234, RefContext.CODE_SEGMENT, RefType.READ)
    ]


def test_16bit_jump_table():
    """Build the address of the jump table displacement by masking out
    the current code seg and combining it with the offset."""
    code = (
        # jmp word ptr cs:[bx + 0x1010]
        b"\x2e\xff\xa7\x10\x10" +
        # nop padding to 16 bytes
        (b"\x90" * 11) +
        # jump table
        b"\x20\x10"
        b"\x30\x10"
    )

    start = 0x10001000
    p = ParseAsm()
    asm = parse_asm(p, code, start, is_32bit=False)

    assert asm[0] == (start, "jmp word ptr cs:[bx + <OFFSET1>]")
    # Sanitized offsets are relative to the function start.
    assert asm[-2:] == [
        (start + 0x10, "dw start + 0x20"),
        (start + 0x12, "dw start + 0x30"),
    ]


def test_32bit_jump_table():
    """32-bit jump tables use absolute 32-bit addresses."""
    code = (
        # jmp dword ptr [eax*4 + 0x10000010]
        b"\xff\x24\x85\x10\x00\x00\x10" +
        # nop padding to 16 bytes
        (b"\x90" * 9) +
        # jump table
        b"\x20\x00\x00\x10"
        b"\x30\x00\x00\x10"
    )

    start = 0x10000000
    p = ParseAsm()
    asm = parse_asm(p, code, start)

    assert asm[0] == (start, "jmp dword ptr [eax*4 + 0x10000010]")
    # Sanitized offsets are relative to the function start.
    assert asm[-2:] == [
        (start + 0x10, "dd start + 0x20"),
        (start + 0x14, "dd start + 0x30"),
    ]
