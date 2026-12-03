from pathlib import PureWindowsPath
from typing import Callable
from unittest.mock import Mock
import pytest
from reccmp.cvdump.types import TypesDb
from reccmp.compare.db import EntityDb, ReccmpMatch
from reccmp.compare.event import ReccmpEvent, ReccmpReportProtocol
from reccmp.compare.functions import (
    FunctionComparator,
    EntityCompareResult,
    create_valid_addr_lookup,
)
from reccmp.compare.asm.replacement import OperandType
from reccmp.compare.lines import LinesDb
from reccmp.types import EntityType, ImageId
from .raw_image import RawImage

MOCK_PATH = PureWindowsPath("some/path/test.cpp")
ORIG_GLOBAL_OFFSET = 0x200
RECOMP_GLOBAL_OFFSET = 0x400


@pytest.fixture(name="db")
def fixture_db() -> EntityDb:
    return EntityDb()


@pytest.fixture(name="lines_db")
def fixture_lines_db() -> LinesDb:
    db = LinesDb()
    db.add_local_paths([MOCK_PATH])
    return db


@pytest.fixture(name="report")
def fixture_report_mock() -> ReccmpReportProtocol:
    return Mock(spec=ReccmpReportProtocol)


# pylint: disable=too-many-positional-arguments
def compare_functions(
    db: EntityDb,
    lines_db: LinesDb,
    orig: bytes,
    recomp: bytes,
    report: ReccmpReportProtocol,
    is_relocated_addr: Callable[[int], bool] | None = None,
) -> EntityCompareResult:
    """Executes `FunctionComparator.compare_function` on the provided binary code."""

    # Do not use `spec=PEImage`. It may have default implementations that don't do what you expect
    # (like functions that always return `True`).
    orig_bin = Mock(spec=[])
    orig_bin.read = Mock(return_value=orig)
    orig_bin.imagebase = 0x200
    orig_bin.is_relocated_addr = is_relocated_addr or Mock(return_value=False)
    orig_bin.sections = (Mock(virtual_range=range(0x200, 0x5000)),)
    orig_bin.is_debug = Mock(return_value=False)

    recomp_bin = Mock(spec=[])
    recomp_bin.read = Mock(return_value=recomp)
    recomp_bin.imagebase = 0x400
    recomp_bin.is_relocated_addr = is_relocated_addr or Mock(return_value=False)
    recomp_bin.sections = (Mock(virtual_range=range(0x400, 0x5000)),)
    recomp_bin.is_debug = Mock(return_value=False)

    # TODO: Refactor dependencies. GH #461
    comp = FunctionComparator(db, lines_db, orig_bin, recomp_bin, report, TypesDb())

    return comp.compare_function(
        ReccmpMatch(
            ORIG_GLOBAL_OFFSET,
            RECOMP_GLOBAL_OFFSET,
            {
                "type": EntityType.FUNCTION,
                "stub": False,
                "name": "unittest",
                "symbol": "?Unittest",
                "recomp_size": len(recomp),
            },
        )
    )


def add_line_annotation(
    db: EntityDb,
    offset_from_function_start_orig: int,
    offset_from_function_start_recomp: int,
):
    """Adds a `// LINE:` annotation to the database."""

    orig_addr = ORIG_GLOBAL_OFFSET + offset_from_function_start_orig
    recomp_addr = RECOMP_GLOBAL_OFFSET + offset_from_function_start_recomp
    with db.batch() as batch:
        batch.set(
            ImageId.RECOMP,
            recomp_addr,
            name="cppfile.cpp:384",
            filename="src\\cppfile.cpp",
            line=384,
            type=EntityType.LINE,
        )
        batch.match(orig_addr, recomp_addr)


def test_simple_identical_diff(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    # based on BETA10 0x1013e61d
    code = b"U\x8b\xec\x83\xec,SVWf\xc7E\xf8\x00\x00f\xc7E\xf0\x00\x00\x8bE\x14"

    diffreport = compare_functions(db, lines_db, code, code, report)

    assert diffreport.match_ratio == 1.0

    # Should still return asm and opcodes even though this function is a match.
    assert diffreport.diff.codes == [("equal", 0, 9, 0, 9)]

    assert diffreport.diff.orig_inst == [
        ("0x200", "push ebp"),
        ("0x201", "mov ebp, esp"),
        ("0x203", "sub esp, 0x2c"),
        ("0x206", "push ebx"),
        ("0x207", "push esi"),
        ("0x208", "push edi"),
        ("0x209", "mov word ptr [ebp - 8], 0"),
        ("0x20f", "mov word ptr [ebp - 0x10], 0"),
        ("0x215", "mov eax, dword ptr [ebp + 0x14]"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "push ebp"),
        ("0x401", "mov ebp, esp"),
        ("0x403", "sub esp, 0x2c"),
        ("0x406", "push ebx"),
        ("0x407", "push esi"),
        ("0x408", "push edi"),
        ("0x409", "mov word ptr [ebp - 8], 0"),
        ("0x40f", "mov word ptr [ebp - 0x10], 0"),
        ("0x415", "mov eax, dword ptr [ebp + 0x14]"),
    ]


def test_simple_nontrivial_diff(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    orig = b"f\xc7E\xf8\x00\x00f\xc7E\xf0\x00\x00\x8b\x45\x14"
    # one instruction modified
    recm = b"f\xc7E\xf8\x00\x00f\xc7E\xf0\x00\x00\x8b\x51\x14"

    diffreport = compare_functions(db, lines_db, orig, recm, report)

    assert diffreport.match_ratio < 1.0

    assert diffreport.diff.codes == [
        ("equal", 0, 2, 0, 2),
        ("replace", 2, 3, 2, 3),
    ]

    assert diffreport.diff.orig_inst == [
        ("0x200", "mov word ptr [ebp - 8], 0"),
        ("0x206", "mov word ptr [ebp - 0x10], 0"),
        ("0x20c", "mov eax, dword ptr [ebp + 0x14]"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "mov word ptr [ebp - 8], 0"),
        ("0x406", "mov word ptr [ebp - 0x10], 0"),
        ("0x40c", "mov edx, dword ptr [ecx + 0x14]"),
    ]


# Based on BETA10 0x1013e673
LINE_MISMATCH_EXAMPLE_ORIG = (
    b"+\xc8If\x89M\xd8\xe9\xd1\x01\x00\x00\xe9\x0e\x00\x00\x00\x0f\xbfE\xe8\x0f\xbfM\xd8\x03\xc1f\x89E\xd8\x8bE\xecf\x8b\x00f\x89E\xe8\x83E\xec\x02\x0f\xbfE\xe8\x85\xc0\x0f"
    + b"\x8c\n\x00\x00\x00\xe9\x9a\x01\x00\x00\xe9h\x00\x00\x00\xf6E\xe9@\x0f\x84\x05"
)
LINE_MISMATCH_EXAMPLE_RECOMP = (
    b"+\xc8If\x89M\xfc\x8bE\xf4f\x8b\x00f\x89E\xf0\x83E\xf4\x02\x0f\xbfE\xf0\x85\xc0\x0f\x8d~\x00\x00\x00\x0f\xbfE\xf0\xf6\xc4@\x0f\x84\x13\x00\x00\x00\x0f\xbfE\xfc\x0f\xbf"
    + b"M\xf0\x03\xc1f\x89E\xfc\xe9a\x01\x00\x00\x8bE\xf0P\x8bE\xfcP\x8b"
)


def test_example_where_diff_mismatches_lines(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """The text based diff sometimes misjudges which parts correspond when there are a lot of differences. This tests captures one such case."""

    diffreport = compare_functions(
        db, lines_db, LINE_MISMATCH_EXAMPLE_ORIG, LINE_MISMATCH_EXAMPLE_RECOMP, report
    )

    assert diffreport.match_ratio < 1.0

    assert diffreport.diff.codes == [
        ("equal", 0, 2, 0, 2),
        ("replace", 2, 7, 2, 15),
        ("equal", 7, 8, 15, 16),
        ("replace", 8, 19, 16, 22),
    ]

    assert diffreport.diff.orig_inst == [
        ("0x200", "sub ecx, eax"),
        ("0x202", "dec ecx"),
        ("0x203", "mov word ptr [ebp - 0x28], cx"),
        ("0x207", "jmp 0x1d1"),
        ("0x20c", "jmp 0xe"),
        ("0x211", "movsx eax, word ptr [ebp - 0x18]"),
        ("0x215", "movsx ecx, word ptr [ebp - 0x28]"),
        ("0x219", "add eax, ecx"),
        ("0x21b", "mov word ptr [ebp - 0x28], ax"),
        ("0x21f", "mov eax, dword ptr [ebp - 0x14]"),
        ("0x222", "mov ax, word ptr [eax]"),
        ("0x225", "mov word ptr [ebp - 0x18], ax"),
        ("0x229", "add dword ptr [ebp - 0x14], 2"),
        ("0x22d", "movsx eax, word ptr [ebp - 0x18]"),
        ("0x231", "test eax, eax"),
        ("0x233", "jl 0xa"),
        ("0x239", "jmp 0x19a"),
        ("0x23e", "jmp 0x68"),
        ("0x243", "test byte ptr [ebp - 0x17], 0x40"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "sub ecx, eax"),
        ("0x402", "dec ecx"),
        ("0x403", "mov word ptr [ebp - 4], cx"),
        ("0x407", "mov eax, dword ptr [ebp - 0xc]"),
        ("0x40a", "mov ax, word ptr [eax]"),
        ("0x40d", "mov word ptr [ebp - 0x10], ax"),
        ("0x411", "add dword ptr [ebp - 0xc], 2"),
        ("0x415", "movsx eax, word ptr [ebp - 0x10]"),
        ("0x419", "test eax, eax"),
        ("0x41b", "jge 0x7e"),
        ("0x421", "movsx eax, word ptr [ebp - 0x10]"),
        ("0x425", "test ah, 0x40"),
        ("0x428", "je 0x13"),
        ("0x42e", "movsx eax, word ptr [ebp - 4]"),
        ("0x432", "movsx ecx, word ptr [ebp - 0x10]"),
        ("0x436", "add eax, ecx"),
        ("0x438", "mov word ptr [ebp - 4], ax"),
        ("0x43c", "jmp 0x161"),
        ("0x441", "mov eax, dword ptr [ebp - 0x10]"),
        ("0x444", "push eax"),
        ("0x445", "mov eax, dword ptr [ebp - 4]"),
        ("0x448", "push eax"),
    ]


def test_impact_of_line_annotation(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """When text based diff misjudges which parts correspond, a `// LINE` annotation may help. This test uses the same binary, but with such an annotation."""

    add_line_annotation(db, 31, 7)
    lines_db.add_line(MOCK_PATH, 123, 0x407)

    diffreport = compare_functions(
        db, lines_db, LINE_MISMATCH_EXAMPLE_ORIG, LINE_MISMATCH_EXAMPLE_RECOMP, report
    )

    assert diffreport.diff.codes == [
        ("equal", 0, 2, 0, 2),
        ("replace", 2, 9, 2, 3),
        # Pinned line is in this "replace" section:
        ("replace", 9, 10, 3, 4),
        ("equal", 10, 11, 4, 5),
        ("replace", 11, 14, 5, 8),
        ("equal", 14, 15, 8, 9),
        ("replace", 15, 19, 9, 22),
    ]

    # The asm is the same as the previous function "test_example_where_diff_mismatches_lines"
    # except for two instructions shown below:

    assert diffreport.diff.orig_inst == [
        ("0x200", "sub ecx, eax"),
        ("0x202", "dec ecx"),
        ("0x203", "mov word ptr [ebp - 0x28], cx"),
        ("0x207", "jmp 0x1d1"),
        # LINE entity provides a name for this jump destination:
        ("0x20c", "jmp cppfile.cpp:384 (LINE)"),
        ("0x211", "movsx eax, word ptr [ebp - 0x18]"),
        ("0x215", "movsx ecx, word ptr [ebp - 0x28]"),
        ("0x219", "add eax, ecx"),
        ("0x21b", "mov word ptr [ebp - 0x28], ax"),
        ("0x21f", "mov eax, dword ptr [ebp - 0x14]"),
        ("0x222", "mov ax, word ptr [eax]"),
        ("0x225", "mov word ptr [ebp - 0x18], ax"),
        ("0x229", "add dword ptr [ebp - 0x14], 2"),
        ("0x22d", "movsx eax, word ptr [ebp - 0x18]"),
        ("0x231", "test eax, eax"),
        ("0x233", "jl 0xa"),
        ("0x239", "jmp 0x19a"),
        ("0x23e", "jmp 0x68"),
        ("0x243", "test byte ptr [ebp - 0x17], 0x40"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "sub ecx, eax"),
        ("0x402", "dec ecx"),
        ("0x403", "mov word ptr [ebp - 4], cx"),
        # line number and pin indicator:
        ("0x407", "mov eax, dword ptr [ebp - 0xc] \t(test.cpp:123, pinned)"),
        ("0x40a", "mov ax, word ptr [eax]"),
        ("0x40d", "mov word ptr [ebp - 0x10], ax"),
        ("0x411", "add dword ptr [ebp - 0xc], 2"),
        ("0x415", "movsx eax, word ptr [ebp - 0x10]"),
        ("0x419", "test eax, eax"),
        ("0x41b", "jge 0x7e"),
        ("0x421", "movsx eax, word ptr [ebp - 0x10]"),
        ("0x425", "test ah, 0x40"),
        ("0x428", "je 0x13"),
        ("0x42e", "movsx eax, word ptr [ebp - 4]"),
        ("0x432", "movsx ecx, word ptr [ebp - 0x10]"),
        ("0x436", "add eax, ecx"),
        ("0x438", "mov word ptr [ebp - 4], ax"),
        ("0x43c", "jmp 0x161"),
        ("0x441", "mov eax, dword ptr [ebp - 0x10]"),
        ("0x444", "push eax"),
        ("0x445", "mov eax, dword ptr [ebp - 4]"),
        ("0x448", "push eax"),
    ]


def test_line_annotation_invalid_orig_address(db: EntityDb, lines_db: LinesDb, report):
    # based on BETA10 0x1013e61d
    code = b"U\x8b\xec\x83\xec,SVWf\xc7E\xf8\x00\x00f\xc7E\xf0\x00\x00\x8bE\x14"

    add_line_annotation(db, 2, 0)

    compare_functions(db, lines_db, code, code, report)

    report.assert_called_with(
        ReccmpEvent.NO_MATCH,
        ORIG_GLOBAL_OFFSET + 2,
        "Found no code line corresponding to this original address",
    )


def test_line_annotation_invalid_recomp_address(
    db: EntityDb, lines_db: LinesDb, report
):
    code = b"U\x8b\xec\x83\xec,SVWf\xc7E\xf8\x00\x00f\xc7E\xf0\x00\x00\x8bE\x14"

    add_line_annotation(db, 1, 2)

    compare_functions(db, lines_db, code, code, report)

    report.assert_called_with(
        ReccmpEvent.NO_MATCH,
        ORIG_GLOBAL_OFFSET + 1,
        "Found no code line corresponding to recomp address 0x402. Recompilation may fix this problem.",
    )


def test_line_annotation_wrong_order(db: EntityDb, lines_db: LinesDb, report):
    code = b"U\x8b\xec\x83\xec,SVWf\xc7E\xf8\x00\x00f\xc7E\xf0\x00\x00\x8bE\x14"

    add_line_annotation(db, 0, 3)
    add_line_annotation(db, 3, 0)

    compare_functions(db, lines_db, code, code, report)

    report.assert_called_with(
        ReccmpEvent.WRONG_ORDER,
        ORIG_GLOBAL_OFFSET + 3,
        "Line annotation 'cppfile.cpp:384' is out of order relative to other line annotations.",
    )


def test_no_assembly_generated(db: EntityDb, lines_db: LinesDb, report):
    # `capstone` produces no code for these instructions.
    # This test checks for correct edge case handling (e.g. no implicit assumptions that there will always be some assembly)
    code = b"\xcc"
    recm = b"\xcd"

    diffreport = compare_functions(db, lines_db, code, recm, report)

    assert diffreport.match_ratio == 1.0


def test_displacement_out_of_range(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """The displacement value is not replaced with <OFFSET1>
    because it is outside the address space in both images."""
    orig = b"\x89\x3c\x85\xa8\x15\xc8\x00"
    recm = b"\x89\x3c\x85\xa8\x15\xd0\x00"

    diffreport = compare_functions(db, lines_db, orig, recm, report)

    assert diffreport.match_ratio < 1.0

    assert diffreport.diff.codes == [("replace", 0, 1, 0, 1)]

    assert diffreport.diff.orig_inst == [
        ("0x200", "mov dword ptr [eax*4 + 0xc815a8], edi"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "mov dword ptr [eax*4 + 0xd015a8], edi"),
    ]


def test_displacement_in_range(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    orig = b"\x89\x3c\x85\xa8\x15\x00\x00"
    recm = b"\x89\x3c\x85\xa8\x16\x00\x00"

    diffreport = compare_functions(db, lines_db, orig, recm, report)

    assert diffreport.match_ratio == 1.0

    assert diffreport.diff.codes == [("equal", 0, 1, 0, 1)]

    assert diffreport.diff.orig_inst == [
        ("0x200", "mov dword ptr [eax*4 + <OFFSET1>], edi"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "mov dword ptr [eax*4 + <OFFSET1>], edi"),
    ]


def test_displacement_with_match(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    # mov dword ptr [eax*4 + 0x15a8], edi
    orig = b"\x89\x3c\x85\xa8\x15\x00\x00"
    recm = b"\x89\x3c\x85\xa8\x16\x00\x00"

    orig_addr = 0x15A8
    recomp_addr = 0x16A8
    with db.batch() as batch:
        batch.set(ImageId.RECOMP, recomp_addr, name="some_global", type=EntityType.DATA)
        batch.match(orig_addr, recomp_addr)

    diffreport = compare_functions(db, lines_db, orig, recm, report)

    assert diffreport.match_ratio == 1.0

    assert diffreport.diff.orig_inst == [
        ("0x200", "mov dword ptr [eax*4 + some_global (DATA)], edi"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "mov dword ptr [eax*4 + some_global (DATA)], edi"),
    ]


def test_immediate_out_of_range(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """The immediate value is not replaced with <OFFSET1>
    because it is outside the address space in both images."""
    # push 0x3f000000 (float 0.5)
    orig = b"\x68\x00\x00\x00\x3f"
    recm = b"\x68\x00\x00\x00\x3f"

    diffreport = compare_functions(db, lines_db, orig, recm, report)

    assert diffreport.match_ratio == 1.0

    assert diffreport.diff.orig_inst == [
        ("0x200", "push 0x3f000000"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "push 0x3f000000"),
    ]


def test_matching_jump_table(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """Jump tables of functions matching relative to the different offsets of the functions"""
    orig = b"\xff\x24\x85\x07\x02\x00\x00\x33\x04\x00\x00\x43\x04\x00\x00"
    recm = b"\xff\x24\x85\x07\x04\x00\x00\x33\x06\x00\x00\x43\x06\x00\x00"

    diffreport = compare_functions(db, lines_db, orig, recm, report)
    assert diffreport.match_ratio == 1.0
    assert diffreport.is_effective_match is False


def test_jump_table_wrong_order(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """
    Jump tables with the correct entries in the wrong order.
    In particular, this must not become an accidental effective match.
    """
    orig = (
        # jmp dword ptr [eax * 4 + $jump_table]
        b"\xff\x24\x85\x07\x02\x00\x00"
        # $jump_table:
        + b"\x33\x04\x00\x00\x43\x04\x00\x00"
    )
    recm = b"\xff\x24\x85\x07\x04\x00\x00" + b"\x43\x06\x00\x00\x33\x06\x00\x00"

    # Required to get an `<OFFSET1>` into the jump instruction
    is_relocated_addr = Mock(return_value=True)
    diffreport = compare_functions(db, lines_db, orig, recm, report, is_relocated_addr)

    assert diffreport.match_ratio < 1.0
    assert diffreport.is_effective_match is False

    assert diffreport.diff.codes == [
        ("equal", 0, 2, 0, 2),
        ("insert", 2, 2, 2, 3),
        ("equal", 2, 3, 3, 4),
        ("delete", 3, 4, 4, 4),
    ]

    assert diffreport.diff.orig_inst == [
        ("0x200", "jmp dword ptr [eax*4 + <OFFSET1>]"),
        ("", "Jump table:"),
        ("0x207", "start + 0x233"),
        ("0x20b", "start + 0x243"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "jmp dword ptr [eax*4 + <OFFSET1>]"),
        ("", "Jump table:"),
        ("0x407", "start + 0x243"),
        ("0x40b", "start + 0x233"),
    ]


def test_data_table_wrong_order(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """
    Data tables with the correct entries in the wrong order.
    In particular, this must not become an accidental effective match.
    Inspired by LEGO1 0x10015e24.
    """
    orig = (
        # mov al, byte ptr [ecx + $data_table]
        b"\x8a\x81\x15\x02\x00\x00"
        # jmp dword ptr [eax * 4 + $jump_table]
        + b"\xff\x24\x85\x0d\x02\x00\x00"
        # $jump_table:
        + b"\x33\x02\x00\x00\x43\x02\x00\x00"
        # $data_table:
        + b"\x05\x02\x03\x00\x03"
    )
    recm = (
        b"\x8a\x81\x15\x04\x00\x00"
        + b"\xff\x24\x85\x0d\x04\x00\x00"
        + b"\x33\x04\x00\x00\x43\x04\x00\x00"
        + b"\x03\x02\x05\x00\x03"
    )

    # Required to get an `<OFFSET1>` into the jump instruction
    is_relocated_addr = Mock(return_value=True)
    diffreport = compare_functions(db, lines_db, orig, recm, report, is_relocated_addr)

    assert diffreport.match_ratio < 1.0
    assert diffreport.is_effective_match is False

    assert diffreport.diff.codes == [
        ("equal", 0, 6, 0, 6),
        ("insert", 6, 6, 6, 8),
        ("equal", 6, 7, 8, 9),
        ("delete", 7, 9, 9, 9),
        ("equal", 9, 11, 9, 11),
    ]

    assert diffreport.diff.orig_inst == [
        ("0x200", "mov al, byte ptr [ecx + <OFFSET1>]"),
        ("0x206", "jmp dword ptr [eax*4 + <OFFSET2>]"),
        ("", "Jump table:"),
        ("0x20d", "start + 0x33"),
        ("0x211", "start + 0x43"),
        ("", "Data table:"),
        ("0x215", "0x5"),
        ("0x216", "0x2"),
        ("0x217", "0x3"),
        (
            "0x218",
            "0x0",
        ),
        ("0x219", "0x3"),
    ]

    assert diffreport.diff.recomp_inst == [
        ("0x400", "mov al, byte ptr [ecx + <OFFSET1>]"),
        ("0x406", "jmp dword ptr [eax*4 + <OFFSET2>]"),
        ("", "Jump table:"),
        ("0x40d", "start + 0x33"),
        ("0x411", "start + 0x43"),
        ("", "Data table:"),
        ("0x415", "0x3"),
        ("0x416", "0x2"),
        ("0x417", "0x5"),
        ("0x418", "0x0"),
        ("0x419", "0x3"),
    ]


def test_source_reference_without_line_annotation(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    orig = b"\x89\x3c\x85\xa8\x15\xc8\x00"
    recm = b"\x89\x3c\x85\xa8\x15\xd0\x00"
    lines_db.add_line(MOCK_PATH, 42, 0x400)

    diffreport = compare_functions(db, lines_db, orig, recm, report)

    assert diffreport.match_ratio < 1.0

    assert diffreport.diff.codes == [
        ("replace", 0, 1, 0, 1),
    ]
    assert diffreport.diff.orig_inst == [
        ("0x200", "mov dword ptr [eax*4 + 0xc815a8], edi"),
    ]
    assert diffreport.diff.recomp_inst == [
        ("0x400", "mov dword ptr [eax*4 + 0xd015a8], edi \t(test.cpp:42)"),
    ]


def test_compare_without_distinct_size(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """In this example, the recomp function is not implemented enough to match.
    However: if we only read 1 byte (recomp_size) from the orig binary, it will appear to match.
    This is the existing behavior: always use recomp size when present."""

    # Contrived example
    orig_code = b"\x90\x90\x90\xc3"
    recomp_code = b"\x90"

    with db.batch() as batch:
        # Do not set orig size.
        batch.set(ImageId.ORIG, 0, type=EntityType.FUNCTION, name="test")
        batch.set(
            ImageId.RECOMP,
            0,
            type=EntityType.FUNCTION,
            name="test",
            size=len(recomp_code),
        )
        batch.match(0, 0)

    orig_bin = RawImage.from_memory(orig_code)
    recomp_bin = RawImage.from_memory(recomp_code)

    # TODO: Refactor dependencies. GH #461
    comp = FunctionComparator(db, lines_db, orig_bin, recomp_bin, report, TypesDb())
    (entity,) = list(db.get_functions())
    diffreport = comp.compare_function(entity)

    assert diffreport.match_ratio == 1.0
    assert diffreport.diff.codes == [("equal", 0, 1, 0, 1)]
    assert diffreport.diff.orig_inst == [("0x0", "nop ")]
    assert diffreport.diff.recomp_inst == [("0x0", "nop ")]


def test_compare_with_distinct_size(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """In this example, the recomp function is not implemented enough to match.
    However: if we only read 1 byte (recomp_size) from the orig binary, it will appear to match.
    The function should not match if we read the full data size from both binaries."""

    # Contrived example
    orig_code = b"\x90\x90\x90\xc3"
    recomp_code = b"\x90"

    with db.batch() as batch:
        batch.set(
            ImageId.ORIG, 0, type=EntityType.FUNCTION, name="test", size=len(orig_code)
        )
        batch.set(
            ImageId.RECOMP,
            0,
            type=EntityType.FUNCTION,
            name="test",
            size=len(recomp_code),
        )
        batch.match(0, 0)

    orig_bin = RawImage.from_memory(orig_code)
    recomp_bin = RawImage.from_memory(recomp_code)

    # TODO: Refactor dependencies. GH #461
    comp = FunctionComparator(db, lines_db, orig_bin, recomp_bin, report, TypesDb())
    (entity,) = list(db.get_functions())
    diffreport = comp.compare_function(entity)

    assert diffreport.match_ratio != 1.0

    assert diffreport.diff.codes == [
        ("equal", 0, 1, 0, 1),
        ("delete", 1, 4, 1, 1),
    ]
    assert diffreport.diff.orig_inst == [
        ("0x0", "nop "),
        ("0x1", "nop "),
        ("0x2", "nop "),
        ("0x3", "ret "),
    ]
    assert diffreport.diff.recomp_inst == [
        ("0x0", "nop "),
    ]


def test_addr_test_entity_range_check_exclusive(db: EntityDb):
    """If there is no relocation table, check for an existing entity
    that intersects value X to decide whether X is an address or a number.
    This check should be inclusive at the entity's base address and exclusive
    at its base address plus the size. GH #464"""
    orig_bin = Mock(spec=[])
    orig_bin.imagebase = 0x1000
    orig_bin.is_relocated_addr = Mock(return_value=False)
    orig_bin.sections = (Mock(virtual_range=range(0x1000, 0x3000)),)

    with db.batch() as batch:
        batch.set(ImageId.ORIG, 0x1000, type=EntityType.DATA, name="test", size=2)

    addr_test = create_valid_addr_lookup(db, ImageId.ORIG, orig_bin)

    assert addr_test(0x1000, OperandType.IMMEDIATE) is True
    assert addr_test(0x1001, OperandType.IMMEDIATE) is True
    assert addr_test(0x1002, OperandType.IMMEDIATE) is False


def test_addr_test_displacement_in_image_range(db: EntityDb):
    """A displacement value inside the image virtual address space is identified
    as an address even if it is not in the entity database or relocation table.
    Immediate values are still"""
    orig_bin = Mock(spec=[])
    orig_bin.imagebase = 0x1000
    orig_bin.is_relocated_addr = Mock(return_value=False)
    orig_bin.sections = (Mock(virtual_range=range(0x1000, 0x3000)),)

    addr_test = create_valid_addr_lookup(db, ImageId.ORIG, orig_bin)

    assert addr_test(0x0FFF, OperandType.DISPLACEMENT) is False
    assert addr_test(0x1000, OperandType.DISPLACEMENT) is True
    assert addr_test(0x2800, OperandType.DISPLACEMENT) is True
    assert addr_test(0x2800, OperandType.IMMEDIATE) is False
    assert addr_test(0x3000, OperandType.DISPLACEMENT) is False


def test_line_after_pinned_line(
    db: EntityDb, lines_db: LinesDb, report: ReccmpReportProtocol
):
    """If two consecutive lines produce exactly two instructions,
    if the first line is pinned, do not pin the second.

    e.g.

    // LINE: TEST 0x200
    int a = 1;
    int b = 2;
    """
    code = (
        # mov dword ptr [ebp + 8], 1
        b"\xc7\x45\x08\x01\x00\x00\x00"
        # mov dword ptr [ebp + 0xc], 2
        + b"\xc7\x45\x0c\x02\x00\x00\x00"
    )

    add_line_annotation(db, 0, 0)
    lines_db.add_line(MOCK_PATH, 4, 0x400)
    lines_db.add_line(MOCK_PATH, 5, 0x407)

    diffreport = compare_functions(db, lines_db, code, code, report)

    assert diffreport.diff.recomp_inst == [
        ("0x400", "mov dword ptr [ebp + 8], 1 \t(test.cpp:4, pinned)"),
        ("0x407", "mov dword ptr [ebp + 0xc], 2 \t(test.cpp:5)"),
    ]
