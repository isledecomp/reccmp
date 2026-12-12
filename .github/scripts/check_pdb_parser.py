"""Verification for custom PDB parser.

Alerts to any departure from parsed cvdump.exe output that we consider the canonical interpretation.
"""

import argparse
import sys
from functools import partial
from pathlib import PureWindowsPath
from typing import Any, Callable

from reccmp.cvdump import Cvdump
from reccmp.cvdump.cvinfo import CvdumpTypeKey
from reccmp.cvdump.parser import LineValue
from reccmp.cvdump.pdb_lines import read_lines
from reccmp.cvdump.pdb_modules import read_module_entries, read_sizerefs
from reccmp.cvdump.pdb_symbols import read_globals, read_publics, read_symbols
from reccmp.cvdump.pdb_types import PdbTypes
from reccmp.cvdump.types import (
    TypesDb,
    CvdumpValueError,
    TypeInfo,
    TypeKind,
)
from reccmp.formats.pdb import open_pdb


def call(func: Callable[[], Any]) -> Any:
    """Trap exceptions on PDB operations so they don't cause a crash."""
    try:
        return func()
    except (KeyError, CvdumpValueError) as ex:
        return ex


def read_type(types: TypesDb, key: CvdumpTypeKey) -> dict[str, Any]:
    """Call get() on the specified type key, then call the detail function specific to what type it is."""
    info = call(lambda: types.get(key))
    results = {"get": info}
    if not isinstance(info, TypeInfo):
        return results

    resolved = info.key
    match info.kind:
        case TypeKind.POINTER:
            results["element_type"] = call(lambda: types.element_type(resolved))
            results["pointer_mode"] = call(lambda: types.pointer_mode(resolved))

        case TypeKind.ARRAY:
            results["element_type"] = call(lambda: types.element_type(resolved))

        case TypeKind.STRUCT | TypeKind.CLASS:
            results["members"] = call(lambda: sorted(types.members(resolved)))
            results["base_classes"] = call(lambda: types.base_classes(resolved))
            results["class_info"] = call(lambda: types.class_info(resolved))

        case TypeKind.UNION:
            results["members"] = call(lambda: sorted(types.members(resolved)))

        case TypeKind.ENUM:
            results["underlying_type"] = call(lambda: types.underlying_type(resolved))
            results["enum_variants"] = call(lambda: types.enum_variants(resolved))

        case TypeKind.BITFIELD:
            results["underlying_type"] = call(lambda: types.underlying_type(resolved))

        case TypeKind.FUNCTION:
            results["function_info"] = call(lambda: types.function_info(resolved))

    return results


def same_result(a: Any, b: Any) -> bool:
    """If both parsers raise the same exception then their output is considered equal."""
    if isinstance(a, Exception) or isinstance(b, Exception):
        return type(a) is type(b)

    return a == b


def compare_types(expected: TypesDb, actual: TypesDb) -> bool:
    """For each type id, get() and the API methods for its kind must return
    the same values from both parsers."""
    diffs = []

    # Combine all keys to identify potential gaps in each parser.
    keys = sorted({*expected.keys(), *actual.keys()})
    for key in keys:
        cvdump_results = read_type(expected, key)
        pdb_results = read_type(actual, key)
        for method in cvdump_results.keys() | pdb_results.keys():
            a = cvdump_results.get(method)
            b = pdb_results.get(method)
            if not same_result(a, b):
                diffs.append((key, method, a, b))

    if not diffs:
        print(f"types OK ({len(keys)})")
        return True

    print(f"types FAIL: {len(diffs)} results differ in {len(keys)} types")
    for key, method, a, b in diffs:
        print(f"  {key:#x} {method}:")
        print(f"    cvdump: {a!r}")
        print(f"    custom: {b!r}")

    return False


def read_names(types: TypesDb) -> set[str]:
    """Collect names for all named types."""
    infos = [call(partial(types.get, key)) for key in types.keys()]
    return {
        info.name
        for info in infos
        if isinstance(info, TypeInfo) and info.name is not None
    }


def compare_names(expected: TypesDb, actual: TypesDb) -> bool:
    """For each named type, get_type_by_name() must return the same
    resolved type key in both parsers."""
    diffs = []

    names = sorted(read_names(expected) | read_names(actual))
    for name in names:
        a = expected.get_type_by_name(name)
        b = actual.get_type_by_name(name)
        if a != b:
            diffs.append((name, a, b))

    if not diffs:
        print(f"names OK ({len(names)})")
        return True

    print(f"names FAIL: {len(diffs)} results differ in {len(names)} names")
    for name, a, b in diffs:
        print(f"  {name}:")
        print(f"    cvdump: {a!r}")
        print(f"    custom: {b!r}")

    return False


def compare_lines(
    expected: dict[PureWindowsPath, list[LineValue]],
    actual: dict[PureWindowsPath, list[LineValue]],
) -> bool:
    """Check that both parsers return the same files and their line/addr pairs, and in the same order."""
    expected_entries = [(p, line) for p, lines in expected.items() for line in lines]
    actual_entries = [(p, line) for p, lines in actual.items() for line in lines]

    if expected_entries == actual_entries:
        print(f"lines OK ({len(actual)} files, {len(actual_entries)} lines)")
        return True

    print(
        f"lines FAIL: cvdump {len(expected)} files, {len(expected_entries)} lines; "
        f"custom {len(actual)} files, {len(actual_entries)} lines"
    )
    for path in expected.keys() - actual.keys():
        print(f"  only cvdump: {path}")
    for path in actual.keys() - expected.keys():
        print(f"  only custom: {path}")

    for i, (a, b) in enumerate(zip(expected_entries, actual_entries)):
        if a != b:
            print(f"  First difference at line entry {i}:")
            print(f"    cvdump: {a!r}")
            print(f"    custom: {b!r}")
            break

    return False


def compare_entries(section: str, expected: list[Any], actual: list[Any]) -> bool:
    """Check that both parsers return the same entries in the same order."""
    if expected == actual:
        print(f"{section} OK ({len(actual)})")
        return True

    print(f"{section} FAIL: cvdump {len(expected)}; custom {len(actual)}")
    diffs = [(i, a, b) for i, (a, b) in enumerate(zip(expected, actual)) if a != b]
    print(f"  {len(diffs)} entries differ")
    for i, a, b in diffs[:10]:
        print(f"  entry {i}:")
        print(f"    cvdump: {a!r}")
        print(f"    custom: {b!r}")

    for e in expected[len(actual) :][:10]:
        print(f"  only cvdump: {e!r}")
    for e in actual[len(expected) :][:10]:
        print(f"  only custom: {e!r}")

    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pdb", help="PDB file to check")
    args = parser.parse_args()

    cvdump = (
        Cvdump(args.pdb)
        .types()
        .lines()
        .symbols()
        .globals()
        .publics()
        .section_contributions()
        .modules()
        .run()
    )
    with open(args.pdb, "rb") as f:
        streams = open_pdb(f.read())

    pdb_types = TypesDb(PdbTypes(streams))
    checks = [
        compare_types(cvdump.types, pdb_types),
        compare_names(cvdump.types, pdb_types),
        compare_lines(cvdump.lines, read_lines(streams)),
        compare_entries("symbols", cvdump.symbols, read_symbols(streams)),
        compare_entries("globals", cvdump.globals, read_globals(streams)),
        compare_entries("publics", cvdump.publics, read_publics(streams)),
        compare_entries("sizerefs", cvdump.sizerefs, read_sizerefs(streams)),
        compare_entries("modules", cvdump.modules, read_module_entries(streams)),
    ]
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
