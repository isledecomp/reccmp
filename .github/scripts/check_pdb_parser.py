"""Verification for custom PDB parser.

Alerts to any departure from parsed cvdump.exe output that we consider the canonical interpretation.
"""

import argparse
import sys
from functools import partial
from typing import Any, Callable

from reccmp.cvdump import Cvdump
from reccmp.cvdump.cvinfo import CvdumpTypeKey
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
        print(f"    cvdump:   {a!r}")
        print(f"    PdbTypes: {b!r}")

    return False


def read_names(types: TypesDb) -> set[str]:
    """CLAUDE SAYS: Collect the name of each named type."""
    infos = [call(partial(types.get, key)) for key in types.keys()]
    return {
        info.name
        for info in infos
        if isinstance(info, TypeInfo) and info.name is not None
    }


def compare_names(expected: TypesDb, actual: TypesDb) -> bool:
    """CLAUDE SAYS: Each name must resolve to the same type key in both parsers."""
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
        print(f"    cvdump:   {a!r}")
        print(f"    PdbTypes: {b!r}")

    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pdb", help="PDB file to check")
    args = parser.parse_args()

    cvdump = Cvdump(args.pdb).types().run()
    with open(args.pdb, "rb") as f:
        streams = open_pdb(f.read())

    pdb_types = TypesDb(PdbTypes(streams))
    types_ok = compare_types(cvdump.types, pdb_types)
    names_ok = compare_names(cvdump.types, pdb_types)
    return 0 if types_ok and names_ok else 1


if __name__ == "__main__":
    sys.exit(main())
