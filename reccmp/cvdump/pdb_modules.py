from struct import iter_unpack, unpack_from
from reccmp.formats.pdb.dbi import read_dbi, read_modules
from reccmp.formats.pdb.msf import PDBStreams
from .parser import ModuleEntry, SizeRefEntry


class SectionContributionVersion:
    """Reference: DBISCImpv, dbi.h"""

    V60 = 0xEFFE0000 + 19970605
    V2 = 0xEFFE0000 + 20140516


def read_module_entries(pdb: PDBStreams) -> list[ModuleEntry]:
    """Use 1-based module id to match cvdump output."""
    return [
        ModuleEntry(
            id=i,
            lib=module.obj_name if module.obj_name != module.name else "",
            obj=module.name,
        )
        for i, module in enumerate(read_modules(pdb), start=1)
    ]


def read_sizerefs(pdb: PDBStreams) -> list[SizeRefEntry]:
    dbi = read_dbi(pdb)
    if dbi is None:
        return []

    header, data = dbi
    sc_data = data[header.header_size + header.module_info_size :][
        : header.section_contribution_size
    ]
    if not sc_data:
        return []

    # All SC* structs share the same leading fields: section, offset, size, characteristics, module.
    # Reference: dbicommon.h
    (version,) = unpack_from("<I", sc_data)
    if version == SectionContributionVersion.V2:
        # struct SC2
        records = iter_unpack("<H2x3IH2x12x", sc_data[4:])
    elif version == SectionContributionVersion.V60:
        # struct SC
        records = iter_unpack("<H2x3IH2x8x", sc_data[4:])
    else:
        # struct SC40
        records = iter_unpack("<H2x3IH2x", sc_data)

    return [
        # Use 1-based module id to match cvdump output.
        SizeRefEntry(
            module=module + 1,
            section=section,
            offset=offset,
            size=size,
            flags=flags,
        )
        for section, offset, size, flags, module in records
    ]
