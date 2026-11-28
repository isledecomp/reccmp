from reccmp.formats.pdb import StreamIndex, open_pdb
from reccmp.formats.pdb.tpi import TPIHeader, TPIVersion
from .parser import CvdumpParser
from .pdb_types import PdbTypes
from .runner import Cvdump, DumpOpt, cvdump_opt_map
from .types import TypesDb


class HybridCvdump(Cvdump):
    """Runs cvdump for sections not covered by our custom parser."""

    def cmd_line(self) -> list[str]:
        types_flag = cvdump_opt_map[DumpOpt.TYPES]
        return [arg for arg in super().cmd_line() if arg != types_flag]

    def run(self) -> CvdumpParser:
        parser = super().run()

        if DumpOpt.TYPES in self.options:
            with open(self._pdb, "rb") as f:
                pdb = open_pdb(f.read())

            parser.types = TypesDb(PdbTypes(pdb))
            header = TPIHeader.from_bytes(pdb.get_stream(StreamIndex.TPI))
            parser.is_16bit_type_pool = header.version <= TPIVersion.V41

        return parser
