from reccmp.formats.pdb import StreamIndex, open_pdb
from reccmp.formats.pdb.tpi import TPIHeader, TPIVersion
from .parser import CvdumpParser
from .pdb_lines import read_lines
from .pdb_symbols import read_symbols
from .pdb_types import PdbTypes
from .runner import Cvdump, DumpOpt, cvdump_opt_map
from .types import TypesDb


class HybridCvdump(Cvdump):
    """Runs cvdump for sections not covered by our custom parser."""

    def cmd_line(self) -> list[str]:
        skip_flags = {
            cvdump_opt_map[DumpOpt.TYPES],
            cvdump_opt_map[DumpOpt.LINES],
            cvdump_opt_map[DumpOpt.SYMBOLS],
        }
        return [arg for arg in super().cmd_line() if arg not in skip_flags]

    def run(self) -> CvdumpParser:
        parser = super().run()

        with open(self._pdb, "rb") as f:
            pdb = open_pdb(f.read())

        if DumpOpt.LINES in self.options:
            parser.lines = read_lines(pdb)

        if DumpOpt.SYMBOLS in self.options:
            parser.symbols_parser.symbols = read_symbols(pdb)

        if DumpOpt.TYPES in self.options:
            parser.types = TypesDb(PdbTypes(pdb))
            header = TPIHeader.from_bytes(pdb.get_stream(StreamIndex.TPI))
            parser.is_16bit_type_pool = header.version <= TPIVersion.V41

        return parser
