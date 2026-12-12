from reccmp.formats.pdb import StreamIndex, open_pdb
from reccmp.formats.pdb.tpi import TPIHeader, TPIVersion
from .parser import CvdumpParser
from .pdb_lines import read_lines
from .pdb_modules import read_module_entries, read_sizerefs
from .pdb_symbols import read_globals, read_publics, read_symbols
from .pdb_types import PdbTypes
from .runner import Cvdump, DumpOpt
from .types import TypesDb


class HybridCvdump(Cvdump):
    def run(self) -> CvdumpParser:
        parser = CvdumpParser()

        with open(self._pdb, "rb") as f:
            pdb = open_pdb(f.read())

        if DumpOpt.LINES in self.options:
            parser.lines = read_lines(pdb)

        if DumpOpt.SYMBOLS in self.options:
            parser.symbols_parser.symbols = read_symbols(pdb)

        if DumpOpt.GLOBALS in self.options:
            parser.globals = read_globals(pdb)

        if DumpOpt.PUBLICS in self.options:
            parser.publics = read_publics(pdb)

        if DumpOpt.SECTION_CONTRIB in self.options:
            parser.sizerefs = read_sizerefs(pdb)

        if DumpOpt.MODULES in self.options:
            parser.modules = read_module_entries(pdb)

        if DumpOpt.TYPES in self.options:
            parser.types = TypesDb(PdbTypes(pdb))
            header = TPIHeader.from_bytes(pdb.get_stream(StreamIndex.TPI))
            parser.is_16bit_type_pool = header.version <= TPIVersion.V41

        return parser
