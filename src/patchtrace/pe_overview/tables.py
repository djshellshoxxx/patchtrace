"""Bounded PE tables for the rule workflow (YRX-integration-plan R4): `.pdata` function extents, base relocations, the import
address table and the executable sections' bytes. Read-only through a `VerifiedArtifactReader`; headers and sections come
from `inspect_pe`. Nothing is executed or loaded; a malformed table raises `PeTableError`.

The `.pdata` and `.reloc` readers are COPIED from the dev-only `tools/calibration/tier_w/pe_tables.py` (SPEC-33), with its
bounds and its error type; that module keeps serving Tier W and is not touched. Two readers are new: `import_slots` (the
RVA of the import address table slot of every imported name, which a `call [rip+disp]` goes through) and the accessors the
rule workflow needs (`read_backed`, `executable_sections`, `function_extent`).

A function's extent comes from `.pdata` only for a function that has an entry: a leaf function (no stack frame) has none,
and an entry that is only a chained fragment of another function is not the start of a function. A function
with such fragments is longer than its own entry says: `function_parts` names them, so a caller can tell a
part from the whole.
"""
from __future__ import annotations

import re
import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass, replace

from patchtrace.artifact_bytes import MAX_READ_BYTES, ArtifactBytesError, VerifiedArtifactReader

from .inspect import inspect_pe
from .models import ImportsInfo, PeOverview
from .sections import SCN_MEM_EXECUTE

MAX_TABLE = 64 * 1024 * 1024
MAX_RELOCS = 16_000_000
MAX_PDATA = 4_000_000
RELOC_WIDTH = {0: 0, 1: 2, 2: 2, 3: 4, 10: 8}
UNW_FLAG_CHAININFO = 0x4
MAX_CHAIN_HOPS = 32
NO_PARENT = -1             # a chained entry whose parent entry cannot be read
MACHINE_AMD64 = 0x8664
_LIKE_ORDINAL = re.compile('#[0-9]+')


class PeTableError(ValueError):
    pass


@dataclass(frozen=True)
class RuntimeFunction:
    begin: int
    end: int
    chained: bool


def _placeholder(text: str) -> bool:
    """`parse_imports` stands in `<unreadable ...>` or `<invalid thunk ...>` for entries it could not read."""
    return text.startswith('<') and text.endswith('>')


def parse_base_relocations(data: bytes, warnings: list[str]) -> list[tuple[int, int]]:
    """(RVA, width) of every relocation in a .reloc directory. Every entry, including zero-width ABSOLUTE padding,
    counts toward MAX_RELOCS, and a block's declared count is checked before it is walked, so a huge zero-filled
    (virtual) directory is refused at once. An unknown type is reported once and masked as 8 bytes."""
    pos, seen, entries, unknown = 0, 0, [], set()
    while pos + 8 <= len(data):
        page, block = struct.unpack_from('<II', data, pos)
        if block == 0 and page == 0:
            break
        if block < 8 or pos + block > len(data) or block % 2:
            raise PeTableError('malformed base relocation block')
        seen += (block - 8) // 2
        if seen > MAX_RELOCS:
            raise PeTableError('too many base relocations')
        for i in range((block - 8) // 2):
            (entry,) = struct.unpack_from('<H', data, pos + 8 + 2 * i)
            kind, offset = entry >> 12, entry & 0xFFF
            width = RELOC_WIDTH.get(kind, 8)
            if kind not in RELOC_WIDTH and kind not in unknown:
                unknown.add(kind)
                warnings.append(f'relocation type {kind} masked as 8 bytes')
            if width:
                entries.append((page + offset, width))
        pos += block
    return entries


class PeTables:
    """A verified, read-only PE: its overview plus lazily parsed tables. The reader stays the caller's to close."""

    def __init__(self, reader: VerifiedArtifactReader, overview: PeOverview):
        self.reader = reader
        self.overview = overview
        self.smap = overview.section_map()
        self._regions = sorted(self.smap.regions, key=lambda r: r.start)
        self.warnings: list[str] = [w.code for w in overview.warnings]
        self._pdata_rows: list[tuple[RuntimeFunction, int | None]] | None = None
        self._extents: dict[int, int] | None = None
        self._parts: tuple[dict[int, list[tuple[int, int]]], bool] | None = None
        self._relocs: tuple[list[int], list[int]] | None = None

    @classmethod
    def open(cls, reader: VerifiedArtifactReader, cancel: Callable[[], bool] | None = None) -> PeTables:
        overview = inspect_pe(reader, cancel=cancel)
        if overview.status not in ('ok', 'partial') or not overview.sections:
            raise PeTableError(f'not a parsable PE image ({overview.status})')
        return cls(reader, overview)

    @property
    def sha256(self) -> str:
        return self.reader.sha256

    @property
    def size_of_image(self) -> int | None:
        return self.overview.size_of_image

    @property
    def is_x64(self) -> bool:
        return self.overview.machine is not None and self.overview.machine.code == MACHINE_AMD64

    # -- bytes -----------------------------------------------------------------------------------------------------
    def read_rva(self, rva: int, length: int) -> bytes:
        """Bytes at [rva, rva+length); RVA space the file does not back (BSS, gaps) reads as zero."""
        if length < 0 or rva < 0 or rva + length > 2**32:
            raise PeTableError('RVA range out of 32-bit space')
        try:
            return self._read_rva(rva, length)
        except ArtifactBytesError as exc:
            raise PeTableError(f'{exc.code}: {exc}') from exc

    def _read_rva(self, rva: int, length: int) -> bytes:
        out = bytearray()
        cursor, end = rva, rva + length
        regions = self._regions
        while cursor < end:
            region = next((r for r in regions if r.start <= cursor < r.start + r.extent), None)
            if region is None:
                nxt = min((r.start for r in regions if r.start > cursor), default=end)
                stop = min(end, nxt)
                out += bytes(stop - cursor)
                cursor = stop
                continue
            stop = min(end, region.start + region.extent)
            backed_end = region.start + region.backed
            if cursor < backed_end:
                take = min(stop, backed_end)
                while cursor < take:  # one reader call is capped, a directory may be larger
                    piece = min(take, cursor + MAX_READ_BYTES)
                    data = self.reader.read(region.file_offset + cursor - region.start, piece - cursor)
                    out += data.ljust(piece - cursor, b'\0')
                    cursor = piece
            if cursor < stop:
                out += bytes(stop - cursor)
                cursor = stop
        return bytes(out)

    def read_backed(self, rva: int, length: int) -> bytes | None:
        """The file's own bytes at [rva, rva+length), or `None` when any of it is not backed by file data in one section
        (code that is zero-filled is not code the file contains)."""
        ranges = self.smap.rva_to_file_ranges(rva, length)
        if not ranges or len(ranges) != 1 or ranges[0].length != length:
            return None
        start = ranges[0].file_offset
        return b''.join(self.reader.read(start + done, min(MAX_READ_BYTES, length - done), clip=False)
                        for done in range(0, length, MAX_READ_BYTES))

    def rva_to_offset(self, rva: int) -> int | None:
        return self.smap.rva_to_offset(rva)

    def executable_sections(self) -> Iterator[tuple[int, bytes]]:
        """(file offset, raw bytes) of every section marked executable, one at a time."""
        for section in self.overview.sections or ():
            if section.characteristics & SCN_MEM_EXECUTE and section.raw_size and section.raw_offset < self.reader.size:
                length = min(section.raw_size, self.reader.size - section.raw_offset)
                pieces = (self.reader.read(section.raw_offset + start, min(MAX_READ_BYTES, length - start))
                          for start in range(0, length, MAX_READ_BYTES))
                yield section.raw_offset, b''.join(pieces)

    # -- tables ----------------------------------------------------------------------------------------------------
    def _directory(self, name: str) -> tuple[int, int] | None:
        item = self.overview.directory(name)
        if item is None or not item.present:
            return None
        if item.size > MAX_TABLE:
            raise PeTableError(f'{name} directory larger than {MAX_TABLE} bytes')
        return item.rva, item.size

    def _pdata(self) -> list[tuple[RuntimeFunction, int | None]]:
        """x64 `.pdata` entries, each with the begin RVA of the entry it is chained to (`None`: no chain, or
        one that cannot be read: `NO_PARENT`)."""
        if self._pdata_rows is not None:
            return self._pdata_rows
        found = self._directory('Exception')
        if found is None or not self.is_x64:
            self._pdata_rows = []
            return self._pdata_rows
        rva, size = found
        count = size // 12
        if count > MAX_PDATA:
            raise PeTableError('too many .pdata entries')
        data = self.read_rva(rva, count * 12)
        limit = self.size_of_image or 2**32
        out = []
        for i in range(count):
            begin, end, unwind = struct.unpack_from('<III', data, i * 12)
            if begin == 0 and end == 0:
                continue
            if not begin < end <= limit:
                raise PeTableError('a .pdata entry is out of range')
            chained, parent = self._chain(unwind, limit)
            out.append((RuntimeFunction(begin, end, chained), parent))
        self._pdata_rows = out
        return out

    def _chain(self, unwind: int, limit: int) -> tuple[bool, int | None]:
        """Whether an entry with this unwind data is a secondary fragment, and the begin RVA of the entry it
        names."""
        if unwind & 1:            # indirect: the rest of the value is the RVA of another RUNTIME_FUNCTION
            chained, at = True, unwind & ~1
        elif 0 < unwind <= limit - 4:
            head = self.read_rva(unwind, 4)
            chained, at = bool(head[0] >> 3 & UNW_FLAG_CHAININFO), unwind + 4 + ((head[2] + 1) & ~1) * 2
        else:
            return False, NO_PARENT    # no unwind data in the image: nothing says whose code this is
        if not chained:
            return False, None
        return True, struct.unpack('<I', self.read_rva(at, 4))[0] if at + 12 <= limit else NO_PARENT

    def runtime_functions(self) -> list[RuntimeFunction]:
        """x64 `.pdata` entries; chained entries (UNW_FLAG_CHAININFO) are secondary fragments of a
        function."""
        return [item for item, _parent in self._pdata()]

    def function_extent(self, rva: int) -> int | None:
        """Size in bytes of the function that BEGINS at `rva` according to `.pdata`, else `None` (no entry: a leaf
        function, or an address that is not a function start or only a chained fragment). It is the size of
        that entry alone: `function_parts` says whether the function goes on elsewhere."""
        if self._extents is None:
            self._extents = {f.begin: f.end - f.begin for f in self.runtime_functions() if not f.chained}
        return self._extents.get(rva)

    def function_parts(self, rva: int) -> tuple[tuple[int, int], ...] | None:
        """The other parts of the function that begins at `rva`: [begin, end) of every `.pdata` entry whose
        chain leads to it, in address order (they can lie anywhere in the image). `None` when the chain of any
        entry cannot be followed to a function of the table: that entry may belong to this function, so the
        answer is not known."""
        if self._parts is None:
            self._parts = self._follow_chains()
        parts, known = self._parts
        return tuple(sorted(parts.get(rva, ()))) if known else None

    def _follow_chains(self) -> tuple[dict[int, list[tuple[int, int]]], bool]:
        rows = self._pdata()
        parent_of = {item.begin: parent for item, parent in rows}
        # part -> its function, as found
        owner = {begin: begin for begin, parent in parent_of.items() if parent is None}
        parts: dict[int, list[tuple[int, int]]] = {}
        for item, parent in rows:
            if parent is None:
                continue
            path, node = [], item.begin
            while node not in owner:
                # no such entry, a loop or an absurd chain
                if node not in parent_of or len(path) == MAX_CHAIN_HOPS:
                    return {}, False
                path.append(node)
                node = parent_of[node]
            owner |= dict.fromkeys(path, owner[node])
            parts.setdefault(owner[node], []).append((item.begin, item.end))
        return parts, True

    def relocations(self) -> tuple[list[int], list[int]]:
        """Sorted base-relocation RVAs and their widths (bytes to mask). Unknown types mask 8 bytes."""
        if self._relocs is not None:
            return self._relocs
        found = self._directory('BaseReloc')
        if found is None:
            self._relocs = ([], [])
            return self._relocs
        rva, size = found
        entries = parse_base_relocations(self.read_rva(rva, size), self.warnings)
        entries.sort()
        self._relocs = ([e[0] for e in entries], [e[1] for e in entries])
        return self._relocs

    def exact_imports(self) -> ImportsInfo | None:
        """The import table of the overview with every name as the file spells it. The overview is text to
        look at: it has `?` where a name holds a control byte, and it ends a name where its section does. Taken
        for the name of an API, such text is another API. Here a name has its own bytes (Latin-1), and one
        without an end in its section ends in NUL, so neither can pass for a plain name."""
        info, found = self.overview.imports, self.overview.directory('Import')
        if info is None or found is None:
            return info
        plus = self.overview.optional_magic == 'PE32+'
        code, width = ('Q', 8) if plus else ('I', 4)
        raw = self.read_rva(found.rva, 20 * len(info.dlls))
        dlls = []
        for index, dll in enumerate(info.dlls):
            original, _stamp, _chain, name_rva, first = struct.unpack_from('<IIIII', raw, 20 * index)
            thunks = struct.unpack(f'<{len(dll.functions)}{code}',
                                   self.read_rva(original or first, width * len(dll.functions)))
            # a thunk with a high bit is an ordinal or no name RVA
            names = tuple(text if thunk >> 31 else self._spelled(thunk + 2, text)
                          for thunk, text in zip(thunks, dll.functions, strict=True))
            dlls.append(replace(dll, name=self._spelled(name_rva, dll.name), functions=names))
        return replace(info, dlls=tuple(dlls))

    def _spelled(self, rva: int, shown: str) -> str:
        """The bytes of the name at `rva` of which `parse_imports` made `shown` (one character per byte)."""
        if _placeholder(shown):
            return shown
        try:
            held = self.read_backed(rva, len(shown) + 1)
        except ArtifactBytesError as exc:
            raise PeTableError(f'{exc.code}: {exc}') from exc
        return held[:-1].decode('latin-1') if held is not None and not held[-1] else shown + '\0'

    def import_slots(self) -> dict[int, tuple[str, str]]:
        """Import address table slot RVA -> (DLL, name) for every imported name (`#N` for an ordinal), as
        `exact_imports` spells them. The n-th descriptor owns the n-th DLL of the overview and its FirstThunk
        array is the table the loader fills, so the slot of the j-th import is `FirstThunk + j * entry size`.
        An import table that is missing, cut short or partly unreadable gives no slots (a wrong slot would pin
        a call to the wrong API). An import by a name that is spelled like an ordinal has none either."""
        info = self.overview.imports
        found = self._directory('Import')
        if info is None or found is None or info.truncated or any(dll.truncated for dll in info.dlls):
            return {}
        info = self.exact_imports()
        entry = 8 if self.overview.optional_magic == 'PE32+' else 4
        raw = self.read_rva(found[0], 20 * len(info.dlls))
        slots: dict[int, tuple[str, str]] = {}
        for index, dll in enumerate(info.dlls):
            original, first_thunk = struct.unpack_from('<I12xI', raw, 20 * index)
            if not first_thunk or _placeholder(dll.name):
                continue
            numbered = [position for position, name in enumerate(dll.functions) if _LIKE_ORDINAL.fullmatch(name)]
            thunks = self.read_rva(original or first_thunk, entry * len(dll.functions)) if numbered else b''
            named = {position for position in numbered if not thunks[(position + 1) * entry - 1] & 0x80}
            for position, name in enumerate(dll.functions):
                if not _placeholder(name) and position not in named:
                    slots[first_thunk + position * entry] = (dll.name, name)
        return slots
