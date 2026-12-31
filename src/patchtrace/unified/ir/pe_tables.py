"""PE tables for the IR (03 s7, s12.6): `.pdata` RUNTIME_FUNCTIONs with chained entries, the EH signature, DIR64
base relocations and the executable-section map. Stdlib only, bounded, read through `VerifiedArtifactReader`.

Malformed tables never fail the IR: the affected part is absent and a warning is kept (`pdata-unreadable`,
`reloc-unreadable`, `reloc-type-<n>`, `reloc-out-of-image`). Counts above the caps are `PT-UNIFIED-LIMIT`.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from array import array
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import chain
from operator import itemgetter

from ...artifact_bytes import ArtifactBytesError, VerifiedArtifactReader
from ...pe_overview import inspect_pe
from ...pe_overview import tables as pe_image
from ..limits import UnifiedError
from .cxxeh import CxxTables, Unread, span_at
from .lsda import ExceptionTable, ExceptionTables

RUNTIME_FUNCTION_SIZE = 12
MAX_RUNTIME_FUNCTIONS = 1_000_000
MAX_RELOCATIONS = 4_000_000
MAX_EH_BYTES = 16 * 1024      # of an `eh` document: 1,024 targets of a C++ table fit
MAX_SCOPES = 64
MAX_CHAIN_HOPS = 16
MAX_OUTWARD_CALLS = 64        # calls and jumps out of a function that are stored for its uncovered code
MAX_LANDINGS = 256            # places in one run of filler to which something leads; with more it is code
MAX_LANDING_RUN = 4096        # bytes of filler behind such a place; with more it is code
MAX_HANDLER_CODE = 64 * 1024  # bytes of a function's C++ handlers that are searched for the way back to it
MAX_HANDLER_BYTES = 16 * 1024 * 1024    # ... of an image; beyond either limit it is not known
MIN_HANDLER_PART = 64         # what a shorter part of a handler counts
MAX_PADDING = 16              # zeros behind handler data that can be padding
COOKIE_SEARCH = 256           # bytes at the start of a function in which it sets up its stack cookie
MAX_JUMPS = 4096              # places in the filler of a function to which its other uncovered code leads
PAD_TOLERANCE = 15            # alignment padding between/after Ghidra's ranges that .pdata still covers
MAX_RELOC_DIRECTORY = 32 * 1024 * 1024
SCN_MEM_EXECUTE = 0x20000000
SCN_CNT_CODE = 0x20
UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER, UNW_FLAG_CHAININFO = 1, 2, 4
RELOC_ABSOLUTE, RELOC_DIR64 = 0, 10
EH_UNAVAILABLE = '{"trunc":true,"v":1}'
EH_VERSION = 2                # of the `eh` document; 2 (2026-12-30) says what the data of every handler are
# What compilers put where nothing runs: NOP forms (alignment), and INT3 or UD2 (between functions and behind a call
# that does not return). Possessive repeats: a run of any length is matched without backtracking state.
_NOP = (rb'[\x66\x2e]{0,12}(?:\x90|\x0f\x1f(?:[\xc0-\xc7]|[\x00-\x03\x06\x07]|\x04\x00|\x44..|\x84.{5}'
        rb'|[\x40-\x43\x45-\x47].|[\x05\x80-\x83\x85-\x87].{4}))')
_NOPS = re.compile(rb'(?:' + _NOP + rb')*+', re.DOTALL)
_FILLER = re.compile(rb'(?:\xcc|\x0f\x0b|' + _NOP + rb')*+', re.DOTALL)
# What can name an address outside a function. The bytes are not decoded, so a constant can read like one too:
# the ModRM of [rip + disp32]; CALL, JMP, Jcc, XBEGIN with rel32; JMP, Jcc, LOOP, JRCXZ with rel8.
_RIP_FIELD = re.compile(rb'[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?=(.{4}))', re.DOTALL)
_BRANCH = re.compile(rb'(?:[\xe8\xe9]|\x0f[\x80-\x8f]|\xc7\xf8)(?=(.{4}))', re.DOTALL)
_SHORT_BRANCH = re.compile(rb'[\xeb\x70-\x7f\xe0-\xe3](?=(.))', re.DOTALL)
# mov rax,[cookie]; xor rax,rsp, or rax,rbp in a function that has its frame there (`_alloca`)
_COOKIE_SETUP = re.compile(rb'\x48\x8b\x05.{4}\x48\x33(?:\xc4|(?P<rbp>\xc5))', re.DOTALL)
RBP = 5                       # number of the register in an unwind record
# A stub that only jumps: to another one (the link table of /INCREMENTAL), or through an import slot.
_STUB_JUMP = re.compile(rb'\xe9(.{4})|\x48?\xff\x25(.{4})', re.DOTALL)
MAX_STUB_JUMPS = 4


def _any_byte(matches: Callable[[int], bool]) -> bytes:
    """The character class of the byte values that `matches` accepts."""
    return b'[' + b''.join(re.escape(bytes([value])) for value in range(256) if matches(value)) + b']'


# In front of a disp32 that is added to a register: a ModRM, a ModRM and a SIB (group 1), or a ModRM and a SIB without
# a base. The SIB 24h is RSP, or R12 after one of the prefixes that can say so (REX.B, VEX, EVEX, XOP, REX2).
_BASED = b'|'.join((_any_byte(lambda value: value >> 6 == 2 and value & 7 != 4),
                    _any_byte(lambda value: value >> 6 == 2 and value & 7 == 4) + rb'(.)',
                    _any_byte(lambda value: value >> 6 == 0 and value & 7 == 4) + _any_byte(lambda value: value & 7 == 5)))
_MAY_BE_R12 = re.compile(rb'[\x41\x43\x45\x47\x49\x4b\x4d\x4f\x62\x8f\xc4\xd5]')


@dataclass(frozen=True)
class Section:
    name: str
    start: int
    end: int
    executable: bool


@dataclass
class Primary:
    begin: int
    end: int
    unwind: int
    chunks: list[tuple[int, int]] = field(default_factory=list)


@dataclass(frozen=True)
class Uncovered:
    """Bytes inside a function's .pdata range that its body leaves out and that are no filler. `raw` is the digest of
    the bytes as the file holds them; it is kept only when `digest` is another one (jump table entries).
    `imports` is the digest of the imports whose slots the bytes refer to, None when they refer to none that
    is known. `at` is the digest of where in the function the bytes lie. `calls` are the (offset from the
    function entry, target RVA) of the direct calls and jumps out of the function, None when the bytes may use
    another address outside it. `spans` are the (offset from the function entry, its end) of the bytes, None
    for too many: the cases of a jump table can lead there."""
    size: int
    digest: str | None      # None: the bytes could not be read
    raw: str | None = None
    imports: str | None = None
    at: str | None = None
    calls: list[tuple[int, int]] | None = None
    spans: list[tuple[int, int]] | None = None


def _coalesce(pairs: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for begin, end in sorted(pairs):
        if out and begin <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((begin, end))
    return out


def _gaps(wanted: Sequence[tuple[int, int]], got: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """The parts of the `wanted` spans that no `got` span covers (both coalesced and sorted)."""
    out, first = [], 0
    for begin, end in wanted:
        while first < len(got) and got[first][1] <= begin:
            first += 1
        cursor, index = begin, first
        while index < len(got) and got[index][0] < end:
            if got[index][0] > cursor:
                out.append((cursor, got[index][0]))
            cursor = max(cursor, got[index][1])
            index += 1
        if cursor < end:
            out.append((cursor, end))
    return out


def _table_entries(data: bytes, low: int, table_reads: Sequence[int], jump_targets: frozenset[int],
                   landings: Sequence[int]) -> list[int]:
    """Offsets of the jump table entries in `data` (the bytes at RVA `low`): the values that follow each other from an
    address the code reads as a table (`table_reads`, sorted), up to the first one that no computed jump leads to. Any
    other value may be a constant, also when it equals the RVA of a block. A handler ends a table (`landings`,
    sorted)."""
    out, end, high = [], low, low + len(data)
    for start in table_reads[bisect_left(table_reads, low):bisect_left(table_reads, high)]:
        if start < end:
            continue                        # inside the table before it
        landing = bisect_left(landings, start)
        stop = min(landings[landing], high) if landing < len(landings) else high
        end = start
        while end + 4 <= stop and struct.unpack_from('<I', data, end - low)[0] in jump_targets:
            out.append(end - low)
            end += 4
    return out


def _idle(data: bytes, low: int, landings: Sequence[int]) -> bool:
    """Whether the bytes at the RVA `low` are filler, and execution that starts at one of the sorted
    `landings` finds only NOPs in them. More landings or bytes than the limits allow are no filler."""
    if not _FILLER.fullmatch(data):
        return False
    high = low + len(data)
    inside = landings[bisect_left(landings, low):bisect_left(landings, high)]
    return not inside or len(inside) <= MAX_LANDINGS and high - inside[0] <= MAX_LANDING_RUN and all(
        _NOPS.fullmatch(data, rva - low) for rva in inside)


def _branches(data: bytes, low: int, *, operands: bool = False) -> Iterator[tuple[int, int]]:
    """(RVA, target RVA) of what reads like a relative call or jump in `data` (the bytes at RVA `low`); with
    `operands` also of the RIP-relative operands."""
    forms = ((_BRANCH, '<i'), (_SHORT_BRANCH, '<b'), *(((_RIP_FIELD, '<i'),) if operands else ()))
    return ((low + match.start(), low + match.end(1) + struct.unpack(form, match[1])[0])
            for pattern, form in forms for match in pattern.finditer(data))


def _any_in(rvas: Sequence[int], low: int, high: int) -> bool:
    """Whether one of the sorted `rvas` lies in [low, high)."""
    index = bisect_left(rvas, low)
    return index < len(rvas) and rvas[index] < high


def _values(data: bytes, low: int, high: int, before: bytes = b'', after: bytes = b'') -> Iterator[tuple[re.Match, int]]:
    """The 32-bit values from `low` to `high` at any offset of `data`, between what the patterns match."""
    if low > high:
        return iter(())
    top = re.escape(bytes([low >> 24])) + b'-' + re.escape(bytes([high >> 24]))
    found = re.finditer(b'(?=(?:' + before + b')(?P<value>.{3}[' + top + b'])' + after + b')', data, re.DOTALL)
    return ((match, value) for match in found if low <= (value := struct.unpack('<I', match['value'])[0]) <= high)


def _slot_references(data: bytes, low: int, slots: Mapping[int, str]) -> Iterator[tuple[int, str]]:
    """(offset, import) of what reads like a RIP-relative reference to an import slot in `data` (the bytes at RVA
    `low`)."""
    found = ((match.start(), low + match.start() + 5 + struct.unpack('<i', match[1])[0])
             for match in _RIP_FIELD.finditer(data))
    return ((offset, slots[target]) for offset, target in found if target in slots)


def _between(entries: Sequence[int], data: bytes) -> list[tuple[int, int]]:
    """The parts of `data` that hold no table entry."""
    return _gaps([(0, len(data))], [(offset, offset + 4) for offset in entries])


def _relative_entries(data: bytes, entries: Sequence[int], entry: int) -> bytes:
    """`data` with the image-relative addresses at `entries` made relative to the function entry, and where they are:
    without the offsets a rewritten value could equal another value that the file really holds."""
    out = bytearray(data)
    for offset in entries:
        struct.pack_into('<I', out, offset, struct.unpack_from('<I', data, offset)[0] - entry & 0xFFFFFFFF)
    return bytes(out) + struct.pack(f'<{len(entries) + 1}I', len(entries), *entries)


@dataclass
class PeTables:
    """Everything the ingest needs from the PE. Tests may build one directly (`eh` filled, no reader)."""
    image_base: int
    size_of_image: int
    sections: tuple[Section, ...] = ()
    primaries: dict[int, Primary] = field(default_factory=dict)
    relocs: array = field(default_factory=lambda: array('I'))          # DIR64
    other_relocs: array = field(default_factory=lambda: array('I'))    # any other type, for `uncovered` only
    warnings: list[str] = field(default_factory=list)
    eh: dict[int, str | None] = field(default_factory=dict)
    eh_loader: Callable[[Primary], str | None] | None = None
    code_loader: Callable[[int, int], bytes | None] | None = None      # (rva, length) -> the bytes of the file
    slot_loader: Callable[[], Mapping[int, str]] | None = None      # RVA of an import slot -> `<dll>!<name>`
    pad_loader: Callable[[Primary], Sequence[int]] | None = None    # where the tables of a function lead
    handler_loader: Callable[[Primary], Sequence[tuple[int, bytes]] | None] | None = None  # code that returns
    prefix_loader: Callable[[int, int], bytes] | None = None    # `code_loader`: what the file has of them
    _slots: Mapping[int, str] | None = field(default=None, init=False, repr=False)
    _starts: list[int] = field(default_factory=list, init=False, repr=False)
    _spans: dict[int, list[tuple[int, int]]] = field(default_factory=dict, init=False, repr=False)
    _parts: list[tuple[int, int, int]] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self.sections = tuple(sorted(self.sections, key=lambda section: section.start))
        self._starts = [section.start for section in self.sections]

    def section_of(self, rva: int) -> Section | None:
        index = bisect_right(self._starts, rva) - 1
        if index >= 0 and rva < self.sections[index].end:
            return self.sections[index]
        return None

    def is_executable(self, rva: int) -> bool:
        section = self.section_of(rva)
        return bool(section and section.executable)

    def may_run(self, rva: int) -> bool | None:
        """Whether code can lie at `rva`, None when no section holds it."""
        section = self.section_of(rva)
        return None if section is None else section.executable

    def in_range_of(self, entry: int, rva: int) -> bool:
        """Whether `rva` lies in the .pdata range of the function at `entry`."""
        spans = self._spans.get(entry)
        if spans is None:
            primary = self.primaries.get(entry)
            spans = [] if primary is None else _coalesce([(primary.begin, primary.end), *primary.chunks])
            self._spans[entry] = spans
        place = bisect_right(spans, rva, key=itemgetter(0)) - 1
        return place >= 0 and rva < spans[place][1]

    def function_at(self, rva: int) -> int | None:
        """The entry of the function whose .pdata range holds `rva`, a chained part of it included."""
        if self._parts is None:
            self._parts = sorted((begin, end, primary.begin) for primary in self.primaries.values()
                                 for begin, end in ((primary.begin, primary.end), *primary.chunks))
        place = bisect_right(self._parts, rva, key=itemgetter(0)) - 1
        return self._parts[place][2] if place >= 0 and rva < self._parts[place][1] else None

    def reloc_in(self, low: int, high: int) -> bool:
        return _any_in(self.relocs, low, high)

    def extent(self, entry: int, ranges: Sequence[Sequence[int]]) -> int:
        """`fn.extent_src` from the ranges alone: 1 pdata-confirmed, 2 conflict, 0 unknown (03 s12.6). Ingest also
        stores 2 when `uncovered` finds code in a gap.

        Confirmed = every Ghidra range lies inside the union of the primary and chained RUNTIME_FUNCTIONs, each
        pdata component starts exactly where a Ghidra range starts, and the bytes of a component that Ghidra does
        not cover form gaps of at most PAD_TOLERANCE (15) bytes: alignment padding inside or after a function
        (GCC/MinGW functions have such gaps; MSVC pads outside the entry). Anything else is a conflict."""
        primary = self.primaries.get(entry)
        if primary is None:
            return 0
        wanted = _coalesce([(primary.begin, primary.end), *primary.chunks])
        got = _coalesce([(start, start + length) for start, length in ranges])
        used = 0
        for begin, end in wanted:
            index = bisect_left(got, (begin,))
            if index == len(got) or got[index][0] != begin:
                return 2
            cursor = begin
            while index < len(got) and got[index][1] <= end:
                start, stop = got[index]
                if start - cursor > PAD_TOLERANCE:
                    return 2
                cursor, index, used = stop, index + 1, used + 1
            if end - cursor > PAD_TOLERANCE:
                return 2
        return 1 if used == len(got) else 2

    def uncovered(self, entry: int, ranges: Sequence[Sequence[int]],
                  table_reads: frozenset[int] = frozenset(),
                  jump_targets: frozenset[int] = frozenset()) -> Uncovered | None:
        """The bytes of the function's .pdata components that `ranges` leave out, or None when all of them are filler
        (03 s12.6). A body follows flow, so a block that only a scope table names is missing from it.

        Filler is NOP, INT3 and UD2. Filler that stops counts as code where a scope record or a landing pad of
        the function, or a jump in its other uncovered code or its handlers, lands on it: an `__except` block
        may be a single trap. `table_reads` are the RVAs that a load of 4-byte elements by index names and
        `jump_targets` the blocks that a computed jump of the function reaches: the entries of a jump table
        enter `digest` relative to the function entry, because they move with the function. The same bytes can
        reach another import, function or datum, so what they refer to is stored beside them."""
        primary = self.primaries.get(entry)
        if primary is None or self.code_loader is None:
            return None
        wanted = _coalesce([(primary.begin, primary.end), *primary.chunks])
        got = _coalesce([(start, start + length) for start, length in ranges])
        gaps = [(low, high, self.code_loader(low, high - low)) for low, high in _gaps(wanted, got)]
        tables = self._tables_of(primary, gaps, table_reads, jump_targets)
        size, readable, has_entries, raw, relative = 0, True, False, hashlib.sha256(), hashlib.sha256()
        imports, places, has_imports = hashlib.sha256(), hashlib.sha256(), False
        calls: list[tuple[int, int]] | None = []
        spans: list[tuple[int, int]] = []
        for number, ((low, high, data), entries) in enumerate(zip(gaps, tables, strict=True)):
            if entries is None:
                continue                    # filler
            size += high - low
            if data is None:
                readable = False
                continue
            has_entries = has_entries or bool(entries)
            places.update(struct.pack('<q', low - entry))
            spans.append((low - entry, high - entry))
            for start, stop in _between(entries, data):
                code, rva = data[start:stop], low + start               # no instruction reaches into a table
                for offset, name in _slot_references(code, rva, self.import_slots()):
                    imports.update(f'{number} {start + offset} {name!a}\n'.encode())
                    has_imports = True
                found = None if calls is None else self._outward_calls(code, rva, wanted)
                calls = None if found is None or len(calls) + len(found) > MAX_OUTWARD_CALLS else [
                    *calls, *((site - entry, target) for site, target in found)]
            for digest, content in ((raw, data), (relative, _relative_entries(data, entries, entry))):
                digest.update(struct.pack('<I', len(data)))
                digest.update(content)
        if not size or not readable:
            return Uncovered(size, None) if size else None
        plain = raw.hexdigest()[:32]
        used, at = imports.hexdigest()[:32] if has_imports else None, places.hexdigest()[:32]
        kept = spans if len(spans) <= MAX_OUTWARD_CALLS else None
        if has_entries:
            return Uncovered(size, relative.hexdigest()[:32], plain, used, at, calls, kept)
        return Uncovered(size, plain, None, used, at, calls, kept)

    def _tables_of(self, primary: Primary, gaps: Sequence[tuple[int, int, bytes | None]],
                   table_reads: frozenset[int], jump_targets: frozenset[int]) -> list[list[int] | None]:
        """Per gap, (RVA, its end, bytes), the offsets of its jump table entries, or None for filler."""
        if not gaps:
            return []
        landings, reads = self._landings(primary), sorted(table_reads)
        tables = [None if data is not None and _idle(data, low, landings) else
                  _table_entries(data or b'', low, reads, jump_targets, landings)
                  for low, _high, data in gaps]
        both = list(zip(gaps, tables, strict=True))
        traps = [(low, high) for (low, high, data), entries in both
                 if entries is None and not _NOPS.fullmatch(data)]
        if not traps:
            return tables                   # nothing that other code could lead to
        code = [(low + start, data[start:stop]) for (low, _high, data), entries in both
                if entries is not None and data for start, stop in _between(entries, data)]
        handlers = [] if self.handler_loader is None else self.handler_loader(primary)
        jumps: set[int] = set()
        for low, data in (*code, *(handlers or ())):
            for _site, target in _branches(data, low, operands=True):
                if span_at(traps, target):
                    jumps.add(target)
                    if len(jumps) > MAX_JUMPS:
                        break
        if handlers is None or len(jumps) > MAX_JUMPS:          # cannot tell: every trap counts as code
            return [[] if span_at(traps, gap[0]) else entries for gap, entries in both]
        found = sorted(jumps)
        return [[] if entries is None and not _idle(data, low, found) else entries
                for (low, _high, data), entries in both]

    def _outward_calls(self, data: bytes, low: int,
                       own: Sequence[tuple[int, int]]) -> list[tuple[int, int]] | None:
        """(RVA, target RVA) of what reads like a relative call or jump out of the spans `own` in `data` (the
        bytes at RVA `low`). None for too many of them, and when the bytes may use an outside address in a way that
        no function target shows. What lies there in the other build cannot be told from here."""
        if self._uses_other_address(data, low, own):
            return None
        found: list[tuple[int, int]] = []
        for site, target in _branches(data, low):
            if 0 <= target < self.size_of_image and not span_at(own, target):
                found.append((site, target))
                if len(found) > MAX_OUTWARD_CALLS:
                    return None
        return found

    def _uses_other_address(self, data: bytes, low: int, own: Sequence[tuple[int, int]]) -> bool:
        """Whether something in the bytes reads like an absolute address, a RIP-relative operand other than an import
        slot, or the RVA of an outside place that is added to a register."""
        if self._absolute_in(data) or 'reloc-unreadable' in self.warnings or any(
                _any_in(relocs, low - 7, low + len(data)) for relocs in (self.relocs, self.other_relocs)):
            return True
        slots = self.import_slots()
        for match in _RIP_FIELD.finditer(data):
            target = low + match.start() + 5 + struct.unpack('<i', match[1])[0]
            # An immediate of up to 4 bytes can follow the displacement and moves the real target up.
            if (target not in slots and -4 <= target < self.size_of_image
                    and not (span_at(own, target) and span_at(own, target + 4))):
                return True
        first = self._starts[0] if self._starts else 0
        return any(not span_at(own, target)
                   and (match[1] != b'\x24' or _MAY_BE_R12.search(data, max(match.start() - 5, 0), match.start()))
                   for match, target in _values(data, first, self.size_of_image - 1, before=_BASED))

    def _absolute_in(self, data: bytes) -> bool:
        """Whether 8 bytes at any offset read like an address of the image as linked. 4 bytes do where an instruction
        can extend them to one: in an image in the lowest 4 GiB or the highest."""
        first, last = self.image_base, min(self.image_base + self.size_of_image, 1 << 64) - 1
        for upper in {first >> 32, last >> 32}:
            low, high = max(first, upper << 32) & 0xFFFFFFFF, min(last, upper << 32 | 0xFFFFFFFF) & 0xFFFFFFFF
            after = b'' if upper in (0, 0xFFFFFFFF) else re.escape(struct.pack('<I', upper))
            if next(_values(data, low, high, after=after), None):
                return True
        return False

    def import_slots(self) -> Mapping[int, str]:
        if self._slots is None:
            self._slots = self.slot_loader() if self.slot_loader is not None else {}
        return self._slots

    def _landings(self, primary: Primary) -> list[int]:
        """The sorted RVAs at which an exception handler of the function starts."""
        scopes = json.loads(self.eh_for(primary.begin) or '{}').get('scopes') or ()
        pads = self.pad_loader(primary) if self.pad_loader is not None else ()
        blocks = [target for _begin, _end, _filter, target in scopes if target]
        return sorted({primary.begin + place for place in (*blocks, *pads)})

    def eh_for(self, entry: int) -> str | None:
        if entry in self.eh:
            return self.eh[entry]
        primary = self.primaries.get(entry)
        value = None
        if primary is not None and self.eh_loader is not None:
            value = self.eh_loader(primary)
        self.eh[entry] = value
        return value


def _unsupported(message: str, reason: str) -> UnifiedError:
    return UnifiedError('PT-UNIFIED-UNSUPPORTED', message, reason=reason)


def _limit(message: str, reason: str) -> UnifiedError:
    return UnifiedError('PT-UNIFIED-LIMIT', message, reason=reason)


class _Rva:
    """RVA reads through the verified reader (None = not backed by file bytes)."""

    def __init__(self, reader: VerifiedArtifactReader, section_map) -> None:
        self.reader = reader
        self.map = section_map

    def read(self, rva: int, length: int) -> bytes | None:
        try:
            ranges = self.map.rva_to_file_ranges(rva, length)
            if ranges is None:
                return None
            data = b''.join(self.reader.read(item.file_offset, item.length, clip=False) for item in ranges)
        except ArtifactBytesError:
            return None
        return data if len(data) == length else None

    def read_prefix(self, rva: int, length: int) -> bytes:
        """As many of the bytes as one section holds in the file, none when the first one is missing."""
        found = self.map.backed_prefix(rva, length)
        return (self.read(rva, found[1]) or b'') if found else b''


def _parse_sections(overview) -> tuple[Section, ...]:
    out = []
    for item in overview.sections or ():
        size = item.virtual_size or item.raw_size
        if size > 0:
            out.append(Section(item.name, item.virtual_address, item.virtual_address + size,
                               bool(item.characteristics & (SCN_MEM_EXECUTE | SCN_CNT_CODE))))
    return tuple(sorted(out, key=lambda section: section.start))


class _Covered:
    """Union of the sections as sorted disjoint intervals: `rva in covered` is a bisect, not a scan of every section
    (a hostile table of 1M entries against 96 sections cost ~10 s with the linear scan)."""

    def __init__(self, sections: Sequence[Section]) -> None:
        self._spans = _coalesce([(section.start, section.end) for section in sections])
        self._starts = [start for start, _ in self._spans]

    def __contains__(self, rva: int) -> bool:
        index = bisect_right(self._starts, rva) - 1
        return index >= 0 and rva < self._spans[index][1]


def _read_runtime_functions(rva_reader: _Rva, directory, sections, tables: PeTables) -> list[tuple[int, int, int]] | None:
    if directory is None or not directory.present:
        return []
    count, remainder = divmod(directory.size, RUNTIME_FUNCTION_SIZE)
    if count > MAX_RUNTIME_FUNCTIONS:
        raise _limit('The exception directory holds more RUNTIME_FUNCTIONs than the cap', 'pdata-cap')
    entries: list[tuple[int, int, int]] = []
    chunk = 4096
    for first in range(0, count, chunk):
        take = min(chunk, count - first)
        data = rva_reader.read(directory.rva + first * RUNTIME_FUNCTION_SIZE, take * RUNTIME_FUNCTION_SIZE)
        if data is None:
            tables.warnings.append('pdata-unreadable')
            return None
        entries.extend(struct.iter_unpack('<III', data))
    previous_end = 0
    covered = _Covered(sections)
    for begin, end, unwind in entries:
        if (remainder or begin >= end or begin < previous_end or begin not in covered
                or (end - 1) not in covered or unwind == 0):
            tables.warnings.append('pdata-unreadable')   # unsorted, overlapping, out-of-section or truncated table
            return None
        previous_end = end
    return entries


def _unwind_header(rva_reader: _Rva, unwind: int) -> tuple[int, int, int, int, int] | None:
    head = rva_reader.read(unwind, 4)
    if head is None:
        return None
    first, prolog, codes, frame = head
    return first & 7, first >> 3, prolog, codes, frame


def _frame_register(rva_reader: _Rva, primary: Primary) -> int:
    header = _unwind_header(rva_reader, primary.unwind)
    return 0 if header is None else header[4] & 15


def _resolve_chains(rva_reader: _Rva, entries: list[tuple[int, int, int]], tables: PeTables) -> None:
    by_begin = {begin: (begin, end, unwind) for begin, end, unwind in entries}
    parent_of: dict[int, int] = {}
    for begin, _end, unwind in entries:
        header = _unwind_header(rva_reader, unwind)
        if header is None:
            tables.warnings.append('pdata-unreadable')
            return
        _version, flags, _prolog, codes, _frame = header
        if flags & UNW_FLAG_CHAININFO:
            tail = rva_reader.read(unwind + 4 + ((codes + 1) & ~1) * 2, RUNTIME_FUNCTION_SIZE)
            if tail is None:
                tables.warnings.append('pdata-unreadable')
                return
            parent_of[begin] = struct.unpack('<III', tail)[0]
    for begin, end, unwind in entries:
        if begin in parent_of:
            continue
        tables.primaries[begin] = Primary(begin, end, unwind)
    for begin in parent_of:
        node, hops = begin, 0
        while node in parent_of and hops < MAX_CHAIN_HOPS:
            node, hops = parent_of[node], hops + 1
        primary = tables.primaries.get(node)
        if primary is None or node in parent_of or node not in by_begin:
            tables.warnings.append('pdata-unreadable')
            tables.primaries.clear()
            return
        primary.chunks.append((by_begin[begin][0], by_begin[begin][1]))


def _handler_field(unwind: int, codes: int) -> int:
    """RVA of the handler address behind `codes` unwind codes. The data of the handler follow it."""
    return unwind + 4 + ((codes + 1) & ~1) * 2


def _spans(primary: Primary) -> list[tuple[int, int]]:
    return _coalesce(_parts(primary))


def _parts(primary: Primary) -> list[tuple[int, int]]:
    """The .pdata entries of a function, sorted. Two that touch in one build can lie apart in the next one."""
    return sorted([(primary.begin, primary.end), *primary.chunks])


def _anchored(table: ExceptionTable, primary: Primary) -> str:
    """The digest of a GCC/LLVM table for this function. The table counts from the entry, so what it says behind
    the first part depends on where the other parts lie."""
    if not primary.chunks or table.reach <= primary.end - primary.begin:
        return table.digest
    places = [low - primary.begin for low, _high in _parts(primary)]
    return hashlib.sha256(repr((table.digest, places)).encode()).hexdigest()[:32]


def _frame_size(codes: bytes, version: int) -> int:
    """Bytes of the stack that the unwind codes give to the frame; 0 for codes that are not known."""
    slots, at, size = struct.unpack(f'<{len(codes) // 2}H', codes), 0, 0
    lengths = {0: 1, 1: 2, 2: 1, 3: 1, 4: 2, 5: 3, 6: 1 if version == 2 else 2, 8: 2, 9: 3, 10: 1}
    while at < len(slots):
        kind, info = slots[at] >> 8 & 15, slots[at] >> 12
        length = lengths.get(kind, 0) + (kind == 1 and info > 0)
        if not length or at + length > len(slots):
            return 0
        if kind == 0:
            size += 8
        elif kind == 1:
            size += slots[at + 1] | slots[at + 2] << 16 if info else slots[at + 1] * 8
        elif kind == 2:
            size += info * 8 + 8
        at += length
    return size


class _Handlers:
    """Reads the unwind records of an image and the data of their handlers (03 s12.6). A handler is often an
    import stub or a static copy without a name, so the data alone say what they are."""

    def __init__(self, rva_reader: _Rva, tables: PeTables, exceptions: ExceptionTables,
                 starts: Sequence[int]) -> None:
        """`starts` are the sorted RVAs at which something else than handler data begins, or a section
        ends."""
        self._read, self._tables, self._exceptions, self._starts = rva_reader.read, tables, exceptions, starts
        self._rva_reader = rva_reader
        self._cxx = CxxTables(rva_reader.read, rva_reader.read_prefix, tables.may_run, tables.import_slots)
        self._left = MAX_HANDLER_BYTES
        self._imported: dict[int, str | None] = {}

    def signature(self, primary: Primary) -> str | None:
        """Normalised UNWIND_INFO of a primary entry; scope begin/end/target are function-relative."""
        header = _unwind_header(self._rva_reader, primary.unwind)
        if header is None:
            return EH_UNAVAILABLE
        version, flags, prolog, codes, frame = header
        codes_bytes = self._read(primary.unwind + 4, codes * 2) if codes else b''
        if codes_bytes is None:
            return EH_UNAVAILABLE
        document: dict = {'v': EH_VERSION, 'ver': version, 'fl': flags, 'prolog': prolog,
                          'frame': [frame & 15, frame >> 4], 'codes': codes_bytes.hex(), 'handler': None,
                          'hlen': None, 'scopes': None,
                          'parts': [[low - primary.begin, high - low] for low, high in _parts(primary)]}
        tail = _handler_field(primary.unwind, codes)
        if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
            handler = self._read(tail, 4)
            if handler is None:
                return EH_UNAVAILABLE
            document['handler'] = struct.unpack('<I', handler)[0]
            if name := self._handler_import(document['handler']):
                document['handler_import'] = name
            found = self._document(primary, tail + 4, _frame_size(codes_bytes, version))
            if found is None:
                return EH_UNAVAILABLE
            document.update(found)
        text = json.dumps(document, sort_keys=True, separators=(',', ':'))
        return text if len(text) <= MAX_EH_BYTES else EH_UNAVAILABLE

    def _handler_import(self, rva: int) -> str | None:
        """The import to which the code at `rva` does nothing but jump: `i` and the digest of `<dll>!<name>`. The
        analysis makes no function of a stub that only unwind records name, so nothing else could say that two
        of them are the same. A jump in a section without code is none: it cannot run."""
        if rva not in self._imported:
            at, name = rva, None
            for _ in range(MAX_STUB_JUMPS):
                jump = _STUB_JUMP.match(self._rva_reader.read_prefix(at, 7)) if self._tables.may_run(at) else None
                if jump is None:
                    break
                at += jump.end() + struct.unpack('<i', jump[1] or jump[2])[0]
                if jump[2]:
                    slot = self._tables.import_slots().get(at)
                    name = None if slot is None else 'i' + hashlib.sha256(slot.encode()).hexdigest()[:32]
                    break
            self._imported[rva] = name
        return self._imported[rva]

    def landing_pads(self, primary: Primary) -> tuple[int, ...]:
        """The places in the function, relative to its entry, at which its exception tables say that it goes
        on: the landing pads of GCC and LLVM, and what form 4 of the Microsoft C++ tables lists for a
        handler."""
        rva = self._data(primary)
        if rva is None:
            return ()
        try:
            catches = self._catches(primary, rva)
        except Unread:
            table = self._exceptions.at(rva) if self._is_gcc_table(rva) else None
            return table.pads if table else ()
        return tuple(sorted({place for _code, resumes in catches for place in resumes}))

    def returning_code(self, primary: Primary) -> list[tuple[int, bytes]] | None:
        """(RVA, bytes) of the Microsoft C++ handlers that return the address at which the function goes on:
        no table lists these places. None when the handlers are not all known, or too much to search."""
        rva = self._data(primary)
        try:
            catches = () if rva is None else self._catches(primary, rva)
        except Unread as error:
            return [] if error.reason == 'unknown' else None    # no C++ tables, so nothing names a handler
        parts, size = [], 0
        for begin in sorted({code for code, resumes in catches if not resumes}):
            handler = self._tables.primaries.get(begin)
            if handler is None:
                return None
            for low, high in chain([(begin, handler.end)], handler.chunks):
                work = max(high - low, MIN_HANDLER_PART)
                size, self._left = size + work, self._left - work
                if size > MAX_HANDLER_CODE or self._left < 0:
                    return None
                parts.append((low, high))
        out = [(low, self._read(low, high - low)) for low, high in _coalesce(parts)]
        return None if any(code is None for _low, code in out) else out

    def _data(self, primary: Primary) -> int | None:
        """RVA of the data of the function's handler."""
        header = _unwind_header(self._rva_reader, primary.unwind)
        if header is None or not header[1] & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
            return None
        return _handler_field(primary.unwind, header[3]) + 4

    def _dword(self, rva: int) -> int | None:
        field = self._read(rva, 4)
        return None if field is None else struct.unpack('<I', field)[0]

    def _is_gcc_table(self, rva: int) -> bool:
        """Whether an exception table of GCC or LLVM begins at `rva`: its first byte says that its landing
        pads have no base."""
        return self._read(rva, 1) == b'\xff'

    def _catches(self, primary: Primary, rva: int) -> set[tuple[int, tuple[int, ...]]]:
        return self._cxx.catches(self._dword(rva) or 0, _parts(primary), primary.begin)

    def _document(self, primary: Primary, rva: int, frame: int) -> dict | None:
        """What the handler data at `rva` hold, with `data` when that is not all of them. None: they cannot be
        compared at all."""
        first, found, parts = self._dword(rva) or 0, {}, ()
        if 0 < first < 0x1000:
            table = self._read(rva + 4, first * 16)
            if table is not None and _plausible_scopes(table, first, primary):
                # A C scope table longer than the cap cannot be compared record by record, and handler-only
                # would let two different tables look EH-equal (FCT-10). The same dword is a GS cookie offset
                # for __GSHandlerCheck, so only records that really look like scopes make the signature
                # unavailable. Counts >= 0x1000 are not scope counts (a FuncInfo RVA).
                if first > MAX_SCOPES:
                    return None
                entry = primary.begin
                found = {'hlen': 4 + 16 * first,
                         'scopes': [[begin - entry, end - entry, filt, target - entry if target else 0]
                                    for begin, end, filt, target in struct.iter_unpack('<IIII', table)]}
        try:
            if not found:
                try:
                    table, parts = self._cxx.describe(first, _parts(primary), primary.begin)
                    found = {'cxx': table}
                except Unread as error:
                    if error.reason != 'unknown':
                        raise
                    if self._is_gcc_table(rva):
                        table = self._exceptions.at(rva)
                        return None if table is None else {'lsda': _anchored(table, primary),
                                                           'types': table.types}
                    return {'word': self._only_word(primary, frame, rva)}
            behind = rva + found.get('hlen', 4)
            word = self._cookie(primary, frame, behind, parts)
            if not self._all_read(behind + 4 * (word is not None), parts):
                raise Unread('unknown')
            return found if word is None else {**found, 'word': word}
        except Unread as error:
            return {**found, 'data': error.reason}

    def _cookie(self, primary: Primary, frame: int, rva: int,
                parts: Sequence[int] | None = None) -> int | None:
        """The dword that tells `__GSHandlerCheck` and its relatives where the function keeps its stack
        cookie, None when none is at `rva`. The data of these handlers begin with it (`parts` is None), or
        have it behind the table of the handler that they go on to, of which the `parts` are no cookie; its
        lowest two bits, which are set only there, say when they do. The handler has no name here, so the
        function itself has to set up a cookie, and the place must be in its frame."""
        code = self._read(primary.begin, min(primary.end - primary.begin, COOKIE_SEARCH))
        value, setup = self._dword(rva), _COOKIE_SETUP.search(code or b'')
        if value is None or setup is None or setup['rbp'] and _frame_register(self._rva_reader, primary) != RBP:
            return None
        if _any_in(self._starts, rva, rva + 4) or _any_in(parts or (), rva, rva + 4):
            return None                     # something else begins there
        if value & ~7 >= frame or bool(value & 3) is (parts is None):
            return None
        if value & 4:
            raise Unread('unknown')         # an aligned frame: more data follow, in a form not checked here
        return value

    def _all_read(self, rva: int, parts: Sequence[int] = ()) -> bool:
        """Whether the handler data end at `rva`: nothing but a few zeros lies in front of the next thing that
        is known. That is an unwind record, a data directory, the end of the section or one of the `parts`
        of the tables to which the data lead."""
        found = ((rvas, bisect_left(rvas, rva)) for rvas in (self._starts, parts))
        places = [rvas[index] for rvas, index in found if index < len(rvas)]
        length = min(places, default=rva + MAX_PADDING + 1) - rva
        data = self._read(rva, length) if 0 < length <= MAX_PADDING else None
        return not length or data is not None and not data.strip(b'\0')

    def _only_word(self, primary: Primary, frame: int, rva: int) -> int | None:
        """The dword that is all the data at `rva`: the place of a stack cookie, or a number that names no
        place in a section. None when there are no data at all."""
        nothing = _any_in(self._starts, rva, rva + 4)
        value = None if nothing else self._cookie(primary, frame, rva)
        if value is None and not nothing:
            value = self._dword(rva)
            if value is None or value >= self._tables.sections[0].start:
                raise Unread('unknown')
        if not self._all_read(rva if nothing else rva + 4):
            raise Unread('unknown')
        return value


def _plausible_scopes(table: bytes, count: int, primary: Primary) -> bool:
    """C scope-table shape: every record lies inside the function's extent (primary plus chunks)."""
    extent = _spans(primary)
    for begin, end, _filter, target in struct.iter_unpack('<IIII', table):
        span = span_at(extent, begin)
        if span is None or not begin < end <= span[1] or target and span_at(extent, target) is None:
            return False
    return True


def _read_relocations(rva_reader: _Rva, directory, size_of_image: int, tables: PeTables) -> None:
    if directory is None or not directory.present:
        return
    if directory.size > MAX_RELOC_DIRECTORY:
        raise _limit('The base relocation directory is larger than the cap', 'reloc-cap')
    data = rva_reader.read(directory.rva, directory.size)
    if data is None:
        tables.warnings.append('reloc-unreadable')
        return
    found: list[int] = []
    others: list[int] = []
    seen_types: set[int] = set()
    position = 0
    while position + 8 <= len(data):
        page, size = struct.unpack_from('<II', data, position)
        if size == 0 and page == 0:
            break   # zero padding after the last block
        if size < 8 or size % 2 or position + size > len(data):
            tables.warnings.append('reloc-unreadable')
            break
        for (entry,) in struct.iter_unpack('<H', data[position + 8:position + size]):
            kind, offset = entry >> 12, entry & 0xFFF
            if kind == RELOC_ABSOLUTE:
                continue
            if kind != RELOC_DIR64:
                if kind not in seen_types:
                    seen_types.add(kind)
                    tables.warnings.append(f'reloc-type-{kind}')
                if page + offset < size_of_image:
                    others.append(page + offset)
            elif page + offset < size_of_image:
                found.append(page + offset)
            elif 'reloc-out-of-image' not in tables.warnings:
                tables.warnings.append('reloc-out-of-image')
            if len(found) + len(others) > MAX_RELOCATIONS:
                raise _limit('The image holds more base relocations than the cap', 'reloc-cap')
        position += size
    tables.relocs, tables.other_relocs = array('I', sorted(found)), array('I', sorted(others))


def _import_slots(reader: VerifiedArtifactReader, overview) -> dict[int, str]:
    """RVA of an import slot -> `<dll lower case>!<name>`; empty when the import table cannot be read in full.
    A DLL with `!` in its name has no slots here: `y` of `a.dll!x` would be `x!y` of `a.dll`."""
    try:
        slots = pe_image.PeTables(reader, overview).import_slots()
    except pe_image.PeTableError:
        return {}
    return {rva: f'{dll.lower()}!{name}' for rva, (dll, name) in slots.items() if '!' not in dll}


def read_pe_tables(reader: VerifiedArtifactReader) -> PeTables:
    """Parse the tables of a verified PE32+ artifact (the same reader that verified its SHA-256)."""
    overview = inspect_pe(reader)
    if overview.status == 'not_pe' or overview.optional_magic != 'PE32+' or overview.image_base is None \
            or not overview.size_of_image:
        raise _unsupported('The artifact is not a readable PE32+ image', 'not-pe32plus')
    sections = _parse_sections(overview)
    tables = PeTables(image_base=overview.image_base, size_of_image=overview.size_of_image, sections=sections)
    rva_reader = _Rva(reader, overview.section_map())
    tables.prefix_loader = rva_reader.read_prefix
    entries = _read_runtime_functions(rva_reader, overview.directory('Exception'), sections, tables)
    if entries:
        _resolve_chains(rva_reader, entries, tables)
        ends = {unwind for _begin, _end, unwind in entries} | {section.end for section in sections}
        directories = {item.rva for item in overview.data_directories or ()
                       if item.present and item.name != 'Security'}        # that one has a file offset
        tables.code_loader = rva_reader.read
        tables.slot_loader = lambda: _import_slots(reader, overview)
        exceptions = ExceptionTables(rva_reader.read, rva_reader.read_prefix, overview.image_base,
                                     sorted(ends), tables.import_slots)
        handlers = _Handlers(rva_reader, tables, exceptions, sorted(ends | directories))
        tables.eh_loader, tables.pad_loader = handlers.signature, handlers.landing_pads
        tables.handler_loader = handlers.returning_code
    _read_relocations(rva_reader, overview.directory('BaseReloc'), overview.size_of_image, tables)
    return tables
