"""The tables of the Microsoft C++ exception handlers for x64 (03 s12.6): which destructor or cleanup each
state runs, which types a `try` block catches, and which code belongs to which state. Stdlib only.

The handler data begin with the RVA of a FuncInfo. Form 3 (`__CxxFrameHandler3`) starts with a magic number.
Form 4 (`__CxxFrameHandler4`) starts with a byte that says which fields follow, and holds its numbers in as
few bytes as they need. The handler itself is often an import stub or a static copy without a name, so the
data alone decide: form 4 has no magic number and counts only when every part of it holds together. What no
compiler output at hand contains is not guessed at: it is unknown.

Nothing here compares addresses. What moves with the image is replaced by a number, and the addresses are
listed in the order of these numbers, so that the reader of two builds can ask whether they correspond.
Every count is bounded and so is the work for one image. What cannot be read has a named state (`Unread`).
"""
from __future__ import annotations

import hashlib
import re
import struct
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Mapping, Sequence
from functools import lru_cache
from typing import NamedTuple

from .lsda import MAX_TYPE_NAME, name_key

MAX_ENTRIES = 1 << 14         # states, `try` blocks, handlers of one of them, or IP ranges in one table
MAX_LISTED = 1 << 10          # targets, types or static objects of one table: more do not fit into a document
MAX_TABLE = 1 << 16           # entries of all parts of one table
MAX_WORK = 1 << 23            # entries read for one image, or taken from a table that was read
FOLLOW_WORK = 8               # what looking at the code of one cleanup counts
TYPE_WORK = 64                # ... and at the name of one type
MAGIC_NUMBERS = (0x19930520, 0x19930521, 0x19930522)
FORM_4 = 4
IS_CATCH, HAS_UNWIND, HAS_TRY = 0x01, 0x08, 0x10            # header of a form 4 FuncInfo
SYNCHRONOUS, NO_EXCEPT = 0x20, 0x40
HAS_ADJECTIVES, HAS_TYPE, HAS_OBJECT = 0x01, 0x02, 0x04     # header of a form 4 handler
CONTINUATIONS = 0x30
KNOWN_CATCH = HAS_ADJECTIVES | HAS_TYPE | HAS_OBJECT | CONTINUATIONS
# What MSVC makes of a cleanup without a frame of its own: the address of the object (from the frame in RDX),
# or of a static one, and a jump to the destructor. Such code has no .pdata entry.
_STUB = re.compile(rb'(?P<place>(?:\x48(?:[\x8b\x8d](?:\x4a.|\x8a.{4})|\x83\xc1.|\x81\xc1.{4}))*'
                   rb'|\x48\x8d\x0d(?P<datum>.{4}))'
                   rb'(?:\xe9(?P<jump>.{4})|\x48?\xff\x25(?P<slot>.{4}))', re.DOTALL)
_STUB_BYTES = 64
_ANONYMOUS = re.compile(rb'\?A0x[0-9a-fA-F]{1,16}@')


class Unread(Exception):
    """Handler data that were not read; `reason` is `unknown` (no known form), `damaged` or `limit`."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Action(NamedTuple):
    after: int                      # the state that follows
    kind: int                       # 0 none, 1 and 2 a destructor with the place of its object, 3 other code
    code: int = 0
    place: int = 0                  # frame offset of the object


class _Catch(NamedTuple):
    adjectives: int
    type: int
    place: int                      # frame offset of the caught object
    code: int
    frame: int = 0
    resumes: tuple[int, ...] = ()   # where the function goes on, relative to its entry


class _Try(NamedTuple):
    low: int
    high: int
    last: int
    catches: list[_Catch]


class _Info(NamedTuple):
    form: int
    flags: int
    frame: int
    actions: list[_Action]
    tries: list[_Try]
    states: list[tuple[int, int]]   # (RVA, state from there on)
    parts: tuple[int, ...] = ()     # where the lists of the table begin, and the table itself, sorted


def _number(data: bytes, at: int) -> tuple[int, int]:
    """(value, offset behind it) of a number of form 4. The low bits of its first byte say how long it is. No
    file at hand has one of more than 2 bytes."""
    first = data[at]
    if not first & 1:
        return first >> 1, at + 1
    if first & 2:
        raise Unread('unknown')
    return (first | data[at + 1] << 8) >> 2, at + 2


def _address(data: bytes, at: int) -> tuple[int, int]:
    return struct.unpack_from('<I', data, at)[0], at + 4


def span_at(spans: Sequence[tuple[int, int]], rva: int) -> tuple[int, int] | None:
    """The one of the sorted and disjoint `spans` that contains `rva`."""
    index = bisect_right(spans, rva, key=lambda span: span[0]) - 1
    return spans[index] if index >= 0 and rva < spans[index][1] else None


def part_place(begins: Sequence[int], own: int, place: int) -> tuple[int, int]:
    """Where `place` lies in a function whose parts begin at the sorted `begins`: the number of its part and
    the offset in that. The linker moves the parts against each other when something between them changes its
    size, so an offset from the entry is no place. The part `own`, which has the entry, is number 0, and the
    others count in ascending order. Two different values never have the same place."""
    index = max(bisect_right(begins, place) - 1, 0)
    return 0 if index == own else index + (index < own), place - begins[index]


def _digest(values: object) -> str:
    return hashlib.sha256(repr(values).encode()).hexdigest()[:32]


class _Shape(NamedTuple):
    """What does not depend on the function that uses the table: form 3 shares one with the handlers."""
    tables: str
    places: str
    targets: tuple[int | str, ...]
    types: tuple[str, ...]
    data: tuple[int, ...]


class _Numbers(dict):
    """Keys numbered in the order of their first use."""

    def of(self, key: object) -> int:
        return self.setdefault(key, len(self))


class CxxTables:
    """The C++ exception tables of one image. `read(rva, length)` gives the bytes of the file or None,
    `read_prefix` as many of them as the file holds, `executable` says whether code can lie at an RVA (None:
    the RVA is in no section), `slots` the import slots."""

    def __init__(self, read: Callable[[int, int], bytes | None], read_prefix: Callable[[int, int], bytes],
                 executable: Callable[[int], bool | None], slots: Callable[[], Mapping[int, str]]) -> None:
        self._read, self._read_prefix, self._executable, self._slots = read, read_prefix, executable, slots
        self._left = self._table = MAX_WORK
        self._form3 = lru_cache(maxsize=16)(self._shared)       # the handlers of a function share its table
        self._through = lru_cache(maxsize=1 << 16)(self._follow)
        self._named = lru_cache(maxsize=1 << 16)(self._type)

    def describe(self, rva: int, spans: Sequence[tuple[int, int]],
                 entry: int) -> tuple[dict, tuple[int, ...]]:
        """The table at `rva` for the function at `entry` with the parts `spans`, in the form of the `eh`
        document, and the sorted RVAs at which its parts begin. `tables` and `places` are digests, `targets`
        and `data` RVAs to be mapped. `Unread` otherwise. The states of code in other functions are left out:
        a handler that is a function has a document too."""
        info, shape = self._info(rva, spans, entry)
        listed = [len(each) for each in (shape.targets, shape.types, shape.data)]
        if max(listed) > MAX_LISTED:
            raise Unread('limit')
        self._spend(sum(listed))
        places = _digest([shape.places, self._own_states(info.states, spans, entry)])
        return {'form': info.form, 'tables': shape.tables, 'places': places, 'targets': list(shape.targets),
                'types': list(shape.types), 'data': list(shape.data)}, info.parts

    def catches(self, rva: int, spans: Sequence[tuple[int, int]],
                entry: int) -> set[tuple[int, tuple[int, ...]]]:
        """(its RVA, where the function goes on behind it relative to the entry of the function) of every
        handler. There are no places when the handler returns the address."""
        blocks = self._info(rva, spans, entry)[0].tries
        self._spend(sum(len(block.catches) for block in blocks))
        return {(catch.code, catch.resumes) for block in blocks for catch in block.catches}

    def _shape(self, info: _Info, spans: Sequence[tuple[int, int]] = (), entry: int = 0) -> _Shape:
        """`spans` and `entry` count for form 4, which says where the function goes on behind a handler."""
        begins = [low for low, _high in spans]
        own = bisect_left(begins, entry)
        targets, types, data = _Numbers(), _Numbers(), _Numbers()
        shape: list[object] = [info.flags]
        places: list[object] = [info.frame]
        for action in info.actions:
            used = None
            if action.kind:
                target, place, datum = self._through(action.code)
                used = targets.of(target)
                places.append((action.place, place, None if datum is None else data.of(datum)))
            shape.append((action.after, action.kind, used))
        for block in info.tries:
            shape.append((block.low, block.high, block.last))
            for catch in block.catches:
                shape.append((catch.adjectives, types.of(self._named(catch.type)), targets.of(catch.code)))
                places.append((catch.place, catch.frame,
                               [part_place(begins, own, entry + offset) for offset in catch.resumes]))
        return _Shape(_digest(shape), _digest(places), tuple(targets), tuple(types), tuple(data))

    def _own_states(self, states: Sequence[tuple[int, int]], spans: Sequence[tuple[int, int]],
                    entry: int) -> list[tuple[int, int, int | None]]:
        """(number of the part, offset in it, state from there on) in the code of the function. A state holds
        until the next one begins, so the one at the start of a part can begin in front of it."""
        out: list[tuple[int, int, int | None]] = []
        begins = [low for low, _high in spans]
        own = bisect_left(begins, entry)
        for low, high in spans:
            number, _start = part_place(begins, own, low)
            first = bisect_right(states, low, key=lambda item: item[0])
            out.append((number, 0, states[first - 1][1] if first else None))
            last = bisect_left(states, high, lo=first, key=lambda item: item[0])
            self._spend(last - first)
            out.extend((number, place - low, state) for place, state in states[first:last])
        return sorted(out, key=lambda item: item[0])

    def _spend(self, work: int) -> None:
        self._left -= work
        if self._left < 0:
            raise Unread('limit')

    def _count(self, entries: int) -> None:
        """Entries of the table that is being read."""
        self._table -= entries
        self._spend(entries)
        if self._table < 0:
            raise Unread('limit')

    def _info(self, rva: int, spans: Sequence[tuple[int, int]], entry: int) -> tuple[_Info, _Shape]:
        magic = self._read(rva, 4)
        if magic is None:
            raise Unread('unknown')
        if struct.unpack('<I', magic)[0] in MAGIC_NUMBERS:
            found = self._form3(rva)
            if isinstance(found, str):
                raise Unread(found)
            return found
        if rva % 4 or self._executable(rva) is not False:
            raise Unread('unknown')
        try:
            self._table = MAX_TABLE
            info = self._read_form4(rva, spans, entry)
        except (IndexError, struct.error):
            raise Unread('unknown') from None
        return info, self._shape(info, spans, entry)

    # --- form 3 -------------------------------------------------------------------------------------------

    def _records(self, layout: str, count: int, rva: int) -> list[tuple]:
        """`count` records of a form 3 table."""
        if not count:
            return []
        if not 0 < count <= MAX_ENTRIES:
            raise Unread('limit')
        self._count(count)
        data = self._read(rva, count * struct.calcsize(layout))
        if data is None:
            raise Unread('damaged')
        return list(struct.iter_unpack(layout, data))

    def _shared(self, rva: int) -> tuple[_Info, _Shape] | str:
        """The table, or the reason why it was not read: that is remembered too, for the other handlers."""
        self._table = MAX_TABLE
        try:
            info = self._read_form3(rva)
            return info, self._shape(info)
        except Unread as error:
            return error.reason

    def _read_form3(self, rva: int) -> _Info:
        head = self._read(rva, 28)
        if head is None:
            raise Unread('damaged')
        magic, states, unwind, blocks, tries, ranges, map_rva = struct.unpack('<7I', head)
        rest = self._read(rva + 28, 4 * (1 + MAGIC_NUMBERS.index(magic)))
        if rest is None:
            raise Unread('damaged')
        help_place, specification, flags = (*struct.unpack(f'<{len(rest) // 4}i', rest), 0, 0)[:3]
        if specification:
            raise Unread('unknown')         # the types of a `throw(..)` list; no compiler here writes one
        actions = [_Action(after, 3 if code else 0, code)
                   for after, code in self._records('<iI', states, unwind)]
        parts, found = {rva, unwind, tries, map_rva}, []
        for low, high, last, count, at in self._records('<iiiII', blocks, tries):
            parts.add(at)
            found.append(_Try(low, high, last,
                              [_Catch(*catch) for catch in self._records('<IIiIi', count, at)]))
        held = self._records('<Ii', ranges, map_rva)
        return self._checked(_Info(magic, flags, help_place, actions, found, held, tuple(sorted(parts))))

    def _checked(self, info: _Info, reason: str = 'damaged') -> _Info:
        """The states exist, and actions and handlers are code."""
        count = len(info.actions)
        code = [action.code for action in info.actions if action.kind]
        for block in info.tries:
            code.extend(catch.code for catch in block.catches)
        if not (all(-1 <= action.after < count for action in info.actions)
                and all(0 <= block.low <= block.high <= block.last < count for block in info.tries)
                and all(-1 <= state < max(count, 1) for _rva, state in info.states)
                and all(a[0] <= b[0] for a, b in zip(info.states, info.states[1:], strict=False))
                and all(self._executable(rva) for rva in code)):
            raise Unread(reason)
        return info

    # --- form 4 -------------------------------------------------------------------------------------------

    def _numbers(self, rva: int, widest: int) -> tuple[int, bytes, int]:
        """(count, bytes, offset of the first entry) of a form 4 table with entries of up to `widest`
        bytes."""
        if self._executable(rva) is not False:
            raise Unread('unknown')
        count, at = _number(self._read_prefix(rva, 2), 0)
        self._count(count)
        return count, self._read_prefix(rva, at + count * widest), at

    def _read_form4(self, rva: int, spans: Sequence[tuple[int, int]], entry: int) -> _Info:
        data = self._read_prefix(rva, 32)
        header, at, unwind, tries, frame = data[0], 1, 0, 0, 0
        if header & ~(IS_CATCH | HAS_UNWIND | HAS_TRY | SYNCHRONOUS | NO_EXCEPT):
            raise Unread('unknown')         # code in several parts, a block transformation, a new field
        if header & HAS_UNWIND:
            unwind, at = _address(data, at)
        if header & HAS_TRY:
            tries, at = _address(data, at)
        states, at = _address(data, at)
        if header & IS_CATCH:
            frame, at = _number(data, at)
        parts = {rva, unwind, tries, states}
        info = _Info(FORM_4, header, frame, self._actions(unwind) if header & HAS_UNWIND else [],
                     self._tries(tries, spans, entry, parts) if header & HAS_TRY else [],
                     self._ranges(states, entry), tuple(sorted(parts)))
        starts = [rva for rva, _state in info.states]
        if not (starts or info.actions) or not all(span_at(spans, rva) for rva in starts) \
                or not all(low < high for low, high in zip(starts, starts[1:], strict=False)):
            raise Unread('unknown')
        return self._checked(info, 'unknown')

    def _actions(self, rva: int) -> list[_Action]:
        """An entry says how many bytes in front of it the entry of the next state begins; the byte in front
        of the first entry stands for no state."""
        count, data, at = self._numbers(rva, 8)
        states, out = {at - 1: -1}, []
        for number in range(count):
            begin = at
            value, at = _number(data, at)
            kind, code, place = value & 3, 0, 0
            if kind:
                code, at = _address(data, at)
            if kind in (1, 2):
                place, at = _number(data, at)
            if begin - (value >> 2) not in states:
                raise Unread('unknown')
            out.append(_Action(states[begin - (value >> 2)], kind, code, place))
            states[begin] = number
        return out

    def _tries(self, rva: int, spans: Sequence[tuple[int, int]], entry: int, parts: set[int]) -> list[_Try]:
        count, data, at = self._numbers(rva, 10)
        out = []
        for _ in range(count):
            low, at = _number(data, at)
            high, at = _number(data, at)
            last, at = _number(data, at)
            catches, at = _address(data, at)
            parts.add(catches)
            out.append(_Try(low, high, last, self._catches(catches, spans, entry)))
        return out

    def _catches(self, rva: int, spans: Sequence[tuple[int, int]], entry: int) -> list[_Catch]:
        count, data, at = self._numbers(rva, 17)
        out = []
        for _ in range(count):
            header, at = data[at], at + 1
            adjectives = kind = place = 0
            if header & ~KNOWN_CATCH or header & CONTINUATIONS == CONTINUATIONS:
                raise Unread('unknown')
            if header & HAS_ADJECTIVES:
                adjectives, at = _number(data, at)
            if header & HAS_TYPE:
                kind, at = _address(data, at)
            if header & HAS_OBJECT:
                place, at = _number(data, at)
            code, at = _address(data, at)
            resumes = []
            for _ in range(header >> 4 & 3):
                offset, at = _number(data, at)
                resumes.append(offset)
            if not all(span_at(spans, entry + offset) for offset in resumes):
                raise Unread('unknown')
            out.append(_Catch(adjectives, kind, place, code, 0, tuple(resumes)))
        return out

    def _ranges(self, rva: int, entry: int) -> list[tuple[int, int]]:
        count, data, at = self._numbers(rva, 4)
        out, place = [], entry
        for _ in range(count):
            step, at = _number(data, at)
            state, at = _number(data, at)
            place += step
            out.append((place, state - 1))
        return out

    # --- what the addresses stand for -------------------------------------------------------------------

    def _follow(self, code: int) -> tuple[int | str, str, int | None]:
        """(target, how it is reached, static object) of an action. A jump behind the address of an object
        stands for the destructor to which it leads: its negative RVA, or `i` and the digest of an import."""
        self._spend(FOLLOW_WORK)
        stub = _STUB.match(self._read_prefix(code, _STUB_BYTES))
        if stub is None:
            return code, '', None
        field = 'jump' if stub['jump'] else 'slot'
        target = code + stub.end(field) + struct.unpack('<i', stub[field])[0]
        if stub['datum'] is None:
            place, datum = stub['place'].hex(), None
        else:
            place, datum = 'static', code + stub.end('datum') + struct.unpack('<i', stub['datum'])[0]
        if field == 'jump':
            return (-target, place, datum) if target > 0 and self._executable(target) else (code, '', None)
        name = self._slots().get(target)
        return (code, '', None) if name is None else ('i' + _digest(name), place, datum)

    def _type(self, rva: int) -> str:
        """What a handler catches: '' for everything, or the decorated name in the type descriptor. The name
        of a type in an unnamed namespace holds a number that another build can give another value: `a`, the
        digest without the number and the one with it."""
        if not rva:
            return ''
        self._spend(TYPE_WORK)
        data = self._read_prefix(rva + 16, MAX_TYPE_NAME + 1)       # behind the vtable and a spare pointer
        known = name_key(data)
        if known is None:
            return f'?{rva:x}'
        name = data[:data.index(b'\0')]
        plain, count = _ANONYMOUS.subn(b'?A0x@', name)
        return known if not count else f'a{_digest(plain)}{_digest(name)}'
