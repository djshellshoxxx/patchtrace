"""The exception table (LSDA) that GCC and LLVM put behind the UNWIND_INFO of a C++ function (03 s12.6): a
digest of what it says about the calls of the function, what its type entries name, and where its landing pads
lie. Stdlib only.

Layout, as `__gxx_personality_seh0` of libgcc reads it: FFh (no base for the landing pads), the encoding of
the type entries and the distance to their end (FFh and no distance without types), the encoding and the size
of the call-site table, that table, then the action records. A record holds a filter and the way to the next
record. A positive filter is the number of a type entry, counted backwards from the end of the entries. A
negative one leads to a list of such numbers behind them (an exception specification). A type entry is an
address, so equal bytes do not show an equal type.

Every read is bounded. A table that cannot be read as described still gives a digest of its bytes, and one
type entry that names nothing.
"""
from __future__ import annotations

import hashlib
import re
import struct
from bisect import bisect_right
from collections.abc import Callable, Mapping, Sequence
from functools import lru_cache
from typing import NamedTuple

MAX_LSDA_BYTES = 64 * 1024
MAX_CATCH_TYPES = 64          # type entries of one table that are looked up
MAX_TYPE_NAME = 4096
MAX_LEB_BYTES = 10
OMIT, ULEB128, UDATA4 = 0xff, 0x01, 0x03
PC_RELATIVE, INDIRECT = 0x10, 0x80
_ENTRY_FORMS = {0x00: '<Q', 0x03: '<I', 0x04: '<Q', 0x0b: '<i', 0x0c: '<q'}
_NAME = re.compile(rb'[^\x00-\x20\x7f]++(?=\x00)')
_U64 = (1 << 64) - 1


class ExceptionTable(NamedTuple):
    """`types` has one text per type entry that the table uses, in the order of their numbers: '' for `catch
    (...)`, `i` and a digest of `<dll>!<name>` for an import, `t` and a digest of the type name for a typeinfo
    object, and `?` with the address for an entry of which nothing shows what it names. `pads` are the landing
    pads, relative to the function entry, and `reach` the largest such offset that the table names."""
    digest: str
    types: tuple[str, ...] = ()
    pads: tuple[int, ...] = ()
    reach: int = 0


class _Layout(NamedTuple):
    content: bytes                  # all that the table says, without the type entries
    entries: list[tuple[int, int]]  # (offset, value) of the type entries in use
    encoding: int                   # of the type entries
    pads: tuple[int, ...]
    reach: int


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:32]


def name_key(data: bytes) -> str | None:
    """`t` and the digest of the type name with which `data` begin, None when no whole name is there."""
    name = _NAME.match(data)
    return 't' + _digest(name[0]) if name else None


def _leb(data: bytes, at: int, *, signed: bool = False) -> tuple[int, int]:
    """(value, offset behind it) of the LEB128 number at `at`."""
    value = 0
    for count, byte in enumerate(data[at:at + MAX_LEB_BYTES]):
        value |= (byte & 0x7f) << 7 * count
        if byte < 0x80:
            return value - (1 << 7 * count + 7) if signed and byte & 0x40 else value, at + count + 1
    raise ValueError('a number without an end')


def _layout(data: bytes) -> _Layout:
    """The parts of the table. IndexError, ValueError or struct.error for one that does not hold together."""
    encoding, at, base = data[1], 2, None
    if encoding != OMIT:
        distance, at = _leb(data, at)
        base = at + distance
    form = data[at]
    size, at = _leb(data, at + 1)
    stop = at + size
    if form not in (ULEB128, UDATA4) or not stop <= (stop if base is None else base) <= len(data):
        raise ValueError('an unknown form or a part outside the table')
    pads, records, reach = set(), set(), 0
    while at < stop:
        if form == UDATA4:
            (begin, length, pad), at = struct.unpack_from('<3I', data, at), at + 12
        else:
            begin, at = _leb(data, at)
            length, at = _leb(data, at)
            pad, at = _leb(data, at)
        action, at = _leb(data, at)
        reach = max(reach, begin + length, pad)
        if pad:
            pads.add(pad)
            if action:
                records.add(stop + action - 1)
    if at != stop:
        raise ValueError('a call site that reaches out of its table')
    end, numbers, lists = _follow(data, records, stop)
    if (numbers or lists) and base is None:
        raise ValueError('a filter without type entries')
    tail, seen = base or 0, set()
    for start in lists:
        at, number = base + start, 1
        while number and at not in seen:
            seen.add(at)
            number, at = _leb(data, at)
            tail = max(tail, at)
            if number:
                numbers.add(number)
    entries = []
    if numbers:
        entry = _ENTRY_FORMS.get(encoding & 0x0f)
        width = struct.calcsize(entry or '')
        if entry is None or len(numbers) > MAX_CATCH_TYPES or base - max(numbers) * width < end:
            raise ValueError('type entries of an unknown form, too many of them, or one inside another part')
        entries = [(at, struct.unpack_from(entry, data, at)[0])
                   for at in (base - number * width for number in sorted(numbers))]
    return _Layout(data[:end] + data[base or 0:tail], entries, encoding, tuple(sorted(pads)), reach)


def _follow(data: bytes, records: set[int], first: int) -> tuple[int, set[int], set[int]]:
    """(end of the action records, positive filters, starts of the lists behind the type entries) of what the
    call sites reach. The records begin at `first`. A chain may lead back to itself."""
    end, numbers, lists, seen, todo = first, set(), set(), set(), sorted(records)
    while todo:
        at = todo.pop()
        if at in seen:
            continue
        seen.add(at)
        if at < first:
            raise ValueError('an action record outside its table')
        found, at = _leb(data, at, signed=True)
        step, behind = _leb(data, at, signed=True)
        end = max(end, behind)
        if found > 0:
            numbers.add(found)
        elif found < 0:
            lists.add(-found - 1)
        if step:
            todo.append(at + step)
    return end, numbers, lists


class ExceptionTables:
    """The exception tables of one image. `read(rva, length)` gives the bytes of the file or None,
    `read_prefix` as many of them as the file holds. `ends` are the sorted RVAs at which handler data must
    stop: the unwind records and the ends of the sections. `slots` gives the import slots of the image."""

    def __init__(self, read: Callable[[int, int], bytes | None], read_prefix: Callable[[int, int], bytes],
                 image_base: int, ends: Sequence[int], slots: Callable[[], Mapping[int, str]]) -> None:
        self._read, self._read_prefix, self._image_base = read, read_prefix, image_base
        self._ends, self._slots = ends, slots
        self.at = lru_cache(maxsize=64)(self._at)               # functions can share an UNWIND_INFO
        self._named = lru_cache(maxsize=1 << 16)(self._lookup)

    def _at(self, rva: int) -> ExceptionTable | None:
        """The table at `rva`, None when the file does not hold all of it or it is too long."""
        index = bisect_right(self._ends, rva)
        length = self._ends[index] - rva if index < len(self._ends) else 0
        data = self._read(rva, length) if 0 < length <= MAX_LSDA_BYTES else None
        if data is None:
            return None
        try:
            layout = _layout(data)
        except (IndexError, ValueError, struct.error):
            return ExceptionTable(_digest(data), ('?',))
        types = tuple(self._entry(rva + at, value, layout.encoding) for at, value in layout.entries)
        return ExceptionTable(_digest(layout.content), types, layout.pads, layout.reach)

    def _entry(self, place: int, value: int, encoding: int) -> str:
        """What the type entry `value` at the RVA `place` names."""
        if not value:
            return ''
        if encoding & 0x70 not in (0, PC_RELATIVE):
            return f'?{value & _U64:x}'
        target = value + place if encoding & 0x70 else value - self._image_base
        return self._named(target & _U64, bool(encoding & INDIRECT))

    def _lookup(self, target: int, indirect: bool) -> str:
        """The import or the typeinfo object at the RVA `target`, or at the address that a pointer there
        holds. GNU ld and lld let an entry for an imported type hold the address of its slot; the runtime of
        the image replaces it on load."""
        slots, place = self._slots(), target
        if indirect and place not in slots:
            pointer = self._read(place, 8)
            place = -1 if pointer is None else struct.unpack('<Q', pointer)[0] - self._image_base
        if place in slots:
            return 'i' + _digest(slots[place].encode())
        record = self._read(place, 16)                          # its vtable, its name
        name = name_key(self._read_prefix(struct.unpack_from('<Q', record, 8)[0] - self._image_base,
                                          MAX_TYPE_NAME + 1)) if record else None
        return name or f'?{target:x}'
