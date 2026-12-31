"""Addresses of code in the data that a function names (SPEC-31 03 s12.10, "Labels"). Pure.

A jump table can be read case by case only when its jump is known. The jump can lie in code that the extractor
left out of the body, it can read an array behind other numbers, or more of an array than another jump does.
The address of a block has no other use than a jump, so an array with such addresses is compared as a whole,
whatever reads it."""

from __future__ import annotations

import struct
from bisect import bisect_left
from collections.abc import Callable, Collection, Iterator, Sequence
from itertools import count
from typing import NamedTuple

WIDTH = 8
REACH = 256 * WIDTH  # bytes behind a named address or a label that are looked at
GAP = 32  # other values between two addresses of one array: the longest struct that a jump can step over
MAX_RUN = 4096 * WIDTH  # bytes of one array
LAST = 0xFFFFFFFF  # the last RVA of an image
# What an address of code can be: a place inside the function; one that may be, because nothing tells yet where
# the function ends; one inside a function that can be another part of this one; one inside a function that is
# none; or anything else, mostly the entry of a function.
OWN, MAYBE, PART, FOREIGN, CODE = 'own', 'maybe', 'part', 'foreign', 'code'
LABELS = frozenset((OWN, MAYBE, PART))


class Address(NamedTuple):
    at: int  # where it stands
    rva: int  # where it leads
    kind: str


class Run(NamedTuple):
    """Addresses that stand together. `cut`: it was not followed to its end."""

    addresses: list[Address]
    cut: bool

    def table(self, compared: Collection[int]) -> tuple[list[int | None], int]:
        """(where the entries lead, how many of them end with the last one that surely leads into the
        function). None: an entry that leads to no code or is compared for a jump."""
        first = self.addresses[0].at
        out: list[int | None] = [None] * ((self.addresses[-1].at - first) // WIDTH + 1)
        for item in self.addresses:
            out[(item.at - first) // WIDTH] = None if item.at in compared else item.rva
        inside = [item.at for item in self.addresses if item.kind == OWN]
        return out, (inside[-1] - first) // WIDTH + 1 if inside else 0

    @property
    def unsure(self) -> bool:
        """Whether nothing is known to be a label yet."""
        return OWN not in {item.kind for item in self.addresses}

    def left(self, compared: Collection[int], loose: bool) -> bool:
        """Whether an address can be a case that is compared for no jump. With `loose` a jump of the function can
        read every address that stands with its labels, whatever code it leads to."""
        kinds = {item.kind for item in self.addresses if item.at not in compared}
        return bool(kinds if loose else kinds & LABELS)


def label_runs(
    starts: Collection[int],
    read: Callable[[int, int], bytes],
    image_base: int,
    kind: Callable[[int], str | None],
    spend: Callable[[int], None],
) -> list[Run]:
    """The runs that hold a label, up to `REACH` behind one of the `starts` or behind another label: an address
    inside the function or a possible part of it. One inside another function belongs to an array of that one,
    so it ends the run. `kind` is None for data."""
    out = []
    for rest in range(WIDTH):
        if found := sorted({start for start in starts if start % WIDTH == rest}):
            out += _Search(found, read, image_base, kind, spend).runs()
    return sorted(out, key=lambda run: run.addresses[0].at)


class _Search:
    """The runs from starts that lie a multiple of 8 bytes apart."""

    def __init__(self, starts: Sequence[int], read, image_base: int, kind, spend):
        self.starts, self.read, self.image_base, self.kind, self.spend = starts, read, image_base, kind, spend
        # The upper halves of the addresses in an image.
        self.marks = {struct.pack('<Q', image_base + rva)[4:] for rva in (0, LAST)}
        self.out: list[Run] = []
        self.addresses: list[Address] = []  # of the run
        self.label = False  # it has one
        self.others = 0  # other values since the last address of the run
        self.stop = 0

    def runs(self) -> list[Run]:
        index = 0
        while index < len(self.starts):
            place = self.starts[index]
            self.stop = place + REACH
            while place < self.stop:
                size = min(REACH, self.stop - place)
                data = self.read(place, size)
                self.spend(1 + len(data) // 256)
                data = data[: len(data) // WIDTH * WIDTH]
                following = bisect_left(self.starts, place + max(len(data), 1), index)
                self.window(data, place, self.starts[index:following])
                index, place = following, place + len(data)
                if len(data) < size:  # the file holds no more
                    self.stop = place + REACH
                    break
            self.close()
        return self.out

    def window(self, data: bytes, place: int, starts: Sequence[int]) -> None:
        if not any(mark in data for mark in self.marks):
            if starts:
                self.begin(starts[-1])
                data = data[starts[-1] - place :]
            self.others += GAP * bool(data.strip(bytes(1)))
            return
        waiting = iter((*starts, None))
        start = next(waiting)
        for at, (value,) in zip(count(place, WIDTH), struct.iter_unpack('<Q', data), strict=False):
            if at == start:
                self.begin(at)
                start = next(waiting)
            if value:
                self.add(at, value - self.image_base)

    def begin(self, start: int) -> None:
        """Another object begins, or a part of this one. Labels in front of it can say that it is a part."""
        self.stop = max(self.stop, start + REACH)
        if not self.label:
            self.addresses = []

    def add(self, at: int, rva: int) -> None:
        kind = self.kind(rva) if 0 < rva <= LAST else None
        if kind is None:
            self.others += 1
            return
        self.spend(1)
        if self.addresses and (kind == FOREIGN or self.others >= GAP or at - self.addresses[-1].at > REACH):
            self.close()
        if kind == FOREIGN:
            return
        self.addresses.append(Address(at, rva, kind))
        self.others = 0
        if kind in LABELS:
            self.label = True
            self.stop = max(self.stop, at + WIDTH + REACH)

    def close(self) -> None:
        if self.label:
            first, last = self.addresses[0].at, self.addresses[-1].at
            self.out.append(Run(self.addresses, last + WIDTH >= self.stop or last - first >= MAX_RUN))
        self.addresses, self.label = [], False


class Piece(NamedTuple):
    """A part of an array that can hold labels of the function."""

    first: int  # the place of its first entry in the array
    entries: list[int | None]
    own: int  # how many of them end with the last one that surely leads into the function
    labels: int  # the same with the last one that can


def pieces(
    table: Sequence[int | None], kinds: Sequence[str | None], compared: Collection[int], loose: bool
) -> Iterator[Piece]:
    """The pieces of an array between the entries that belong to another function, now that the `kinds` of all
    are known. `compared`: the places of the entries that another jump has. What stands behind the last label
    counts only with `loose` (as in `Run.left`)."""
    begin = 0
    for end in (*(place for place, kind in enumerate(kinds) if kind == FOREIGN), len(kinds)):
        first = next((at for at in range(begin, end) if kinds[at] or at in compared), end)
        begin = end + 1
        sure = [at for at in range(first, end) if kinds[at] == OWN or at in compared]
        both = [at for at in range(first, end) if kinds[at] in LABELS or at in compared]
        rest = {kinds[at] for at in range(first, end) if table[at] is not None}
        if rest and (sure or PART in rest) and (loose or rest & LABELS):
            own, labels = (places[-1] + 1 - first if places else 0 for places in (sure, both))
            yield Piece(first, list(table[first : end if loose else first + labels]), own, labels)
