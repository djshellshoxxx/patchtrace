"""Jump tables: which case of a `switch` leads to which block (SPEC-31 03 s12.10). Pure.

The extractor lists the successors of a block sorted by address. The edges of a computed jump therefore say
which blocks it reaches, not which case reaches which block; the image holds that in the jump table. A table
is read only with evidence from the analysed code: an operand of the function names its address, and the
values from there on, in one of the known forms, lead to exactly the targets of the jump. The comparison in
front of the jump (`index_bound`) says how many entries it has at most, and the start of the next table of the
image (`settle`) where it ends at the latest. `Switch.sure` says how many of its entries are certain. A jump
without a readable table is reported as such, and what follows from that is the rule of 05 s2.5. For a jump
whose targets the extractor does not know, `leads` says where the tables of the function go; ingest tells from
that whether one is a jump table or an array of function pointers."""

from __future__ import annotations

import struct
from bisect import bisect_right
from collections import Counter
from collections.abc import Callable, Container, Iterator, Sequence
from functools import cached_property
from itertools import islice, takewhile
from typing import NamedTuple

from .index_bound import ByteRead, TableRead, Walk, destination, scale
from .records import FnRec, RawOp

MAX_ENTRIES = 4096  # of one table; a longer one counts as not read
# Units of work: every step of a loop that runs for each jump or each table. Beyond the first limit no table of
# the function is read, beyond the second no further table of the image.
MAX_WORK = 1 << 18
MAX_IMAGE_WORK = 1 << 23
MAX_RUN = 16  # instructions in front of a jump whose table comes first when several would do
MAX_LEADS = 8  # entries of an array of addresses that are looked at to tell what it holds
CHUNK = 256  # bytes read at once
# The second one is a jump that Ghidra shows as a tail call.
JUMP_FLOWS = ('COMPUTED_JUMP', 'COMPUTED_CALL_TERMINATOR')
OFFSETS, RVAS, ADDRESSES = range(3)  # the forms of an entry

Read = Callable[[int, int], bytes]  # (rva, length) -> as many of these bytes as the file holds


class End(NamedTuple):
    """What tells where a table ends. The table is the one that the number of a case selects from: a table of
    bytes, if the switch has one."""

    start: int
    width: int  # of an entry
    cases: int  # that were kept
    targets: int  # how many cases at the beginning lead to targets of the jump
    needed: int  # the length of the shortest beginning that leads to all targets of the jump
    most: int  # what the code in front of the jump allows, more than a table can have when it does not tell
    sure: int | None  # as in `Switch`


class Lead(NamedTuple):
    """The code to which the beginning of a table leads: that of the first entry in each form with 4 bytes, or
    of the first entries when they are absolute addresses."""

    absolute: bool
    rvas: tuple[int, ...]


class Switch(NamedTuple):
    """The computed jump at the end of block `ord`. `tables` holds the cases of every jump table it uses, in
    table order: the ordinal of a block of the function, or the negated RVA of a target outside it or inside a
    block. Empty: no table was read. `sure` has an item for each table: None when the code in front allows
    exactly these cases; else how many of them are certain, and what follows can be other data. `ends` has the
    evidence for that, and `starts` the addresses of the tables. `leads`: for a jump without known targets that
    reads its target from a table, where the tables of the function lead; None when that could not be told."""

    ord: int
    tables: tuple[tuple[int, ...], ...]
    sure: tuple[int | None, ...] = ()
    leads: tuple[Lead, ...] | None = ()
    ends: tuple[End, ...] = ()
    starts: tuple[int, ...] = ()


class TooMuch(Exception):
    pass


class Work:
    """What is left of the two limits. One object serves all functions of an image."""

    def __init__(self) -> None:
        self.image, self.function = MAX_IMAGE_WORK, 0
        self.exceeded = False

    def spend(self, units: int) -> None:
        self.function -= units
        self.image -= units
        if self.function < 0 or self.image < 0:
            self.exceeded = True
            raise TooMuch


class _Jump(NamedTuple):
    ord: int
    last: int  # the instruction
    targets: frozenset[int]  # RVAs that the extractor found


class _Table(NamedTuple):
    start: int
    form: int
    leads: frozenset[int]  # RVAs of its entries, as far as they are targets of the jump
    whole: bool  # it leads to all of them

    @property
    def width(self) -> int:
        return 8 if self.form == ADDRESSES else 4


def _jumps(record: FnRec, rvas: Sequence[int]) -> Iterator[_Jump]:
    """The computed jumps at the end of a block, except those through an import slot."""
    outward: dict[int, set[int]] = {}
    imported = set()
    for site, target, key, _kind in record.calls:
        if key is not None:
            imported.add(site)
        elif target is not None:
            outward.setdefault(site, set()).add(target)
    end, known = 0, {}
    for number, block in enumerate(record.blocks):
        end += block.n_insn
        last = end - 1
        if (
            not block.n_insn
            or record.insns[last].flow not in JUMP_FLOWS
            or not record.insns[last].mnem.startswith('JMP')
            or rvas[last] in imported
        ):
            continue
        inside = {rva for rva, kind in zip(block.succ, block.kinds, strict=True) if kind == 'switch'}
        targets = frozenset(inside | outward.get(rvas[last], set()))
        yield _Jump(number, last, known.setdefault(targets, targets))


class _Finder:
    def __init__(
        self,
        record: FnRec,
        read: Read,
        image_base: int,
        in_section: Callable[[int], bool],
        is_code: Callable[[int], bool],
        own: Callable[[int], bool],
        work: Work,
    ):
        self.record, self.read, self.image_base = record, read, image_base
        self.in_section, self.is_code, self.own, self.work = in_section, is_code, own, work
        self.walk = Walk(record, work.spend)
        self.known: dict[tuple[int, int, frozenset[int]], _Table] = {}

    @cached_property
    def first(self) -> list[tuple[int, int, int]]:
        """(start, form, target of the first entry) for every address that the function names. What a direct
        jump or call names is code: the first bytes of `MOV EAX,-1` look like an offset of -72."""
        named = (insn for insn in self.record.insns if insn.flow == 'FALL_THROUGH' or 'COMPUTED' in insn.flow)
        out, ops = [], (op for insn in named for op in insn.ops)
        for start in dict.fromkeys(rva for op in ops for rva in self.names(op)):
            self.work.spend(1)
            data = self.read(start, 8)
            values = [int.from_bytes(data[:4], 'little')] * 2 if len(data) >= 4 else []
            values += [int.from_bytes(data, 'little')] if len(data) == 8 else []
            out += [(start, form, self.target(start, form, value)) for form, value in enumerate(values)]
        return out

    @cached_property
    def by_first(self) -> dict[int, list[tuple[int, int, int]]]:
        out: dict[int, list[tuple[int, int, int]]] = {}
        for place, (start, form, rva) in enumerate(self.first):
            out.setdefault(rva, []).append((place, start, form))
        return out

    def names(self, op: RawOp) -> list[int]:
        """The addresses in a section that an operand names: its references, and the displacement of an
        indexed operand, which is an RVA when the base register holds the image base."""
        found = [int(text[4:]) for _kind, text in op.refs if text.startswith('rva:')]
        if scale(op) and op.objs[-1][0] == op.objs[-2][0] == 'scalar':
            found += [op.objs[-1][1], op.objs[-1][1] - self.image_base]
        return [rva for rva in found if rva > 0 and self.in_section(rva)]

    def target(self, start: int, form: int, value: int) -> int:
        """The RVA to which an entry of a table leads: an offset from the table (GCC, LLVM), an RVA (MSVC), or
        an absolute address."""
        if form == OFFSETS:
            return start + (value ^ 0x80000000) - 0x80000000
        return value - self.image_base if form == ADDRESSES else value

    def entries(self, start: int, form: int) -> Iterator[int]:
        """The RVAs to which the values from `start` on lead."""
        code, width = ('<Q', 8) if form == ADDRESSES else ('<I', 4)
        for rva in range(start, start + (MAX_ENTRIES + 1) * width, CHUNK):
            data = self.read(rva, CHUNK)
            for (value,) in struct.iter_unpack(code, data[: len(data) - len(data) % width]):
                self.work.spend(1)
                yield self.target(start, form, value)
            if len(data) < CHUNK:
                return

    def table(self, start: int, form: int, wanted: frozenset[int]) -> _Table:
        found = self.known.get((start, form, wanted))
        if found is None:
            leads = frozenset(takewhile(wanted.__contains__, self.entries(start, form)))
            found = self.known[start, form, wanted] = _Table(start, form, leads, leads == wanted)
        return found

    def named(self, read: TableRead) -> list[Container[int]]:
        """The addresses that the table of this read can have: those that its operand names, else those that
        give a base register its value, right in front of the read or anywhere in the function. Empty when
        nothing tells."""
        if found := self.names(read.op):
            return [found]
        groups = []
        for register in self.walk.bases(read):
            at = self.walk.writer(read.at, register)
            ops = () if at is None else self.record.insns[at].ops[1:]
            groups.append(self.into.get(register) if at is None else [rva for op in ops for rva in self.names(op)])
        return [group for group in groups if group]

    @cached_property
    def into(self) -> dict[str, set[int]]:
        """Register -> the addresses that the function loads into it."""
        out: dict[str, set[int]] = {}
        for insn in self.record.insns:
            if len(insn.ops) == 2 and (found := self.names(insn.ops[1])) and (written := destination(insn)):
                out.setdefault(written[0], set()).update(found)
        return out

    def tables(self, jump: _Jump) -> tuple[list[_Table], TableRead | None]:
        """The tables that lead to the targets of the jump, in the order in which the code names them, and the
        read when there is one only. It decides which table the jump uses. Without it every table that leads
        to all targets is taken, those named right in front of the jump first of all; else the ones that do so
        together, because two switches can share one jump."""
        reads, complete = self.walk.table_reads(jump.last)
        read = reads[0] if complete and len(reads) == 1 else None
        named = self.named(read) if read else []
        self.work.spend(len(jump.targets))
        found = []
        candidates = sorted(item for rva in jump.targets for item in self.by_first.get(rva, ()))
        for _place, start, form in candidates:
            self.work.spend(1)
            if not named or any(start in group for group in named):
                found.append(self.table(start, form, jump.targets))
        whole = [table for table in found if table.whole]
        if len(whole) > 1:
            run = [jump.last, *islice(self.walk.straight(jump.last), MAX_RUN)]
            near = {rva for index in run for op in self.record.insns[index].ops for rva in self.names(op)}
            whole = [table for table in whole if table.start in near] or whole
        if whole:
            return whole, read if len(whole) == 1 else None
        several = [table for table in found if len(table.leads) > 1]
        self.work.spend(sum(len(table.leads) for table in several))
        together = frozenset().union(*(table.leads for table in several)) == jump.targets
        return several if together else [], None

    def reads_table(self, jump: _Jump) -> bool:
        """Whether the jump gets its target through an operand with an index register. True when the walk was
        cut off."""
        reads, complete = self.walk.table_reads(jump.last)
        return bool(reads) or not complete

    def index(self, table: _Table, read: TableRead) -> tuple[ByteRead | None, int | None]:
        """How the jump gets its case: through a table of bytes or not, and how many cases the code allows."""
        selector = self.walk.byte_read(read)
        if selector is not None and self.names(selector.op):
            return selector, self.walk.bound(selector.at, selector.index)
        return None, self.walk.cases(read, table.width)

    def values(self, table: _Table, jump: _Jump, limit: int, allowed: int) -> Iterator[int]:
        """The RVAs to which the entries lead. An entry that the code allows ends the table when it leads to
        no code: no compiler writes such a case. Any other entry already does when it leads neither to a
        target of the jump nor into the function."""
        for place, rva in enumerate(islice(self.entries(table.start, table.form), limit)):
            if rva not in jump.targets and not self.own(rva) and (place >= allowed or not self.is_code(rva)):
                return
            yield rva

    def cases(
        self,
        jump: _Jump,
        tables: list[_Table],
        selector: ByteRead | None,
        count: int | None,
        starts: list[int],
    ) -> tuple[list[list[int]], list[End]]:
        """The targets by case and the `End` of the tables of one jump, both empty when they cannot be told.
        `starts` are the addresses of all tables that the jumps of the function use."""
        self.work.spend(sum(len(table.leads) for table in tables))
        shared = Counter(rva for table in tables for rva in table.leads)
        out, ends = [], []
        for table in tables:
            start, width, limit = table.start, table.width, room(starts, table.start, table.width)
            if selector is None:
                values = list(self.values(table, jump, limit, count or 0))
            else:
                # MSVC puts a table of bytes in front of the table of targets when many cases share a few
                # targets: the byte of a case selects its entry.
                inner = list(self.values(table, jump, limit, 0 if count is None else limit))
                start, width = self.names(selector.op)[0], 1
                values = [inner[value] for value in self.selected(start, room(starts, start, 1), len(inner))]
            alone = {rva for rva in table.leads if shared[rva] == 1}
            needed = cover(values, alone)
            if needed is None and selector is None:
                # Another table begins in front of a target of this one. `settle` takes no more for certain
                # than what lies in front of it, and what follows is compared all the same.
                values = list(self.values(table, jump, MAX_ENTRIES + 1, count or 0))
                needed = cover(values, alone)
            if needed is None:
                return [], []
            targets = next((at for at, rva in enumerate(values) if rva not in jump.targets), len(values))
            # Targets that the extractor found beyond the bound are kept as doubtful cases.
            end = len(values) if count is None else max(count, needed)
            sure = needed
            if count is not None and targets >= count:
                sure = None if end == count else count
            values = values[:end]
            if not values or len(values) > MAX_ENTRIES:
                return [], []
            self.work.spend(len(values))
            out.append(values)
            most = MAX_ENTRIES + 1 if count is None else count
            ends.append(End(start, width, len(values), min(targets, len(values)), needed, most, sure))
        return out, ends

    def selected(self, start: int, limit: int, size: int) -> list[int]:
        """The values of a table of bytes, up to the first one that selects none of `size` entries."""
        out: list[int] = []
        for rva in range(start, start + limit, CHUNK):
            data = self.read(rva, min(CHUNK, start + limit - rva))
            self.work.spend(len(data) or 1)
            stop = next((place for place, value in enumerate(data) if value >= size), None)
            out += data[:stop]
            if stop is not None or len(data) < CHUNK:
                break
        return out

    def leads(self, skip: set[int]) -> tuple[Lead, ...]:
        """Where the tables that the function names lead, except for those at `skip`. Four bytes of an address
        that leads to code are no offset. An array that the file does not hold is no jump table."""
        found: dict[tuple[int, bool], tuple[int, ...]] = {}
        for start, form, rva in self.first:
            if start not in skip and self.is_code(rva):
                key = start, form == ADDRESSES
                found[key] = (*found.get(key, ()), rva)
        for start, absolute in tuple(found):
            if absolute:
                found.pop((start, False), None)
                entries = islice(self.entries(start, ADDRESSES), MAX_LEADS)
                found[start, True] = tuple(takewhile(self.is_code, entries))
        return tuple(dict.fromkeys(Lead(absolute, rvas) for (_start, absolute), rvas in found.items()))


def room(starts: Sequence[int], start: int, width: int) -> int:
    """How many entries fit in front of the next table, at most one more than a table can have. The entries of
    that table can lead to the same blocks. Nothing is lost, because every table here is compared for a jump of
    its own."""
    place = bisect_right(starts, start)
    fit = MAX_ENTRIES + 1 if place == len(starts) else (starts[place] - start) // width
    return min(fit, MAX_ENTRIES + 1)


def settle(end: End, starts: Sequence[int], alone: bool) -> tuple[int, int | None]:
    """(cases, certain cases) of a table when the tables of the whole image are known, which start at `starts`.
    The compiler puts the tables of two functions one behind the other, so this one ends where the next one
    begins, except when both need the same entry. Every entry in front of that is certain when all of them lead
    to targets of the jump, and no other table could be meant (`alone`)."""
    fit = room(starts, end.start, end.width)
    if fit >= end.cases and end.sure is None or fit > end.cases:
        return end.cases, end.sure
    if fit == end.most:  # the code says the same, whatever targets the extractor listed
        return fit, None
    sure = fit if end.sure is None else min(fit, end.sure)
    if end.sure is None or fit < end.needed:
        return end.cases, sure
    return fit, min(fit, end.most) if alone and fit <= end.targets else sure


def cover(entries: Sequence[int], needed: set[int]) -> int | None:
    """The length of the shortest beginning that leads to all needed targets."""
    rest = set(needed)
    for place, rva in enumerate(entries):
        if not rest:
            return place
        rest.discard(rva)
    return None if rest else len(entries)


def switches(
    record: FnRec,
    rvas: Sequence[int],
    read: Read,
    image_base: int,
    in_section: Callable[[int], bool],
    is_code: Callable[[int], bool],
    own: Callable[[int], bool] = lambda _rva: False,
    work: Work | None = None,
) -> list[Switch]:
    """The computed jumps of a function that can go to more than one place. `rvas` are those of its
    instructions, `own` tells whether an address belongs to the function. A jump with one known target has
    nothing to tell apart. One without any is listed when it reads its target from a table and a table of the
    function leads to code; all others are indirect tail calls."""
    if sum(block.n_insn for block in record.blocks) != len(record.insns):
        return []  # ingest refuses such a record by name
    jumps = [jump for jump in _jumps(record, rvas) if len(jump.targets) != 1]
    if not jumps:
        return []
    work = work or Work()
    work.function = MAX_WORK
    finder = _Finder(record, read, image_base, in_section, is_code, own, work)
    many = [jump for jump in jumps if jump.targets]
    try:
        found, used = _recovered(finder, many) if many else ([], set())
    except TooMuch:
        found, used = [Switch(jump.ord, ()) for jump in many], set()
    unknown = [jump for jump in jumps if not jump.targets]
    try:
        reading = [jump for jump in unknown if finder.reads_table(jump)]
        leads = finder.leads(used) if reading else ()
    except TooMuch:
        reading, leads = unknown, None
    return found + [Switch(jump.ord, (), (), leads) for jump in reading if leads != ()]


def _recovered(finder: _Finder, jumps: list[_Jump]) -> tuple[list[Switch], set[int]]:
    """The jumps with known targets, and the addresses of the tables that they use."""
    ordinal = {block.rva: number for number, block in enumerate(finder.record.blocks)}
    tables = {jump.ord: finder.tables(jump) for jump in jumps}
    how, uses = {}, {}
    for number, (found, read) in tables.items():
        selector, count = how[number] = finder.index(found[0], read) if read else (None, None)
        uses[number] = [table.start for table in found]
        if selector is not None:
            uses[number].append(finder.names(selector.op)[0])
    used, out = {start for starts in uses.values() for start in starts}, []
    ordered = sorted(used)
    for jump in jumps:
        cases, ends = finder.cases(jump, tables[jump.ord][0], *how[jump.ord], ordered)
        places = tuple(tuple(ordinal.get(rva, -rva) for rva in table) for table in cases)
        sure = tuple(end.sure for end in ends)
        out.append(Switch(jump.ord, places, sure, (), tuple(ends), tuple(uses[jump.ord])))
    return out, used
