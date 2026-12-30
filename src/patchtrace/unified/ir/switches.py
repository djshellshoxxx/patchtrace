"""Jump tables: which case of a `switch` leads to which block (SPEC-31 03 s12.10). Pure.

The extractor lists the successors of a block sorted by address. The edges of a computed jump therefore say
which blocks it reaches, not which case reaches which block; the image holds that in the jump table. A table
is read only with evidence from the analysed code. The address in the base register of the read and its
displacement say where the table begins (`_Finder.places`), and the values from there on, in one of the known
forms, lead to targets of the jump. A reference of the read is no such evidence: Ghidra writes one to every
entry whose number it knows. The comparison in front of the jump (`index_bound`) says how many entries the table
has at most, and the start of the next table of the image (`settle`) where it ends at the latest. `Switch.sure`
says how many of its entries are certain. A jump without a readable table is reported as such, and what follows
from that is the rule of 05 s2.5. For a jump whose targets the extractor does not know, `leads` says where the
tables of the function go; ingest tells from that whether one is a jump table or an array of function pointers."""

from __future__ import annotations

import struct
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from functools import cached_property
from itertools import islice, takewhile
from typing import NamedTuple

from .index_bound import MAX_WRITERS, OUTSIDE, TableRead, Walk, displacement, register_copy, registers, scale
from .records import FnRec, RawInsn, RawOp

MAX_ENTRIES = 4096  # of one table; a longer one counts as not read
# Units of work: every step of a loop that runs for each jump or each table. Beyond the first limit no table of
# the function is read, beyond the second no further table of the image.
MAX_WORK = 1 << 18
MAX_IMAGE_WORK = 1 << 23
MAX_LEADS = 8  # entries of a table that are looked at to tell cases from an array of functions
SIGHT = 256  # entries behind the last case that are looked at for another one when the code gives no number
CHUNK = 256  # bytes read at once, and the longest step from one case to the next
# The second one is a jump that Ghidra shows as a tail call.
JUMP_FLOWS = ('COMPUTED_JUMP', 'COMPUTED_CALL_TERMINATOR')
OFFSETS, RVAS, ADDRESSES = range(3)  # the forms of an entry
WIDTHS = (4, 4, 8)

Read = Callable[[int, int], bytes]  # (rva, length) -> as many of these bytes as the file holds


class End(NamedTuple):
    """What tells where a table ends. The table is the one that the number of a case selects from: a table of
    bytes, if the switch has one."""

    start: int
    width: int  # of an entry
    cases: int  # that were kept
    targets: int  # cases at the beginning that lead to targets of the jump, empty entries between them too
    most: int  # what the code in front of the jump allows, more than a table can have when it does not tell
    sure: int | None  # as in `Switch`
    step: int = 0  # bytes from one case to the next, 0: the width


class Lead(NamedTuple):
    """The code to which the beginning of a table leads: that of the first entry in each form with 4 bytes, or
    of the first entries when they are absolute addresses."""

    absolute: bool
    rvas: tuple[int, ...]


class Switch(NamedTuple):
    """The computed jump at the end of block `ord`. `tables` holds the cases of every jump table it uses, in
    table order: the ordinal of a block of the function, or the negated RVA of a target outside it or inside a
    block, or None for an entry that leads to no code. Empty: no table was read. `sure` has an item for each
    table: None when the code in front allows exactly these cases; else how many of them are certain, and what
    follows can be other data. `ends` has the evidence for that, and `starts` the addresses of the tables.
    `leads`: for a jump without known targets that reads its target from a table, where the tables of the
    function lead; None when that could not be told."""

    ord: int
    tables: tuple[tuple[int | None, ...], ...]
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
    step: int  # bytes from one case to the next, 0 when the code does not tell
    leads: frozenset[int]  # RVAs of its entries, as far as they are targets of the jump or empty
    whole: bool  # it leads to all of them

    @property
    def width(self) -> int:
        return WIDTHS[self.form]

    @property
    def stride(self) -> int:
        return self.step or self.width


class _Read(NamedTuple):
    table: _Table
    count: int | None  # how many cases the code allows, None when it does not tell


class _Cases(NamedTuple):
    """The entries of a table that can be cases, up to the last one that is."""

    rvas: list[int | None]  # None: the entry leads to no code
    targets: int  # as in `End`
    full: bool  # all entries that the code allows lead to targets or are empty
    cut: bool  # the next table begins behind them


class _Use(NamedTuple):
    """How a jump gets its case. `count`: how many cases the code allows, None when it does not tell.
    `selector`: the start of the table of bytes through which the number of a case goes."""

    tables: list[_Table] = []  # noqa: RUF012 - nothing changes it
    count: int | None = None
    selector: int | None = None

    @property
    def starts(self) -> list[int]:
        return [table.start for table in self.tables] + ([] if self.selector is None else [self.selector])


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
        self.known: dict[tuple, _Table] = {}
        self.read_cases: dict[tuple, _Cases] = {}
        self.closed: set[int] = set()  # where a table of the function ends
        # (block, end) of what seems to be another case in front of a table. The number of the case can be
        # negative there.
        self.doubted: list[tuple[int, int]] = []

    @cached_property
    def first(self) -> list[tuple[int, int, int]]:
        """(start, form, target of the first entry) for every address that the function names. What a direct
        jump or call names is code: the first bytes of `MOV EAX,-1` look like an offset of -72."""
        named = (insn for insn in self.record.insns if insn.flow == 'FALL_THROUGH' or 'COMPUTED' in insn.flow)
        out, ops = [], (op for insn in named for op in insn.ops)
        for start in dict.fromkeys(rva for op in ops for rva in (*self.names(op), *self.references(op))):
            self.work.spend(1)
            for form, rva in enumerate(self.begins(start)):
                if form == ADDRESSES and rva == self.target(start, form, 0):
                    rva = self.filled(start, form, MAX_LEADS)
                if rva is not None:
                    out.append((start, form, rva))
        return out

    @cached_property
    def named(self) -> set[int]:
        """The addresses that the code itself names."""
        return {rva for insn in self.record.insns for op in insn.ops for rva in self.names(op)}

    @cached_property
    def by_first(self) -> dict[int, list[tuple[int, int, int]]]:
        """Target of the first entry -> those of the named addresses where such a table can begin."""
        out: dict[int, list[tuple[int, int, int]]] = {}
        for place, (start, form, rva) in enumerate(self.first):
            if start in self.named:
                out.setdefault(rva, []).append((place, start, form))
        return out

    def references(self, op: RawOp) -> list[int]:
        found = [int(text[4:]) for _kind, text in op.refs if text.startswith('rva:')]
        return [rva for rva in found if rva > 0 and self.in_section(rva)]

    def names(self, op: RawOp) -> list[int]:
        """The addresses in a section that the code names with an operand. An operand with an index register has
        its displacement: an RVA when the base register holds the image base. Its references are those of the
        entries whose number Ghidra knows, and not always that of the first one."""
        if not scale(op):
            return self.references(op)
        shift = displacement(op)
        return [rva for rva in (shift, shift - self.image_base) if rva > 0 and self.in_section(rva)]

    def address(self, insn: RawInsn) -> int | None:
        """The RVA that `LEA r,[table]` or `MOV r,table` loads, 0 for the image base."""
        if insn.mnem not in ('LEA', 'MOV') or len(insn.ops) != 2 or len(insn.ops[1].objs) != 1:
            return None
        ((kind, value),) = insn.ops[1].objs
        rva = value - self.image_base if kind == 'scalar' else -1
        return rva if rva == 0 or rva > 0 and self.in_section(rva) else None

    def held(self, at: int, register: str) -> set[int] | None:
        """The addresses that a register can hold at an instruction, as RVAs. The search follows copies, over
        every way through the function. None when one way gives the register something else."""
        out, seen, todo = set(), set(), [(at, register)]
        while todo:
            for writer in self.walk.writers(*todo.pop()):
                if writer in seen:
                    continue
                self.work.spend(1)
                seen.add(writer)
                if writer == OUTSIDE or len(seen) > MAX_WRITERS:
                    return None
                insn = self.record.insns[writer]
                if copied := register_copy(insn):
                    todo += [(writer, name) for name in copied]
                elif (rva := self.address(insn)) is not None:
                    out.add(rva)
                else:
                    return None
        return out

    def places(self, at: int, op: RawOp) -> list[tuple[int, int]] | None:
        """The one rule for the address that an operand with an index register reads for index 0, as (address in
        the base register, displacement). There are several when the register can hold several addresses. When
        it is not known what it holds, a displacement that is an RVA decides, because MSVC keeps the image base
        there. None when nothing tells."""
        shift, registers = displacement(op), self.walk.bases(op)
        known = [found for register in registers if (found := self.held(at, register))]
        if len(known) == 1:
            return [(base, shift) for base in sorted(known[0])]
        if not registers:
            return [(-self.image_base, shift)]
        return [(0, shift)] if not known and self.in_section(shift) else None

    def begins(self, start: int) -> tuple[int | None, ...]:
        """Where the first entry of a table at `start` leads, for each form."""
        data = self.read(start, 8)
        low = int.from_bytes(data[:4], 'little') if len(data) >= 4 else None
        values = (low, low, int.from_bytes(data, 'little') if len(data) == 8 else None)
        return tuple(None if value is None else self.target(start, form, value) for form, value in enumerate(values))

    def target(self, start: int, form: int, value: int) -> int:
        """The RVA to which an entry of a table leads: an offset from the table (GCC, LLVM), an RVA (MSVC), or
        an absolute address."""
        if form == OFFSETS:
            return start + (value ^ 0x80000000) - 0x80000000
        return value - self.image_base if form == ADDRESSES else value

    def entries(self, start: int, form: int, step: int = 0) -> Iterator[int]:
        """The RVAs to which the values from `start` on lead."""
        width = WIDTHS[form]
        step = step or width
        code, size = f'<{"Q" if width == 8 else "I"}{step - width}x', CHUNK // step * step
        for rva in range(start, start + (MAX_ENTRIES + 1) * step, size):
            data = self.read(rva, size)
            short = len(data) < size
            if short:  # the last case needs no more than its own bytes
                data = data[: len(data) - len(data) % width] + bytes(step - width)
            for (value,) in struct.iter_unpack(code, data[: len(data) - len(data) % step]):
                self.work.spend(1)
                yield self.target(start, form, value)
            if short:
                return

    def filled(self, start: int, form: int, reach: int) -> int | None:
        """Where the first entry leads that is not empty. `[1] = &&a` leaves a null pointer in entry 0."""
        empty = self.target(start, form, 0)
        return next((rva for rva in islice(self.entries(start, form), reach) if rva != empty), None)

    def table(self, start: int, form: int, step: int, wanted: frozenset[int]) -> _Table:
        key = start, form, step, wanted
        if (found := self.known.get(key)) is None:
            empty, leads, gap = self.target(start, form, 0), set(), 0
            for place, rva in enumerate(self.entries(start, form, step)):
                if gap and start + place * (step or WIDTHS[form]) in self.named:
                    break  # another table, behind bytes that fill the space
                gap = 0 if rva in wanted else gap + 1
                if gap and (rva != empty or gap > SIGHT):
                    break
                leads.add(rva)
            leads &= wanted
            found = self.known[key] = _Table(start, form, step, frozenset(leads), leads == wanted)
        return found

    def table_at(self, read: TableRead, base: int, shift: int, jump: _Jump, counted: bool) -> _Read | None:
        """The table that is read from `base + shift`. Its first entry that is not empty leads to a target of
        the jump or into the function. Offsets count from the address in the base register, and there the
        compiler puts the table."""
        found = None
        for form, start in ((ADDRESSES, base + shift), (OFFSETS, base), (RVAS, base + shift)):
            self.work.spend(1)
            if shift % 4 or not self.in_section(start) or not self.steps(read, form):
                continue
            rva = self.filled(start, form, SIGHT)
            if rva in jump.targets or found is None and rva is not None and self.own(rva):
                found = form, start
                if rva in jump.targets:
                    break
        if found is None:
            return None
        form, start = found
        step, count = self.step(read, form, counted)
        in_front = shift // WIDTHS[form] if form == OFFSETS else 0
        return _Read(self.table(start, form, step, jump.targets), count and count + in_front)

    def steps(self, read: TableRead, form: int) -> list[int]:
        """How many bytes the entries of a table in this form can lie apart, by the operand of the read and
        what multiplied the index before: empty when it cannot be such a table, 0 for not known. Only a table
        of addresses can have other data between them (`goto *ops[i].handler`)."""
        width, steps = WIDTHS[form], [number.step for number in self.walk.numbers(read)]
        fit = [step for step in steps if step == width or width == 8 and step % 8 == 0 and step <= CHUNK]
        return fit or [0] * (scale(read.op) == 1 and width % steps[-1] == 0)

    def step(self, read: TableRead, form: int, counted: bool) -> tuple[int, int | None]:
        """(step, number of cases that the code allows). A number says which step to take: `x * 2` can be the
        number of the case as well as `x`, for a table that has twice as many."""
        steps = self.steps(read, form) or [0]
        for step in steps if counted and steps[0] else ():
            if (count := self.walk.cases(read, step)) is not None:
                return step, count
        return steps[-1], None

    def likely(self, jump: _Jump, reads: list[TableRead]) -> list[_Table]:
        """The tables that a jump can use when the code does not tell which address it reads: those named in the
        function that lead to more than one of its targets, and together to all of them."""
        self.work.spend(len(jump.targets))
        found = []
        steps = [self.step(reads[0], form, False)[0] if len(reads) == 1 else 0 for form in range(len(WIDTHS))]
        for _place, start, form in sorted(item for rva in jump.targets for item in self.by_first.get(rva, ())):
            self.work.spend(1)
            found.append(self.table(start, form, steps[form], jump.targets))
        found = [table for table in found if table.whole or len(table.leads) > 1]
        self.work.spend(sum(len(table.leads) for table in found))
        together = frozenset().union(*(table.leads for table in found)) == jump.targets
        return found if together else []

    def selector(self, read: TableRead, form: int) -> tuple[int, int | None] | None:
        """(start, number of cases) of the table of bytes that gives the index of a table read. None when
        there is none, and a start of 0 when it is not known. Both reads have the image base in a register.
        The byte of `switch (text[i])` is read from another address."""
        found = self.walk.byte_read(read)
        if found is None:
            return None
        pair, bases = registers(found.op), registers(read.op)[:-1]
        same = [name for name in pair if name in bases and self.walk.keeps(name, found.at, read.at)]
        if not same:
            held = [self.held(read.at, name) for name in bases]
            same = [name for name in pair if (at := self.held(found.at, name)) and at in held]
        if not same:
            if form != RVAS or any(self.held(found.at, name) for name in pair):
                return None
            return (0, None) if self.in_section(displacement(found.op)) else None
        index = pair[1] if pair[0] in same else pair[0]
        starts = [base + shift for base, shift in self.places(found.at, found.op) or ()]
        if len(starts) != 1 or not self.in_section(starts[0]):
            return 0, None
        return starts[0], self.walk.bound(found.at, index)

    def use(self, jump: _Jump) -> _Use:
        """The tables of a jump, in the order in which the code names them. None are found when the ways to the
        jump could not all be followed, or when two tables of bytes stand in front of it."""
        reads, complete = self.walk.table_reads(jump.last)
        if any(read.op is None for read in reads):
            reads = []
        if not complete or not reads and len(jump.targets) == 1:
            return _Use()
        places, count = [self.places(read.at, read.op) for read in reads], None
        known = bool(places) and None not in places
        if known:
            found = [
                self.table_at(read, base, shift, jump, len(reads) == 1)
                for read, pairs in zip(reads, places, strict=True)
                for base, shift in pairs
            ]
            if None in found:
                return _Use()
            tables, count = list(dict.fromkeys(item.table for item in found)), found[0].count
        else:
            tables = self.likely(jump, reads)
        forms = {table.form for table in tables} or {RVAS}
        selectors = [self.selector(read, form) for read in reads for form in forms]
        if len(tables) != 1 or len(reads) != 1:
            return _Use() if any(selectors) else _Use(tables)
        if selectors[0] is not None:
            start, count = selectors[0]
            return _Use(tables, count, start) if start else _Use()
        # In the other forms the number is that of the cases from an address that is not known.
        if not known and tables[0].form == OFFSETS:
            step, count = self.step(reads[0], OFFSETS, True)
            tables = [self.table(tables[0].start, OFFSETS, step, jump.targets)]
        return _Use(tables, count)

    def is_switch(self, use: _Use) -> bool:
        """Whether one of the first cases leads into the function, but not to its beginning."""
        return any(
            rva != self.record.rva and self.own(rva)
            for table in use.tables
            for rva in self.begin(table.start, table.form, table.step)
        )

    def begin(self, start: int, form: int, step: int) -> Iterator[int]:
        """The code to which the first entries lead that are not empty."""
        empty = self.target(start, form, 0)
        filled = (rva for rva in islice(self.entries(start, form, step), SIGHT) if rva != empty)
        return takewhile(self.is_code, islice(filled, MAX_LEADS))

    def reads_table(self, jump: _Jump) -> bool:
        """Whether the jump gets its target through an operand with an index register. True when the walk was
        cut off."""
        reads, complete = self.walk.table_reads(jump.last)
        return bool(reads) or not complete

    def cases_of(self, table: _Table, jump: _Jump, limit: int, count: int | None) -> _Cases:
        key = table, jump.targets, limit, count
        if (found := self.read_cases.get(key)) is None:
            values = islice(self.entries(table.start, table.form, table.step), limit)
            empty = self.target(table.start, table.form, 0)
            found = self.read_cases[key] = self.sift(values, jump, limit, count, empty)
        return found

    def sift(
        self, values: Iterable[int | None], jump: _Jump, limit: int, count: int | None, empty: int | None
    ) -> _Cases:
        """The entries that can be cases. With a number these are all that it allows: an entry that leads to
        no code ends the table no more than an empty one. Without a number the last one is the last that leads
        to a target of the jump or into the function, and at most `SIGHT` entries in a row do neither. In a
        table of bytes, which has no `empty` entry, the first one that does neither ends it."""
        out: list[int | None] = []
        sight = 0 if empty is None else SIGHT
        last = targets = 0  # behind the last case, and behind the last target of the clean beginning
        clean = sound = True  # so far only targets and empty entries, only cases and empty entries
        full = False
        for place, rva in enumerate(values, 1):
            allowed, blank = count is not None and place <= count, rva is not None and rva == empty
            target = rva in jump.targets
            # Behind other data the entry of the function is a pointer to it.
            if target or rva is not None and self.own(rva) and (allowed or sound or rva != self.record.rva):
                last = place
            elif not allowed and (count is not None or place - last > sight):
                cut = False
                break
            clean, sound = clean and (target or blank), sound and (last == place or blank)
            targets = place if clean and target else targets
            full = clean if place == count else full
            out.append(rva if last == place or rva is not None and self.is_code(rva) else None)
        else:
            cut = len(out) == limit <= MAX_ENTRIES
        return _Cases(trimmed(out if count is not None else out[:last]), targets, full, cut)

    def cases(self, jump: _Jump, use: _Use, starts: list[int]) -> tuple[list[list[int | None]], list[End]]:
        """The targets by case and the `End` of the tables of one jump, both empty when they cannot be told.
        `starts` are the addresses of all tables that the jumps of the function use."""
        count, found_cases, whole, vague = use.count, [], False, False
        for table in use.tables:
            start, width, step = table.start, table.width, table.stride
            limit = room(starts, start, width, step)
            if use.selector is None:
                found = self.cases_of(table, jump, limit, count)
                front = self.in_front(table, jump) if count is None and table.form != OFFSETS else None
                vague |= found.cut and not table.step
            else:
                # MSVC puts a table of bytes in front of the table of targets when many cases share a few
                # targets: the byte of a case selects its entry.
                inner = list(takewhile(self.is_code, islice(self.entries(start, table.form), limit)))
                self.closed.add(start + width * len(inner))
                start, width, step = use.selector, 1, 1
                limit, size = room(starts, start, 1, 1), len(inner)
                values = (inner[value] if value < size else None for value in self.bytes(start, limit))
                found = self.sift(values, jump, limit, count, None)
                before = self.bytes(start - 1, 1) if count is None else ()
                front = start if any(value < size for value in before) else None
            if front is not None:
                self.doubted.append((jump.ord, front))
            whole |= found.cut and (use.selector is not None or table.step > 0)
            # The targets to which the clean beginning leads. The table goes at least as far as it has to for
            # them.
            self.work.spend(len(found.rvas))
            leads = jump.targets.intersection(found.rvas[: found.targets])
            if use.selector is not None and not leads >= jump.targets.intersection(inner):
                leads = frozenset()
            found_cases.append((start, width, step, found, leads))
        shared = Counter(rva for *_place, leads in found_cases for rva in leads)
        out, ends, reached = [], [], set()
        for start, width, step, found, leads in found_cases:
            values = found.rvas
            needed = cover(values, {rva for rva in leads if shared[rva] == 1})
            # Targets that the extractor found beyond the bound are kept as doubtful cases.
            end = len(values) if count is None else max(count, needed)
            sure = needed
            if count is not None and found.targets >= count:
                sure = None if end == count else count
            elif found.full:  # the last ones are empty
                sure = found.targets
            values = trimmed(values[:end])
            if not values or len(values) > MAX_ENTRIES:
                return [], []
            self.work.spend(len(values))
            out.append(values)
            reached.update(values)
            most = MAX_ENTRIES + 1 if count is None else count
            ends.append(End(start, width, len(values), min(found.targets, len(values)), most, sure, step))
            self.closed.add(start + step * (len(values) - 1) + width)
        # Without a number, cases that were not reached can stand anywhere, unless the next table begins
        # behind what was read. That one can also be another field of the same entries, when their size is not
        # known.
        if count is None and (not whole and not jump.targets <= reached or vague and len(jump.targets) == 1):
            return [], []
        return out, ends

    def in_front(self, table: _Table, jump: _Jump) -> int | None:
        """Where the entry in front of a table ends that leads to a target of the jump or into the function.
        Empty entries can lie between them."""
        for back in range(1, MAX_LEADS + 1):
            self.work.spend(1)
            start = table.start - back * table.stride
            rva = self.begins(start)[table.form]
            if rva is not None and rva == self.target(start, table.form, 0):
                continue
            case = rva in jump.targets or rva is not None and rva != self.record.rva and self.own(rva)
            return start + table.width if case else None
        return None

    def bytes(self, start: int, limit: int) -> Iterator[int]:
        """At most `limit` bytes from `start` on."""
        for rva in range(start, start + limit, CHUNK):
            data = self.read(rva, min(CHUNK, start + limit - rva))
            self.work.spend(len(data) or 1)
            yield from data
            if len(data) < CHUNK:
                return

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
                found[start, True] = tuple(self.begin(start, ADDRESSES, 0))
        return tuple(dict.fromkeys(Lead(absolute, rvas) for (_start, absolute), rvas in found.items()))


def room(starts: Sequence[int], start: int, width: int, step: int) -> int:
    """How many entries fit in front of the next table, at most one more than a table can have. The entries of
    that table can lead to the same blocks. Nothing is lost, because every table here is compared for a jump of
    its own. A table that begins within one step reads another field of the same entries."""
    place = bisect_right(starts, start)
    if place < len(starts) and starts[place] >= start + width:
        place = bisect_left(starts, start + step)
    fit = MAX_ENTRIES + 1 if place == len(starts) else (starts[place] - start - width) // step + 1
    return min(fit, MAX_ENTRIES + 1)


def trimmed(table: Iterable[int | None]) -> list[int | None]:
    """A table without the entries at its end that lead to no code. They can be other data."""
    out = list(table)
    while out and out[-1] is None:
        out.pop()
    return out


def settle(end: End, starts: Sequence[int], alone: bool) -> tuple[int, int | None]:
    """(cases, certain cases) of a table when the tables of the whole image are known, which start at `starts`.
    The compiler puts the tables of two functions one behind the other, so this one ends where the next one
    begins. It is complete when the code allows as many cases. All its cases are certain, too, when they lead to
    targets of the jump and no other table could be meant (`alone`)."""
    fit = room(starts, end.start, end.width, end.step or end.width)
    if fit > end.cases or fit == end.cases and end.sure is None:
        return end.cases, end.sure
    if fit == end.most:
        return fit, None
    if alone and fit <= end.targets:
        return fit, min(fit, end.most)
    return fit, min(fit, end.sure or 0)


def cover(entries: Sequence[int | None], needed: set[int]) -> int:
    """The length of the shortest beginning that leads to all needed targets, which the entries do."""
    rest = set(needed)
    for place, rva in enumerate(entries):
        if not rest:
            return place
        rest.discard(rva)
    return len(entries)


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
    instructions, `own` tells whether an address belongs to the function. A jump without any known target is
    listed when it reads its target from a table and a table of the function leads to code; all others are
    indirect tail calls. One known target can be that of a single case, whose number Ghidra knew."""
    if sum(block.n_insn for block in record.blocks) != len(record.insns):
        return []  # ingest refuses such a record by name
    jumps = list(_jumps(record, rvas))
    if not jumps:
        return []
    work = work or Work()
    work.function = MAX_WORK
    finder = _Finder(record, read, image_base, in_section, is_code, own, work)
    try:
        found, used = _recovered(finder, [jump for jump in jumps if jump.targets])
    except TooMuch:
        found, used = [Switch(jump.ord, ()) for jump in jumps if len(jump.targets) > 1], set()
    known = {item.ord for item in found}
    unknown = [jump for jump in jumps if jump.ord not in known]
    try:
        reading = [jump for jump in unknown if finder.reads_table(jump)]
        leads = finder.leads(used) if reading else ()
    except TooMuch:
        reading, leads = unknown, None
    return found + [Switch(jump.ord, (), (), leads) for jump in reading if leads != ()]


def _recovered(finder: _Finder, jumps: list[_Jump]) -> tuple[list[Switch], set[int]]:
    """The jumps with known targets, and the addresses of the tables that they use. One with a single target is
    left out unless it has a table that leads into the function."""
    ordinal = {block.rva: number for number, block in enumerate(finder.record.blocks)}
    uses = {jump.ord: finder.use(jump) for jump in jumps}
    jumps = [jump for jump in jumps if len(jump.targets) > 1 or finder.is_switch(uses[jump.ord])]
    used = {start for jump in jumps for start in uses[jump.ord].starts}
    ordered, found = sorted(used), []
    for jump in jumps:
        found.append((jump, *finder.cases(jump, uses[jump.ord], ordered)))
    # The entries in front of a table are those of another one, or the table begins before.
    unread = {number for number, end in finder.doubted if end not in finder.closed}
    out = []
    for jump, cases, ends in found:
        if jump.ord in unread:
            cases, ends = [], []
        places = tuple(
            tuple(None if rva is None else ordinal.get(rva, -rva) for rva in table) for table in cases
        )
        sure = tuple(end.sure for end in ends)
        out.append(Switch(jump.ord, places, sure, (), tuple(ends), tuple(uses[jump.ord].starts)))
    return out, used
