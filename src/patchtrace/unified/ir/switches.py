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
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from functools import cached_property
from itertools import islice, takewhile
from typing import NamedTuple

from .index_bound import (
    MAX_WRITERS,
    OUTSIDE,
    ByteRead,
    TableRead,
    Walk,
    displacement,
    field,
    register_copy,
    registers,
    scale,
)
from .labels import CODE, MAYBE, OWN, WIDTH, label_runs
from .parts import Parts
from .records import FnRec, RawInsn, RawOp

MAX_ENTRIES = 4096  # of one table; a longer one counts as not read
# Units of work: every step of a loop that runs for each jump or each table. Beyond the first limit no table of
# the function is read, beyond the second no further table of the image.
MAX_WORK = 1 << 18
MAX_IMAGE_WORK = 1 << 23
MAX_LEADS = 8  # entries of a table that are looked at to tell cases from an array of functions
SIGHT = 256  # entries behind the last case that are looked at for another one when the code gives no number
READERS = 8  # functions that are remembered for one place
CHUNK = 256  # bytes read at once, and the longest step from one case to the next
# The second one is a jump that Ghidra shows as a tail call.
JUMP_FLOWS = ('COMPUTED_JUMP', 'COMPUTED_CALL_TERMINATOR')
# The forms of an entry. A table of bytes selects the entry of a table of RVAs.
OFFSETS, RVAS, ADDRESSES, BYTES = range(4)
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
    own: int = 0  # behind the last case that leads into the function or to a target, and that no other jump has
    form: int = ADDRESSES


class Lead(NamedTuple):
    """The code to which the beginning of a table leads: that of the first entry in each form with 4 bytes, or
    of the first entries when they are absolute addresses."""

    absolute: bool
    rvas: tuple[int, ...]


class Labels(NamedTuple):
    """An array that a function names and that can hold addresses of its code. `entries`: as in `Switch.tables`, None
    also for one that is compared for a jump; there are none when the array could not be read. `unsure`: it counts
    only when an entry leads into the function by what is known after the last function."""

    start: int
    form: int
    entries: Sequence[int | None]
    own: int  # as in `End`
    unsure: bool
    compared: frozenset[int] = frozenset()  # the places of the entries that a jump has

    @property
    def end(self) -> End:
        width = (*WIDTHS, 1)[self.form]
        return End(self.start, width, len(self.entries), 0, MAX_ENTRIES + 1, 0, 0, self.own, self.form)


class Switch(NamedTuple):
    """The computed jump at the end of block `ord`. `tables` holds the cases of every jump table it uses, in
    table order: the ordinal of a block of the function, or the negated RVA of a target outside it or inside a
    block, or None for an entry that leads to no code. Empty: no table was read. `sure` has an item for each
    table: None when the code in front allows exactly these cases; else how many of them are certain, and what
    follows can be other data. An empty table at the end stands for one that is missing: the extractor found a target
    to which no case leads. `ends` has the evidence for the tables that were read, and `starts` the address and the
    form of each table.
    `leads`: for a jump without known targets that reads its target from a table, where the tables of the
    function lead; None when that could not be told.
    `labels`: this item is about no jump, but about arrays that the function names and of which nothing tells
    what reads them (`_Finder.labels`). `loose` belongs to it: a jump can read all that stands in them.
    `chosen`: the jump has no table, the code itself chooses between constants (`_Finder.chooses`)."""

    ord: int
    tables: tuple[tuple[int | None, ...], ...]
    sure: tuple[int | None, ...] = ()
    leads: tuple[Lead, ...] | None = ()
    ends: tuple[End, ...] = ()
    starts: tuple[tuple[int, int], ...] = ()
    labels: tuple[Labels, ...] = ()
    loose: bool = False
    chosen: bool = False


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


class _Use(NamedTuple):
    """How a jump gets its case. `count`: how many cases the code allows, None when it does not tell.
    `selector`: the start of the table of bytes through which the number of a case goes. `guessed`: the code does not
    tell which table it is."""

    tables: list[_Table] = []  # noqa: RUF012 - nothing changes it
    count: int | None = None
    selector: int | None = None
    guessed: bool = False

    @property
    def arrays(self) -> list[_Array]:
        """What the number of a case selects from: the table of bytes, or else every table of targets."""
        if self.selector is not None:
            return [_Array(self.selector, 1, 1, (BYTES, self.tables[0].start))]
        return [
            _Array(table.start, table.width, table.stride, (table.form, table.start if table.form == OFFSETS else 0))
            for table in self.tables
        ]


class _Array(NamedTuple):
    start: int
    width: int
    step: int
    # (form, start of the table that gives the values their meaning). Only arrays of one kind can overlap: an offset
    # counts from its own table, and a byte selects from one table of targets.
    kind: tuple[int, int]


class _Cases(NamedTuple):
    """The entries of an array that can be cases of a jump, up to the last one that is and that no other jump of the
    function has."""

    rvas: list[int | None]  # None: the entry leads to no code
    targets: int  # as in `End`
    own: int  # as in `End`
    fit: int  # how many stand in front of the next array of the function
    full: bool  # all entries that the code allows lead to targets or are empty
    missing: frozenset[int]  # targets of the jump to which no entry leads
    whole: bool  # the limit of the entries was not reached


def computed_jumps(record: FnRec, rvas: Sequence[int]) -> Iterator[_Jump]:
    """The computed jumps at the end of a block, except those through an import slot."""
    if sum(block.n_insn for block in record.blocks) != len(record.insns):
        return  # ingest refuses such a record by name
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
        parts: Parts,
    ):
        self.record, self.read, self.image_base = record, read, image_base
        self.in_section, self.is_code, self.own, self.work = in_section, is_code, own, work
        self.parts, self.home = parts, parts.function_at(record.rva)
        self.walk = Walk(record, work.spend)
        self.known: dict[tuple, _Table] = {}
        self.read_cases: dict[tuple, _Cases] = {}
        # The arrays that the jumps of the function use: their addresses, and the kinds at each of them.
        self.starts: list[int] = []
        self.kinds: dict[int, set[tuple[int, int]]] = {}
        self.arrays: list[_Array] = []
        # Kind -> the addresses of the entries that are compared for a jump.
        self.compared: dict[tuple[int, int], set[int]] = {}
        # (kind, start) -> (step, targets of the jump, targets reached) of an array without a number, behind whose
        # start no entry is left that leads into the function and is not compared.
        self.clear: dict[tuple, tuple[int, frozenset[int], frozenset[int]]] = {}
        self.closed: set[int] = set()  # where an array of the function ends
        self.fronts: dict[tuple, int] = {}  # (kind, step, address) -> the entry that `in_front` finds from there
        self.selected_from: dict[int, list[int]] = {}
        self.taken: set[int] = set()  # where the addresses of `labels` stand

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
                    rva = self.filled(start, form)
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

    def filled(self, start: int, form: int) -> int | None:
        """Where the first entry leads that is not empty, None when the first `SIGHT` are. `[1] = &&a` leaves a null
        pointer in entry 0."""
        width = WIDTHS[form]
        for rva in range(start, start + SIGHT * width, CHUNK):
            self.work.spend(1)
            data = self.read(rva, CHUNK)
            if rest := data.lstrip(bytes(1)):
                place = (len(data) - len(rest)) // width * width
                value = data[place : place + width]
                return self.target(start, form, int.from_bytes(value, 'little')) if len(value) == width else None
            if len(data) < CHUNK:
                break
        return None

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
            rva = self.filled(start, form)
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
        # The read can begin at another field of a struct.
        return [table._replace(step=0) for table in found] if together else []

    def borrowed(self, jump: _Jump, reads: list[TableRead]) -> bool:
        """Whether the table can be one that the function does not name, because its address came from memory or from
        a call."""
        if reads:
            return any(self.walk.borrowed(read.at, name) for read in reads for name in self.walk.bases(read.op))
        op = next(iter(self.record.insns[jump.last].ops), None)
        loads = int(op is not None and self.walk.is_register(op))  # `MOV RAX,[RCX]; JMP RAX`
        return op is None or any(self.walk.borrowed(jump.last, name, loads) for name in registers(op))

    def selector(self, read: TableRead, form: int) -> tuple[int, int | None] | None:
        """(start, number of cases) of the table of bytes that gives the index of a table read. None when
        there is none, and a start of 0 when it is not known, or when the index can come from elsewhere, too."""
        reads, alone = self.walk.byte_reads(read)
        found = [item for item in (self.selected(read, form, found) for found in reads) if item is not None]
        return found[0] if found and alone else (0, None) if found else None

    def selected(self, read: TableRead, form: int, found: ByteRead) -> tuple[int, int | None] | None:
        """`selector` for one read of a byte. Both reads have the image base in a register. The byte of `switch
        (text[i])` is read from another address."""
        pair, bases = registers(found.op), registers(read.op)[:-1]
        same = [name for name in pair if name in bases and self.walk.keeps(name, found.at, read.at)]
        if not same:
            held = [self.held(read.at, name) for name in bases]
            same = [name for name in pair if (at := self.held(found.at, name)) and at in held]
        if not same:
            known = all(len(self.walk.writers(read.at, name)) <= MAX_WRITERS for name in bases if name in pair)
            if not known or form == RVAS and self.unnamed(found):
                return 0, None
            return None
        index = pair[1] if pair[0] in same else pair[0]
        starts = [base + shift for base, shift in self.places(found.at, found.op) or ()]
        if len(starts) != 1 or not self.in_section(starts[0]):
            return 0, None
        return starts[0], self.walk.bound(found.at, index)

    def unnamed(self, found: ByteRead) -> bool:
        """Whether a byte is read from an RVA, while nothing says that the base is the image base."""
        return self.in_section(displacement(found.op)) and not any(
            self.held(found.at, name) for name in registers(found.op)
        )

    def use(self, jump: _Jump) -> _Use:
        """The tables of a jump, in the order in which the code names them. None are found when a way to the jump is
        not known, or when two tables of bytes stand in front of it."""
        reads, complete = self.walk.table_reads(jump.last)
        if not complete or any(read.op is None for read in reads):
            return _Use()
        if not all(scale(read.op) for read in reads):  # over the stack
            reads = []
        if not reads and len(jump.targets) == 1:
            return _Use()
        places, count = [self.places(read.at, read.op) for read in reads], None
        guessed = not places or None in places
        if not guessed:
            found = [
                self.table_at(read, base, shift, jump, len(reads) == 1)
                for read, pairs in zip(reads, places, strict=True)
                for base, shift in pairs
            ]
            if None in found:
                return _Use()
            tables, count = list(dict.fromkeys(item.table for item in found)), found[0].count
        elif self.borrowed(jump, reads):
            return _Use()
        else:
            tables = self.likely(jump, reads)
        forms = {table.form for table in tables} or {RVAS}
        selectors = [self.selector(read, form) for read in reads for form in forms]
        if len(tables) != 1 or len(reads) != 1:
            return _Use() if any(selectors) else _Use(tables, guessed=guessed)
        if selectors[0] is not None:
            start, count = selectors[0]
            return _Use(tables, count, start, guessed) if start else _Use()
        # In the other forms the number is that of the cases from an address that is not known.
        if guessed and tables[0].form == OFFSETS:
            _step, count = self.step(reads[0], OFFSETS, True)
            count = count and count + displacement(reads[0].op) // WIDTHS[OFFSETS]
        return _Use(tables, count, guessed=guessed)

    def is_switch(self, use: _Use) -> bool:
        """Whether one of the first cases leads into the function, but not to its beginning."""
        return any(
            self.inside(rva)
            for table in use.tables
            for rva in self.begin(table.start, table.form, table.step)
        )

    def begin(self, start: int, form: int, step: int) -> Iterator[int]:
        """The code to which the first entries lead that are not empty."""
        empty = self.target(start, form, 0)
        filled = (rva for rva in islice(self.entries(start, form, step), SIGHT) if rva != empty)
        return takewhile(self.is_code, islice(filled, MAX_LEADS))

    @cached_property
    def loaded(self) -> set[int | None]:
        """The addresses that the code loads into a register as constants."""
        return {self.address(insn) for insn in self.record.insns}

    def chooses(self, jump: _Jump) -> bool:
        """Whether the code itself chooses between the targets, without a table: `return (x ? f : g)(y)`. Each
        of them is a constant that it loads, so another choice is seen in the operands."""
        return jump.targets <= self.loaded and self.walk.table_reads(jump.last) == ([], True)

    def reads_table(self, jump: _Jump) -> bool:
        """Whether the jump gets its target through an operand with an index register. True when the walk was
        cut off."""
        reads, complete = self.walk.table_reads(jump.last)
        return bool(reads) or not complete

    def enter(self, uses: Iterable[_Use]) -> None:
        """Every address at which a table of the function begins ends the one in front of it."""
        for use in uses:
            self.arrays += use.arrays
            for array in use.arrays:
                self.kinds.setdefault(array.start, set()).add(array.kind)
            if use.selector is not None:
                self.kinds.setdefault(use.tables[0].start, set()).add((RVAS, 0))
        self.starts = sorted(self.kinds)

    def inner(self, start: int) -> list[int]:
        """Where the entries of a table lead that a byte selects."""
        if (found := self.selected_from.get(start)) is None:
            reach, place = 256, bisect_right(self.starts, start)
            while place < len(self.starts) and self.starts[place] < start + reach * WIDTHS[RVAS]:
                if self.kinds[self.starts[place]] - {(RVAS, 0)}:
                    reach = (self.starts[place] - start) // WIDTHS[RVAS]
                place += 1
            found = list(takewhile(self.is_code, islice(self.entries(start, RVAS), reach)))
            self.selected_from[start] = found
            self.closed.add(start + WIDTHS[RVAS] * len(found))
        return found

    def values(self, array: _Array) -> Iterator[int | None]:
        """Where the entries of an array lead."""
        form, start = array.kind
        if form != BYTES:
            return self.entries(array.start, form, array.step)
        inner = self.inner(start)
        size = len(inner)
        return (inner[at] if at < size else None for at in self.bytes(array.start, MAX_ENTRIES + 1))

    def empty(self, array: _Array) -> int | None:
        """Where an empty entry leads. A table of bytes has none."""
        return None if array.kind[0] == BYTES else self.target(array.start, array.kind[0], 0)

    def cases_of(self, array: _Array, jump: _Jump, count: int | None) -> _Cases:
        key = array, jump.targets, count
        if (found := self.read_cases.get(key)) is None:
            found = self.read_cases[key] = self.sift(array, jump, count)
            seen = self.compared.setdefault(array.kind, set())
            seen.update(array.start + place * array.step for place in range(found.own))
            if found.rvas:
                self.closed.add(array.start + array.step * (len(found.rvas) - 1) + array.width)
            if count is None and found.whole:
                reached = jump.targets - found.missing
                self.clear.setdefault((array.kind, array.start), (array.step, jump.targets, reached))
        return found

    def sift(self, array: _Array, jump: _Jump, count: int | None) -> _Cases:
        """The entries that can be cases. With a number these are all that it allows: an entry that leads to no code
        ends the table no more than an empty one. Without a number the last one is the last that leads to a target of
        the jump or into the function, behind which `SIGHT` entries that are not empty do neither. In a table of
        bytes the first one that does neither ends it.

        An array of another kind ends this one. One of the same kind can be a part of it (`L[k & 15]` and `L[(k & 3) +
        5]`): what stands behind its beginning is left out only when all of it is compared for other jumps. Behind the
        number the entries are looked at for the targets that the extractor found, and kept as far as one leads there."""
        start, width, step, kind = array
        fit, after = room(self.starts, start, width, step), following(self.starts, start, width, step)
        values, empty = self.values(array), self.empty(array)
        compared, sight = self.compared.get(kind, frozenset()), 0 if empty is None else SIGHT
        out: list[int | None] = []
        keep = own = targets = others = behind = 0
        clean = sound = True  # so far only targets and empty entries, only cases and empty entries
        full = wall = False
        missing, place = set(jump.targets), -1
        for place, rva in enumerate(values):
            address = start + place * step
            while not wall and after < len(self.starts) and self.starts[after] < address + width:
                wall = bool(self.kinds[self.starts[after]] - {kind})
                after += 1
            blank, shared = rva is not None and rva == empty, place >= fit and address in compared
            if wall or count is not None and place >= count:
                if not missing or behind >= sight and (wall or rva not in missing):
                    break
                behind += 1
                if rva in missing and not wall and not shared:
                    keep = own = place + 1
                missing.discard(rva)
                out.append(rva if not wall and rva is not None and self.is_code(rva) else None)
                continue
            if count is None and place >= fit and (found := self.clear.get((kind, address))):
                self.work.spend(len(jump.targets))
                if step % found[0] == 0 and all(rva in found[1] or self.own(rva) for rva in jump.targets):
                    missing -= found[2]
                    break
            target = rva in jump.targets
            # Behind other data the entry of the function is a pointer to it.
            free = count is not None or sound or rva != self.record.rva
            case = target or rva is not None and free and self.own(rva)
            others = 0 if case or shared else others + (not blank)
            if count is None and others > sight:
                break
            clean, sound = clean and (target or blank), sound and (case or blank)
            targets = place + 1 if clean and target else targets
            full = clean if place + 1 == count else full
            code = case or rva is not None and self.is_code(rva)
            if not shared and (case or code and count is not None):
                keep = place + 1
                own = keep if case else own
            missing.discard(rva)
            out.append(rva if code else None)
        limit = place >= MAX_ENTRIES and (count is None or count > MAX_ENTRIES) and not wall
        return _Cases(out[:keep], targets, own, fit, full, frozenset(missing), not limit)

    def cases(self, jump: _Jump, use: _Use) -> tuple[list[list[int | None]], list[End]]:
        """The targets by case and the `End` of the tables of one jump. This alone decides whether the tables of a jump
        are completely read. They are when all of this holds:

        1. Every way that gives the jump its target is known (`Walk.table_reads`, `use`).
        2. The number of cases belongs to the index of this very read (`Walk.cases`), or there is none.
        3. Every entry up to that number is kept, or is compared for another jump of the function (`sift`). Without a
           number that is every entry up to the last one in sight that is a case, and in front of the table stands
           none (`in_front`).
        4. An entry leads to every target that the extractor found (`_Cases.missing`). With a number, one to which a
           branch leads that every way to the jump passes is taken for the default (`Walk.beside`).

        Otherwise the jump has no table, or an empty one behind those that were read when only the last condition does
        not hold and the number is known. Both make the comparison say that not all cases were compared."""
        found = [(array, self.cases_of(array, jump, use.count)) for array in use.arrays]
        missing = frozenset(jump.targets).intersection(*(cases.missing for _array, cases in found))
        if missing and use.count is not None:
            missing -= self.walk.beside(jump.last)
        if not all(cases.rvas and cases.whole for _array, cases in found) or not found:
            return [], []
        if use.count is None and (missing or any(self.in_front(array, jump) for array, _cases in found)):
            return [], []
        if use.guessed and self.strays:
            return [], []
        # The targets to which the clean beginning leads. The table goes at least as far as it has to for them.
        found_leads = []
        for _array, cases in found:
            self.work.spend(len(cases.rvas))
            leads = jump.targets.intersection(cases.rvas[: min(cases.targets, cases.fit)])
            if use.selector is not None and not leads >= jump.targets.intersection(self.inner(use.tables[0].start)):
                leads = frozenset()
            found_leads.append(leads)
        shared = Counter(rva for leads in found_leads for rva in leads)
        out, ends, count = [], [], use.count
        for (array, cases), leads in zip(found, found_leads, strict=True):
            values, fit = cases.rvas, cases.fit
            sure = min(cover(values, {rva for rva in leads if shared[rva] == 1}), fit, len(values))
            if count is not None and cases.targets >= count:
                sure = None if count == len(values) <= fit else min(count, fit, len(values))
            elif cases.full:  # the last ones are empty
                sure = min(cases.targets, fit)
            if sure is not None and len(found) == 1 and fit <= min(cases.targets, len(values)):
                sure = fit if count is None else min(fit, count)  # another table begins behind them
            self.work.spend(len(values))
            out.append(values)
            most = MAX_ENTRIES + 1 if count is None else count
            aimed = min(cases.targets, len(values))
            ends.append(End(array.start, array.width, len(values), aimed, most, sure, array.step, cases.own, array.kind[0]))
        return [*out, *([[]] if missing else [])], ends

    @cached_property
    def strays(self) -> bool:
        """Whether the function names a table that leads into it and that is not compared for a jump. A jump that does
        not tell its table can use that one."""
        compared = frozenset().union(*self.compared.values())
        rest = [(start, form) for start, form, rva in self.first if start not in compared and self.is_code(rva)]
        named = dict.fromkeys(start for start, _form, _rva in self.first if start not in compared)
        return any(
            self.inside(rva)
            for found in (
                *(self.begin(start, form, 0) for start, form in rest if form != ADDRESSES),
                *(self.pointers(start) for start in named),
            )
            for rva in found
        )

    @cached_property
    def farthest(self) -> int:
        """How many values of 8 bytes stand in front of the last field that the function reads through a pointer, among
        those that lie less than the longest step behind it."""
        shifts = (field(op) for insn in self.record.insns for op in insn.ops)
        return max((shift // WIDTHS[ADDRESSES] for shift in shifts if 0 < shift < CHUNK), default=0)

    def pointers(self, start: int) -> Iterator[int]:
        """The code to which the addresses at the beginning of an array lead, except for entries that are compared for a
        jump. Numbers can stand in front of them and between them (`struct {long id; void *handler;} ops[]`). Looked at
        are the first `MAX_LEADS` other values that are not empty, and all as far as the function reads a field."""
        if self.filled(start, ADDRESSES) is None:
            return
        empty, filled = self.target(start, ADDRESSES, 0), 0
        compared = self.compared.get((ADDRESSES, 0), ())
        for place, rva in enumerate(islice(self.entries(start, ADDRESSES), SIGHT)):
            if rva == empty or start + place * WIDTHS[ADDRESSES] in compared:
                continue
            filled += 1
            if filled > MAX_LEADS and place > self.farthest:
                return
            if self.is_code(rva):
                yield rva

    def covered(self, jump: _Jump) -> bool:
        """Whether every case of a jump without known targets is compared for another jump."""
        use = self.use(jump)
        self.work.spend((use.count or 0) * len(use.arrays))
        return use.count is not None and bool(use.arrays) and all(
            array.start + place * array.step in self.compared.get(array.kind, ())
            for array in use.arrays
            for place in range(use.count)
        )

    def further(self, jump: _Jump) -> Iterator[Lead]:
        """Where the cases of a jump without known targets lead that are not compared for another jump, although its
        table is. `goto *L[k & 15]` reads more than `goto *L[k & 3]`. When the code does not tell the table, it can be
        each one that the read fits."""
        use = self.use(jump)
        if not use.arrays:
            reads, complete = self.walk.table_reads(jump.last)
            known = complete and all(read.op is not None and scale(read.op) for read in reads)
            for form, rva in self.behind:
                if not known or any(self.reads(read, form) for read in reads):
                    yield Lead(form == ADDRESSES, (rva,))
        for array in use.arrays:
            compared, empty, others = self.compared.get(array.kind, ()), self.empty(array), 0
            for place in range(MAX_ENTRIES + 1 if use.count is None else use.count):
                self.work.spend(1)
                address = array.start + place * array.step
                if address in compared:
                    continue
                if self.inside(rva := self.entry(array, address)):
                    yield Lead(array.kind[0] == ADDRESSES, (rva,))
                    break
                others += rva is None or rva != empty
                if use.count is None and others > SIGHT:
                    break

    def reads(self, read: TableRead, form: int) -> bool:
        """Whether an operand can read a table in a form."""
        return bool(self.walk.byte_reads(read)[0] if form == BYTES else self.steps(read, form))

    @cached_property
    def behind(self) -> list[tuple[int, int]]:
        """(form, target) for each array that has an entry which leads into the function and is not compared. Among
        addresses that is any one before `SIGHT` others that are not empty, because another jump can read an array of
        structs, or a part of one, in other steps. In the other forms only the next entry has a meaning."""
        out = []
        for array in dict.fromkeys(self.arrays):
            form, compared, empty = array.kind[0], self.compared.get(array.kind, ()), self.empty(array)
            others, sight = 0, SIGHT if form == ADDRESSES else 0
            for place in range(array.start, array.start + MAX_ENTRIES * array.step, array.width):
                self.work.spend(1)
                if place in compared:
                    continue
                if self.inside(rva := self.entry(array, place)):
                    out.append((form, rva))
                    break
                others += rva is None or rva != empty
                if others > sight:
                    break
        return out

    def in_front(self, array: _Array, jump: _Jump) -> bool:
        """Whether an entry in front of an array leads to a target of the jump or into the function. Without a number
        the index can be negative, or the array begins there. The entries that are compared for other jumps and empty
        ones can lie between them."""
        if array.kind[0] == OFFSETS:
            return False
        compared, run = self.compared.get(array.kind, ()), []
        place, empty, blanks = array.start - array.step, self.empty(array), 0
        while (array.kind, array.step, place) not in self.fronts:
            self.work.spend(1)
            if place not in compared:
                if empty is None or place + array.width in self.closed or self.entry(array, place) != empty:
                    break
                blanks += 1
                if blanks > MAX_ENTRIES:
                    return True  # the search was cut off
            run.append(place)
            place -= array.step
        place = self.fronts.get((array.kind, array.step, place), place)
        self.fronts |= dict.fromkeys(((array.kind, array.step, at) for at in run), place)
        if place + array.width in self.closed:
            return False  # another array ends there
        rva = self.entry(array, place)
        return rva in jump.targets or self.inside(rva)

    def parted(self, rvas: Sequence[int]) -> bool:
        """Whether a jump can lead into another part of the function, which can use an address that this one has
        loaded. GCC makes such parts, and it describes every function in the `.pdata`."""
        if self.home is None and self.parts.described:
            return False
        jumps = {rva for rva, insn in zip(rvas, self.record.insns, strict=True) if insn.mnem.startswith('J')}
        away = {target for site, target, _key, _kind in self.record.calls if site in jumps and target is not None}
        return any(self.parts.alike(self.home, self.parts.function_at(rva)) for rva in away if not self.own(rva))

    def kind(self, rva: int) -> str | None:
        """What an address is for `labels`. By the `.pdata`, too: the extractor can make a function of a
        block."""
        if not self.is_code(rva):
            return None
        if self.inside(rva):
            return OWN
        found = self.parts.kind(self.home, rva, final=False)
        return found or (MAYBE if self.home is None and rva > self.record.rva else CODE)

    def labels(self, starts: Collection[int], loose: bool) -> list[Labels]:
        """The arrays behind the `starts` with a label that is compared for no jump. `loose`: a jump of the
        function can read more entries than those that lead into it."""
        compared, out = self.stored.get((ADDRESSES, 0), ()), []
        for run in label_runs(starts, self.read, self.image_base, self.kind, self.work.spend):
            self.taken.update(item.at for item in run.addresses)
            if run.left(compared, loose):
                rvas, own = ([], 0) if run.cut else run.table(compared)
                first = run.addresses[0].at
                taken = frozenset((item.at - first) // WIDTH for item in run.addresses if item.at in compared)
                out.append(Labels(first, ADDRESSES, rvas, own, run.unsure and not run.cut, taken))
        return out

    @cached_property
    def stored(self) -> dict[tuple[int, int], set[int]]:
        """Kind -> the addresses of all entries in the tables of known jumps, those of other code too."""
        out: dict[tuple[int, int], set[int]] = {}
        for (array, _targets, _count), found in self.read_cases.items():
            places = range(array.start, array.start + len(found.rvas) * array.step, array.step)
            out.setdefault(array.kind, set()).update(places)
        return out

    def short_labels(self) -> Iterator[Labels]:
        """`labels` for tables with 4 bytes for each entry. One of the first entries has to lead into the
        function: a number can look like an offset or an RVA, too. What stands behind the entries of a known
        jump counts only when the code does not say how many there are, because offsets from another table
        lead anywhere."""
        inside = OWN, MAYBE
        uncounted = {array.start for array, _targets, count in self.read_cases if count is None}
        limits = sorted({*self.named, *self.starts})
        for start, form, _rva in self.first:
            if form == ADDRESSES or start not in self.named or start in self.taken:
                continue
            if start in self.kinds and start not in uncounted:
                continue
            if not any(self.kind(rva) in inside for rva in self.begin(start, form, 0)):
                continue
            compared = self.stored.get((form, start if form == OFFSETS else 0), ())
            entries = islice(self.entries(start, form), room(limits, start, WIDTHS[form], WIDTHS[form]))
            found = list(takewhile(self.is_code, entries))
            places = range(start, start + len(found) * WIDTHS[form], WIDTHS[form])
            rvas = [None if place in compared else rva for place, rva in zip(places, found, strict=True)]
            if any(rva is not None for rva in rvas):
                own = max((place + 1 for place, rva in enumerate(found) if self.kind(rva) == OWN), default=0)
                cut = len(rvas) > MAX_ENTRIES
                yield Labels(start, form, [] if cut else rvas, own, not own and not cut)

    def numbered(self, jump: _Jump) -> Iterator[Labels]:
        """The entries that a jump without known targets can read, as far as the code tells the table and the
        number, and no other jump has them. Addresses are looked at in any case."""
        use = self.use(jump)
        for array in use.arrays if use.count is not None else ():
            compared = self.stored.get(array.kind, ())
            end = array.start + min(use.count, MAX_ENTRIES + 1) * array.step
            places = range(array.start, end, array.step)
            if array.kind[0] == ADDRESSES or not any(place in compared for place in places):
                continue  # `leads` has told already that it is a table of functions
            rvas = [None if place in compared else self.entry(array, place) for place in places]
            rvas = [rva if rva is not None and self.is_code(rva) else None for rva in rvas]
            if any(rva is not None for rva in rvas):
                own = max((place + 1 for place, rva in enumerate(rvas) if self.inside(rva)), default=0)
                yield Labels(array.start, array.kind[0], [] if len(rvas) > MAX_ENTRIES else rvas, own, False)

    def inside(self, rva: int | None) -> bool:
        """Whether an entry leads into the function, but not to its beginning."""
        return rva is not None and rva != self.record.rva and self.own(rva)

    def entry(self, array: _Array, place: int) -> int | None:
        """Where the entry of an array at an address leads."""
        form, start = array.kind
        if form != BYTES:
            data = self.read(place, WIDTHS[form])
            whole = len(data) == WIDTHS[form]
            return self.target(start, form, int.from_bytes(data, 'little')) if whole else None
        inner = self.inner(start)
        return next((inner[at] for at in self.bytes(place, 1) if at < len(inner)), None)

    def bytes(self, start: int, limit: int) -> Iterator[int]:
        """At most `limit` bytes from `start` on."""
        for rva in range(start, start + limit, CHUNK):
            data = self.read(rva, min(CHUNK, start + limit - rva))
            self.work.spend(len(data) or 1)
            yield from data
            if len(data) < CHUNK:
                return

    def is_unread(self, jump: _Jump, skip: set[int]) -> bool:
        """Whether a jump without known targets reads a difference of two labels from a table, or 4 bytes from
        one that nothing tells: the function names data, but no array whose first offset or RVA leads to other
        code (`return handlers[i](x);`). The tables at `skip` belong to other jumps."""
        reads = self.walk.table_reads(jump.last)[0]
        if any(read.part for read in reads):
            return True
        fits = [
            [bool(self.steps(read, form)) for form in (OFFSETS, ADDRESSES)]
            for read in reads
            if read.op is not None and scale(read.op)
        ]
        if [True, False] not in fits or self.use(jump).arrays:
            return False
        named = [item for item in self.first if item[1] != ADDRESSES]
        functions = any(
            start not in skip and self.is_code(rva) and not self.inside(rva) for start, _form, rva in named
        )
        return not functions and any(
            start in skip or self.filled(start, form) is not None for start, form, _rva in named
        )

    def leads(self, skip: set[int], jumps: list[_Jump]) -> tuple[Lead, ...] | None:
        """Where the cases of `jumps` can lead, whose targets are not known: `further`, and the beginnings of the
        tables that the function names, except for those at `skip`, which other jumps use. None when nothing tells the
        table of one of them. Four bytes of an address that leads to code are no offset. An array that the file does not
        hold is no jump table."""
        if any(self.is_unread(jump, skip) for jump in jumps):
            return None
        found: dict[tuple[int, bool], tuple[int, ...]] = {}
        for start, form, rva in self.first:
            if start not in skip and self.is_code(rva):
                key = start, form == ADDRESSES
                found[key] = (*found.get(key, ()), rva)
        for start in dict.fromkeys(start for start, _form, _rva in self.first if start not in skip):
            if found.pop((start, True), None):
                found.pop((start, False), None)
            if leads := tuple(self.pointers(start)):
                found[start, True] = leads
        named = (Lead(absolute, rvas) for (_start, absolute), rvas in found.items())
        return tuple(dict.fromkeys((*named, *(lead for jump in jumps for lead in self.further(jump)))))


def following(starts: Sequence[int], start: int, width: int, step: int) -> int:
    """The place in `starts` of the next table. One that begins within a step reads another field of the same
    entries."""
    place = bisect_right(starts, start)
    if place < len(starts) and starts[place] >= start + width:
        place = bisect_left(starts, start + step)
    return place


def room(starts: Sequence[int], start: int, width: int, step: int) -> int:
    """How many entries fit in front of the next table, at most one more than a table can have. The entries of that
    table can lead to the same blocks, and they can be cases of this one, too: who cuts there has to look whether all of
    them are compared for another jump."""
    place = following(starts, start, width, step)
    fit = MAX_ENTRIES + 1 if place == len(starts) else (starts[place] - start - width) // step + 1
    return min(fit, MAX_ENTRIES + 1)


def trimmed(table: Iterable[int | None]) -> list[int | None]:
    """A table without the entries at its end that lead to no code. They can be other data."""
    out = list(table)
    while out and out[-1] is None:
        out.pop()
    return out


def settle(end: End, starts: Sequence[int], alone: bool) -> tuple[int, int | None]:
    """(cases, certain cases) of a table when the tables of the other functions are known, which start at `starts`.
    The compiler puts the tables of two functions one behind the other, so this one ends where the next one
    begins, unless a case behind that beginning leads into this function: then the other function reads a part of the
    same array, and the first table behind the last such case ends this one. It is complete when the code allows as many
    cases. All its cases are certain, too, when they lead to targets of the jump and no other table could be meant
    (`alone`)."""
    width, step = end.width, end.step or end.width
    fit = room(starts, end.start, width, step)
    if fit > end.cases or fit == end.cases and end.sure is None:
        return end.cases, end.sure
    kept = fit
    if end.own > fit:
        place = bisect_left(starts, end.start + (end.own - 1) * step + width)
        kept = end.cases if place == len(starts) else (starts[place] - end.start - width) // step + 1
        kept = min(kept, end.cases)
    if kept == fit == end.most:
        return fit, None
    if alone and fit <= end.targets:
        return kept, min(fit, end.most)
    return kept, min(fit, end.sure or 0)


class Tables:
    """The tables of an image that are compared for a jump: (start, function, form). `parts` tells whether two
    functions can be parts of one that the compiler put in two places. Thousands of functions can read one
    table, so the steps are counted."""

    def __init__(self, tables: Iterable[tuple[int, int, int]],
                 parts: Callable[[int, int], bool] = lambda _one, _other: False,
                 spend: Callable[[int], None] = lambda _units: None):
        readers: dict[tuple[int, int], list[int]] = {}
        for start, function, form in sorted(tables):
            remember(readers.setdefault((start, form), []), function)
        self.tables = [(start, form, functions) for (start, form), functions in readers.items()]
        self.starts, self.parts, self.spend = [start for start, _form, _functions in self.tables], parts, spend

    def settle(self, end: End, function: int, alone: bool) -> tuple[int, int | None]:
        """`settle` for a table of a function. The function itself has looked at its other tables. A table of another
        form ends this one in any case, and so does any table when the entries are offsets from this one or
        bytes. Else one that another part of the same function can read may be the rest of this one: what follows
        is kept, but it is not certain."""
        low = bisect_right(self.starts, end.start)
        high = bisect_right(self.starts, end.start + end.cases * (end.step or end.width))
        others, apart, strange = [], [], []
        self.spend(1)
        for start, form, functions in self.tables[low:high]:
            self.spend(len(functions))
            readers = [other for other in functions if other != function]
            if readers:
                others.append(start)
                apart += [start] * (form != end.form or form in (OFFSETS, BYTES))
                strange += [start] * (not all(self.parts(function, other) for other in readers))
        step, own = end.step or end.width, end.own
        if len(strange) < len(others):
            own = max(own, min(end.cases, room(strange, end.start, end.width, step)))
        own = min(own, room(apart, end.start, end.width, step))
        return settle(end._replace(own=own), others, alone)


def remember(functions: list[int], function: int) -> None:
    """Add one that names a place. When there are many, a few tell what has to be known: whether there is another one
    than the function in question, and whether one of them is no part of it."""
    if len(functions) < READERS and function not in functions:
        functions.append(function)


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
    *,
    parts: Parts | None = None,
    hidden: bool = False,
    near: Collection[int] = (),
) -> list[Switch]:
    """The computed jumps of a function that can go to more than one place. `rvas` are those of its
    instructions, `own` tells whether an address belongs to the function. A jump without any known target is
    listed when it reads its target from a table and a table of the function leads to code; all others are
    indirect tail calls. One known target can be that of a single case, whose number Ghidra knew.

    The last item can be that of `Switch.labels`, at the first block. `parts` knows the functions of the `.pdata`.
    `hidden`: the extractor left out code of this function, so a jump can be missing. `near`: the addresses
    behind which labels are looked for when no jump of the body can read them. Another part of the function
    can."""
    jumps = list(computed_jumps(record, rvas))
    parts = parts or Parts(lambda _rva: None, lambda _entry: None)
    whole = parts.function_at(record.rva) == record.rva and not hidden  # the function has no other code here
    if not record.blocks or whole and not (jumps or near):
        return []
    work = work or Work()
    work.function = MAX_WORK
    finder = _Finder(record, read, image_base, in_section, is_code, own, work, parts)
    hidden = hidden or finder.home not in (None, record.rva)  # a block of another function
    counted, chosen = False, set()
    try:
        chosen = {jump.ord for jump in jumps if len(jump.targets) > 1 and finder.chooses(jump)}
        others = [jump for jump in jumps if jump.targets and jump.ord not in chosen]
        found, used, counted = _recovered(finder, others)
    except TooMuch:
        found, used, chosen = [Switch(jump.ord, ()) for jump in jumps if len(jump.targets) > 1], set(), set()
    known = {item.ord for item in found}
    unknown = [jump for jump in jumps if jump.ord not in known]
    complete = bool(jumps) and counted and not unknown and not hidden  # no jump here reads another entry
    if complete and not finder.parted(rvas):
        return found
    try:
        reading = [jump for jump in unknown if finder.reads_table(jump) and not finder.covered(jump)]
        leads = finder.leads(used, reading) if reading else ()
    except TooMuch:
        reading, leads, chosen = unknown, None, set()
    found += [Switch(jump.ord, (), (), leads) for jump in reading if leads != ()]
    pointers = [Switch(number, (), chosen=True) for number in sorted(chosen)]
    loose = hidden or bool(reading) or bool(jumps) and not counted
    try:
        if complete or not jumps and not hidden:
            labels = finder.labels(near, loose)
            if finder.home is None and not jumps:  # nothing says that the function has no more code
                labels += finder.short_labels()
        else:
            labels = finder.labels({start for start, _form, _rva in finder.first}, loose)
            labels += finder.short_labels()
            labels += [item for jump in reading for item in finder.numbered(jump)]
        work.spend(sum(len(item.entries) for item in labels))
    except TooMuch:
        if found:
            # one unknown jump says it for the function
            return [Switch(found[0].ord, ()), *found[1:], *pointers]
        labels = [Labels(0, ADDRESSES, (), 0, False)]
    ordinal = {block.rva: number for number, block in enumerate(record.blocks)}
    placed = tuple(item._replace(entries=_places(ordinal, item.entries)) for item in labels)
    return found + pointers + ([Switch(0, (), labels=placed, loose=loose)] if placed else [])


def reached(record: FnRec, rvas: Sequence[int], found: Sequence[Switch]) -> list[int] | None:
    """The blocks of a function and the places outside to which its computed jumps can lead, by the result of
    `switches`. None when one can lead elsewhere: a table is not known, or not certain from the first case on, or no
    jump is known for labels of the function."""
    known = {item.ord for item in found if item.tables and all(item.tables) and 0 not in item.sure}
    labels = [array for item in found for array in item.labels]
    if any(jump.ord not in known for jump in computed_jumps(record, rvas)):
        return None
    if any(not array.entries or array.own and not array.compared for array in labels):
        return None
    # A jump without a known number of cases can go on behind the last one that is compared.
    tables = [table for item in found for table in item.tables]
    tables += [array.entries for array in labels if array.compared]
    outside = [-case for table in tables for case in table if case is not None and case < 0]
    return [*(block.rva for block in record.blocks), *outside]


def _places(ordinal: dict[int, int], table: Iterable[int | None]) -> tuple[int | None, ...]:
    return tuple(None if rva is None else ordinal.get(rva, -rva) for rva in table)


def _recovered(finder: _Finder, jumps: list[_Jump]) -> tuple[list[Switch], set[int], bool]:
    """The jumps with known targets, the addresses of the tables that they use, and whether the code gives the
    number of cases for each of them. One with a single target is left out unless it has a table that leads
    into the function."""
    ordinal = {block.rva: number for number, block in enumerate(finder.record.blocks)}
    uses = {jump.ord: finder.use(jump) for jump in jumps}
    jumps = [jump for jump in jumps if len(jump.targets) > 1 or finder.is_switch(uses[jump.ord])]
    finder.enter(uses[jump.ord] for jump in jumps)
    # What stands behind an array is looked at first, to know which of its entries are compared.
    arrays = [(array, jump, uses[jump.ord].count) for jump in jumps for array in uses[jump.ord].arrays]
    for array, jump, count in sorted(arrays, key=lambda item: -item[0].start):
        finder.cases_of(array, jump, count)
    found = {}
    for jump in sorted(jumps, key=lambda jump: min((array.start for array in uses[jump.ord].arrays), default=0)):
        found[jump.ord] = finder.cases(jump, uses[jump.ord])
    out = []
    for number, (cases, ends) in sorted(found.items()):
        places = tuple(_places(ordinal, table) for table in cases)
        use, sure = uses[number], [end.sure for end in ends]
        starts = {(end.start, end.form) for end in ends}
        if use.selector is not None and ends:
            starts.add((use.tables[0].start, RVAS))
        sure += [0] * (len(places) - len(sure))
        out.append(Switch(number, places, tuple(sure), (), tuple(ends), tuple(sorted(starts))))
    return out, set(finder.starts), all(uses[number].count is not None for number in found)
