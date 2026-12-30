"""Jump tables: which case of a `switch` leads to which block (SPEC-31 03 s12.10). Pure.

The extractor lists the successors of a block sorted by address. The edges of a computed jump therefore say
which blocks it reaches, not which case reaches which block; the image holds that in the jump table. A table
is read only with evidence from the analysed code: an operand of the function names its address, and the
values from there on, in one of the known forms, lead to exactly the targets of the jump. A jump without such
a table is reported as not read, and what follows from that is the rule of 05 s2.5. For a jump whose targets
the extractor does not know, `leads` says where a table in front of it goes; ingest tells from that whether it
is a jump table or an array of function pointers."""

from __future__ import annotations

import struct
from bisect import bisect_right
from collections.abc import Callable, Iterator, Sequence
from typing import NamedTuple

from .records import FnRec, RawInsn, RawOp

MAX_ENTRIES = 4096  # of one table; a longer one counts as not read
MAX_WORK = 1 << 18  # table entries looked at for one function; with more, no table of it is read
MAX_RUN = 16  # instructions in front of a computed jump among which its target is loaded
CHUNK = 256  # bytes read at once
# The second one is a jump that Ghidra shows as a tail call.
JUMP_FLOWS = ('COMPUTED_JUMP', 'COMPUTED_CALL_TERMINATOR')
MOVZX_BYTE = b'\x0f\xb6'

Read = Callable[[int, int], bytes]  # (rva, length) -> as many of these bytes as the file holds


class Switch(NamedTuple):
    """The computed jump at the end of block `ord`. `tables` holds the cases of every jump table it uses, in
    table order: the ordinal of a block of the function, or the negated RVA of a target outside it. Empty: no
    table was read. `leads`: for a jump without known targets, the code to which the first entries of the
    tables in front of it lead."""

    ord: int
    tables: tuple[tuple[int, ...], ...]
    leads: tuple[int, ...] = ()


class _Jump(NamedTuple):
    ord: int
    run: range  # the jump and the instructions in front of it that fall through to it
    targets: frozenset[int]  # RVAs that the extractor found


class _Table(NamedTuple):
    start: int
    width: int
    entries: tuple[int, ...]  # RVAs


class _TooMuch(Exception):
    pass


def _scale(op: RawOp) -> int:
    """The scale of the index register of a memory operand, 0 without an index. `[RAX + RCX*0x4 + 0x10]` has
    the objects RAX, RCX, 4 and 16 (03 s12.1)."""
    for place in range(1, len(op.objs)):
        kind, value = op.objs[place]
        if kind == 'scalar' and value in (1, 2, 4, 8) and op.objs[place - 1][0] == 'reg' and len(op.objs) > 2:
            return value
    return 0


def _base(op: RawOp) -> object:
    return op.objs[0][1] if op.objs and op.objs[0][0] == 'reg' else None


def _loads_byte(insn: RawInsn, raw: bytes) -> RawOp | None:
    """The indexed memory operand of a `MOVZX r, byte ptr [base + index + n]`, else None."""
    code = raw[insn.off : insn.off + insn.length].lstrip(bytes(range(0x40, 0x50)))
    if (
        insn.mnem != 'MOVZX'
        or not code.startswith(MOVZX_BYTE)
        or len(insn.ops) != 2
        or not _scale(insn.ops[1])
    ):
        return None
    return insn.ops[1]


def _jumps(record: FnRec, rvas: Sequence[int]) -> Iterator[_Jump]:
    """The computed jumps at the end of a block, except those through an import slot."""
    outward: dict[int, set[int]] = {}
    imported = set()
    for site, target, key, _kind in record.calls:
        if key is not None:
            imported.add(site)
        elif target is not None:
            outward.setdefault(site, set()).add(target)
    end = 0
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
        first = last
        while (
            first
            and last - first < MAX_RUN
            and record.insns[first - 1].flow == 'FALL_THROUGH'
            and rvas[first - 1] + record.insns[first - 1].length == rvas[first]
        ):
            first -= 1
        yield _Jump(number, range(first, end), frozenset(inside | outward.get(rvas[last], set())))


class _Finder:
    def __init__(
        self,
        record: FnRec,
        read: Read,
        image_base: int,
        in_section: Callable[[int], bool],
        is_code: Callable[[int], bool],
    ):
        self.record, self.read, self.image_base = record, read, image_base
        self.in_section, self.is_code = in_section, is_code
        self.work = 0
        # first target -> (place, start, form)
        self.by_first: dict[int, list[tuple[int, int, int]]] | None = None

    def names(self, op: RawOp) -> list[int]:
        """The addresses in a section that an operand names: its references, and the displacement of an
        indexed operand, which is an RVA when the base register holds the image base."""
        found = [int(text[4:]) for _kind, text in op.refs if text.startswith('rva:')]
        if _scale(op) and op.objs[-1][0] == op.objs[-2][0] == 'scalar':
            found += [op.objs[-1][1], op.objs[-1][1] - self.image_base]
        return [rva for rva in found if rva > 0 and self.in_section(rva)]

    def target(self, start: int, form: int, value: int) -> int:
        """The RVA to which an entry of a table leads. Forms: an offset from the table (GCC, LLVM), an RVA
        (MSVC), an absolute address."""
        if form == 0:
            return start + (value ^ 0x80000000) - 0x80000000
        return value - self.image_base if form == 2 else value

    def entries(self, start: int, form: int) -> Iterator[int]:
        """The RVAs to which the values from `start` on lead."""
        code, width = ('<Q', 8) if form == 2 else ('<I', 4)
        for rva in range(start, start + (MAX_ENTRIES + 1) * width, CHUNK):
            data = self.read(rva, CHUNK)
            for (value,) in struct.iter_unpack(code, data[: len(data) - len(data) % width]):
                self.work += 1
                if self.work > MAX_WORK:
                    raise _TooMuch
                yield self.target(start, form, value)
            if len(data) < CHUNK:
                return

    def table(self, start: int, form: int, wanted: frozenset[int]) -> _Table:
        out = []
        for rva in self.entries(start, form):
            if rva not in wanted:
                break
            out.append(rva)
        return _Table(start, 8 if form == 2 else 4, tuple(out))

    def tables(self, jump: _Jump) -> list[_Table]:
        """The tables that lead to the targets of the jump, in the order in which the code names them: every
        one that leads to all of them, those named right in front of the jump first of all; else the ones that
        do so together, because two switches can share one jump."""
        if self.by_first is None:
            self.by_first = {}
            named = dict.fromkeys(
                rva for insn in self.record.insns for op in insn.ops for rva in self.names(op)
            )
            for place, start in enumerate(named):
                for form in range(3):
                    first = next(self.entries(start, form), None)
                    if first is not None:
                        self.by_first.setdefault(first, []).append((place, start, form))
        found = [
            self.table(start, form, jump.targets)
            for _place, start, form in sorted(
                item for target in jump.targets for item in self.by_first.get(target, ())
            )
        ]
        near = {rva for index in jump.run for op in self.record.insns[index].ops for rva in self.names(op)}
        whole = [table for table in found if set(table.entries) == jump.targets]
        if whole:
            return [table for table in whole if table.start in near] or whole
        several = [table for table in found if len(set(table.entries)) > 1]
        return several if set().union(*(table.entries for table in several)) == jump.targets else []

    def cases(self, jump: _Jump, table: _Table) -> tuple[int, ...] | None:
        """The targets by case, or None when they cannot be told. MSVC puts a table of bytes in front of the
        table of targets when many cases share a few targets: the byte of a case selects its entry."""
        near = [
            op for index in jump.run for op in self.record.insns[index].ops if table.start in self.names(op)
        ]
        bases = {_base(op) for op in near if _scale(op)} - {None}
        for index in jump.run:
            op = _loads_byte(self.record.insns[index], self.record.raw)
            if op is None or _base(op) not in bases:
                continue
            selected = []
            for start in self.names(op)[:1]:
                for rva in range(start, start + MAX_ENTRIES + CHUNK, CHUNK):
                    data = self.read(rva, CHUNK)
                    stop = next(
                        (place for place, value in enumerate(data) if value >= len(table.entries)), None
                    )
                    selected += data[:stop]
                    self.work += len(data)
                    if stop is not None or len(data) < CHUNK:
                        break
            if not selected:
                return None
            return tuple(table.entries[value] for value in selected)
        return table.entries

    def leads(self, jump: _Jump) -> tuple[int, ...]:
        """Where the tables lead that the code in front of a jump without known targets can read by index: the
        first entry of each, in every form in which it is code. An array that the file does not hold is no
        jump table."""
        ops = [op for index in jump.run for op in self.record.insns[index].ops]
        if not any(_scale(op) for op in ops):
            return ()
        out = []
        for start in dict.fromkeys(rva for op in ops for rva in self.names(op)):
            data = self.read(start, 8)
            values = [int.from_bytes(data[:4], 'little')] * 2 if len(data) >= 4 else []
            values += [int.from_bytes(data, 'little')] if len(data) == 8 else []
            out += [self.target(start, form, value) for form, value in enumerate(values)]
        return tuple(rva for rva in dict.fromkeys(out) if self.is_code(rva))


def _cut(tables: dict[int, list[_Table]]) -> dict[int, list[_Table]]:
    """The tables without what follows them: the entries of the next table of the function can lead to the
    same blocks. Nothing is lost, because every table here is compared for a jump of its own."""
    starts = sorted({table.start for found in tables.values() for table in found})
    out = {}
    for number, found in tables.items():
        out[number] = cut = []
        for table in found:
            place = bisect_right(starts, table.start)
            room = (
                len(table.entries) if place == len(starts) else (starts[place] - table.start) // table.width
            )
            cut.append(table._replace(entries=table.entries[:room]))
    return out


def switches(
    record: FnRec,
    rvas: Sequence[int],
    read: Read,
    image_base: int,
    in_section: Callable[[int], bool],
    is_code: Callable[[int], bool],
) -> list[Switch]:
    """The computed jumps of a function that can go to more than one place. `rvas` are those of its
    instructions. A jump with one known target has nothing to tell apart. One without any is listed when a
    table in front of it leads to code; all others are indirect tail calls."""
    jumps = list(_jumps(record, rvas))
    finder = _Finder(record, read, image_base, in_section, is_code)
    many = [jump for jump in jumps if len(jump.targets) > 1]
    ordinal = {block.rva: number for number, block in enumerate(record.blocks)}
    found: dict[int, tuple[tuple[int, ...], ...]] = {}
    try:
        tables = _cut({jump.ord: finder.tables(jump) for jump in many})
        for jump in many:
            cases = [finder.cases(jump, table) for table in tables[jump.ord]]
            if not any(case is None or len(case) > MAX_ENTRIES for case in cases):
                found[jump.ord] = tuple(tuple(ordinal.get(rva, -rva) for rva in case) for case in cases)
    except _TooMuch:
        found = {}
    unknown = [Switch(jump.ord, (), finder.leads(jump)) for jump in jumps if not jump.targets]
    return [Switch(jump.ord, found.get(jump.ord, ())) for jump in many] + [
        item for item in unknown if item.leads
    ]
