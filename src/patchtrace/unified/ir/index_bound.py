"""How a computed jump reads its jump table, which instructions gave the registers of that read their values, and
how many cases the code in front of it allows (SPEC-31 03 s12.10). Pure.

A compiler checks the index of a `switch` before it reads the table: `CMP ECX,5; JA default`. The walk goes
backwards from the read, over copies of the index and over every way through the blocks, to that comparison.
It follows only instructions whose effect it knows and gives up at any other: a bound that is too small would
leave cases out of the comparison."""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Callable, Iterator
from functools import cached_property
from itertools import islice
from typing import NamedTuple

from .operands import OPTYPE_REGISTER
from .records import FnRec, RawInsn, RawOp

MAX_STEPS = 128  # instructions looked at for one index, over all ways
MAX_WRITERS = 8  # instructions that can give a register its value; with more it counts as not known
MOVZX_BYTE = b'\x0f\xb6'

_COPIES = frozenset({'MOV', 'MOVZX', 'MOVSX', 'MOVSXD'})
# These write their first operand at most. All others end the walk.
_SETS_FLAGS = frozenset(
    'ADD SUB ADC SBB AND OR XOR INC DEC NEG SHL SHR SAR SHLD SHRD ROL ROR BTS BTR BTC BSF BSR TZCNT LZCNT '
    'POPCNT CMP TEST BT'.split()
)
_KEEPS_FLAGS = _COPIES | {'LEA', 'NOP', 'NOT', 'CDQE', 'PUSH'}
_WRITES_NOTHING = frozenset({'CMP', 'TEST', 'BT', 'NOP'})
_VECTORS = ('XMM', 'YMM', 'ZMM', 'MM')
_VOLATILE = frozenset({'RAX', 'RCX', 'RDX', 'R8', 'R9', 'R10', 'R11'})  # a call can change them
# What an instruction changes without naming it.
_ALSO_WRITES = {
    name: frozenset(registers.split())
    for names, registers in (
        ('MUL IMUL DIV IDIV RDTSC XGETBV', 'RAX RDX'),
        ('CDQ CQO CWD', 'RDX'),
        ('CBW CWDE CDQE LAHF XLAT CMPXCHG', 'RAX'),
        ('CMPXCHG8B CMPXCHG16B', 'RAX RDX'),
        ('SYSCALL', 'RAX RCX R11'),
        ('RDTSCP', 'RAX RCX RDX'),
        ('ENTER LEAVE', 'RBP'),
        ('CPUID', 'RAX RBX RCX RDX'),
        (' '.join(name + size for name in ('MOVS', 'STOS', 'LODS', 'SCAS', 'CMPS') for size in 'BWDQ'), 'RAX RCX RSI RDI'),
    )
    for name in names.split()
} | {'CALL': _VOLATILE}  # fmt: skip
_BRANCHES = ('CONDITIONAL_JUMP', 'UNCONDITIONAL_JUMP')
OUTSIDE = -1  # in place of an instruction: the value came from outside the code that is known
# (jump, edge that leads on) -> what is added to the number that was compared to get the number of values
_LIMITS = {
    (mnemonic, edge): more
    for names, edge, more in (
        ('JA JNBE', 'fall', 1),
        ('JBE JNA', 'cond', 1),
        ('JNC JAE JNB', 'fall', 0),
        ('JC JB JNAE', 'cond', 0),
    )
    for mnemonic in names.split()
}
# name -> (64-bit name, width); the width is 0 for the second byte (AH), which no value here can stand in
_REGISTERS: dict[str, tuple[str, int]] = {}
for _name in ('AX', 'BX', 'CX', 'DX', 'SI', 'DI', 'BP', 'SP'):
    _low = f'{_name[0]}L' if _name[1] == 'X' else f'{_name}L'
    _names = ((f'R{_name}', 64), (f'E{_name}', 32), (_name, 16), (_low, 8))
    _REGISTERS |= {_text: (f'R{_name}', _bits) for _text, _bits in _names}
_REGISTERS |= {f'{_letter}H': (f'R{_letter}X', 0) for _letter in 'ABCD'}
for _name in (f'R{_number}' for _number in range(8, 16)):
    _REGISTERS |= {_name + _end: (_name, _bits) for _end, _bits in (('', 64), ('D', 32), ('W', 16), ('B', 8))}


class Place(NamedTuple):
    where: object  # the 64-bit name of a register, or the objects of a memory operand
    bits: int


class TableRead(NamedTuple):
    at: int  # the instruction that reads the entry
    op: RawOp


class ByteRead(NamedTuple):
    at: int
    op: RawOp
    index: str


def scale(op: RawOp) -> int:
    """The scale of the index register of a memory operand, 0 without an index. `[RAX + RCX*0x4 + 0x10]` has
    the objects RAX, RCX, 4 and 16 (03 s12.1)."""
    for place in range(1, len(op.objs)):
        kind, value = op.objs[place]
        if kind == 'scalar' and value in (1, 2, 4, 8) and op.objs[place - 1][0] == 'reg' and len(op.objs) > 2:
            return value
    return 0


def _registers(op: RawOp) -> list[str]:
    return [_REGISTERS.get(value, (value, 0))[0] for kind, value in op.objs if kind == 'reg']


def _register(op: RawOp) -> tuple[str, int] | None:
    """(64-bit name, width) of a register operand. `[RCX]` has the same objects as `RCX`."""
    return _REGISTERS.get(op.objs[0][1]) if op.optype & OPTYPE_REGISTER and op.objs else None


def destination(insn: RawInsn) -> tuple[str, int] | None:
    reads = _WRITES_NOTHING | {'PUSH', 'JMP', 'CALL'}
    return _register(insn.ops[0]) if insn.ops and insn.mnem not in reads else None


def register_copy(insn: RawInsn) -> tuple[str, ...]:
    """The registers of which one has the value that `MOV` or `CMOVcc` gives its register. Empty for any other
    instruction, and for a part of a register."""
    if len(insn.ops) != 2 or insn.mnem != 'MOV' and not insn.mnem.startswith('CMOV'):
        return ()
    written, source = _register(insn.ops[0]), _register(insn.ops[1])
    if written is None or source is None or (written[1], source[1]) != (64, 64):
        return ()
    return (source[0],) if insn.mnem == 'MOV' else (written[0], source[0])


def displacement(op: RawOp) -> int:
    """The number in a memory operand with an index register. It stands behind the scale, or in front of the
    index when there is no base register (`[0x5 + RAX*0x2]`)."""
    if op.objs[-2][0] == op.objs[-1][0] == 'scalar':
        return op.objs[-1][1]
    return op.objs[0][1] if op.objs[0][0] == 'scalar' else 0


def _is_vector(op: RawOp) -> bool:
    return bool(op.optype & OPTYPE_REGISTER and op.objs) and str(op.objs[0][1]).startswith(_VECTORS)


def _changed_registers(insn: RawInsn) -> set[str]:
    """Every general register that an instruction can change, by its 64-bit name."""
    name = insn.mnem.partition('.')[0]  # MOVSQ.REP
    both = name in ('XCHG', 'XADD', 'MULX')
    found = {written[0] for op in insn.ops if (written := _register(op))} if both else set()
    if written := destination(insn):
        found.add(written[0])
    if not any(map(_is_vector, insn.ops)) and (name != 'IMUL' or len(insn.ops) == 1):  # MOVSD XMM0,XMM1
        found |= _ALSO_WRITES.get(name, frozenset())
    return found


def _keeps_flags(insn: RawInsn) -> bool:
    vector = any(map(_is_vector, insn.ops)) and insn.mnem.startswith('MOV')
    return vector or insn.mnem in _KEEPS_FLAGS or insn.mnem.startswith(('SET', 'CMOV'))


def _written(insn: RawInsn) -> str | None:
    """What an instruction writes besides the flags: the 64-bit name of a register, `memory`, or an empty text
    for nothing that a walk looks for. None: not known."""
    if insn.flow != 'FALL_THROUGH':
        return None
    if insn.mnem == 'CDQE':
        return 'RAX'
    if insn.mnem in _WRITES_NOTHING:
        return ''
    if not insn.ops:
        return None
    if _is_vector(insn.ops[0]):
        return ''
    if not (_keeps_flags(insn) or insn.mnem in _SETS_FLAGS or insn.mnem == 'IMUL' and len(insn.ops) > 1):
        return None
    found = destination(insn)
    if found is None:
        return None if insn.ops[0].optype & OPTYPE_REGISTER and insn.mnem != 'PUSH' else 'memory'
    return found[0]


def _changes(written: str, where: object) -> bool:
    if isinstance(where, str):
        return written == where
    return written == 'memory' or any(
        kind == 'reg' and _REGISTERS.get(value, ('',))[0] == written for kind, value in where
    )


def _place(op: RawOp) -> Place | None:
    if op.optype & OPTYPE_REGISTER:
        found = _register(op)
        return Place(*found) if found and found[1] else None
    return Place(op.objs, 32) if op.objs and op.objs[0][0] in ('reg', 'addr') else None


def _compared(insn: RawInsn) -> tuple[Place, int] | None:
    """The place and the number of `CMP place,number`. `SUB` compares too, and then changes the place."""
    if insn.mnem not in ('CMP', 'SUB') or len(insn.ops) != 2 or len(insn.ops[1].objs) != 1:
        return None
    place, (kind, value) = _place(insn.ops[0]), insn.ops[1].objs[0]
    return (place, value) if place is not None and kind == 'scalar' and value >= 0 else None


def _before(insn: RawInsn, place: Place) -> Place | int | None:
    """Where the value of `place` was before the instruction that writes it, or the number of values that the
    instruction leaves."""
    if insn.mnem == 'CDQE':
        return Place('RAX', 32)
    if len(insn.ops) != 2:
        return None
    source = insn.ops[1]
    written = destination(insn)
    if not isinstance(place.where, str):  # a store to this slot, or to another one that can overlap it
        return (
            _place(source)
            if insn.mnem == 'MOV' and written is None and insn.ops[0].objs == place.where
            else None
        )
    if written is None or written[1] < min(place.bits, 32):
        return None
    if insn.mnem == 'AND' and len(source.objs) == 1 and source.objs[0][0] == 'scalar':
        return source.objs[0][1] + 1 if source.objs[0][1] >= 0 else None
    found = _place(source) if insn.mnem in _COPIES else None
    return found and found._replace(bits=min(found.bits, place.bits))


class Walk:
    """The ways back through the code of one function, whose blocks hold its instructions in order. `spend` is
    told every instruction and every way that is looked at."""

    def __init__(self, record: FnRec, spend: Callable[[int], None]):
        self.record, self.spend = record, spend
        self._arrived: dict[str, list[set[int]]] = {}
        self.first: list[int] = []  # of each block
        self.block_of: list[int] = []
        number = {block.rva: at for at, block in enumerate(record.blocks)}
        self.into: list[list[tuple[int, str]]] = [[] for _ in record.blocks]
        for at, block in enumerate(record.blocks):
            self.first.append(len(self.block_of))
            self.block_of += [at] * block.n_insn
            for rva, kind in zip(block.succ, block.kinds, strict=True):
                if rva in number:
                    self.into[number[rva]].append((at, kind))

    def _ways(self, block: int) -> Iterator[tuple[int, int, tuple[str, str]]]:
        """(block, end, (mnemonic of its branch, edge)) of every block that leads to this one. The branch lies
        behind the end."""
        for number, kind in self.into[block]:
            self.spend(1)
            end = self.first[number] + self.record.blocks[number].n_insn
            last = self.record.insns[end - 1] if end > self.first[number] else None
            if last is not None and last.flow in _BRANCHES:
                yield number, end - 1, (last.mnem, kind)
            else:
                yield number, end, ('', kind)

    def straight(self, at: int) -> Iterator[int]:
        """The instructions in front of `at` that every way to it passes and that fall through to it, at most
        `MAX_STEPS`, the nearest first."""
        block = self.block_of[at]
        for _step in range(MAX_STEPS):
            while at == self.first[block]:
                ways = list(islice(self._ways(block), 2))
                if (
                    self.record.blocks[block].rva == self.record.rva
                    or len(ways) != 1
                    or ways[0][2] != ('', 'fall')
                ):
                    return
                block, at, _branch = ways[0]
            at -= 1
            self.spend(1)
            yield at

    @cached_property
    def _writes(self) -> dict[str, list[int]]:
        """Register -> the instructions that can change it, in order."""
        out: dict[str, list[int]] = {}
        for at, insn in enumerate(self.record.insns):
            for register in _changed_registers(insn):
                out.setdefault(register, []).append(at)
        return out

    def _last(self, register: str, block: int, end: int) -> int | None:
        """The last instruction of a block, in front of `end`, that can change the register."""
        writes = self._writes.get(register, [])
        place = bisect_left(writes, end) - 1
        return writes[place] if place >= 0 and writes[place] >= self.first[block] else None

    def _arriving(self, register: str) -> list[set[int]]:
        """For each block the instructions whose value the register can still hold at its beginning, over all
        ways through the function. `OUTSIDE`: also what it held before the function began, or in front of a
        block to which no known way leads. Nothing arrives in a loop that no way enters.

        A set with more than `MAX_WRITERS` is not complete. It passes on all that it has, so every set behind it is
        as large."""
        if (found := self._arrived.get(register)) is not None:
            return found
        found = self._arrived[register] = [set() for _ in self.record.blocks]
        after: list[list[int]] = [[] for _ in found]
        todo = []
        for number, ways in enumerate(self.into):
            self.spend(1 + len(ways))
            for before, _kind in ways:
                after[before].append(number)
            if not ways or self.record.blocks[number].rva == self.record.rva:
                todo.append((number, OUTSIDE))
        last = [
            self._last(register, number, self.first[number] + block.n_insn)
            for number, block in enumerate(self.record.blocks)
        ]
        todo += [(number, at) for before, at in enumerate(last) if at is not None for number in after[before]]
        while todo:
            number, at = todo.pop()
            self.spend(1)
            if at not in found[number] and len(found[number]) <= MAX_WRITERS:
                found[number].add(at)
                if last[number] is None:
                    self.spend(len(after[number]))
                    todo += [(follower, at) for follower in after[number]]
        return found

    def writers(self, at: int, register: str) -> set[int]:
        """The instructions that can have given `register` the value that instruction `at` reads, and
        `OUTSIDE`. With more than `MAX_WRITERS` there can be others."""
        block = self.block_of[at]
        last = self._last(register, block, at)
        return self._arriving(register)[block] if last is None else {last}

    def keeps(self, register: str, first: int, last: int) -> bool:
        """Whether instruction `last` reads the value in `register` that `first` reads, when no branch lies
        between them."""
        return not any(first <= at < last for at in self.writers(last, register))

    def bound(self, at: int, register: str) -> int | None:
        """The number of values that `register` can have where instruction `at` reads it, None when the code
        in front does not tell. Every way to the instruction has to pass a comparison."""
        counts, steps, insns = [], 0, self.record.insns
        start = (self.block_of[at], at, Place(register, 64), None, ())
        todo, seen = [start], {start}
        while todo:
            block, at, place, limit, passed = todo.pop()
            known = dict(passed)  # place -> (width, number of values), from the comparisons passed so far
            while True:
                steps += 1
                self.spend(1 + len(known))
                if steps > MAX_STEPS:
                    return None
                if at == self.first[block]:
                    if not self.into[block] or self.record.blocks[block].rva == self.record.rva:
                        return None
                    if len(self.into[block]) > MAX_STEPS:  # each of them takes a step
                        return None
                    passed = tuple(known.items())
                    self.spend(len(passed) * len(self.into[block]))
                    for number, end, branch in self._ways(block):
                        more = _LIMITS.get(branch) if limit is None else limit
                        state = (number, end, place, more, passed)
                        if state not in seen:
                            seen.add(state)
                            todo.append(state)
                    break
                at -= 1
                insn = insns[at]
                written = _written(insn)
                if written is None:
                    return None
                for where in [where for where in known if _changes(written, where)]:
                    del known[where]
                if limit is not None and (compared := _compared(insn)):
                    known[compared[0].where] = compared[0].bits, compared[1] + limit
                if not _keeps_flags(insn):
                    limit = None
                if _changes(written, place.where):
                    found = _before(insn, place)
                    if found is None:
                        return None
                    if isinstance(found, int):
                        counts.append(found)
                        break
                    place = found
                bits, count = known.get(place.where, (0, 0))
                if bits >= min(place.bits, 32):
                    counts.append(count)
                    break
        return max(counts, default=None)

    def table_reads(self, jump: int) -> tuple[list[TableRead], bool]:
        """The operands with an index register through which the computed jump gets its target, and whether
        all ways to the jump were looked at. Several ways can have a read each."""
        op = next(iter(self.record.insns[jump].ops), None)
        target = None if op is None or scale(op) else _register(op)
        if target is None:
            return [TableRead(jump, op)] if op is not None and scale(op) else [], True
        out, steps = [], 0
        start = (self.block_of[jump], jump, frozenset(target[:1]))
        todo, seen = [start], {start}
        while todo:
            block, at, wanted = todo.pop()
            while wanted and steps < MAX_STEPS:
                steps += 1
                self.spend(1)
                if at == self.first[block]:
                    if len(self.into[block]) > MAX_STEPS:  # each of them takes a step
                        return sorted(set(out)), False
                    states = {(number, end, wanted) for number, end, _branch in self._ways(block)} - seen
                    seen |= states
                    todo += sorted(states, key=lambda state: state[:2])
                    break
                at -= 1
                insn = self.record.insns[at]
                written = destination(insn)
                if insn.mnem == 'CALL':
                    wanted -= _VOLATILE
                if written is None or written[0] not in wanted:
                    continue
                source = insn.ops[1] if len(insn.ops) == 2 else None
                either = insn.mnem.startswith('CMOV')  # what the register held before, or the source
                if source is not None and (either or insn.mnem in _COPIES) and scale(source):
                    out.append(TableRead(at, source))
                    if either:
                        continue
                    break
                found = None if source is None else _register(source)
                if either or insn.mnem == 'ADD':  # the start of the table and the offset, in either order
                    wanted |= {found[0]} if found else set()
                else:
                    wanted -= {written[0]}
                    if insn.mnem in _COPIES and found:
                        wanted |= {found[0]}
        return sorted(set(out)), steps < MAX_STEPS

    def bases(self, op: RawOp) -> list[str]:
        """The registers of an operand with an index that can hold the address of the table."""
        names = _registers(op)
        return names if scale(op) == 1 else names[:-1]

    def byte_read(self, read: TableRead) -> ByteRead | None:
        """The `MOVZX r, byte ptr [base + index + n]` that gives the index of the table read, with the same
        address in the same base register. MSVC reads the table of bytes of a two-level `switch` like this.
        `switch (text[i])` is no such read: the address of the table replaces that of the text. The two registers
        can stand in either order, because neither is scaled."""
        names = _registers(read.op)
        wanted, bases = names[-1:], set(names[:-1])
        for at in self.straight(read.at):
            insn = self.record.insns[at]
            written = destination(insn)
            if written is None or written[0] not in wanted:
                continue
            if insn.mnem not in _COPIES or len(insn.ops) != 2:
                return None
            source = insn.ops[1]
            if found := _register(source):
                wanted = [found[0]]
                continue
            code = self.record.raw[insn.off : insn.off + insn.length].lstrip(bytes(range(0x40, 0x50)))
            pair = _registers(source)
            if (
                not code.startswith(MOVZX_BYTE)
                or scale(source) != 1
                or len(pair) != 2
                or not (bases := {name for name in bases & set(pair) if self.keeps(name, at, read.at)})
            ):
                return None
            return ByteRead(at, source, pair[1] if pair[0] in bases else pair[0])
        return None

    def cases(self, read: TableRead, width: int) -> int | None:
        """The number of cases that the code allows for a table with entries of `width` bytes."""
        names = _registers(read.op)
        if scale(read.op) == width:
            return self.bound(read.at, names[-1])
        # GCC without optimization scales the index before: `LEA RDX,[RAX*4]`, then `[RDX + RCX*1]`.
        for name in names if scale(read.op) == 1 else ():
            writers = self.writers(read.at, name)
            at = min(writers) if len(writers) == 1 else OUTSIDE
            insn = None if at == OUTSIDE else self.record.insns[at]
            if insn is None or insn.mnem != 'LEA' or len(insn.ops) != 2:
                continue
            source = _registers(insn.ops[1])
            if len(source) == 1 and insn.ops[1].objs[1:] in (
                (('scalar', width),),
                (('scalar', width), ('scalar', 0)),
            ):
                return self.bound(at, source[0])
        return None
