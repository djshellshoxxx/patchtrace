"""How a computed jump reads its jump table, which instructions gave the registers of that read their values, and
how many cases the code in front of it allows (SPEC-31 03 s12.10). Pure.

A compiler checks the index of a `switch` before it reads the table: `CMP ECX,5; JA default`. The walk goes
backwards from the read, over copies of the index and over every way through the blocks, to that comparison.
It follows only instructions whose effect it knows and gives up at any other: a bound that is too small would
leave cases out of the comparison. A limit that is reached and a way that cannot be followed always make the answer
"not known", never a shorter one."""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Callable, Iterator
from functools import cached_property
from typing import NamedTuple

from .operands import OPTYPE_DYNAMIC, OPTYPE_REGISTER
from .records import FnRec, RawInsn, RawOp

MAX_STEPS = 128  # instructions looked at for one index, over all ways
MAX_WRITERS = 8  # instructions that can give a register its value; with more it counts as not known
MAX_FACTORS = 8  # instructions in a row that multiply the number of a case or copy it
MOVZX_BYTE = b'\x0f\xb6'
# Opcodes whose memory operand is a byte or a word, whatever the other operand is: `CMP m8,n`, `MOV` with 8 bits,
# MOVZX and MOVSX.
_BYTE_CODES = (b'\x80', b'\x88', b'\x8a', b'\xc6', MOVZX_BYTE, b'\x0f\xbe')
_WORD_CODES = (b'\x0f\xb7', b'\x0f\xbf')

_COPIES = frozenset({'MOV', 'MOVZX', 'MOVSX', 'MOVSXD'})
_SUMS = frozenset({'ADD', 'SUB'})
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
    most: int = 1 << 64  # more values than that include one that a copy with sign makes negative


class TableRead(NamedTuple):
    at: int  # the instruction that reads the entry, or that computes its address
    # None: it computes the address in a way that names no table and no index. An operand without an index is the slot of
    # the stack from which the function takes the target or the address of the entry.
    op: RawOp | None
    # The entry is one part of a sum or a difference that is no offset from its table (`&&zero + table[i]`
    # with 8 bytes for each entry), so it does not say by itself where the jump goes. `op` is None then.
    part: bool = False


class ByteRead(NamedTuple):
    at: int
    op: RawOp


class Number(NamedTuple):
    """The number of a case, in the register or the memory operand `where` that instruction `at` reads. The entries
    of two numbers that follow each other lie `step` bytes apart."""

    step: int
    at: int
    where: object  # as in `Place`


def scale(op: RawOp) -> int:
    """The scale of the index register of a memory operand, 0 without an index. `[RAX + RCX*0x4 + 0x10]` has
    the objects RAX, RCX, 4 and 16 (03 s12.1)."""
    for place in range(1, len(op.objs)):
        kind, value = op.objs[place]
        if kind == 'scalar' and value in (1, 2, 4, 8) and op.objs[place - 1][0] == 'reg' and len(op.objs) > 2:
            return value
    return 0


def registers(op: RawOp) -> list[str]:
    return [_REGISTERS.get(value, (value, 0))[0] for kind, value in op.objs if kind == 'reg']


def _register(op: RawOp) -> tuple[str, int] | None:
    """(64-bit name, width) of a register operand. `[RCX]` has the same objects as `RCX`."""
    return _REGISTERS.get(op.objs[0][1]) if op.optype & OPTYPE_REGISTER and op.objs else None


def destination(insn: RawInsn) -> tuple[str, int] | None:
    reads = _WRITES_NOTHING | {'PUSH', 'JMP', 'CALL'}
    return _register(insn.ops[0]) if insn.ops and insn.mnem not in reads else None


def _adds(insn: RawInsn) -> bool:
    """Whether an instruction adds a register or memory to a 64-bit register, or subtracts it."""
    if insn.mnem not in _SUMS or len(insn.ops) != 2 or (destination(insn) or ('', 0))[1] != 64:
        return False
    return [kind for kind, _value in insn.ops[1].objs] != ['scalar']


def _loads_64(insn: RawInsn) -> bool:
    """Whether an instruction gives a register 8 bytes as they are."""
    written = destination(insn)
    return insn.mnem == 'MOV' and written is not None and written[1] == 64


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


def _pointer(op: RawOp) -> tuple[str, int] | None:
    """(register, displacement) of a memory operand with one register and no index, such as `[RCX + 8]`."""
    if op.optype & OPTYPE_REGISTER or [kind for kind, _value in op.objs] not in (['reg'], ['reg', 'scalar']):
        return None
    found = _REGISTERS.get(op.objs[0][1])
    return (found[0], sum(value for _kind, value in op.objs[1:])) if found and found[1] == 64 else None


def field(op: RawOp) -> int:
    """How far behind the address in its register a memory operand reads, with an index or without one. 0 for a register
    and for a slot of the stack."""
    if scale(op):
        return displacement(op)
    found = _pointer(op)
    return found[1] if found and found[0] != 'RSP' else 0


def _indexed(names: list, factor: int, shift: int) -> RawOp:
    """The operand `[base + index*factor + shift]`."""
    objs = *(('reg', name) for name in names), ('scalar', factor), ('scalar', shift)
    return RawOp(OPTYPE_DYNAMIC, None, objs, ())


def _has_base(code: bytes) -> bool:
    """Whether a `LEA` adds a base register. `[RAX*8]` and `[RAX + 8]` have the same objects."""
    code = code.lstrip(bytes(range(0x40, 0x50)))
    return code[:1] == b'\x8d' and not (len(code) > 2 and code[1] & 0xC7 == 4 and code[2] & 7 == 5)


def _multiplied(insn: RawInsn, code: bytes) -> tuple[int, object] | None:
    """(factor, what it multiplies) when an instruction gives its register a multiple of a register: `SHL r,4`,
    `ADD r,r`, `LEA r,[x + x*2]`, `IMUL r,x,24`. The factor is 1 for a copy that keeps the lower 32 bits.
    `IMUL r,[m],24` gives a multiple of what stands in memory, and the register's old value has no part in it."""
    if not insn.ops or (written := _register(insn.ops[0])) is None or written[1] < 32:
        return None
    sources = insn.ops[1:]
    source = _register(sources[0]) if sources else None
    number = [op.objs[0][1] for op in sources if len(op.objs) == 1 and op.objs[0][0] == 'scalar']
    if insn.mnem in _COPIES and source and source[1] >= 32:
        return 1, source[0]
    if insn.mnem == 'SHL' and number and 0 < number[0] < 16:
        return 1 << number[0], written[0]
    if insn.mnem == 'IMUL' and number and number[0] > 0:
        return number[0], source[0] if source else sources[0].objs if len(sources) == 2 else written[0]
    if insn.mnem == 'ADD' and source == written:
        return 2, written[0]
    if insn.mnem != 'LEA':
        return None
    if scale(sources[0]):
        names = registers(sources[0])
        same = len(set(names)) == 1 and not displacement(sources[0])
        return (scale(sources[0]) + len(names) - 1, names[0]) if same else None
    found = _pointer(sources[0])
    return found[::-1] if found and found[1] in (2, 4, 8) and not _has_base(code) else None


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


def _memory_bits(code: bytes) -> int:
    """How much of its memory operand `CMP`, `MOV` or `IMUL` reads or writes: 8, 16, or 32 for all that is wider. The
    operand of the record does not tell."""
    word = code[:1] == b'\x66'
    code = code.lstrip(b'\x66\xf0\xf2\xf3').lstrip(bytes(range(0x40, 0x50)))
    return 8 if code.startswith(_BYTE_CODES) else 16 if word or code.startswith(_WORD_CODES) else 32


def _place(op: RawOp, code: bytes) -> Place | None:
    if op.optype & OPTYPE_REGISTER:
        found = _register(op)
        return Place(*found) if found and found[1] else None
    return Place(op.objs, _memory_bits(code)) if op.objs and op.objs[0][0] in ('reg', 'addr') else None


def _compared(insn: RawInsn, code: bytes) -> tuple[Place, int] | None:
    """The place and the number of `CMP place,number`. `SUB` compares too, and then changes the place."""
    if insn.mnem not in ('CMP', 'SUB') or len(insn.ops) != 2 or len(insn.ops[1].objs) != 1:
        return None
    place, (kind, value) = _place(insn.ops[0], code), insn.ops[1].objs[0]
    return (place, value) if place is not None and kind == 'scalar' and value >= 0 else None


def _before(insn: RawInsn, place: Place, code: bytes) -> Place | int | None:
    """Where the value of `place` was before the instruction that writes it, or the number of values that the
    instruction leaves."""
    if insn.mnem == 'CDQE':
        return Place('RAX', 32, min(place.most, 1 << 31))
    if len(insn.ops) != 2:
        return None
    source = insn.ops[1]
    written = destination(insn)
    needed = min(place.bits, 32)
    if not isinstance(place.where, str):  # a store to this slot, or to another one that can overlap it
        found = _place(source, code) if insn.mnem == 'MOV' and insn.ops[0].objs == place.where else None
        # The rest of a slot of which a part is stored keeps what stood there.
        if written or found is None or min(found.bits, _memory_bits(code)) < needed:
            return None
        return found._replace(bits=min(found.bits, place.bits), most=place.most)
    if written is None or written[1] < needed:
        return None
    if insn.mnem == 'AND' and len(source.objs) == 1 and source.objs[0][0] == 'scalar':
        return source.objs[0][1] + 1 if source.objs[0][1] >= 0 else None
    found = _place(source, code) if insn.mnem in _COPIES else None
    if found is None:
        return None
    most = min(place.most, 1 << found.bits - 1) if insn.mnem in ('MOVSX', 'MOVSXD') else place.most
    return Place(found.where, min(found.bits, place.bits), most)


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

    def beside(self, at: int) -> set[int]:
        """Where the branches lead that every way to instruction `at` passes: the default of a `switch` is one."""
        out, block = set(), self.block_of[at]
        for _step in range(MAX_FACTORS):
            self.spend(1)
            ways = {number for number, _kind in self.into[block]}
            if len(ways) != 1 or self.record.blocks[block].rva == self.record.rva:
                break
            (block,) = ways
            out.update(self.record.blocks[block].succ)
        return out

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
        between them. False when not all that give the register its value are known."""
        writers = self.writers(last, register)
        return len(writers) <= MAX_WRITERS and not any(first <= at < last for at in writers)

    def bound(self, at: int, where: object) -> int | None:
        """The number of values that the register or the memory operand `where` can have where instruction `at` reads
        it, None when the code in front does not tell. Every way to the instruction has to pass a comparison."""
        counts, steps, insns = [], 0, self.record.insns
        bits = 64 if isinstance(where, str) else _memory_bits(self._code(insns[at]))
        start = (self.block_of[at], at, Place(where, bits), None, ())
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
                if limit is not None and (compared := _compared(insn, self._code(insn))):
                    known[compared[0].where] = compared[0].bits, compared[1] + limit
                if not _keeps_flags(insn):
                    limit = None
                if _changes(written, place.where):
                    found = _before(insn, place, self._code(insn))
                    if found is None:
                        return None
                    if isinstance(found, int):
                        known[place.where] = place.bits, found
                    else:
                        place = found
                bits, count = known.get(place.where, (0, 0))
                if bits >= min(place.bits, 32):
                    if count > place.most:
                        return None
                    counts.append(count)
                    break
        return max(counts, default=None)

    def table_reads(self, jump: int) -> tuple[list[TableRead], bool]:
        """The operands with an index register through which the computed jump gets its target, and whether these are
        all. Several ways can have a read each. The address of the entry can be computed first (`LEA RCX,[R15 +
        RDX*8]; JMP [RCX]`); that is the same read. They are not all when the walk was cut off, or when another way
        brings a value that is not understood: a call, memory, the caller, arithmetic. Without any read such a value is
        a pointer, and the jump has no table.

        An entry with 4 bytes that is added to something is an offset (GCC, LLVM). One with 8 bytes is no
        address then, and nothing in a difference is an offset from the table: these reads are not understood
        (`part`)."""
        op = next(iter(self.record.insns[jump].ops), None)
        target = None if op is None or scale(op) else _register(op)
        if target is None:
            reads, known = ([TableRead(jump, op)], True) if op is not None and scale(op) else self._computed(jump, op)
            return reads, known or not reads
        out, slots, steps, known = set(), set(), 0, True
        start = (self.block_of[jump], jump, frozenset(target[:1]), True, '')
        todo, seen = [start], {start}
        while todo:
            # `clear`: nothing but constants was left out of the sum. `sums`: `ADD` when something was added
            # on the way, `SUB` when something was subtracted.
            block, at, wanted, clear, sums = todo.pop()
            while wanted and steps < MAX_STEPS:
                steps += 1
                self.spend(1)
                states = set()
                if at == self.first[block]:
                    if len(self.into[block]) > MAX_STEPS:  # each of them takes a step
                        return self._ordered(out), False
                    if not self.into[block] or self.record.blocks[block].rva == self.record.rva:
                        known = False
                    ways = self._ways(block)
                    states = {(number, end, wanted, clear, sums) for number, end, _branch in ways}
                    wanted = frozenset()
                else:
                    at -= 1
                    insn = self.record.insns[at]
                    if not (changed := _changed_registers(insn) & wanted):
                        continue
                    rest, source = wanted - changed, insn.ops[1] if len(insn.ops) == 2 else None
                    adds = _adds(insn)
                    if adds or insn.mnem == 'LEA' and source is not None and len(registers(source)) > 1:
                        sums = sums or 'ADD' if insn.mnem != 'SUB' else 'SUB'
                    copies = insn.mnem in _COPIES or insn.mnem[:4] == 'CMOV'
                    found, sound = self._entry(at, source) if copies or adds else ([], True)
                    if adds or sums == 'SUB' or sums and _loads_64(insn):
                        found = [
                            read if read.op and not scale(read.op) else TableRead(read.at, None, True)
                            for read in found
                        ]
                    read_by_index = any(read.op is None or scale(read.op) for read in found)
                    if (rest or adds) and not read_by_index:
                        slots.update(found)  # the base, if another part of the sum is the entry
                        found = []
                    out.update(found)
                    parts = self._parts(insn) if len(changed) == 1 else None
                    if insn.mnem[:4] == 'CMOV':  # one way with the source, and one with what the register held before
                        if parts:
                            states = {(block, at, rest | parts, clear, sums)}
                        known &= bool(found or parts) and sound
                    elif found:
                        known, wanted, clear = known and sound, frozenset(), True
                    else:
                        clear &= parts is not None
                        wanted = rest | (changed if parts is None and adds else parts or frozenset())
                    known &= bool(wanted) or clear
                todo += sorted(states - seen, key=lambda state: state[:2])
                seen |= states
        return self._ordered(out or slots), steps < MAX_STEPS and (known or not out)

    @staticmethod
    def _ordered(reads: set[TableRead]) -> list[TableRead]:
        return sorted(reads, key=lambda read: (read.at, read.op is not None, read.op))

    def _entry(self, at: int, source: RawOp | None) -> tuple[list[TableRead], bool]:
        """`_computed` for the source of a copy, of which an operand with an index is a read of its own."""
        if source is None or _register(source):
            return [], True
        return ([TableRead(at, source)], True) if scale(source) else self._computed(at, source)

    @staticmethod
    def _parts(insn: RawInsn) -> frozenset[str] | None:
        """The registers whose sum an instruction gives its register, together with numbers. None when it gives
        something else, or changes a part of the register."""
        if insn.mnem == 'CDQE':
            return frozenset({'RAX'})
        written, source = destination(insn), insn.ops[1] if len(insn.ops) == 2 else None
        if written is None or written[1] < 32 or source is None:
            return None
        found, kinds = _register(source), [kind for kind, _value in source.objs]
        if insn.mnem == 'LEA':
            return frozenset(registers(source)) if scale(source) < 2 else None
        if insn.mnem not in _COPIES and insn.mnem not in _SUMS and insn.mnem[:4] != 'CMOV':
            return None
        if found is None and kinds != ['scalar'] or found and found[1] < 32:
            return None
        return frozenset((*(found[:1] if found else ()), *(written[:1] if insn.mnem in _SUMS else ())))

    def _code(self, insn: RawInsn) -> bytes:
        return self.record.raw[insn.off : insn.off + insn.length]

    def _computed(self, at: int, op: RawOp | None) -> tuple[list[TableRead], bool]:
        """The reads of a memory operand without an index, whose register holds the sum of a base and an index, and
        whether every way gives it such a sum. What the register got from memory, from a call or from the caller is a
        pointer like any other: alone it is no read, and beside a read it can be one that nothing shows."""
        found = None if op is None else _pointer(op)
        if found is None:
            return [], False
        if self._on_stack(at, op):
            return [TableRead(at, op)], True
        out, known, seen, todo = [], True, {}, [(at, *found)]
        while todo:
            at, register, shift = todo.pop()
            writers = self.writers(at, register)
            if len(writers) > MAX_WRITERS:  # the others are not in the set
                return [TableRead(at, None)], True
            for writer in sorted(writers):
                self.spend(1)
                insn = None if writer == OUTSIDE else self.record.insns[writer]
                if insn is None:
                    known = False
                    continue
                if (before := seen.get((writer, register))) is not None:
                    if before != shift:  # a pointer that a loop moves over the table
                        out.append(TableRead(writer, None))
                    continue
                seen[writer, register] = shift
                source = insn.ops[1] if len(insn.ops) == 2 else None
                kinds = [kind for kind, _value in source.objs] if source else []
                number = source.objs[0][1] if source and kinds == ['scalar'] else None
                if copied := register_copy(insn):
                    todo += [(writer, name, shift) for name in copied]
                elif source is None or _register(insn.ops[0]) != (register, 64):
                    known = False
                elif insn.mnem == 'MOV' and self._on_stack(writer, source):
                    out.append(TableRead(writer, source))
                elif insn.mnem == 'LEA' and scale(source):
                    reach = shift + displacement(source)
                    out.append(TableRead(writer, _indexed(registers(source), scale(source), reach)))
                elif insn.mnem == 'LEA' and (pointer := _pointer(source)) and _has_base(self._code(insn)):
                    todo.append((writer, pointer[0], pointer[1] + shift))
                elif insn.mnem in ('ADD', 'SUB') and number is not None:
                    todo.append((writer, register, shift + (number if insn.mnem == 'ADD' else -number)))
                elif insn.mnem == 'ADD' and (added := _register(source)) and added[0] != register:
                    out.append(TableRead(writer, _indexed([register, added[0]], 1, shift)))
                elif insn.mnem in ('ADD', 'SUB'):
                    out.append(TableRead(writer, None))
                else:
                    known = False
        return out, known

    @staticmethod
    def is_register(op: RawOp) -> bool:
        return _register(op) is not None

    def borrowed(self, at: int, register: str, loads: int = 0) -> bool:
        """Whether a register can hold an address at an instruction that a call or memory gave the function, so that
        the function need not name it: `modes[m]` of an array of tables. What a slot of the stack holds is what the
        function stored there. The first `loads` other loads are those of the entry itself. A sum of what a call gave
        and an index is a place in memory that the call provided, and no table of this function lies there."""
        seen, todo = set(), [(at, register, loads, False)]
        while todo:
            at, register, loads, added = state = todo.pop()
            if state in seen:
                continue
            seen.add(state)
            writers = self.writers(at, register)
            if len(writers) > MAX_WRITERS or len(seen) > MAX_STEPS:
                return True
            for writer in writers - {OUTSIDE}:
                self.spend(1)
                insn = self.record.insns[writer]
                source = insn.ops[1] if len(insn.ops) == 2 else None
                if insn.mnem == 'CALL' and register not in ('RAX', 'RDX'):
                    continue  # a call returns nothing there, so nothing reads it
                if source is None or destination(insn) != (register, 64):
                    if insn.mnem in ('XCHG', 'POP') or insn.mnem == 'CALL' and not added:
                        return True
                    continue  # a part of a register and a product are no address
                found, both = _register(source), added or bool(scale(source))
                if insn.mnem in ('ADD', 'SUB'):
                    both = added or found is not None
                if insn.mnem[:4] == 'CMOV' or insn.mnem in ('ADD', 'SUB'):
                    todo.append((writer, register, loads, both))
                if found and insn.mnem[:4] in ('MOV', 'CMOV', 'ADD', 'SUB'):
                    todo.append((writer, found[0], loads, both))
                elif insn.mnem == 'LEA':
                    names = self.bases(source) if scale(source) else registers(source)
                    todo += [(writer, name, loads, both) for name in names]
                elif insn.mnem[:4] in ('MOV', 'CMOV', 'ADD', 'SUB') and registers(source):
                    if not self._on_stack(writer, source):
                        if not loads:
                            return True
                        names = self.bases(source) if scale(source) else registers(source)
                        todo += [(writer, name, loads - 1, added) for name in names]
                        continue
                    stores = self._stores.get(_pointer(source), [])
                    if not stores or any(name == '' for _store, name in stores):
                        return True
                    todo += [(store, name, loads, added) for store, name in stores if name is not None]
        return False

    def _on_stack(self, at: int, op: RawOp) -> bool:
        """Whether a memory operand is a slot of the stack: by RSP, or by a register that holds an address made from
        RSP."""
        names, seen = registers(op), set()
        if len(names) != 1 or op.optype & OPTYPE_REGISTER:
            return False
        todo = [(at, names[0])]
        while todo:
            at, name = todo.pop()
            if name == 'RSP' or (at, name) in seen:
                continue
            seen.add((at, name))
            writers = self.writers(at, name)
            if not writers or OUTSIDE in writers or len(writers) > MAX_WRITERS or len(seen) > MAX_FACTORS:
                return False
            for writer in writers:
                self.spend(1)
                insn = self.record.insns[writer]
                source = insn.ops[1] if len(insn.ops) == 2 else None
                if source is None or not (insn.mnem == 'MOV' and _register(source) or insn.mnem == 'LEA'):
                    return False
                if len(names := registers(source)) != 1:
                    return False
                todo.append((writer, names[0]))
        return True

    @cached_property
    def _stores(self) -> dict[tuple[str, int], list[tuple[int, str | None]]]:
        """(register, displacement) -> (instruction, register whose value it stores there), with an empty name when that
        is not known, and None for a number."""
        out: dict[tuple[str, int], list[tuple[int, str | None]]] = {}
        for at, insn in enumerate(self.record.insns):
            place = _pointer(insn.ops[0]) if len(insn.ops) == 2 and insn.mnem.startswith('MOV') else None
            if place is None:
                continue
            source = _register(insn.ops[1])
            if _is_vector(insn.ops[1]):  # up to 32 bytes at once
                for more in range(0, 32, 8):
                    out.setdefault((place[0], place[1] + more), []).append((at, ''))
            else:
                out.setdefault(place, []).append((at, source and source[0]))
        return out

    def bases(self, op: RawOp) -> list[str]:
        """The registers of an operand with an index that can hold the address of the table."""
        names = registers(op)
        return names if scale(op) == 1 else names[:-1]

    def byte_reads(self, read: TableRead) -> tuple[list[ByteRead], bool]:
        """The `MOVZX r, byte ptr [base + index + n]` that can give the index of the table read, and whether the index
        can come from nowhere else. MSVC reads the table of bytes of a two-level `switch` like this, and `switch
        (text[i])` looks the same. The two registers can stand in either order, because neither is scaled."""
        out, alone, seen, todo = [], True, set(), [(read.at, registers(read.op)[-1])]
        while todo:
            at, register = todo.pop()
            writers = self.writers(at, register)
            if len(writers) > MAX_WRITERS:
                return out, False
            for writer in sorted(writers):
                if (writer, register) in seen:
                    continue
                seen.add((writer, register))
                self.spend(1)
                insn = None if writer == OUTSIDE else self.record.insns[writer]
                source = insn.ops[1] if insn and len(insn.ops) == 2 and destination(insn) else None
                if insn is not None and insn.mnem == 'CDQE':
                    todo.append((writer, register))
                elif source is None or insn.mnem not in _COPIES and insn.mnem[:4] != 'CMOV':
                    alone = False
                elif found := _register(source):
                    todo += [(writer, name) for name in {found[0], *([register] if insn.mnem[:4] == 'CMOV' else [])}]
                elif (
                    self._code(insn).lstrip(bytes(range(0x40, 0x50))).startswith(MOVZX_BYTE)
                    and scale(source) == 1
                    and len(registers(source)) == 2
                ):
                    out.append(ByteRead(writer, source))
                else:
                    alone = False
        return out, alone and len(out) == 1

    def numbers(self, read: TableRead) -> Iterator[Number]:
        """The registers that hold the number of a case, or a multiple of it, from the operand of the read
        backwards. GCC and clang multiply it before the read when the operand cannot (`SHL RAX,4`)."""
        names, width = registers(read.op), scale(read.op)
        yield Number(width, read.at, names[-1])
        ways = [self._factors(Number(width, read.at, name)) for name in (names if width == 1 else names[-1:])]
        found = [way for way in ways if way]
        if len(found) == 1:
            yield from found[0]

    def _factors(self, number: Number) -> list[Number]:
        out = []
        for _step in range(MAX_FACTORS):
            writers = self.writers(number.at, number.where)
            if len(writers) != 1 or OUTSIDE in writers:
                break
            (at,) = writers
            self.spend(1)
            insn = self.record.insns[at]
            found = _multiplied(insn, self._code(insn))
            if found is None:
                break
            number = Number(number.step * found[0], at, found[1])
            if found[0] > 1:
                out.append(number)
            if not isinstance(number.where, str):
                break
        return out

    def cases(self, read: TableRead, step: int) -> int | None:
        """The number of cases that the code allows for a table whose entries lie `step` bytes apart."""
        number = next((number for number in self.numbers(read) if number.step >= step), None)
        return self.bound(number.at, number.where) if number and number.step == step else None
