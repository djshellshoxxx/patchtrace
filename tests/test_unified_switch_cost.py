"""What it costs to read the jump tables of a function that was made to be expensive (SPEC-31 03 s12.10, Bounds).

Every loop over jumps, tables and blocks counts against one limit. The first six shapes here once had a loop that did
not, and took time in proportion to the square of its size: from 8 s to more than a minute."""

from __future__ import annotations

import struct
import time

import pytest

from patchtrace.unified.ir import switches
from patchtrace.unified.ir.records import Block, FnRec, RawInsn, RawOp

BASE, TEXT, DATA = 0x180000000, 0x1000, 0x800000
Code = tuple[list[RawInsn], list[Block], bytes]


def register(name: str) -> RawOp:
    return RawOp(0x200, None, (('reg', name),), ())


def insn(length: int, name: str, *ops: RawOp, flow: str = 'FALL_THROUGH') -> RawInsn:
    return RawInsn(0, length, name, None, ops, flow)


def number(value: int) -> RawOp:
    return RawOp(0x4000, None, (('scalar', value),), ())


def load(table: int) -> RawInsn:
    """LEA RDX,[table]"""
    return insn(7, 'LEA', register('RDX'), RawOp(0x6000, None, (('scalar', BASE + table),), (('DATA', f'rva:{table}'),)))


def jump(*refs: tuple[str, str]) -> RawInsn:
    """JMP [RDX + RCX*8]"""
    op = RawOp(0x402004, None, (('reg', 'RDX'), ('reg', 'RCX'), ('scalar', 8)), refs)
    return insn(3, 'JMP', op, flow='COMPUTED_JUMP')


JUMP_RAX = insn(2, 'JMP', register('RAX'), flow='COMPUTED_JUMP')


def addresses(*rvas: int) -> bytes:
    return struct.pack(f'<{len(rvas)}Q', *(BASE + rva for rva in rvas))


def read_all(code: Code) -> tuple[list[switches.Switch], float, switches.Work]:
    insns, blocks, data = code
    rvas = [TEXT]
    for item in insns:
        rvas.append(rvas[-1] + item.length)
    size = rvas.pop() - TEXT
    record = FnRec(
        TEXT, [(TEXT, size)], 'f', 'DEFAULT', [], 'normal', None, None, False, bytes(size), False, blocks, insns,
        [], [], []
    )  # fmt: skip
    work, start = switches.Work(), time.process_time()
    found = switches.switches(
        record,
        rvas,
        lambda rva, count: data[rva - DATA : rva - DATA + count] if rva >= DATA else b'',  # `[a:][:n]` copies the rest
        BASE,
        lambda rva: rva >= TEXT,
        lambda rva: TEXT <= rva < DATA,
        lambda rva: TEXT <= rva < TEXT + size,
        work=work,
    )
    return found, time.process_time() - start, work


def far_loads(count: int) -> Code:
    """`count` jumps that use one table, and in front of all of them `count` loads of its address."""
    head = 7 * count
    targets = (TEXT + head, TEXT + head + 3)
    blocks = [Block(TEXT, head, count, targets[:1], ('fall',))]
    blocks += [Block(TEXT + head + 3 * at, 3, 1, targets, ('switch', 'switch')) for at in range(count)]
    return [load(DATA)] * count + [jump()] * count, blocks, addresses(*targets) + bytes(8)


def plain_switches(count: int) -> Code:
    """What a compiler writes for a function with `count` switches. The address of a table is loaded in front of
    the comparison, so it is not in the block of the jump."""
    insns, blocks, data = [], [], []
    for at in range(count):
        start = TEXT + 18 * at
        after = start + 18 if at + 1 < count else TEXT
        branch = insn(5, 'JA', RawOp(0x2040, None, (('addr', after),), ()), flow='CONDITIONAL_JUMP')
        insns += [load(DATA + 16 * at), insn(3, 'CMP', register('ECX'), number(1)), branch, jump()]
        blocks.append(Block(start, 15, 3, (after, start + 15), ('cond', 'fall')))
        blocks.append(Block(start + 15, 3, 1, tuple(sorted((after, start))), ('switch', 'switch')))
        data.append(addresses(after, start))
    return insns, blocks, b''.join(data)


def shared_tables(tables: int, jumps: int, entries: int) -> Code:
    """Jumps through a register, whose tables nothing tells apart. Each table has `entries` entries of 8 bytes and
    one that leads nowhere."""
    head = 7 * tables
    targets = (TEXT + head, TEXT + head + 5)
    target = insn(3, 'MOV', register('RAX'), RawOp(0x400000, None, (('reg', 'R9'),), ()))
    blocks = [Block(TEXT, head, tables, targets[:1], ('fall',))]
    blocks += [Block(TEXT + head + 5 * at, 5, 2, targets, ('switch', 'switch')) for at in range(jumps)]
    table = addresses(*targets) * (entries // 2) + bytes(8)
    loads = [load(DATA + at * len(table)) for at in range(tables)]
    return loads + [target, JUMP_RAX] * jumps, blocks, table * tables


def many_ways(count: int) -> Code:
    """`count` blocks that lead to one, and `count` jumps behind it."""
    hub = TEXT + count
    jumps = [hub + 1 + 2 * at for at in range(count)]
    blocks = [Block(TEXT + at, 1, 1, (hub,), ('fall',)) for at in range(count)]
    blocks += [Block(hub, 1, 1, tuple(jumps), ('switch',) * count)]
    blocks += [Block(rva, 2, 1, (TEXT, TEXT + 1), ('switch', 'switch')) for rva in jumps]
    return [insn(1, 'NOP')] * (count + 1) + [JUMP_RAX] * count, blocks, b''


def many_checks(count: int) -> Code:
    """`count` switches behind one chain of 40 comparisons of other places. The walk remembers each of them."""
    insns, blocks, chain = [load(DATA)], [Block(TEXT, 7, 1, (TEXT + 7,), ('fall',))], 40
    first = TEXT + 7
    jumps = [first + 9 * chain + 3 * at for at in range(count)]
    for at in range(chain):
        start, slot = first + 9 * at, RawOp(0x400000, None, (('reg', 'RSP'), ('scalar', 8 * at)), ())
        insns += [insn(4, 'CMP', slot, number(5)), insn(5, 'JA', flow='CONDITIONAL_JUMP')]
        after = (start + 9,) if at + 1 < chain else tuple(jumps)
        blocks.append(Block(start, 9, 2, after, ('fall',) * len(after)))
    blocks += [Block(rva, 3, 1, (first, first + 9), ('switch', 'switch')) for rva in jumps]
    return insns + [jump(('DATA', f'rva:{DATA}'))] * count, blocks, addresses(first, first + 9) + bytes(8)


def many_values(count: int) -> Code:
    """`count` branches, each around a load of another table, and four jumps that can use all of them. Every load
    can be the last one in front of every block behind it."""
    insns, blocks, jumps = [], [], [TEXT + 9 * count + 3 * at for at in range(4)]
    for at in range(count):
        start = TEXT + 9 * at
        after = (start + 9,) if at + 1 < count else tuple(jumps)
        insns += [insn(2, 'JZ', flow='CONDITIONAL_JUMP'), load(DATA + 24 * at)]
        blocks.append(Block(start, 2, 1, (start + 2, *after), ('fall', *['cond'] * len(after))))
        blocks.append(Block(start + 2, 7, 1, after, ('fall',) * len(after)))
    blocks += [Block(rva, 3, 1, (TEXT, TEXT + 9), ('switch', 'switch')) for rva in jumps]
    return insns + [jump()] * 4, blocks, (addresses(TEXT, TEXT + 9) + bytes(8)) * count


def open_tables(count: int, cases: int = 0) -> Code:
    """`goto *labels[i]` with `count` tables of two labels, an empty entry and another label. Only null
    pointers follow, and there is no check of `i`, or one that allows `cases`."""
    insns, blocks, data = [], [], []
    for at in range(count):
        start, size = TEXT + 18 * at, 8 * (cases or 512)
        after = start + 18 if at + 1 < count else TEXT
        branch = insn(5, 'JA', RawOp(0x2040, None, (('addr', after),), ()), flow='CONDITIONAL_JUMP')
        check = insn(3, 'CMP', register('ECX'), number(cases - 1)) if cases else insn(3, 'NOP')
        insns += [load(DATA + size * at), check, branch, jump()]
        blocks.append(Block(start, 15, 3, (after, start + 15), ('cond', 'fall')))
        blocks.append(Block(start + 15, 3, 1, tuple(sorted((after, start))), ('switch', 'switch')))
        data.append((addresses(after, start) + bytes(8) + addresses(start)).ljust(size, b'\0'))
    return insns, blocks, b''.join(data)


def one_empty_array(count: int) -> Code:
    """`count` addresses in one array of null pointers, and as many jumps."""
    insns, blocks, _data = plain_switches(count)
    return insns, blocks, bytes(8 * (2 * count + 4096))


def parts_of_one_array(count: int, empty: int) -> Code:
    """`count` jumps without a check, each of which reads one array from another entry on. Behind every two labels
    stand `empty` null pointers."""
    insns, blocks, table = [], [], b''
    targets = (TEXT + 10 * count - 10, TEXT + 10 * count)
    for at in range(count):
        insns += [load(DATA + 8 * (2 + empty) * at), jump()]
        blocks.append(Block(TEXT + 10 * at, 10, 2, targets, ('switch', 'switch')))
        table += addresses(*targets) + bytes(8 * empty)
    blocks.append(Block(targets[1], 1, 1, (), ()))
    return [*insns, insn(1, 'RET', flow='TERMINATOR')], blocks, table + bytes(8)


def choices(count: int) -> Code:
    """`count` jumps, each to one of two blocks whose addresses the code has loaded."""
    insns, blocks = [], []
    for at in range(count):
        targets = TEXT + 16 * (at // 2), TEXT + 16 * (at + 1 if at + 1 < count else at)
        insns += [load(targets[0]), load(targets[1]), insn(2, 'JMP', register('RDX'), flow='COMPUTED_JUMP')]
        blocks.append(Block(TEXT + 16 * at, 16, 3, tuple(sorted(set(targets))), ('switch',) * len(set(targets))))
    return insns, blocks, b''


SHAPES = {
    'far-loads': lambda size: far_loads(4000 * size),
    'plain-switches': lambda size: plain_switches(3000 * size),
    'tables-of-one-jump': lambda size: shared_tables(8000 * size, 1, 2),
    'jumps-over-long-tables': lambda size: shared_tables(20, 4000 * size, 4000),
    'jumps-behind-many-blocks': lambda size: many_ways(2000 * size),
    'many-checks': lambda size: many_checks(1000 * size),
    'many-values': lambda size: many_values(2000 * size),
    'open-tables': lambda size: open_tables(150 * size),
    'tables-with-few-cases': lambda size: open_tables(30 * size, 2000),
    'empty-array': lambda size: one_empty_array(400 * size),
    'parts-behind-empty-entries': lambda size: parts_of_one_array(400 * size, 30),
    'choices': lambda size: choices(4000 * size),
}


@pytest.mark.parametrize('shape', sorted(SHAPES))
def test_twice_the_size_costs_twice_the_work(shape):
    """The time is that of the counted work: a loop that does not count would show here."""
    seconds, units = [], []
    for size in (1, 2):
        found, taken, work = read_all(SHAPES[shape](size))
        seconds.append(taken)
        units.append(switches.MAX_IMAGE_WORK - work.image)
        assert found and taken < 4, (shape, size, seconds, units)
    assert units[1] <= 2.2 * units[0] or units[1] <= switches.MAX_WORK + switches.CHUNK


def test_a_function_with_thousands_of_switches_is_read():
    found, _seconds, work = read_all(plain_switches(4000))
    assert not work.exceeded and len(found) == 4000 and all(item.sure == (None,) for item in found)
