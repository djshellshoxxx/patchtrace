"""How many cases the code in front of a jump table allows (SPEC-31 03 s12.10; `ir/index_bound.py`).

The shapes are those that GCC and clang wrote for real libraries and for small test programs. The records are
hand-built from their listing."""

from __future__ import annotations

import re

import pytest

from patchtrace.unified.ir.index_bound import MAX_STEPS, Walk
from patchtrace.unified.ir.records import Block, FnRec, RawInsn, RawOp

REGISTER, SCALAR, DYNAMIC, ADDRESS = 0x200, 0x4000, 0x400000, 0x2000
READ = ['MOVSXD RAX,[RDX + RCX*4]', 'ADD RAX,RDX', 'JMP RAX']


def operand(text: str) -> RawOp:
    inside = text.strip('[]')
    objs = []
    for part in re.split(r' \+ |\*', inside):
        number = re.fullmatch(r'-?(0x[0-9a-f]+|[0-9]+)', part)
        objs.append(('scalar', int(part, 0)) if number else ('reg', part))
    if text.startswith('['):
        return RawOp(DYNAMIC, None, tuple(objs), ())
    return RawOp(REGISTER if objs[0][0] == 'reg' else SCALAR, None, tuple(objs), ())


def instruction(at: int, text: str) -> RawInsn:
    name, _space, rest = text.partition(' ')
    flow = {'JMP': 'UNCONDITIONAL_JUMP', 'CALL': 'UNCONDITIONAL_CALL', 'RET': 'TERMINATOR'}.get(name)
    if name.startswith('J') and name != 'JMP':
        flow = 'CONDITIONAL_JUMP'
    if name == 'JMP' and rest:
        flow = 'COMPUTED_JUMP'
    ops = tuple(operand(part) for part in rest.split(',')) if rest else ()
    return RawInsn(at, 1, name, None, ops, flow or 'FALL_THROUGH')


def walk_of(*blocks: tuple[list[str], dict[str, int]]) -> tuple[Walk, int]:
    """Each block: its instructions, and edge kind -> number of the block to which it leads."""
    insns = [text for code, _edges in blocks for text in code]
    starts = [0x1000 + sum(len(code) for code, _edges in blocks[:number]) for number in range(len(blocks))]
    rows = [
        Block(start, len(code), len(code), tuple(starts[to] for to in edges.values()), tuple(edges))
        for start, (code, edges) in zip(starts, blocks, strict=True)
    ]
    record = FnRec(
        0x1000, [(0x1000, len(insns))], 'f', 'DEFAULT', [], 'normal', None, None, False, bytes(len(insns)),
        False, rows, [instruction(at, text) for at, text in enumerate(insns)], [], [], insns
    )  # fmt: skip
    return Walk(record, lambda _units: None), len(insns)


def allowed(*blocks: tuple[list[str], dict[str, int]]) -> int | None:
    """What the code allows for the jump at the end of the last block."""
    walk, size = walk_of(*blocks)
    (read,), complete = walk.table_reads(size - 1)
    assert complete
    return walk.cases(read, 4)


def checked(front: list[str], rest: list[str], edge: str = 'fall') -> tuple:
    """A comparison that ends one block, and the block of the jump."""
    other = 'cond' if edge == 'fall' else 'fall'
    return (['NOP'], {'fall': 1}), (front, {edge: 3, other: 2}), (['RET'], {}), (rest, {})


@pytest.mark.parametrize(
    ('front', 'rest', 'count'),
    [
        (['CMP ECX,5', 'JA'], READ, 6),
        (['CMP ECX,6', 'JNC'], READ, 6),
        (['CMP EDI,5', 'JA'], ['MOV ECX,EDI', 'LEA RDX,[0x5000]', *READ], 6),
        (['CMP EDI,5', 'MOV ECX,EDI', 'JA'], READ, 6),
        (['MOV RBP,RCX', 'CMP RCX,16', 'JA'], ['MOVSXD RAX,[RDX + RBP*4]', *READ[1:]], 17),
        (['LEA ECX,[RDX + -65]', 'CMP CL,51', 'JA'], ['MOVZX ECX,CL', *READ], 52),
        (['AND ECX,7', 'TEST EBX,EBX', 'JZ'], READ, 8),
        (['AND ECX,31', 'CMP ECX,5', 'JA'], READ, 6),
        (['CMP [R10 + 32],7', 'JA'], ['MOV ECX,[R10 + 32]', *READ], 8),
        (['CMP [RAX + R14*1],4', 'JA'], ['MOVZX ECX,[RAX + R14*1]', *READ], 5),
        (['MOV ECX,EAX', 'MOV [RSP + 96],RCX', 'SUB EAX,17', 'JA'], ['MOV RCX,[RSP + 96]', *READ], 18),
        (
            ['CMP EBX,5', 'JA'],
            ['MOV EAX,EBX', 'LEA RCX,[RAX*4]', 'MOV EAX,[RCX + RDX*1]', 'CDQE', *READ[1:]],
            6,
        ),
        (['CMP ECX,5', 'MOVUPS [RSP + 64],XMM0', 'JA'], ['SHLD R10,RBX,3', 'IMUL R9D,R9D,3', *READ], 6),
    ],
)
def test_the_comparison_in_front_of_the_table_bounds_the_cases(front, rest, count):
    assert allowed(*checked(front, rest)) == count


@pytest.mark.parametrize(('jump', 'count'), [('JBE', 6), ('JC', 5)])
def test_the_table_can_stand_where_the_branch_leads(jump, count):
    assert allowed(*checked(['CMP ECX,5', jump], READ, 'cond')) == count


@pytest.mark.parametrize(
    ('front', 'rest'),
    [
        (['CMP ECX,5', 'JG'], READ),  # negative numbers pass
        (['CMP ECX,5', 'JZ'], READ),
        (['CMP EBX,5', 'JA'], READ),
        (['CMP ECX,EBX', 'JA'], READ),
        (['CMP ECX,5', 'ADD EAX,1', 'JA'], READ),  # the branch goes by the sum
        (['CMP ECX,5', 'JA'], ['ADD ECX,1', *READ]),
        (['CMP CL,5', 'JA'], READ),  # what stands above the byte is not compared
        (['CMP ECX,5', 'JA'], ['MOV CL,BL', *READ]),
        (['CMP ECX,5', 'JA'], ['MOV CH,BL', *READ]),  # the second byte of ECX
        (['CMP ECX,5', 'JA'], ['ADD CH,1', *READ]),
        (['CMP ECX,5', 'JA'], ['OR CH,BL', *READ]),
        (['CMP ECX,5', 'JA'], ['SETZ CH', *READ]),
        (['CMP CL,5', 'JA'], ['MOV CH,BL', 'MOVZX ECX,CL', *READ]),
        (['CMP CL,5', 'JA'], ['MOVZX ECX,CH', *READ]),
        (['CMP CH,5', 'JA'], ['MOVZX ECX,CH', *READ]),
        (['CMP ECX,5', 'JA'], ['MOV CR3,RBX', *READ]),  # what this changes is not known here
        (['CMP ECX,5', 'JA'], ['XCHG RCX,RBX', *READ]),
        (['CMP EDI,5', 'JA'], ['CALL', 'MOV ECX,EDI', *READ]),
        (['CMP [R10 + 32],7', 'JA'], ['MOV [R11],EBX', 'MOV ECX,[R10 + 32]', *READ]),
        (['CMP [R10 + 32],7', 'JA'], ['MOV R10,[R10]', 'MOV ECX,[R10 + 32]', *READ]),
        (['CMP [RSP + 8],7', 'JA'], ['PUSH RBX', 'MOV ECX,[RSP + 8]', *READ]),
        (['CMP RCX,20', 'JA'], ['MOVSXD RAX,[RDX + RCX*1]', *READ[1:]]),  # an offset, not a number of cases
        (['CMP EBX,5', 'JA'], ['MOV EAX,EBX', 'LEA RCX,[RAX*8]', 'MOVSXD RAX,[RCX + RDX*1]', *READ[1:]]),
        (['MOV ECX,EDI', 'MOV EDI,EBX', 'CMP EDI,5', 'JA'], READ),  # EDI is no longer what was copied
    ],
)
def test_what_does_not_bound_the_index_is_not_taken_for_a_bound(front, rest):
    assert allowed(*checked(front, rest)) is None


@pytest.mark.parametrize(('second', 'count'), [('CMP ECX,7', 8), ('TEST ECX,ECX', None)])
def test_every_way_to_the_table_needs_a_comparison(second, count):
    blocks = [
        (['TEST EBX,EBX', 'JZ'], {'fall': 1, 'cond': 2}),
        (['CMP ECX,5', 'JA'], {'cond': 3, 'fall': 4}),
        ([second, 'JBE'], {'cond': 4, 'fall': 3}),
        (['RET'], {}),
        (READ, {}),
    ]
    assert allowed(*blocks) == count


def test_a_loop_back_to_the_table_adds_nothing(tmp_path):
    """The way around writes no index. The way in passes the comparison."""
    front, stop = (['CMP ECX,5', 'JA'], {'cond': 3, 'fall': 2}), (['RET'], {})
    around = (['TEST EBX,EBX', 'JNZ'], {'fall': 4, 'cond': 2})
    assert allowed((['NOP'], {'fall': 1}), front, around, stop, (READ, {})) == 6


def test_the_entry_of_the_function_has_no_comparison_in_front():
    assert allowed((READ, {'switch': 0})) is None


def test_the_walk_ends_after_a_bounded_number_of_instructions():
    walk, size = walk_of(*checked(['CMP ECX,5', 'JA'], ['MOV EBX,EBP'] * MAX_STEPS + READ))
    ((read,), _complete), seen = walk.table_reads(size - 1), []
    walk.spend = seen.append
    assert walk.cases(read, 4) is None and sum(seen) <= MAX_STEPS + 1


def test_the_target_can_be_loaded_in_another_block():
    """`goto *t` behind two tables: both reads are found, and neither is the only one."""
    blocks = [
        (['TEST EBX,EBX', 'JZ'], {'fall': 1, 'cond': 2}),
        (['MOV RAX,[RDX + RCX*8]', 'JMP'], {'jump': 3}),
        (['MOV RAX,[RBX + RCX*8]'], {'fall': 3}),
        (['JMP RAX'], {}),
    ]
    walk, size = walk_of(*blocks)
    reads, complete = walk.table_reads(size - 1)
    assert complete and [read.at for read in reads] == [2, 4]


def test_a_jump_back_over_another_computed_jump_ends_at_its_read():
    """An extractor that reads the table of block 1 too far takes the jump of block 4 for one more target. `JMP RAX`
    counted as a write to RAX, so the walk passed the read and ran on until it was cut off."""
    front = ['MOV R8,R9'] * MAX_STEPS
    blocks = [
        ([*front, 'CMP ECX,5', 'JA'], {'fall': 1, 'cond': 2}),
        (['MOVSXD RAX,[RBX + RCX*4]', 'ADD RAX,RBX', 'JMP RAX'], {'switch': 4}),
        (['NOP'], {'fall': 3}),
        (['MOVSXD RAX,[RDX + RCX*4]'], {'fall': 4}),
        (['ADD RAX,RDX', 'JMP RAX'], {}),
    ]
    walk, size = walk_of(*blocks)
    reads, complete = walk.table_reads(size - 1)
    assert complete and [read.at - len(front) for read in reads] == [2, 6]


@pytest.mark.parametrize(
    'code',
    [
        ['MOV RAX,[RCX]', 'JMP RAX'],
        ['MOV RAX,[RDX + RCX*8]', 'MOV RAX,[RAX + 8]', 'JMP RAX'],
        ['MOV RAX,[RDX + RCX*8]', 'CALL', 'JMP RAX'],
        ['LEA RAX,[RDX + RCX*8]', 'JMP RAX'],
        ['JMP [RCX + 24]'],
        ['JMP RCX'],
    ],
)
def test_a_target_that_is_not_read_by_index_has_no_table(code):
    walk, size = walk_of((code, {}))
    assert walk.table_reads(size - 1) == ([], True)
