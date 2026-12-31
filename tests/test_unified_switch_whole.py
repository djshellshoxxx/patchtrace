"""When a jump table counts as completely read (SPEC-31 03 s12.10, "Completely read"; 05 s2.5).

Each test leaves out one thing that ingest has to know: a way that gives the jump its target, the number that
belongs to the index of this very read, an entry behind the start of another table, a target that Ghidra listed.
Two builds with another case there must never be proved equal. The shapes are those of mingw-w64 GCC and clang (MSVC
target) in records of real Ghidra 12.0.4; the machine code and the records here are hand-built after them."""

from __future__ import annotations

import random
import struct

import pytest
from test_unified_switch_bounds import READ, allowed, checked, walk_of
from test_unified_switch_ends import PROVED, outcome
from test_unified_switch_gaps import CHANGED, FRONTS, LOAD, OPS, SWAPPED, check, side, stored, structs
from test_unified_switch_start import SECOND, TAIL
from test_unified_switch_tables import NAMES, READERS, assert_not_compared, entries
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import BASE, assemble, function

from patchtrace.unified.ir.index_bound import MAX_WRITERS, scale
from patchtrace.unified.ir.switches import ADDRESSES, MAX_ENTRIES, OFFSETS, RVAS, SIGHT, End, Tables, settle

BOTH = ('review', None, ('cfg',), ('switch-not-compared',))


def exchanged(table, one: int, two: int) -> list:
    out = [*table]
    out[one], out[two] = out[two], out[one]
    assert out != [*table]
    return out


def assert_never_equal(r) -> None:
    """The row names the change, or it says that not all cases could be compared."""
    assert (r.facts.verdict, r.facts.proof) == ('review', None)
    assert 'cfg' in r.row.change_classes or 'switch-not-compared' in r.facts.limits_hit


# --- the table of another jump begins inside this one -------------------------------------------------------

WHOLE = NAMES * 4  # `static void *L[16]`


def inner(second: list, *, first: tuple = (('and_ri', 'ECX', 15),), jump: tuple = ()) -> list:
    """`goto *L[k & 15]` and, elsewhere in the function, a jump that reads a part of the same array."""
    jump = jump or ('switch_mem', 'RBX', 'RCX', NAMES)
    return [*LOAD, ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'inner'), *first, jump, ('label', 'inner'), *second, *TAIL]


PART = [('and_ri', 'ECX', 3), ('switch_mem', 'RBX', 'RCX', NAMES, (), 40)]  # `goto *L[(k & 3) + 5]`


def test_a_table_goes_on_behind_the_part_that_another_jump_reads(tmp_path):
    """The table of the second jump begins at entry 5 and ends at entry 8. The first one was cut at entry 5, and the
    entries 9 to 15 stood in no table: a pair with two of them exchanged was `UNCH/1`."""
    body = inner(PART)
    first = side(tmp_path, 'first', body, WHOLE, stamp=9)
    assert stored(first) == [(list(WHOLE), 5), (list(WHOLE[5:9]), None)]
    check(tmp_path, body, WHOLE, exchanged(WHOLE, 9, 11), None)


@pytest.mark.parametrize(('one', 'two', 'expected'), [(1, 2, CHANGED), (6, 7, BOTH)], ids=['in-front', 'in-both'])
def test_a_change_in_front_of_that_part_or_inside_is_named(tmp_path, one, two, expected):
    check(tmp_path, inner(PART), WHOLE, exchanged(WHOLE, one, two), expected)


def test_a_table_without_a_number_goes_on_behind_the_part_too(tmp_path):
    body = inner(PART, first=())
    assert [len(names) for names, _sure in stored(side(tmp_path, 'first', body, WHOLE, stamp=9))] == [16, 4]
    check(tmp_path, body, WHOLE, exchanged(WHOLE, 9, 11), None)


def test_a_table_ends_at_another_one_that_holds_all_the_rest(tmp_path):
    """`goto *L[(k & 7) + 8]` reads all entries behind number 7, so the change is named once."""
    body = inner([('and_ri', 'ECX', 7), ('switch_mem', 'RBX', 'RCX', NAMES, (), 64)])
    first = side(tmp_path, 'first', body, WHOLE, stamp=9)
    assert [len(names) for names, _sure in stored(first)] == [8, 8]
    check(tmp_path, body, WHOLE, exchanged(WHOLE, 9, 11), CHANGED, ' ; entry 1 of its jump table: ')


def test_the_part_can_lie_in_another_field(tmp_path):
    """`struct {void *run, *next;} ops[16]`: the second jump reads `next` from entry 5 on."""
    body = inner(
        [('and_ri', 'ECX', 3), ('shl_ri64', 'RCX', 4), ('switch_mem', 'RBX', 'RCX', NAMES, (), 88, 1)],
        first=(('and_ri', 'ECX', 15), ('shl_ri64', 'RCX', 4)),
        jump=('switch_mem', 'RBX', 'RCX', NAMES, (), 0, 1),
    )
    old = [name for name in WHOLE for _field in range(2)]
    assert [len(names) for names, _sure in stored(side(tmp_path, 'first', body, old, stamp=9))] == [16, 4]
    check(tmp_path, body, old, exchanged(old, 2 * 9, 2 * 11), None)


@pytest.mark.parametrize('form', ['rvas', 'offsets'])
def test_a_table_of_4_bytes_can_be_shared_too(tmp_path, form):
    """The offsets count from the array, whatever the number in the operand is."""
    if form == 'rvas':
        load = [('lea_g', 'RBX', 0)]
        jumps = [[('load_tab', 'EAX', 'RBX', 'RCX', DATA_RVA + shift, ())] for shift in (0, 20)]
    else:
        load = [('lea_g', 'RBX', DATA_RVA)]
        jumps = [[('load_rel', 'RAX', 'RBX', 'RCX')], [('add_ri64', 'RCX', 5), ('load_rel', 'RAX', 'RBX', 'RCX')]]
    last = [('add_rr64', 'RAX', 'RBX'), ('switch_jmp', 'RAX', NAMES)]
    body = [
        *load, ('label', 'again'), ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'inner'), ('and_ri', 'ECX', 15),
        *jumps[0], *last, ('label', 'inner'), ('and_ri', 'ECX', 3), *jumps[1], *last, *TAIL,
    ]  # fmt: skip
    old, new, same = (
        Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, data=entries(form, order, body, TEXT), others=READERS)
        for stamp, order in enumerate((WHOLE, exchanged(WHOLE, 9, 11), WHOLE))
    )
    assert_never_equal(compare(tmp_path, old, new))
    (tmp_path / 'result').rename(tmp_path / 'before')
    assert outcome(compare(tmp_path, old, same)) == PROVED


def cold(tmp_path, label: str, order, stamp: int) -> Side:
    """`f` and `f.cold`: GCC moves the block with the second jump away, and Ghidra makes a function of it."""
    body = [*LOAD, ('and_ri', 'ECX', 15), ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    labels = assemble(TEXT, body, {})[1]
    code = [('lea_g', 'RBX', DATA_RVA), ('and_ri', 'ECX', 3),
            ('switch_mem', 'RBX', 'RCX', tuple(labels[name] for name in NAMES), (), 40)]  # fmt: skip
    data = struct.pack('<16Q', *(BASE + labels[name] for name in order))
    part = function(TEXT + 0x100, code, name='f.cold', sym={})
    return Side(tmp_path, label, body, b'', stamp=stamp, data=data, others=(part, *READERS))


def test_a_table_goes_on_behind_the_part_that_another_function_reads(tmp_path):
    """The table of the other function is compared in the row of that function."""
    old = cold(tmp_path, 'old', WHOLE, 0)
    assert stored(old) == [(list(WHOLE), 5)]
    assert_not_compared(compare(tmp_path, old, cold(tmp_path, 'new', exchanged(WHOLE, 9, 11), 1)))
    (tmp_path / 'result').rename(tmp_path / 'before')
    assert outcome(compare(tmp_path, old, cold(tmp_path, 'same', WHOLE, 2))) == PROVED


def end(own: int, sure: int | None = None) -> End:
    """16 entries of 8 bytes at 0x1000, all of them within the number and targets of the jump."""
    return End(0x1000, 8, 16, 16, 16, sure, 0, own, ADDRESSES)


@pytest.mark.parametrize(
    ('own', 'starts', 'found'),
    [
        (16, [0x1028], (16, 5)),  # another table begins at entry 5, and entry 15 leads into the function
        (5, [0x1028], (5, 5)),  # nothing behind it does
        (9, [0x1028, 0x1040, 0x1048, 0x1050], (9, 5)),  # the first one behind the last own case ends the table
        (9, [0x1028, 0x1040, 0x1060], (12, 5)),
        (16, [0x1080], (16, None)),
    ],
)
def test_the_next_table_never_cuts_off_a_case_of_this_one(own, starts, found):
    assert settle(end(own), starts, alone=True) == found


@pytest.mark.parametrize(
    ('others', 'form', 'found'),
    [
        ([(0x1028, 7, ADDRESSES)], ADDRESSES, (16, 5)),
        ([(0x1028, 7, RVAS)], ADDRESSES, (5, 5)),  # no array holds entries of two forms
        ([(0x1028, 7, OFFSETS), (0x1030, 7, ADDRESSES)], OFFSETS, (5, 5)),  # offsets count from their own table
        ([(0x1028, 1, ADDRESSES)], ADDRESSES, (16, None)),  # the function itself has looked at that one
        ([(0x1028, 1, ADDRESSES), (0x1030, 7, ADDRESSES)], ADDRESSES, (16, 6)),
        ([(0x1080, 1, ADDRESSES)], ADDRESSES, (16, None)),
    ],
)
def test_only_the_tables_of_other_functions_are_new_at_the_end(others, form, found):
    tables = Tables([(0x1000, 1, form), *others])
    assert tables.settle(end(16)._replace(form=form), 1, alone=True) == found


# --- every way to the jump ----------------------------------------------------------------------------------


def ways(count: int, other: int) -> list:
    """`count` ways compute the address of the entry, one of them in another table, and share `JMP [RAX]`."""
    body = [('lea_g', 'RBX', DATA_RVA + 0x80), ('lea_g', 'RSI', DATA_RVA), ('label', 'again')]
    for way in range(count):
        table = 'RSI' if way == other else 'RBX'
        body += [
            ('cmp_ri', 'EDX', way + 20), ('jcc', 'NZ', f'next{way}'), ('and_ri', 'ECX', 7),
            ('lea_x', 'RAX', table, 'RCX', 8), ('jmp', 'go'), ('label', f'next{way}'),
        ]  # fmt: skip
    return [*body, ('and_ri', 'ECX', 7), ('lea_x', 'RAX', 'RBX', 'RCX', 8), ('label', 'go'),
            ('switch_ptr', 'RAX', NAMES), *TAIL]  # fmt: skip


@pytest.mark.parametrize('other', [0, 3, 11])
def test_more_ways_than_are_followed_make_the_jump_unread(tmp_path, other):
    """The set of the instructions that give RAX its value ends at `MAX_WRITERS`. What was cut off was not looked at,
    and the table of that way changed without a word."""
    assert MAX_WRITERS < 12
    body = ways(12, other)
    old, new = (side(tmp_path, name, body, [*first, *[0] * 8, *OPS], stamp=stamp)
                for stamp, (name, first) in enumerate((('old', OPS), ('new', SWAPPED))))  # fmt: skip
    assert stored(old) == [] and [block.tables for block in old.reader.blocks(0) if block.tables is not None] == [()]
    assert_not_compared(compare(tmp_path, old, new))


@pytest.mark.parametrize('count', [MAX_WRITERS - 1, MAX_WRITERS, 40])
def test_the_ways_to_a_computed_address_are_all_known_or_none_is(count):
    blocks = [code for at in range(count) for code in (
        (['JZ'], {'fall': 2 * at + 1, 'cond': 2 * at + 2}),
        ([f'LEA RAX,[RBX + RCX*8 + {8 * at + 8}]', 'JMP'], {'jump': 2 * count + 1}))]  # fmt: skip
    walk, size = walk_of(*blocks, (['LEA RAX,[RBX + RCX*8]'], {'fall': 2 * count + 1}), (['JMP [RAX]'], {}))
    reads, complete = walk.table_reads(size - 1)
    assert [read.op is None for read in reads] == ([False] * (count + 1) if count < MAX_WRITERS else [True])
    assert complete


def test_more_ways_than_are_followed_do_not_hide_a_table_of_bytes():
    """Whether the base of the byte read is still that of the table read is not known behind a cut set."""
    count = MAX_WRITERS + 4
    blocks = [code for at in range(count) for code in (
        (['JZ'], {'fall': 2 * at + 1, 'cond': 2 * at + 2}), (['MOV RBX,RSI', 'JMP'], {'jump': 2 * count + 1}))]  # fmt: skip
    walk, size = walk_of(*blocks, (['NOP'], {'fall': 2 * count + 1}), (['NOP', 'JMP RAX'], {}))
    assert len(walk.writers(size - 1, 'RBX')) > MAX_WRITERS
    assert not walk.keeps('RBX', size - 2, size - 1)


def two_ways(first: list, second: list, jump: str) -> tuple:
    return (
        (['TEST EBX,EBX', 'JZ'], {'fall': 1, 'cond': 2}), ([*first, 'JMP'], {'jump': 3}), (second, {'fall': 3}),
        ([jump], {}),
    )  # fmt: skip


@pytest.mark.parametrize(
    'other',
    [
        ['MOV RAX,[RSI + 8]'],
        ['CALL'],
        ['NOP'],  # what the function got from outside
        ['MUL RCX'],
        ['MOV AL,1'],
        ['XCHG RAX,RCX'],
        ['SUB RAX,RCX'],
    ],
)
def test_a_way_whose_value_is_not_known_makes_the_reads_incomplete(other):
    """The other way reads its entry from a table. This one can do so, too, and nothing says from which."""
    entry = two_ways(['MOV RAX,[RBX + RCX*8]'], other, 'JMP RAX')
    address = two_ways(['LEA RAX,[RBX + RCX*8]'], other, 'JMP [RAX]')
    for blocks in (entry, address):
        walk, size = walk_of(*blocks)
        reads, complete = walk.table_reads(size - 1)
        assert not complete or any(read.op is None for read in reads), blocks


@pytest.mark.parametrize('code', [['MUL RSI'], ['XCHG RSI,RAX'], ['CALL'], ['MOV AL,1']])
def test_an_instruction_between_the_read_and_the_jump_can_change_the_target(code):
    walk, size = walk_of((['MOV RAX,[RBX + RCX*8]', *code, 'JMP RAX'], {}))
    assert walk.table_reads(size - 1) == ([], True)


def test_a_conditional_move_has_two_ways():
    walk, size = walk_of((['MOV RCX,[RBX + RDX*8]', 'MOV RAX,[RSI + RDX*8]', 'CMOVNZ RAX,RCX', 'JMP RAX'], {}))
    reads, complete = walk.table_reads(size - 1)
    assert complete and [read.at for read in reads] == [0, 1]


def test_two_ways_can_compute_the_same_address():
    """They count from one instruction. It was a `TypeError`, and before that a pointer that moves over the table."""
    walk, size = walk_of(
        (['LEA RDX,[RBX + RCX*8]', 'JZ'], {'fall': 1, 'cond': 2}), (['MOV RAX,RDX', 'JMP'], {'jump': 3}),
        (['MOV RAX,RDX'], {'fall': 3}), (['MOV RCX,[RAX]', 'JMP RCX'], {}),
    )  # fmt: skip
    (read,), complete = walk.table_reads(size - 1)
    assert complete and read.at == 0


@pytest.mark.parametrize('sum_', ['ADD RAX,RDX', 'LEA RAX,[RAX + RDX*1]', 'LEA RAX,[RDX + RAX*1]'])
def test_the_base_that_is_added_to_the_entry_can_come_from_anywhere(sum_):
    walk, size = walk_of((['MOVSXD RAX,[RBX + RCX*4]', 'MOV RDX,[RSP + 32]', sum_, 'JMP RAX'], {}))
    (read,), complete = walk.table_reads(size - 1)
    assert complete and read.at == 0


def test_the_table_of_the_other_source_of_a_conditional_move_is_compared(tmp_path):
    """`p = a ? A[i] : B[i]; goto *p;`: the read nearest to the jump was taken for the only one."""
    load = [('lea_x', 'RAX', 'RBX', 'RCX', 8), ('load_m64', 'RAX', 'RAX', 0),
            ('lea_x', 'RDI', 'RSI', 'RCX', 8), ('load_m64', 'RDI', 'RDI', 0)]  # fmt: skip
    body = [('lea_g', 'RBX', DATA_RVA), ('lea_g', 'RSI', SECOND), ('label', 'again'), ('and_ri', 'ECX', 7), *load,
            ('cmp_ri', 'EDX', 3), ('cmov64', 'Z', 'RAX', 'RDI'), ('switch_jmp', 'RAX', NAMES), *TAIL]  # fmt: skip
    old, new, same = (
        side(tmp_path, f'side{stamp}', body, [*first, *[0] * 24, *OPS], stamp=stamp)
        for stamp, first in enumerate((OPS, SWAPPED, OPS))
    )
    assert_never_equal(compare(tmp_path, old, new))
    (tmp_path / 'result').rename(tmp_path / 'before')
    assert outcome(compare(tmp_path, old, same)) == PROVED


# --- a value that lies on the stack -------------------------------------------------------------------------


@pytest.mark.parametrize(
    'code',
    [
        ['MOV [RSP + 32],RAX', 'MOV RAX,[RSP + 32]', 'JMP RAX'],
        ['MOV [RSP + 32],RAX', 'JMP [RSP + 32]'],
        ['MOV [RSP + 40],RDX', 'MOV RAX,[RSP + 40]', 'MOV RAX,[RAX + 8]', 'JMP RAX'],
        ['MOV [RSP + 40],RDX', 'MOV RAX,[RSP + 40]', 'JMP [RAX + 8]'],
        ['MOV RBP,RSP', 'MOV [RBP + -16],RDX', 'MOV RAX,[RBP + -16]', 'MOV RAX,[RAX + 8]', 'JMP RAX'],
        ['LEA RBP,[RSP + 128]', 'MOV [RBP + -16],RAX', 'MOV RAX,[RBP + -16]', 'JMP RAX'],
        ['LEA R11,[RSP + 128]', 'MOV [R11 + -16],RAX', 'MOV RAX,[R11 + -16]', 'JMP RAX'],
    ],
)
def test_a_value_from_the_stack_is_a_read_that_is_not_understood(code):
    """The function stored it there itself, and the walk does not follow it to that place."""
    walk, size = walk_of((code, {}))
    (read,), complete = walk.table_reads(size - 1)
    assert complete and not scale(read.op)


@pytest.mark.parametrize('code', [['MOV RAX,[RBP + 8]', 'JMP RAX'], ['MOV RBP,RCX', 'MOV RAX,[RBP + 8]', 'JMP RAX']])
def test_a_value_from_any_other_place_is_a_pointer(code):
    walk, size = walk_of((code, {}))
    assert walk.table_reads(size - 1) == ([], True)


@pytest.mark.parametrize('spilled', ['entry', 'pointer'])
@pytest.mark.parametrize('targets', [NAMES, ()], ids=['listed', 'none'])
def test_a_jump_table_is_not_overlooked_when_its_entry_goes_over_the_stack(tmp_path, spilled, targets):
    """Without optimisation the compilers store everything. Ghidra finds no target of such a jump, and with a pointer
    to the entry on the stack it counted as an indirect tail call: the pair was `UNCH/1`."""
    way = {
        'entry': [('load_m64', 'RAX', 'RAX', 0), ('store_s64', 40, 'RAX'), ('load_s64', 'RAX', 40)],
        'pointer': [('store_s64', 40, 'RAX'), ('load_s64', 'RAX', 40), ('load_m64', 'RAX', 'RAX', 0)],
    }[spilled]
    body = [
        ('label', 'again'), ('and_ri', 'ECX', 7), ('lea_g', 'RBX', DATA_RVA), ('lea_x', 'RAX', 'RBX', 'RCX', 8), *way,
        ('switch_jmp', 'RAX', targets), *TAIL,
    ]  # fmt: skip
    old, new = (side(tmp_path, f'side{stamp}', body, table, stamp=stamp) for stamp, table in enumerate((OPS, SWAPPED)))
    assert_never_equal(compare(tmp_path, old, new))


# --- the number of cases ------------------------------------------------------------------------------------


@pytest.mark.parametrize(('front', 'sure'), [([('cmp_s8', 32, 7)], 4), ([], 4)], ids=['byte', 'none'])
def test_a_multiple_of_a_value_in_memory_is_none_of_the_register(tmp_path, front, sure):
    """`ops[ring[i] & 7]` with structs of 24 bytes: `IMUL RAX,qword ptr [RSP + 0x20],24` does not read RAX. Its old
    value `x * 8`, with a mask, gave a table of 2 entries that lie 192 bytes apart."""
    before = [('and_ri', 'EAX', 1), ('shl_ri64', 'RAX', 3), *front, *([('jcc', 'A', 'other')] if front else [])]
    body = [*LOAD, *before, ('imul_s64', 'RAX', 32, 24), ('switch_mem', 'RBX', 'RAX', NAMES, (), 0, 1), *TAIL]
    old, new = structs(OPS, 24, 0), structs(SWAPPED, 24, 0)
    assert stored(side(tmp_path, 'first', body, old, stamp=9)) == [(list(OPS), sure)]
    check(tmp_path, body, old, new, None)


@pytest.mark.parametrize(
    ('front', 'code', 'step', 'count'),
    [
        (['SHL RAX,3'], ['IMUL RAX,[RSP + 32],24'], 24, None),
        (['CMP [RSP + 32],7', 'JA'], ['IMUL RAX,[RSP + 32],24'], 24, 8),
        (['CMP RAX,7', 'JA'], ['IMUL RAX,[RSP + 32],24'], 24, None),
        (['CMP RDI,7', 'JA'], ['IMUL RAX,RDI,24'], 24, 8),
        (['CMP RAX,7', 'JA'], ['IMUL RAX,24'], 24, 8),
    ],
)
def test_the_number_belongs_to_what_is_multiplied(front, code, step, count):
    front = front if 'JA' in front else [*front, 'JZ']
    walk, size = walk_of(*checked(front, [*code, 'JMP [RBX + RAX*1]']))
    (read,), complete = walk.table_reads(size - 1)
    assert complete and [number.step for number in walk.numbers(read)][-1] == step
    assert walk.cases(read, 24) == count


@pytest.mark.parametrize(
    ('front', 'copy', 'count'),
    [
        ('CMP CL,127', 'MOVSX RCX,CL', 128),
        ('CMP CL,128', 'MOVSX RCX,CL', None),  # the last one of 129 values is -128
        ('CMP CL,200', 'MOVZX ECX,CL', 201),
        ('CMP CX,40000', 'MOVSX RCX,CX', None),
        ('CMP CX,300', 'MOVSX ECX,CX', 301),
        ('CMP ECX,300', 'MOVSXD RCX,ECX', 301),
    ],
)
def test_a_number_that_becomes_negative_has_no_bound(front, copy, count):
    assert allowed(*checked([front, 'JA'], [copy, *READ])) == count


@pytest.mark.parametrize(
    ('store', 'count'), [('MOV [RSP + 8],ECX', 6), ('MOV [RSP + 8],CL', None), ('MOV [RSP + 8],CX', None)]
)
def test_a_part_of_a_slot_does_not_bound_all_of_it(store, count):
    """The upper bytes of the slot are what stood there before."""
    front = f'CMP {store.rpartition(",")[2]},5'
    assert allowed(*checked([front, 'JA'], [store, 'MOV ECX,[RSP + 8]', *READ])) == count


@pytest.mark.parametrize(
    ('compared', 'loaded', 'count'),
    [
        ('807c240805', '8b4c2408', None),  # CMP byte ptr [RSP+8],5; MOV ECX,dword ptr [RSP+8]
        ('66837c240805', '8b4c2408', None),
        ('837c240805', '8b4c2408', 6),
        ('48837c240805', '8b4c2408', 6),
        ('807c240805', '0fb64c2408', 6),  # MOVZX ECX,byte ptr [RSP+8]
        ('837c240805', '0fb64c2408', 6),
        ('807c240805', '0fb74c2408', None),
        ('66837c240805', '0fb74c2408', 6),
        ('41807c240805', '8b4c2408', None),  # with a REX prefix
    ],
)
def test_the_comparison_of_a_byte_in_memory_bounds_no_more_than_the_byte(compared, loaded, count):
    """The operands of the record are equal. Only the bytes of the instructions tell the widths."""
    load = 'MOVZX' if loaded.startswith('0f') else 'MOV'
    walk, size = walk_of(*checked(['CMP [RSP + 8],5', 'JA'], [f'{load} ECX,[RSP + 8]', *READ]))
    raw, at, texts = bytearray(), 0, walk.record.texts
    codes = {texts.index('CMP [RSP + 8],5'): compared, texts.index(f'{load} ECX,[RSP + 8]'): loaded}
    for number, insn in enumerate(walk.record.insns):
        code = bytes.fromhex(codes.get(number, '90'))
        walk.record.insns[number] = insn._replace(off=at, length=len(code))
        raw += code
        at += len(code)
    walk.record.raw = bytes(raw)
    (read,), _complete = walk.table_reads(size - 1)
    assert walk.cases(read, 4) == count


def test_a_displacement_counts_when_the_base_is_loaded_from_the_stack(tmp_path):
    """`MOVSXD RAX,[RBX + RCX*4 + 0x10]` with 8 numbers reads the entries 4 to 11 of the table in RBX."""
    order = NAMES * 3
    body = [
        ('lea_g', 'RBX', DATA_RVA), ('store_s64', 32, 'RBX'), ('load_s64', 'RBX', 32), ('label', 'again'),
        ('and_ri', 'ECX', 7), ('load_tab', 'EAX', 'RBX', 'RCX', 16, ()), ('add_rr64', 'RAX', 'RBX'),
        ('switch_jmp', 'RAX', NAMES), *TAIL,
    ]  # fmt: skip
    old, new = (
        Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, data=entries('offsets', table, body, TEXT), others=READERS)
        for stamp, table in enumerate((order, exchanged(order, 8, 11)))
    )
    assert_never_equal(compare(tmp_path, old, new))


# --- every target that Ghidra listed ------------------------------------------------------------------------


def test_a_listed_target_far_behind_the_number_is_looked_for(tmp_path):
    """The number says 4, and Ghidra found a target that only entry 6 leads to. Entry 5 leads to no target."""
    body = [*LOAD, ('and_ri', 'ECX', 3), ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    old = ['zero', 'one', 'two', 'zero', 'one', 7, 'other', 'one']
    first = stored(side(tmp_path, 'first', body, old, stamp=9))
    assert first == [(['zero', 'one', 'two', 'zero', 'one', None, 'other'], 4)]
    check(tmp_path, body, old, exchanged(old, 4, 6), None)


@pytest.mark.parametrize('front', ['check', 'none'])
def test_a_listed_target_that_no_entry_leads_to_proves_nothing(tmp_path, front):
    """Another table can lead there. With a number the cases that were read are compared all the same."""
    body = [*LOAD, *FRONTS[front], ('switch_mem', 'RBX', 'RCX', (*NAMES, 'again')), *TAIL]
    old, new, same = (side(tmp_path, f'side{stamp}', body, list(table), stamp=stamp)
                      for stamp, table in enumerate((OPS, SWAPPED, OPS)))  # fmt: skip
    changed = compare(tmp_path, old, new)
    if front == 'check':
        assert outcome(changed) == BOTH and ' ; entry 4 of ' in changed.facts.deltas[0].old
    else:
        assert_not_compared(changed)
    (tmp_path / 'result').rename(tmp_path / 'before')
    assert_not_compared(compare(tmp_path, old, same))


def test_a_target_that_ghidra_read_from_the_next_table_is_explained(tmp_path):
    """The mask allows 4 cases, and the table of the other jump begins behind them. `other` stands only there."""
    body = [
        *LOAD, ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'inner'), ('and_ri', 'ECX', 3), ('switch_mem', 'RBX', 'RCX', NAMES),
        ('label', 'inner'), ('and_ri', 'ECX', 3), ('switch_mem', 'RBX', 'RCX', NAMES[2:], (), 32), *TAIL,
    ]  # fmt: skip
    old = ['zero', 'one', 'two', 'zero', 'two', 'other', 'two', 'two']
    first = stored(side(tmp_path, 'first', body, old, stamp=9))
    assert [len(names) for names, _sure in first] == [4, 4]
    check(tmp_path, body, old, exchanged(old, 0, 1), CHANGED, ' ; entry 0 of ')


# --- an index below 0 ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(('front', 'read'), [(['zero', 'one'], False), ([7, 7], True)], ids=['own', 'other-data'])
def test_what_stands_in_front_of_the_table_in_front_counts_too(tmp_path, front, read):
    """`goto *L[(k & 7) + 2]` and `goto *L[i + 10]` without a check of `i`, which can be -10. The entry in front of
    number 10 is one of the first jump, and entry 0 is a case all the same."""
    body = [
        ('lea_g', 'RBX', DATA_RVA), ('label', 'again'), ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'inner'),
        ('and_ri', 'ECX', 7), ('switch_mem', 'RBX', 'RCX', NAMES, (), 16),
        ('label', 'inner'), ('switch_mem', 'RBX', 'RCX', NAMES, (), 80), *TAIL,
    ]  # fmt: skip
    old, new = [*front, *OPS, *OPS], [*front[::-1], *OPS, *OPS]
    found = side(tmp_path, 'first', body, old, stamp=9)
    assert [len(block.tables) for block in found.reader.blocks(0) if block.tables is not None] == [1, int(read)]
    if read:
        check(tmp_path, body, old, new, PROVED)
    else:
        assert_not_compared(compare(tmp_path, found, side(tmp_path, 'new', body, new)))


@pytest.mark.parametrize('empty', [3, 40, SIGHT - 8])
def test_empty_entries_in_front_do_not_end_the_search_for_a_case(tmp_path, empty):
    """`static void *L[] = {[0] = &&zero, &&one, [n] = ..}; goto *L[i + n]` without a check of `i`."""
    body = [('lea_g', 'RBX', DATA_RVA + 8 * (empty + 2)), ('label', 'again'), ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    old, new = ([*front, *[0] * empty, *OPS] for front in (['zero', 'one'], ['one', 'zero']))
    assert_not_compared(compare(tmp_path, side(tmp_path, 'old', body, old), side(tmp_path, 'new', body, new, stamp=1)))


@pytest.mark.parametrize('empty', [3, 9, SIGHT - 1])
def test_a_jump_without_targets_can_have_a_table_that_begins_with_empty_entries(tmp_path, empty):
    """`static void *L[] = {[9] = &&zero, ..}`: such an array counted as one of data, and the pair was `UNCH/1`."""
    body = [*LOAD, ('switch_mem', 'RBX', 'RCX', ()), *TAIL]
    old, new = ([*[0] * empty, *table] for table in (OPS, SWAPPED))
    assert_not_compared(compare(tmp_path, side(tmp_path, 'old', body, old), side(tmp_path, 'new', body, new, stamp=1)))


# --- a table of bytes ---------------------------------------------------------------------------------------


def test_a_table_of_bytes_in_another_block_is_not_overlooked(tmp_path):
    """Two ways select the entry through a table of bytes each. The table of targets alone does not say which case
    goes where."""
    body = [
        ('lea_g', 'RBX', 0), ('label', 'again'), ('and_ri', 'ECX', 7), ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'second'),
        ('load_byte_tab', 'EAX', 'RBX', 'RCX', DATA_RVA + 16), ('jmp', 'go'),
        ('label', 'second'), ('load_byte_tab', 'EAX', 'RBX', 'RCX', DATA_RVA + 24),
        ('label', 'go'), ('load_tab', 'EAX', 'RBX', 'RAX', DATA_RVA), ('add_rr64', 'RAX', 'RBX'),
        ('switch_jmp', 'RAX', NAMES), *TAIL,
    ]  # fmt: skip
    table = entries('rvas', NAMES, body, TEXT)
    old, new = (
        Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, data=table + bytes(select) + bytes((3, 2, 1, 0) * 2),
             others=READERS)
        for stamp, select in enumerate(((0, 1, 2, 3, 2, 1, 0, 3), (1, 0, 2, 3, 2, 1, 0, 3)))
    )  # fmt: skip
    assert_not_compared(compare(tmp_path, old, new))


# --- an address that nothing in the function gives ----------------------------------------------------------


def test_a_base_from_memory_can_be_a_table_that_the_function_does_not_name(tmp_path):
    """`static void **modes[] = {A, B}; goto *modes[m][i];` beside `goto *A[i]`: A leads to all targets of both jumps,
    and nothing in the function names B."""
    body = [
        ('lea_g', 'RBX', DATA_RVA + 128), ('label', 'again'), ('and_ri', 'ECX', 7), ('cmp_ri', 'EDX', 3),
        ('jcc', 'Z', 'second'), ('switch_mem', 'RBX', 'RCX', NAMES), ('label', 'second'), ('load_m64', 'RSI', 'RDI', 8),
        ('switch_mem', 'RSI', 'RCX', NAMES), *TAIL,
    ]  # fmt: skip
    old, new = (side(tmp_path, f'side{stamp}', body, [*table, *[7] * 8, *OPS], stamp=stamp)
                for stamp, table in enumerate((OPS, SWAPPED)))  # fmt: skip
    assert_not_compared(compare(tmp_path, old, new))


def test_a_named_table_that_no_jump_is_known_to_use_is_not_overlooked(tmp_path):
    """`void **t = a ? A : B;` on the stack: A leads to all targets of the jump. B leads to one of them only, and so
    it was no candidate."""
    body = [
        ('lea_g', 'RBX', DATA_RVA + 128), ('lea_g', 'RSI', DATA_RVA), ('cmp_ri', 'EDX', 3), ('cmov64', 'Z', 'RBX', 'RSI'),
        ('store_s64', 32, 'RBX'), ('label', 'again'), ('and_ri', 'ECX', 7), ('load_s64', 'RBX', 32),
        ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL,
    ]  # fmt: skip
    old, new = (side(tmp_path, f'side{stamp}', body, [*[name] * 8, *[7] * 8, *OPS], stamp=stamp)
                for stamp, name in enumerate(('one', 'two')))  # fmt: skip
    assert_never_equal(compare(tmp_path, old, new))


def test_a_field_of_a_struct_is_not_overlooked_when_the_base_is_not_known(tmp_path):
    """`struct {void *run, *next;} ops[8]; goto **(void **)((char *)ops + field + 16 * i);`: the function names the
    array, and the other field lies 8 bytes behind it."""
    body = [
        ('lea_g', 'RBX', DATA_RVA), ('add_rr64', 'RBX', 'RSI'), ('label', 'again'), ('and_ri', 'ECX', 7),
        ('shl_ri64', 'RCX', 4), ('switch_mem', 'RBX', 'RCX', NAMES, (), 0, 1), *TAIL,
    ]  # fmt: skip
    old, new, same = (
        side(tmp_path, f'side{stamp}', body, [name for pair in zip(OPS, field, strict=True) for name in pair], stamp=stamp)
        for stamp, field in enumerate((OPS, SWAPPED, OPS))
    )
    assert_never_equal(compare(tmp_path, old, new))
    (tmp_path / 'result').rename(tmp_path / 'before')
    assert outcome(compare(tmp_path, old, same)) == PROVED


# --- the end of a table without a number --------------------------------------------------------------------


def test_empty_entries_never_end_a_table(tmp_path):
    """`static void *L[] = {[0] = &&zero, .., [400] = &&one};` leaves null pointers, and nothing checks the index."""
    body = [*LOAD, ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    old = [*OPS[:6], *[0] * (SIGHT + 8), 'one', 'two']
    assert len(stored(side(tmp_path, 'first', body, old, stamp=9))[0][0]) == len(old) < MAX_ENTRIES
    check(tmp_path, body, old, exchanged(old, -1, -2), None)


# --- an array that begins with something else ---------------------------------------------------------------

FIELDS = {  # `struct {long id; void *handler; ..} ops[8]; goto *ops[i].handler`
    'operand': (16, 8, [('shl_ri64', 'RCX', 4), ('switch_mem', 'RBX', 'RCX', None, (), 8, 1)]),
    'added': (16, 8, [('shl_ri64', 'RCX', 4), ('add_rr64', 'RCX', 'RBX'), ('switch_ptr', 'RCX', None, 8)]),
    'loaded': (16, 8, [('shl_ri64', 'RCX', 4), ('add_rr64', 'RCX', 'RBX'), ('load_m64', 'RAX', 'RCX', 8),
                       ('switch_jmp', 'RAX', None)]),
    'far': (128, 104, [('shl_ri64', 'RCX', 7), ('switch_mem', 'RBX', 'RCX', None, (), 104, 1)]),
    'over-the-stack': (128, 104, [('shl_ri64', 'RCX', 7), ('add_rr64', 'RCX', 'RBX'), ('load_m64', 'RAX', 'RCX', 104),
                                  ('store_s64', 32, 'RAX'), ('load_s64', 'RAX', 32), ('switch_jmp', 'RAX', None)]),
}  # fmt: skip


def numbered(order: tuple, size: int, field: int) -> list:
    """The other fields hold numbers, and none of them is 0."""
    return [value or 0x500 for value in structs(order, size, field)]


def behind_a_number(shape: str, targets: tuple) -> list:
    return [*LOAD, *FRONTS['mask'], *([targets if part is None else part for part in item] for item in FIELDS[shape][2])]


@pytest.mark.parametrize('targets', [(), ('two',)], ids=['no-target', 'one-target'])
@pytest.mark.parametrize('shape', sorted(FIELDS))
def test_a_table_behind_another_field_is_not_overlooked_without_its_targets(tmp_path, shape, targets):
    """The function names the array, and that begins with the number of the first struct. That leads nowhere, so the
    jump counted as a tail call through a pointer, and two builds with other handlers were `UNCH/1`."""
    size, field, _jump = FIELDS[shape]
    body = [tuple(item) for item in behind_a_number(shape, targets)] + TAIL
    old, new = (side(tmp_path, f'side{stamp}', body, numbered(order, size, field), stamp=stamp)
                for stamp, order in enumerate((OPS, SWAPPED)))  # fmt: skip
    assert_never_equal(compare(tmp_path, old, new))


@pytest.mark.parametrize('front', [[7], [7, 9, 11], [0, 7, 0]], ids=str)
@pytest.mark.parametrize('targets', [(), ('two',)], ids=['no-target', 'one-target'])
def test_a_table_that_begins_with_a_number_is_not_overlooked_without_its_targets(tmp_path, front, targets):
    body = [*LOAD, *FRONTS['mask'], ('switch_mem', 'RBX', 'RCX', targets), *TAIL]
    old, new = (side(tmp_path, f'side{stamp}', body, [*front, *order[len(front) :]], stamp=stamp)
                for stamp, order in enumerate((OPS, SWAPPED)))  # fmt: skip
    assert_never_equal(compare(tmp_path, old, new))


@pytest.mark.parametrize('shape', sorted(FIELDS))
def test_functions_behind_another_field_are_data(tmp_path, shape):
    """`return ops[i].run(x);`: no place in the array leads into the function (D-35)."""
    size, field, _jump = FIELDS[shape]
    body = [tuple(item) for item in behind_a_number(shape, ())] + TAIL
    first, second = (BASE + TEXT + at for at in (0x200, 0x220))
    old, new = (side(tmp_path, f'side{stamp}', body, numbered(order, size, field), stamp=stamp)
                for stamp, order in enumerate(((first, second) * 4, (second, first) * 4)))  # fmt: skip
    assert outcome(compare(tmp_path, old, new)) == PROVED


def test_a_named_array_of_structs_makes_a_guess_doubtful(tmp_path):
    """As `test_a_named_table_that_no_jump_is_known_to_use_is_not_overlooked`, with a number in front of the labels."""
    body = [
        ('lea_g', 'RBX', DATA_RVA + 192), ('lea_g', 'RSI', DATA_RVA), ('cmp_ri', 'EDX', 3), ('cmov64', 'Z', 'RBX', 'RSI'),
        ('store_s64', 32, 'RBX'), ('label', 'again'), ('and_ri', 'ECX', 7), ('load_s64', 'RBX', 32),
        ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL,
    ]  # fmt: skip
    old, new = (side(tmp_path, f'side{stamp}', body, [*numbered((name,) * 8, 16, 8), *[7] * 8, *OPS], stamp=stamp)
                for stamp, name in enumerate(('one', 'two')))  # fmt: skip
    assert_never_equal(compare(tmp_path, old, new))


# --- a jump without targets that reads more of a table than another one -------------------------------------

FURTHER = {
    'addresses': [('lea_g', 'RBX', DATA_RVA), ('switch_mem', 'RBX', 'RCX', None)],
    'offsets': [('lea_g', 'RBX', DATA_RVA), ('load_rel', 'RAX', 'RBX', 'RCX'), ('add_rr64', 'RAX', 'RBX'),
                ('switch_jmp', 'RAX', None)],
    'rvas': [('lea_g', 'RBX', 0), ('load_tab', 'EAX', 'RBX', 'RCX', DATA_RVA), ('add_rr64', 'RAX', 'RBX'),
             ('switch_jmp', 'RAX', None)],
}  # fmt: skip


def further(form: str, first: list, second: list) -> list:
    """Two jumps that read one table. Ghidra knows the targets of the first one only."""
    begin, *jump = FURTHER[form]
    parts = [[tuple(targets if part is None else part for part in item) for item in jump] for targets in (NAMES, ())]
    return [begin, ('label', 'again'), ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'inner'), *first, *parts[0],
            ('label', 'inner'), *second, *parts[1], *TAIL]  # fmt: skip


def sides(tmp_path, form: str, body: list, *orders: tuple) -> list[Side]:
    return [Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, data=entries(form, order, body, TEXT), others=READERS)
            for stamp, order in enumerate(orders)]  # fmt: skip


@pytest.mark.parametrize('place', [4, 9, 15])
@pytest.mark.parametrize('second', [[('and_ri', 'ECX', 15)], []], ids=['mask', 'none'])
@pytest.mark.parametrize('first', [3, 11])
@pytest.mark.parametrize('form', sorted(FURTHER))
def test_a_jump_without_targets_can_go_further_than_the_other_one(tmp_path, form, first, second, place):
    """The table of `goto *L[k & 3]` is compared for that jump. It was left out for the other one, `goto *L[k & 15]`,
    and two builds with other labels in entry 9 were `UNCH/1`."""
    body = further(form, [('and_ri', 'ECX', first)], second)
    other = [*WHOLE]
    other[place] = NAMES[NAMES.index(WHOLE[place]) - 1]
    assert_never_equal(compare(tmp_path, *sides(tmp_path, form, body, WHOLE, tuple(other))))


@pytest.mark.parametrize('form', sorted(FURTHER))
def test_a_jump_without_targets_that_reads_no_more_keeps_the_proof(tmp_path, form):
    """A compiler repeats the dispatch of a loop. All that the second jump can read is compared for the first one."""
    body = further(form, [('and_ri', 'ECX', 7)], [('and_ri', 'ECX', 7)])
    old, same, new = sides(tmp_path, form, body, WHOLE, WHOLE, exchanged(WHOLE, 5, 6))
    assert outcome(compare(tmp_path, old, same)) == PROVED
    (tmp_path / 'result').rename(tmp_path / 'before')
    assert 'cfg' in compare(tmp_path, old, new).row.change_classes


def test_a_jump_without_targets_can_begin_inside_the_table_of_the_other_one(tmp_path):
    """`goto *L[k & 15]` and `goto *L[(k & 15) + 5]`: more than eight of its entries are compared, and the last ones are
    not."""
    body = inner([('and_ri', 'ECX', 15), ('switch_mem', 'RBX', 'RCX', (), (), 40)])
    table = [*WHOLE, *NAMES, 'zero']
    old, new = (side(tmp_path, f'side{stamp}', body, order, stamp=stamp)
                for stamp, order in enumerate((table, exchanged(table, 17, 18))))  # fmt: skip
    assert_never_equal(compare(tmp_path, old, new))


@pytest.mark.parametrize('others', [9, 200])
def test_foreign_entries_do_not_end_the_table_of_a_jump_without_targets(tmp_path, others):
    """The code says where the table begins, and nothing checks the index. The entries for places outside the function
    stand in front of the changed one."""
    body = further('addresses', [('and_ri', 'ECX', 3)], [])
    outside = [BASE + TEXT + 0x200] * others
    old, new = (side(tmp_path, f'side{stamp}', body, [*NAMES, *outside, name, 'two'], stamp=stamp)
                for stamp, name in enumerate(('zero', 'one')))  # fmt: skip
    assert_never_equal(compare(tmp_path, old, new))


@pytest.mark.parametrize('place', [1, 9, 15])
def test_the_entries_between_those_of_the_other_jump_are_not_overlooked(tmp_path, place):
    """`goto *L[2 * (k & 7)]` has every second label. The other jump reads all of them, from an address that the code
    does not tell in one place."""
    body = [
        *LOAD, ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'inner'), *FRONTS['mask'], ('shl_ri64', 'RCX', 1),
        ('switch_mem', 'RBX', 'RCX', NAMES), ('label', 'inner'), ('lea_m', 'RSI', 'RBX', 8), ('and_ri', 'ECX', 15),
        ('switch_mem', 'RSI', 'RCX', (), (), -8), *TAIL,
    ]  # fmt: skip
    table = [name for name in OPS for _twice in range(2)]
    other = [*table]
    other[place] = NAMES[NAMES.index(table[place]) - 1]
    old, new = (side(tmp_path, f'side{stamp}', body, order, stamp=stamp) for stamp, order in enumerate((table, other)))
    assert_never_equal(compare(tmp_path, old, new))


@pytest.mark.parametrize('form', ['offsets', 'rvas'])
@pytest.mark.parametrize('targets', [(), ('one',)], ids=['no-target', 'one-target'])
def test_a_jump_that_reads_4_bytes_from_no_known_table_is_a_switch(tmp_path, form, targets):
    """The function names no table whose first entry leads to code, so there is no array of functions either. The jump
    counted as a tail call."""
    begin, *jump = FURTHER[form]
    body = [begin, ('label', 'again'), *FRONTS['mask'],
            *(tuple(targets if part is None else part for part in item) for item in jump), *TAIL]  # fmt: skip
    old, new = (
        Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, others=READERS,
             data=struct.pack('<i', 7) + entries(form, order, body, TEXT)[4:])
        for stamp, order in enumerate((OPS, SWAPPED))
    )  # fmt: skip
    assert_never_equal(compare(tmp_path, old, new))


# --- all of it together -------------------------------------------------------------------------------------


def random_jumps(rnd: random.Random) -> tuple[list, list, list]:
    """(code, array, the entries that its jumps can use) of a function with up to three jumps over one array of labels.
    They begin at different entries, some use every second or third one, and the extractor knows the targets of some."""
    size = rnd.randint(8, 24)
    array = [rnd.choice((*NAMES * 5, 0, 7)) for _entry in range(size)]
    begin, code, reach = [('lea_g', 'RBX', DATA_RVA), ('label', 'again')], [], set()
    for number in range(rnd.randint(1, 3)):
        first, step, front = rnd.choice((0, 0, rnd.randrange(min(size - 3, 15)))), rnd.choice((1, 1, 2, 3)), rnd.randrange(3)
        room = (size - first + step - 1) // step
        last = [rnd.randrange(1, room), rnd.choice([mask for mask in (1, 3, 7) if mask < room]), room - 1][front]
        used = [first + step * case for case in range(last + 1)]
        targets = tuple(sorted({array[at] for at in used if array[at] in NAMES}))
        targets = rnd.choice((targets, targets, targets, targets[1:], targets[:1], ()))
        base, shift = rnd.choice((('RBX', 8 * first), ('RSI', 0)))
        begin += [('cmp_ri', 'EDX', 3 + number), ('jcc', 'Z', f'jump{number}')]
        code += [
            ('label', f'jump{number}'),
            *([('cmp_ri', 'ECX', last), ('jcc', 'A', 'other')], [('and_ri', 'ECX', last)], [])[front],
            *([('lea_m', 'RSI', 'RBX', 8 * first)] if base == 'RSI' else []),
            *([], [('shl_ri64', 'RCX', 1)], [('lea_x', 'RCX', 'RCX', 'RCX', 2)])[step - 1],
            ('switch_mem', base, 'RCX', targets, (), shift),
        ]
        reach.update(at for at in used if array[at] in NAMES)
    return [*begin, ('ret',), *code, *TAIL], array, sorted(reach)


@pytest.mark.parametrize('seed', [12, 22, 31, 34, 36, 41, 47, 50, 65, 78, 98, 106, 107, 110, 122, 143])
def test_no_function_with_another_case_is_proved(tmp_path, seed):
    """Each of these functions had a proof for one of the changed arrays."""
    rnd = random.Random(seed)
    body, array, reach = random_jumps(rnd)
    old = side(tmp_path, 'old', body, array)
    for stamp, place in enumerate(rnd.sample(reach, min(len(reach), 6)), 1):
        other = [*array]
        other[place] = rnd.choice([name for name in NAMES if name != array[place]])
        assert_never_equal(compare(tmp_path, old, side(tmp_path, f'new{stamp}', body, other, stamp=stamp)))
        (tmp_path / 'result').rename(tmp_path / f'result{stamp}')


@pytest.mark.parametrize('targets', [NAMES, ('one',), ()], ids=['all-targets', 'one-target', 'no-target'])
def test_offsets_that_count_from_a_label_are_not_read(tmp_path, targets):
    """`goto *(&&zero + offsets[i])`. With known targets the jump counted as not read, and without them as a tail call."""
    body = [('lea_g', 'RBX', DATA_RVA), ('lea_g', 'RDI', 'zero'), ('label', 'again'), *FRONTS['mask'],
            ('load_rel', 'RAX', 'RBX', 'RCX'), ('add_rr64', 'RAX', 'RDI'), ('switch_jmp', 'RAX', targets), *TAIL]  # fmt: skip
    labels = assemble(TEXT, body, {})[1]
    old, new = (
        Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, others=READERS,
             data=struct.pack('<8i', *(labels[name] - labels['zero'] for name in order)))
        for stamp, order in enumerate((OPS, SWAPPED))
    )  # fmt: skip
    assert_not_compared(compare(tmp_path, old, new))


DIFFERENCES = {
    'added': [('lea_g', 'RAX', 'zero'), ('add_x64', 'RAX', 'RBX', 'RCX')],
    'loaded': [('load_x64', 'RAX', 'RBX', 'RCX'), ('lea_g', 'RDI', 'zero'), ('add_rr64', 'RAX', 'RDI')],
    'base-first': [('lea_g', 'RDI', 'zero'), ('load_x64', 'RAX', 'RBX', 'RCX'), ('add_rr64', 'RDI', 'RAX'),
                   ('mov_rr64', 'RAX', 'RDI')],
    'sum': [('lea_g', 'RDI', 'zero'), ('load_x64', 'RAX', 'RBX', 'RCX'), ('lea_x', 'RAX', 'RDI', 'RAX', 1)],
}  # fmt: skip


@pytest.mark.parametrize('targets', [NAMES, ('one',), ()], ids=['all-targets', 'one-target', 'no-target'])
@pytest.mark.parametrize('shape', sorted(DIFFERENCES))
def test_differences_of_labels_with_8_bytes_are_not_read(tmp_path, shape, targets):
    """`static const long table[] = {&&one - &&zero, ..}; goto *(&&zero + table[i])`. An entry is no address,
    and without known targets the jump counted as a tail call."""
    body = [('lea_g', 'RBX', DATA_RVA), ('label', 'again'), *FRONTS['mask'], *DIFFERENCES[shape],
            ('switch_jmp', 'RAX', targets), *TAIL]  # fmt: skip
    labels = assemble(TEXT, body, {})[1]
    old, new = (
        Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, others=READERS,
             data=struct.pack('<8q', *(labels[name] - labels['zero'] for name in order)))
        for stamp, order in enumerate((OPS, SWAPPED))
    )  # fmt: skip
    assert_not_compared(compare(tmp_path, old, new))


@pytest.mark.parametrize('sum_', ['ADD RAX,8', 'LEA RAX,[RAX + 8]', 'MOV RCX,RAX'])
def test_an_address_plus_a_number_stays_an_address(sum_):
    walk, size = walk_of((['MOV RAX,[RBX + RCX*8]', sum_, 'JMP RAX'], {}))
    (read,), _complete = walk.table_reads(size - 1)
    assert read.op is not None and not read.part


@pytest.mark.parametrize('sum_', ['ADD RAX,[RSP + 32]', 'ADD RAX,[RSI + 8]', 'ADD RAX,RDX'])
def test_the_base_can_be_added_from_memory(sum_):
    """GCC adds the address of the table from its slot on the stack. The jump had no table then."""
    walk, size = walk_of((['MOVSXD RAX,[RBX + RCX*4]', sum_, 'JMP RAX'], {}))
    (read,), complete = walk.table_reads(size - 1)
    assert complete and (read.at, scale(read.op), read.part) == (0, 4, False)


@pytest.mark.parametrize(
    'code',
    [
        ['MOVSXD RAX,[RBX + RCX*4]', 'SUB RDX,RAX', 'MOV RAX,RDX'],
        ['SUB RAX,[RBX + RCX*8]'],
        ['LEA RCX,[RBX + RCX*8]', 'ADD RAX,[RCX]'],
        ['ADD RAX,[RBX + RCX*4]', 'ADD RAX,8'],
    ],
)
def test_a_part_of_a_sum_is_no_address(code):
    walk, size = walk_of(([*code, 'JMP RAX'], {}))
    (read,), _complete = walk.table_reads(size - 1)
    assert read.op is None and read.part
