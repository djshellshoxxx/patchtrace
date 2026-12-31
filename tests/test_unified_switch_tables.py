"""Which case of a `switch` leads to which block (SPEC-31 03 s12.10, 05 s2.5; RM4-1).

The edges of a computed jump come from the extractor sorted by address, so a table with two entries swapped
has the same edges, and the code that reads it has the same bytes: such a pair was proved `unchanged` and
hidden. The machine code follows what GCC, clang and MSVC make of a `switch`; the instruction records are
hand-built, so this is no evidence about real Ghidra output."""

from __future__ import annotations

import json
import sqlite3
import struct
import time
from pathlib import Path

import pytest
from test_unified_uncovered_code import DATA_RVA, RISKY, TEXT, Side, compare
from unified_facts_builder import BASE, assemble, function

from patchtrace.unified.facts.fnview import view_of
from patchtrace.unified.ir import schema, switches
from patchtrace.unified.ir.reader import IrReader
from patchtrace.unified.ir.records import Block, FnRec, RawInsn, RawOp, check_instruction_layout, parse_fn
from patchtrace.unified.limits import DEFAULT_LIMITS, UnifiedError
from patchtrace.unified.pair_targets import Functions
from patchtrace.unified.pair_text import RowCodeSource, _joined, _Side
from patchtrace.unified.read_model import FunctionPairs, is_collapsed

FIXTURES = Path(__file__).parent / 'fixtures' / 'unified'

FORMS = ('offsets', 'rvas', 'addresses')
NAMES = ('zero', 'one', 'two', 'other')
ORDER = ('zero', 'one', 'two', 'other', 'two', 'one')  # the block of each case
SWAPPED = ('zero', 'two', 'one', 'other', 'two', 'one')
# Both targets are among those of the switch already.
RETARGETED = ('zero', 'one', 'two', 'zero', 'two', 'other')
TAIL = [
    ('label', 'zero'),
    ('xor_rr', 'EAX', 'EAX'),
    ('ret',),
    ('label', 'one'),
    ('mov_ri', 'EAX', 70),
    ('ret',),
    ('label', 'two'),
    ('mov_ri', 'EAX', 90),
    ('ret',),
    ('label', 'other'),
    ('inc', 'EAX'),
    ('ret',),
]
FRONT = [('cmp_ri', 'ECX', 5), ('jcc', 'A', 'other')]
# Two functions that use the same variable behind the tables: they show that the section did
# not move (05 s2.7).
READERS = tuple(
    function(TEXT + at, [('load_g', 'EAX', DATA_RVA + 0x700), last, ('ret',)], name=name, sym={})
    for at, name, last in ((0x200, 'reads', ('inc', 'EAX')), (0x220, 'adds', ('add_ri', 'EAX', 3)))
)
NOT_COMPARED = 'whose targets could not all be compared. It may lead to other code in the newer build.'


def dispatch(form: str, table: int = DATA_RVA) -> list:
    """The instructions that load the target of a case and jump there: GCC and clang, MSVC, 8-byte
    addresses."""
    return {
        'offsets': [
            ('lea_g', 'RDX', table),
            ('load_rel', 'RAX', 'RDX', 'RCX'),
            ('add_rr64', 'RAX', 'RDX'),
            ('switch_jmp', 'RAX', NAMES),
        ],
        'rvas': [('load_tab', 'ECX', 'RDX', 'RAX', table), ('switch_jmp', 'RCX', NAMES)],
        'addresses': [('lea_g', 'RDX', table), ('switch_mem', 'RDX', 'RCX', NAMES)],
    }[form]


def entries(form: str, order, body: list, begin: int, table: int = DATA_RVA) -> bytes:
    labels = assemble(begin, body, {})[1]
    rvas = [labels[name] for name in order]
    if form == 'addresses':
        return struct.pack(f'<{len(rvas)}Q', *(BASE + rva for rva in rvas))
    return struct.pack(f'<{len(rvas)}i', *(rva - (table if form == 'offsets' else 0) for rva in rvas))


def switch_side(
    tmp_path,
    label: str,
    order=ORDER,
    *,
    form: str = 'offsets',
    begin: int = TEXT,
    stamp: int = 0,
    tail: list = TAIL,
    table: int = DATA_RVA,
    **kw,
) -> Side:
    body = [*FRONT, *dispatch(form, table), *tail]
    data = entries(form, order, body, begin, table) if table == DATA_RVA else b''
    return Side(tmp_path, label, body, b'', begin=begin, stamp=stamp, data=data, others=READERS, **kw)


def cases(side: Side) -> list:
    return [
        [[NAMES[case - 2] for case in table] for table in block.tables]
        for block in side.reader.blocks(0)
        if block.tables is not None
    ]


# --- the reproduced defect ----------------------------------------------------------------------------------


@pytest.mark.parametrize('moved', [0, 0x40], ids=['in-place', 'moved'])
@pytest.mark.parametrize(
    ('order', 'text'),
    [(SWAPPED, ' ; entry 1 of its jump table: 0x'), (RETARGETED, ' ; entry 3 of its jump table: 0x')],
    ids=['swapped', 'retargeted'],
)
@pytest.mark.parametrize('form', FORMS)
def test_a_switch_whose_cases_go_to_other_blocks_is_not_proved_equal(tmp_path, form, order, text, moved):
    old = switch_side(tmp_path, 'old', form=form)
    new = switch_side(tmp_path, 'new', order, form=form, begin=TEXT + moved, stamp=1)
    r = compare(tmp_path, old, new)
    states = dict(r.facts.channels)
    assert states['C1'] == 'equal' and (states['C0'] == 'equal') is not bool(moved and form != 'rvas')
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and r.row.change_classes == ('cfg',)
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)
    (delta,) = r.facts.deltas
    jump = next(insn.rva for insn in old.reader.instructions(0) if insn.flow == 'COMPUTED_JUMP')
    assert (delta.cls, delta.older_rva, delta.newer_rva) == ('cfg', jump, jump + moved)
    counterpart = int(delta.old.rpartition('0x')[2], 16) + moved
    assert text in delta.old and text in delta.new and delta.new.endswith(f' instead of 0x{counterpart:x}')
    assert r.facts.limits_hit == ()


def marked_pair(old, new, r):
    """What the disassembly pane gets for the function. Every line of the two reads the same."""
    sides, views = [], []
    for name, side in (('older', old), ('newer', new)):
        insns, texts = side.reader.instructions(0), tuple(side.reader.texts(0))
        sides.append(_Side(tuple(f'{i.rva:08x}  {t}' for i, t in zip(insns, texts, strict=True)), keys=texts,
                           count=len(texts)))
        views.append(view_of(side.reader, name, 0, insns, texts))
    assert sides[0].lines == sides[1].lines
    functions = Functions(old.reader, new.reader, FunctionPairs([]), (TEXT, TEXT))
    return RowCodeSource._marked_pair(*sides, *views, r.facts, [], functions)


def test_the_pane_marks_the_jump_and_names_the_case(tmp_path):
    """Only the table tells the two functions apart."""
    old, new = switch_side(tmp_path, 'old'), switch_side(tmp_path, 'new', RETARGETED, stamp=1)
    r = compare(tmp_path, old, new)
    pair = marked_pair(old, new, r)
    (hunk,) = pair.hunks
    (delta,) = r.facts.deltas
    assert hunk.length == 1 and pair.older.splitlines()[hunk.start].endswith('  ' + delta.old)
    assert pair.newer.splitlines()[hunk.start].endswith('  ' + delta.new) and ' ; entry 3 of its jump' in delta.new


def test_the_pane_names_the_case_of_each_table_of_one_jump(tmp_path):
    """The code in front of the jump picks one of two tables, and both changed: two deltas are about one line."""
    body = [('cmp_ri', 'ECX', 5), ('jcc', 'A', 'second'), ('lea_g', 'RDX', DATA_RVA), ('jmp', 'go'), ('label', 'second'),
            ('lea_g', 'RDX', DATA_RVA + 0x40), ('label', 'go'), ('switch_mem', 'RDX', 'RCX', NAMES), *TAIL]

    def side(label, first, second, stamp):
        tables = [entries('addresses', order, body, TEXT) for order in (first, second)]
        return Side(tmp_path, label, body, b'', stamp=stamp, others=READERS, data=tables[0].ljust(0x40, b'\0') + tables[1])
    old = side('old', ('zero', 'one', 'zero'), ('two', 'other', 'two'), 0)
    new = side('new', ('zero', 'zero', 'one'), ('other', 'two', 'two'), 1)
    r = compare(tmp_path, old, new)
    pair = marked_pair(old, new, r)
    (hunk,) = pair.hunks
    first, second = r.facts.deltas
    assert pair.newer.splitlines()[hunk.start].endswith(f'  {first.new}, {second.new.partition(" ; ")[2]}')


def test_only_the_first_two_cases_of_one_jump_are_written_out():
    assert _joined([]) == '' and _joined(['a']) == 'a' and _joined(['a', 'b']) == 'a, b'
    assert _joined(['a', 'b', 'c', 'd']) == 'a, b, and 2 more'


@pytest.mark.parametrize('form', FORMS)
def test_the_same_table_keeps_the_proof(tmp_path, form):
    old = switch_side(tmp_path, 'old', form=form)
    assert cases(old) == [[list(ORDER)]]
    r = compare(tmp_path, old, switch_side(tmp_path, 'new', form=form, stamp=1))
    assert (r.facts.verdict, r.facts.proof, r.facts.limits_hit) == ('unchanged', 'UNCH/1', ())


@pytest.mark.parametrize(
    ('form', 'proof'),
    [
        ('offsets', ('cosmetic', 'COS-ADDR/1')),
        ('rvas', ('unchanged', 'UNCH/1')),
        ('addresses', ('cosmetic', 'COS-ADDR/1')),
    ],
    ids=FORMS,
)
def test_the_same_table_in_moved_code_keeps_the_proof(tmp_path, form, proof):
    """The bytes of the table differ, and what counts is the block a case leads to."""
    old = switch_side(tmp_path, 'old', form=form)
    new = switch_side(tmp_path, 'new', form=form, begin=TEXT + 0x40, stamp=1)
    r = compare(tmp_path, old, new)
    assert ((r.facts.verdict, r.facts.proof), r.facts.deltas) == (proof, ())


# --- blocks that changed places -----------------------------------------------------------------------------


def apart(*order: str) -> list:
    """The blocks of the cases in another order. Their bodies are all different."""
    return [item for name in order for item in TAIL[3 * NAMES.index(name) :][:3]]


def test_blocks_in_another_order_with_the_same_cases_stay_cosmetic(tmp_path):
    old = switch_side(tmp_path, 'old')
    r = compare(
        tmp_path, old, switch_side(tmp_path, 'new', tail=apart('zero', 'two', 'one', 'other'), stamp=1)
    )
    assert (r.facts.verdict, r.facts.proof, r.facts.deltas) == ('cosmetic', 'COS-LAYOUT/1', ())


def test_blocks_in_another_order_do_not_hide_a_swapped_case(tmp_path):
    """The table holds the same addresses in both builds, and other code stands there."""
    old = switch_side(tmp_path, 'old')
    new = switch_side(tmp_path, 'new', SWAPPED, tail=apart('zero', 'two', 'one', 'other'), stamp=1)
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and [d.cls for d in r.facts.deltas] == ['cfg']
    assert (
        ' ; entry 1 of its jump table: 0x' in r.facts.deltas[0].new
        and ' instead of 0x' in r.facts.deltas[0].new
    )


# --- the other shapes of a table ----------------------------------------------------------------------------


def two_level(tmp_path, label: str, index: bytes, *, stamp: int = 0) -> Side:
    """MSVC with many cases for few blocks: `MOVZX EAX,byte ptr [RDX + RAX + BYTES]; MOV ECX,[RDX + RAX*4 +
    TABLE]`."""
    body = [*FRONT, ('load_byte_tab', 'EAX', 'RDX', 'RAX', DATA_RVA + 16), *dispatch('rvas'), *TAIL]
    return Side(
        tmp_path,
        label,
        body,
        b'',
        stamp=stamp,
        data=entries('rvas', NAMES, body, TEXT) + index,
        others=READERS,
    )


def test_the_byte_table_of_a_two_level_switch_is_part_of_the_order(tmp_path):
    """The table of blocks is equal. One more case of the newer build selects another block."""
    old = two_level(tmp_path, 'old', bytes((0, 1, 2, 2, 3, 1, 0xCC)))
    assert cases(old) == [[['zero', 'one', 'two', 'two', 'other', 'one']]]
    r = compare(tmp_path, old, two_level(tmp_path, 'new', bytes((0, 1, 2, 0, 3, 1, 0xCC)), stamp=1))
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and [d.cls for d in r.facts.deltas] == ['cfg']
    assert ' ; entry 3 of its jump table: ' in r.facts.deltas[0].old


def test_a_byte_table_that_selects_nothing_is_not_read(tmp_path):
    side = two_level(tmp_path, 'old', bytes((0xCC,)) * 8)
    assert cases(side) == [[]]


def test_a_byte_that_is_loaded_through_another_register_is_no_part_of_the_table(tmp_path):
    """`switch (object->kind[c])`: the bytes are data of the program, and other data are not compared
    (D-35)."""
    body = [*FRONT, ('load_byte_tab', 'EAX', 'RBX', 'RAX', 16), *dispatch('rvas'), *TAIL]
    side = Side(tmp_path, 'old', body, b'', data=entries('rvas', NAMES, body, TEXT) + bytes((2, 1, 0xCC)))
    assert cases(side) == [[list(NAMES)]]


def test_a_byte_at_the_address_of_a_table_through_an_unknown_register_is_not_read(tmp_path):
    """The register can hold the image base (a copy of it, or a reload). Then the byte selects the entry."""
    body = [*FRONT, ('load_byte_tab', 'EAX', 'RBX', 'RAX', DATA_RVA + 16), *dispatch('rvas'), *TAIL]
    side = Side(tmp_path, 'old', body, b'', data=entries('rvas', NAMES, body, TEXT) + bytes((2, 1, 0xCC)))
    assert cases(side) == [[]]


def test_two_switches_over_the_same_blocks_have_a_table_each(tmp_path):
    second = DATA_RVA + 0x40
    body = [
        *FRONT,
        ('jcc', 'Z', 'again'),
        *dispatch('offsets'),
        ('label', 'again'),
        *dispatch('offsets', second),
        *TAIL,
    ]
    first = entries('offsets', ORDER, body, TEXT)
    side = Side(
        tmp_path,
        'old',
        body,
        b'',
        data=first.ljust(0x40, b'\0') + entries('offsets', SWAPPED, body, TEXT, second),
    )
    names = dict(enumerate(NAMES, 4))
    found = [block.tables for block in side.reader.blocks(0) if block.tables is not None]
    assert [[[names[case] for case in table] for table in tables] for tables in found] == [
        [list(ORDER)],
        [list(SWAPPED)],
    ]


@pytest.mark.parametrize('form', ['rvas', 'addresses'])
def test_a_table_ends_where_the_next_one_of_the_function_begins(tmp_path, form):
    """Two switches with a common block: the second table begins with an entry that the first one could hold
    too."""
    second = DATA_RVA + 6 * (8 if form == 'addresses' else 4)
    jump = dispatch(form, second)
    jump[-1] = (*jump[-1][:-1], ('two', 'other', 'more'))
    body = [
        *FRONT,
        *dispatch(form),
        *TAIL[:-3],
        ('label', 'other'),
        *jump,
        ('label', 'more'),
        ('push', 'RBX'),
        ('ret',),
    ]
    data = entries(form, ORDER, body, TEXT) + entries(form, ('two', 'more', 'two', 'other'), body, TEXT)
    side = Side(tmp_path, 'old', body, b'', data=data)
    assert cases_of(side, (*NAMES, 'more')) == [[list(ORDER)], [['two', 'more', 'two', 'other']]]


def test_the_next_table_ends_a_table_whatever_the_extractor_listed(tmp_path):
    """The jump goes to `other`, but a second table begins before an entry leads there: the extractor read too
    many entries."""
    jump = dispatch('rvas', DATA_RVA + 4 * 4)
    jump[-1] = (*jump[-1][:-1], ('one', 'other'))
    body = [*dispatch('rvas'), ('label', 'more'), *jump, *TAIL]
    data = entries('rvas', ('zero', 'one', 'two', 'zero', 'one', 'other'), body, TEXT)
    side = Side(tmp_path, 'old', body, b'', data=data)
    first = [block for block in side.reader.blocks(0) if block.tables is not None][0]
    assert (len(first.tables[0]), first.sure) == (4, (4,))


def cases_of(side: Side, names: tuple) -> list:
    return [
        [[names[case - 2] for case in table] for table in block.tables]
        for block in side.reader.blocks(0)
        if block.tables is not None
    ]


def test_two_switches_that_share_a_jump_keep_both_tables(tmp_path):
    """`if (a) t = A[n]; else t = B[n]; goto *t;`: no table leads to all targets of the jump."""

    def side(label, stamp, order=('two', 'other', 'two')):
        body = [
            ('cmp_ri', 'ECX', 5),
            ('jcc', 'A', 'second'),
            ('lea_g', 'RDX', DATA_RVA),
            ('jmp', 'go'),
            ('label', 'second'),
            ('lea_g', 'RDX', DATA_RVA + 0x40),
            ('label', 'go'),
            ('switch_mem', 'RDX', 'RCX', NAMES),
            *TAIL,
        ]
        first = entries('addresses', ('zero', 'one', 'zero'), body, TEXT)
        return Side(
            tmp_path,
            label,
            body,
            b'',
            stamp=stamp,
            others=READERS,
            data=first.ljust(0x40, b'\0') + entries('addresses', order, body, TEXT),
        )

    old = side('old', 0)
    (tables,) = [block.tables for block in old.reader.blocks(0) if block.tables is not None]
    assert tables == ((4, 5, 4), (6, 7, 6))
    new = side('new', 1, ('other', 'two', 'two'))
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and [d.cls for d in r.facts.deltas] == ['cfg']
    new.reader.blocks = lambda fid, blocks=new.reader.blocks: [
        block._replace(tables=block.tables and block.tables[:1]) for block in blocks(fid)
    ]
    (tmp_path / 'result').rename(tmp_path / 'first')
    assert_not_compared(
        compare(tmp_path, old, new)
    )  # one table against two: nothing says which one is missing


def test_the_operands_of_a_real_ghidra_record_lead_to_the_table(tmp_path):
    """`dispatch` of the recorded clang fixture is REAL Ghidra 12.0.4 output: the jump has a block of its own,
    and the `LEA` and `MOVSXD` that name the table stand in the one before it. The fixture has no file bytes;
    the entries are made up here."""
    lines = (FIXTURES / 'probe_old.ir.jsonl').read_text(encoding='utf-8').splitlines()
    record = next(
        parse_fn(item, 0x10000, DEFAULT_LIMITS)
        for line in lines
        if (item := json.loads(line)).get('name') == 'dispatch'
    )
    (number,) = [k for k, block in enumerate(record.blocks) if 'switch' in block.kinds]
    order = record.blocks[number].succ[::-1]
    assert record.blocks[number].n_insn == 1 and len(order) == 7
    data = struct.pack('<7i', *(rva - 0x2000 for rva in order)) + bytes(64)
    (found,) = switches.switches(
        record,
        check_instruction_layout(record),
        lambda rva, size: data[rva - 0x2000 :][:size],
        0x180000000,
        lambda rva: rva >= 0x1000,
        lambda rva: 0x1000 <= rva < 0x2000,
    )
    (table,) = found.tables
    assert found.ord == number and [record.blocks[case].rva for case in table] == list(order)


# --- a case outside the function ----------------------------------------------------------------------------

LEFT, RIGHT = TEXT + 0x240, TEXT + 0x260
INSIDE = LEFT + 5  # the second instruction of `left`
NOWHERE = TEXT + 0x280  # no function lies there


def leaves(tmp_path, label: str, order: tuple, *, stamp: int = 0) -> Side:
    """A `switch` with cases that go to other functions, such as the cold part that GCC splits off."""
    body = [*FRONT, *dispatch('rvas')[:-1], ('switch_jmp', 'RCX', tuple(sorted(set(order), key=str))), *TAIL]
    labels = assemble(TEXT, body, {})[1]
    others = tuple(
        function(at, code, name=name)
        for at, name, code in (
            (LEFT, 'left', [('mov_ri', 'EAX', 5), ('inc', 'EAX'), ('ret',)]),
            (RIGHT, 'right', [('mov_ri', 'EAX', 6), ('inc', 'ECX'), ('ret',)]),
        )
    )
    return Side(
        tmp_path,
        label,
        body,
        b'',
        stamp=stamp,
        others=(*READERS, *others),
        data=struct.pack(f'<{len(order)}I', *(labels.get(place, place) for place in order)),
    )


def test_a_case_that_leaves_the_function_is_compared_by_its_function(tmp_path):
    order = ('zero', LEFT, 'one', RIGHT)
    old = leaves(tmp_path, 'old', order)
    assert [block.tables for block in old.reader.blocks(0)][1] == ((2, -LEFT, 3, -RIGHT),)
    assert compare(tmp_path, old, leaves(tmp_path, 'new', order, stamp=1)).facts.proof == 'UNCH/1'


@pytest.mark.parametrize(
    'order', [('zero', RIGHT, 'one', LEFT), ('zero', 'one', LEFT, RIGHT)], ids=['functions', 'block']
)
def test_a_case_that_leaves_for_another_function_is_a_change(tmp_path, order):
    r = compare(
        tmp_path,
        leaves(tmp_path, 'old', ('zero', LEFT, 'one', RIGHT)),
        leaves(tmp_path, 'new', order, stamp=1),
    )
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and [d.cls for d in r.facts.deltas] == ['cfg']


@pytest.mark.parametrize(
    ('order', 'proof'),
    [(('zero', LEFT, INSIDE, 'one'), 'UNCH/1'), (('zero', INSIDE, LEFT, 'one'), None)],
    ids=['same', 'swapped'],
)
def test_a_case_can_lead_into_the_middle_of_another_function(tmp_path, order, proof):
    old = leaves(tmp_path, 'old', ('zero', LEFT, INSIDE, 'one'))
    assert compare(tmp_path, old, leaves(tmp_path, 'new', order, stamp=1)).facts.proof == proof


def test_a_case_that_leads_to_a_place_nobody_analysed_proves_nothing(tmp_path):
    """The address is the same in both builds; what lies there is not known."""
    order = ('zero', NOWHERE, 'one')
    assert_not_compared(
        compare(tmp_path, leaves(tmp_path, 'old', order), leaves(tmp_path, 'new', order, stamp=1))
    )


# --- what cannot be read ------------------------------------------------------------------------------------


def assert_not_compared(r) -> None:
    assert (r.facts.verdict, r.facts.proof, r.facts.deltas) == ('review', None, ())
    assert r.facts.limits_hit == ('switch-not-compared',) and NOT_COMPARED in r.limits
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)


def unreadable(tmp_path, label: str, stamp: int) -> Side:
    """The table lies in the part of its section that the file does not hold."""
    return switch_side(tmp_path, label, stamp=stamp, table=DATA_RVA + 0xA00, virtual=0xF00)


def test_a_table_that_cannot_be_read_proves_nothing_and_says_so(tmp_path):
    old, new = unreadable(tmp_path, 'old', 0), unreadable(tmp_path, 'new', 1)
    assert cases(old) == [[]]
    r = compare(tmp_path, old, new)
    assert_not_compared(r)
    assert (
        r.facts.targets == (2, 0, 0) and NOT_COMPARED in r.copied
    )  # nothing else stands in the way of the proof


def test_the_same_file_twice_needs_no_table(tmp_path):
    side = unreadable(tmp_path, 'old', 0)
    r = compare(tmp_path, side, side)
    assert (r.facts.verdict, r.facts.proof, r.facts.limits_hit) == ('unchanged', 'UNCH/1', ())


@pytest.mark.parametrize('sides', [('old',), ('new',), ('old', 'new')], ids=['older', 'newer', 'both'])
def test_a_sidecar_from_before_the_tables_is_not_known_and_never_equal(tmp_path, sides):
    found = {'old': switch_side(tmp_path, 'old'), 'new': switch_side(tmp_path, 'new', stamp=1)}
    for name in sides:
        reader = found[name].reader
        reader.blocks = lambda fid, blocks=reader.blocks: [
            block._replace(tables=None) for block in blocks(fid)
        ]
    assert_not_compared(compare(tmp_path, *found.values()))


CASES = b'\x31\xc0\xc3\x90' + b'\xb8\x46\0\0\0\xc3'  # XOR EAX,EAX; RET; NOP; MOV EAX,70; RET


def without_targets(
    tmp_path, label: str, form: str, targets: tuple[int, ...], stamp: int, rest: bytes = CASES
) -> Side:
    """A jump through a table that Ghidra did not recover. `rest` is the code behind it, inside its .pdata
    range, that is no part of the analysed function."""
    body = [*FRONT, *dispatch(form)[:-1], (*dispatch(form)[-1][:-1], ()), ('label', 'other'), ('ret',)]
    if form == 'addresses':
        data = struct.pack(f'<{len(targets)}Q', *(BASE + rva for rva in targets))
    else:
        data = struct.pack(
            f'<{len(targets)}i', *(rva - (DATA_RVA if form == 'offsets' else 0) for rva in targets)
        )
    return Side(tmp_path, label, body, rest, stamp=stamp, data=data, others=READERS)


def own_cases(form: str) -> tuple[int, int]:
    """The addresses of the two cases of `without_targets`."""
    body = [*FRONT, *dispatch(form)[:-1], (*dispatch(form)[-1][:-1], ()), ('label', 'other'), ('ret',)]
    end = assemble(TEXT, body, {})[1]['other'] + 1
    return end, end + 4


@pytest.mark.parametrize('form', FORMS)
def test_a_switch_that_ghidra_did_not_recover_proves_nothing(tmp_path, form):
    first, second = own_cases(form)
    old = without_targets(tmp_path, 'old', form, (first, second, first), 0)
    new = without_targets(tmp_path, 'new', form, (second, first, second), 1)
    assert cases(old) == [[]]
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == (
        'review',
        None,
    ) and 'switch-not-compared' in r.facts.limits_hit
    assert NOT_COMPARED in r.limits


def test_an_index_that_was_scaled_before_counts_too(tmp_path):
    """GCC at -O0: `LEA RCX,[RAX*4]` stands apart, and the entry is read from `[RDX + RCX*1]`."""

    def body(targets):
        return [
            *FRONT,
            ('lea_g', 'RDX', DATA_RVA),
            ('load_rel', 'RAX', 'RDX', 'RCX', 1),
            ('add_rr64', 'RAX', 'RDX'),
            ('switch_jmp', 'RAX', targets),
            ('label', 'other'),
            ('ret',),
        ]

    end = assemble(TEXT, body(()), {})[1]['other'] + 1
    side = Side(
        tmp_path,
        'old',
        body(()),
        CASES,
        data=struct.pack('<2i', end - DATA_RVA, end + 4 - DATA_RVA),
        others=READERS,
    )
    assert cases(side) == [[]]


@pytest.mark.parametrize('form', FORMS)
def test_a_tail_call_through_an_array_of_functions_keeps_the_proof(tmp_path, form):
    """`return handlers[i](x);`: the array holds the entries of other functions. It is data, and the contents
    of data are not compared (D-35), as for `CALL [table + i*8]`."""
    handlers = tuple(fn['rva'] for fn in READERS)
    old = without_targets(tmp_path, 'old', form, handlers, 0, b'')
    r = compare(tmp_path, old, without_targets(tmp_path, 'new', form, handlers[::-1], 1, b''))
    assert cases(old) == [] and (r.facts.proof, r.facts.limits_hit) == ('UNCH/1', ())


def test_the_code_behind_a_branch_is_no_table(tmp_path):
    """`if (which > 5) return -1; return handlers[which](x);`: read as an offset, the first 4 bytes of
    `MOV EAX,-1` lead 72 bytes back into the function."""
    body = [
        *[('add_ri', 'EDX', 1)] * 24,
        *FRONT,
        ('lea_g', 'RDX', DATA_RVA),
        ('switch_mem', 'RDX', 'RCX', ()),
        ('label', 'other'),
        ('mov_ri', 'EAX', 0xFFFFFFFF),
        ('ret',),
    ]
    first = bytes.fromhex(function(TEXT, body, sym={})['raw'])[assemble(TEXT, body, {})[1]['other'] - TEXT :]
    assert struct.unpack_from('<i', first) == (-72,)
    data = struct.pack('<2Q', BASE + TEXT + 0x200, BASE + TEXT + 0x220)
    assert cases(Side(tmp_path, 'old', body, b'', data=data, others=READERS)) == []


def test_a_case_block_that_ghidra_took_for_a_function_is_still_a_case(tmp_path):
    """The block lies in the .pdata range of the function that jumps there."""
    first, second = own_cases('addresses')
    body = [
        *FRONT,
        *dispatch('addresses')[:-1],
        ('switch_mem', 'RDX', 'RCX', ()),
        ('label', 'other'),
        ('ret',),
    ]
    block = function(first, [('xor_rr', 'EAX', 'EAX'), ('ret',)], name='FUN_case', sym={})
    data = struct.pack('<2Q', BASE + first, BASE + second)
    for end, found in ((second, [[]]), (first, [])):
        side = Side(tmp_path, f'to{end}', body, b'', end=end, data=data, others=(block, *READERS))
        assert cases(side) == found


@pytest.mark.parametrize(
    ('form', 'target', 'found'),
    [('addresses', TEXT, []), ('addresses', NOWHERE, []), ('offsets', NOWHERE, [[]]), ('rvas', NOWHERE, [[]])],
    ids=['itself', 'address-of-no-function', 'offset-to-no-function', 'rva-of-no-function'],
)
def test_what_the_first_entry_leads_to_decides(tmp_path, form, target, found):
    """A function can be one of its own handlers. A handler without .pdata may be no known function; its address
    lies outside the .pdata range of the function that calls it, and no compiler writes a `switch` with 8-byte
    addresses. Entries of 4 bytes that lead to unknown code can be cases."""
    assert cases(without_targets(tmp_path, 'old', form, (target,), 0, b'')) == found


def test_one_address_inside_the_function_makes_a_jump_table(tmp_path):
    """`goto *labels[i]`: the first label stands in the cold part of the function, which lies elsewhere."""
    inside = own_cases('addresses')[0]
    assert cases(without_targets(tmp_path, 'old', 'addresses', (NOWHERE, NOWHERE, inside), 0)) == [[]]


@pytest.mark.parametrize(
    ('target', 'found'),
    [(TEXT + 0x100, []), (TEXT + 0x1F0, []), (TEXT + 0x210, [()])],
    ids=['in-front', 'behind-the-next-function', 'behind-the-function'],
)
def test_without_pdata_the_next_function_ends_the_code_of_a_function(tmp_path, target, found):
    """`return handlers[i](x);` in a leaf function. Code right behind it can be a case that Ghidra missed."""
    leaf = function(
        TEXT + 0x180 if target < TEXT + 0x200 else TEXT + 0x200,
        [('lea_g', 'RDX', DATA_RVA), ('switch_mem', 'RDX', 'RCX', ())], name='leaf', sym={}
    )  # fmt: skip
    after = function(TEXT + 0x1E0 if target < TEXT + 0x200 else TEXT + 0x240, [('ret',)], name='after', sym={})
    data = struct.pack('<Q', BASE + target)
    side = Side(tmp_path, 'old', [('ret',)], b'', data=data, others=(leaf, after))
    assert [block.tables for block in side.reader.blocks(1) if block.tables is not None] == found


def test_an_array_that_is_filled_at_run_time_is_no_jump_table(tmp_path):
    """No compiler puts a jump table where the file holds nothing."""
    body = [
        *FRONT,
        *dispatch('addresses', DATA_RVA + 0xA00)[:-1],
        ('switch_mem', 'RDX', 'RCX', ()),
        ('label', 'other'),
        ('ret',),
    ]
    side = Side(tmp_path, 'old', body, b'', others=READERS, virtual=0xF00)
    assert cases(side) == []


@pytest.mark.parametrize(
    'load',
    [('load_s64', 'RAX', 8), ('lea_g', 'RAX', DATA_RVA), ('load_g', 'EAX', DATA_RVA)],
    ids=['pointer', 'constant', 'global'],
)
def test_other_indirect_tail_calls_keep_the_proof(tmp_path, load):
    body = [*FRONT, load, ('switch_jmp', 'RAX', ()), ('label', 'other'), ('ret',)]
    old, new = (
        Side(tmp_path, name, body, b'', stamp=stamp, others=READERS, data=struct.pack('<I', TEXT + 3))
        for stamp, name in enumerate(('old', 'new'))
    )  # the data happen to look like an address of code
    r = compare(tmp_path, old, new)
    assert cases(old) == [] and (r.facts.proof, r.facts.limits_hit) == ('UNCH/1', ())


def choice(tmp_path, label: str, one, two, *, begin: int = TEXT, stamp: int = 0, loads: bool = True) -> Side:
    """`return (x ? one : two)(y);`, for which the extractor lists both. Without `loads` the pointer is an
    argument."""
    load = [('lea_g', 'RAX', one), ('lea_g', 'RDX', two), ('test_rr', 'ECX', 'ECX'), ('cmov64', 'Z', 'RAX', 'RDX')]
    body = [*(load if loads else [('mov_rr64', 'RAX', 'RCX')]), ('switch_jmp', 'RAX', (one, two)), *TAIL]
    return Side(tmp_path, label, body, b'', begin=begin, stamp=stamp, others=READERS)


CHOICES = {'functions': tuple(fn['rva'] for fn in READERS), 'labels': ('one', 'two')}


@pytest.mark.parametrize(('between', 'begin', 'proof'), [
    ('functions', TEXT, 'UNCH/1'), ('functions', TEXT + 0x40, 'COS-ADDR/1'),
    ('labels', TEXT, 'UNCH/1'), ('labels', TEXT + 0x40, 'UNCH/1'),  # with the same distances
])  # fmt: skip
def test_a_choice_between_constants_has_no_table(tmp_path, between, begin, proof):
    """The targets of the jump were known, and no table was found: the jump counted as one whose table was not
    read, and equal code lost its proof."""
    targets = CHOICES[between]
    old, new = choice(tmp_path, 'old', *targets), choice(tmp_path, 'new', *targets, begin=begin, stamp=1)
    r = compare(tmp_path, old, new)
    assert (r.facts.proof, r.facts.limits_hit) == (proof, ())


@pytest.mark.parametrize('targets', CHOICES.values(), ids=CHOICES)
def test_another_choice_between_constants_is_seen_in_the_operands(tmp_path, targets):
    r = compare(tmp_path, choice(tmp_path, 'old', *targets), choice(tmp_path, 'new', *targets[::-1], stamp=1))
    assert r.facts.verdict == 'review' and r.facts.proof is None and r.facts.deltas


def test_targets_that_the_code_does_not_load_are_not_compared(tmp_path):
    """The pointer comes from somewhere else, so nothing in the function tells which target belongs to which
    value."""
    old, new = (
        choice(tmp_path, f'side{stamp}', *CHOICES['functions'], stamp=stamp, loads=False) for stamp in (0, 1)
    )
    r = compare(tmp_path, old, new)
    assert r.facts.proof is None and 'switch-not-compared' in r.facts.limits_hit


def test_a_choice_that_takes_too_much_work_is_not_known(tmp_path, monkeypatch):
    monkeypatch.setattr(switches, 'MAX_WORK', 0)
    old, new = (choice(tmp_path, f'side{stamp}', *CHOICES['functions'], stamp=stamp) for stamp in (0, 1))
    r = compare(tmp_path, old, new)
    assert r.facts.proof is None and 'switch-not-compared' in r.facts.limits_hit


def test_a_tail_call_to_an_import_is_no_switch(tmp_path):
    """`f(table[i])`: what is read by index in front of the jump is the argument, even if it looks like an
    address."""
    body = [
        *FRONT,
        ('load_tab', 'ECX', 'RDX', 'RAX', DATA_RVA),
        ('jmp_iat', 'slot', RISKY),
        ('label', 'other'),
        ('ret',),
    ]
    old, new = (
        Side(tmp_path, name, body, b'', stamp=stamp, others=READERS, data=struct.pack('<I', TEXT + 3))
        for stamp, name in enumerate(('old', 'new'))
    )
    r = compare(tmp_path, old, new)
    assert cases(old) == [] and (r.facts.proof, r.facts.limits_hit) == ('UNCH/1', ())


def test_a_jump_with_one_target_has_no_order(tmp_path):
    body = [*dispatch('offsets')[:-1], ('switch_jmp', 'RAX', ('zero',)), *TAIL[:3]]
    old, new = (
        Side(tmp_path, name, body, b'', stamp=stamp, others=READERS)
        for stamp, name in enumerate(('old', 'new'))
    )
    r = compare(tmp_path, old, new)
    assert cases(old) == [] and (r.facts.proof, r.facts.limits_hit) == ('UNCH/1', ())


@pytest.mark.parametrize(('name', 'value'), [('MAX_ENTRIES', len(ORDER) - 1), ('MAX_WORK', 8)])
def test_a_table_beyond_the_limits_is_not_read(tmp_path, monkeypatch, name, value):
    assert cases(switch_side(tmp_path, 'all')) == [[list(ORDER)]]
    monkeypatch.setattr(switches, name, value)
    assert cases(switch_side(tmp_path, 'cut')) == [[]]


def test_many_jumps_over_a_long_table_stay_cheap(tmp_path):
    """1000 jumps that could all use a table of 4096 entries."""
    jump = RawInsn(
        0,
        7,
        'JMP',
        None,
        (RawOp(0, None, (('reg', 'RAX'), ('scalar', 8), ('scalar', BASE + DATA_RVA)), ()),),
        'COMPUTED_JUMP',
    )
    rvas = [TEXT + 7 * i for i in range(1000)]
    record = FnRec(
        TEXT,
        [(TEXT, 7000)],
        'f',
        'DEFAULT',
        [],
        'normal',
        None,
        None,
        False,
        b'',
        False,
        [Block(rva, 7, 1, (TEXT, TEXT + 7), ('switch', 'switch')) for rva in rvas],
        [jump] * 1000,
        [],
        [],
        [],
    )
    data = struct.pack('<2Q', BASE + TEXT, BASE + TEXT + 7) * 2048
    start = time.process_time()
    found = switches.switches(
        record,
        rvas,
        lambda rva, size: data[rva - DATA_RVA :][:size],
        BASE,
        lambda rva: rva >= TEXT,
        lambda rva: TEXT <= rva < DATA_RVA,
    )
    assert [item.tables for item in found] == [()] * 1000 and time.process_time() - start < 2


@pytest.mark.parametrize(
    'succ',
    [
        '[[2,3],{"tables":[[2,"3"]]}]',
        '[[2,3],{"tables":[[2,99]]}]',
        '[[2,3],{"tables":5}]',
        '[[2,3],{"other":[]}]',
        '[{"tables":[]},[2,3]]',
        '[[2,3],{"tables":[[true]]}]',
        '[[2,3],{"tables":[[2,3]]}]',
        '[[2,3],{"tables":[[2,3]],"sure":[]}]',
        '[[2,3],{"tables":[[2,3]],"sure":[3]}]',
        '[[2,3],{"tables":[[2,3]],"sure":[-1]}]',
        '[[2,3],{"tables":[[2,3]],"sure":[true]}]',
        '[[2,3],{"tables":[[2,3]],"sure":5}]',
    ],
)
def test_a_damaged_table_is_a_named_error(tmp_path, succ):
    side = switch_side(tmp_path, 'old')
    with sqlite3.connect(side.reader.directory / schema.DB_NAME) as db:
        db.execute('UPDATE bb SET succ=? WHERE fid=0 AND ord=1', (succ,))
    with pytest.raises(UnifiedError) as error:
        IrReader.open(side.reader.directory, verify=False).blocks(0)
    assert error.value.code == 'PT-UNIFIED-STORE' and error.value.reason == 'ir-corrupt'
