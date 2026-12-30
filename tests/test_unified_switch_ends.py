"""Where a jump table ends, what is claimed when that is not certain, and what a `switch` costs to read
(SPEC-31 03 s12.10, 05 s2.5). The machine code follows what GCC, clang and MSVC make of a `switch`; the
records are hand-built, so this is no evidence about real Ghidra output."""

from __future__ import annotations

import struct
import time

import pytest
from test_unified_switch_tables import (
    CASES,
    FORMS,
    FRONT,
    NAMES,
    ORDER,
    READERS,
    TAIL,
    assert_not_compared,
    cases,
    dispatch,
    entries,
)
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import BASE, assemble, function

from patchtrace.unified.ir import switches
from patchtrace.unified.ir.pe_tables import PeTables, Primary
from patchtrace.unified.ir.records import Block, FnRec, RawInsn, RawOp
from patchtrace.unified.limits import UnifiedError

BYTES = DATA_RVA + 16  # the table of bytes, behind four entries of 4 bytes
SELECT = bytes((0, 1, 2, 3, 2, 1))  # `ORDER` as numbers
PROVED = ('unchanged', 'UNCH/1', (), ())


def outcome(r) -> tuple:
    return r.facts.verdict, r.facts.proof, tuple(d.cls for d in r.facts.deltas), r.facts.limits_hit


def msvc(levels: int, index: str, pair: tuple = ()) -> list:
    """`FRONT` compares ECX. With the index in RCX it bounds the cases, with RAX nothing does."""
    if levels == 1:
        return [*FRONT, ('load_tab', 'ECX', 'RDX', index, DATA_RVA), ('switch_jmp', 'RCX', NAMES), *TAIL]
    load = ('load_byte_tab', 'EAX', *(pair or ('RDX', index)), BYTES)
    return [*FRONT, load, *dispatch('rvas'), *TAIL]


def msvc_side(tmp_path, label: str, levels: int, index: str, order: bytes, **kw) -> Side:
    """`order` are the numbers of the blocks, as far as the tables go and beyond."""
    body = msvc(levels, index, kw.pop('pair', ()))
    if levels == 1:
        data = entries('rvas', [NAMES[number] for number in order], body, TEXT)
    else:
        data = entries('rvas', NAMES, body, TEXT) + order
    return Side(tmp_path, label, body, b'', data=data + b'\xcc' * 8, others=READERS, **kw)


# --- the end of a table -------------------------------------------------------------------------------------


@pytest.mark.parametrize('levels', [1, 2])
def test_data_behind_the_last_case_is_no_case(tmp_path, levels):
    """`CMP ECX,5` allows six cases. What follows them belongs to something else, and it changed."""
    old = msvc_side(tmp_path, 'old', levels, 'RCX', SELECT + b'\1\0')
    assert cases(old) == [[list(ORDER)]]
    new = msvc_side(tmp_path, 'new', levels, 'RCX', SELECT + b'\2\0', stamp=1)
    assert outcome(compare(tmp_path, old, new)) == PROVED


@pytest.mark.parametrize('behind', [b'\2\0', b''], ids=['other', 'shorter'])
@pytest.mark.parametrize('levels', [1, 2])
def test_a_difference_where_the_table_may_have_ended_is_neither_change_nor_proof(tmp_path, levels, behind):
    old = msvc_side(tmp_path, 'old', levels, 'RAX', SELECT + b'\1\0')
    assert_not_compared(
        compare(tmp_path, old, msvc_side(tmp_path, 'new', levels, 'RAX', SELECT + behind, stamp=1))
    )


@pytest.mark.parametrize('levels', [1, 2])
def test_a_difference_among_the_certain_cases_is_a_change(tmp_path, levels):
    """The first four entries lead to all targets of the jump, so the table does not end before."""
    old = msvc_side(tmp_path, 'old', levels, 'RAX', SELECT + b'\1\0')
    r = compare(
        tmp_path, old, msvc_side(tmp_path, 'new', levels, 'RAX', b'\1\0' + SELECT[2:] + b'\1\0', stamp=1)
    )
    assert outcome(r) == ('review', None, ('cfg',), ())
    assert '(entry 0 of its jump table: ' in r.facts.deltas[0].old


@pytest.mark.parametrize(
    ('tail', 'proved'), [(b'\3\0', True), (b'\1\3', False)], ids=['same-target', 'other-target']
)
@pytest.mark.parametrize('levels', [1, 2])
def test_a_target_beyond_the_bound_is_a_doubtful_case(tmp_path, levels, tail, proved):
    """The extractor found the block `other`, and only the entry behind the last case leads there. The
    entry after that one is no case by either account."""
    old = msvc_side(tmp_path, 'old', levels, 'RCX', b'\0\1\2\1\2\1' + b'\3\1')
    assert cases(old) == [[['zero', 'one', 'two', 'one', 'two', 'one', 'other']]]
    (sure,) = [block.sure for block in old.reader.blocks(0) if block.tables is not None]
    assert sure == (6,)
    r = compare(tmp_path, old, msvc_side(tmp_path, 'new', levels, 'RCX', b'\0\1\2\1\2\1' + tail, stamp=1))
    if proved:
        assert outcome(r) == PROVED
    else:
        assert_not_compared(r)


@pytest.mark.parametrize('levels', [1, 2])
def test_an_equal_table_without_a_bound_keeps_the_proof(tmp_path, levels):
    old = msvc_side(tmp_path, 'old', levels, 'RAX', SELECT)
    new = msvc_side(tmp_path, 'new', levels, 'RAX', SELECT, stamp=1)
    assert outcome(compare(tmp_path, old, new)) == PROVED


@pytest.mark.parametrize('index', ['RCX', 'RAX'])
def test_a_table_of_bytes_ends_where_the_next_table_begins(tmp_path, index):
    """Two switches, their tables one behind the other: targets, bytes, targets, bytes. The low byte of the
    first address in the third table could select a block of the first switch. It differs after the function
    moved, and nothing else does."""
    blocks = tuple(f'a{number}' for number in range(20))
    first = [item for number, name in enumerate(blocks)
             for item in (('label', name), ('mov_ri', 'EAX', 256 + number), ('ret',))]  # fmt: skip
    bytes_1, table_2 = DATA_RVA + 80, DATA_RVA + 104
    select, padding = bytes((*range(20), 0, 1, 2, 3)), 0

    def body() -> list:
        return [
            ('cmp_ri', 'ECX', len(select) - 1),
            ('jcc', 'A', 'mid'),
            ('load_byte_tab', 'EAX', 'RDX', index, bytes_1),
            ('load_tab', 'ECX', 'RDX', 'RAX', DATA_RVA),
            ('switch_jmp', 'RCX', blocks),
            *first,
            ('label', 'mid'),
            *[('inc', 'EAX')] * padding,
            ('cmp_ri', 'ECX', 5),
            ('jcc', 'A', 'other'),
            ('load_byte_tab', 'EAX', 'RDX', index, table_2 + 16),
            ('load_tab', 'ECX', 'RDX', 'RAX', table_2),
            ('switch_jmp', 'RCX', NAMES),
            *TAIL,
        ]

    while assemble(TEXT, body(), {})[1]['zero'] & 0xFF:  # 0, and 16 after the function moved
        padding += 1

    def side(label: str, begin: int, stamp: int) -> Side:
        labels = assemble(begin, body(), {})[1]
        data = struct.pack('<20I', *(labels[name] for name in blocks)) + select
        data += struct.pack('<4I', *(labels[name] for name in NAMES)) + SELECT + b'\xcc' * 8
        return Side(tmp_path, label, body(), b'', begin=begin, stamp=stamp, data=data, others=FAR)

    old, new = side('old', TEXT, 0), side('new', TEXT + 16, 1)
    lengths = [[len(table) for table in block.tables] for block in old.reader.blocks(0) if block.tables]
    assert lengths == [[24], [6]] and outcome(compare(tmp_path, old, new)) == PROVED


FAR = tuple(
    function(TEXT + at, [('load_g', 'EAX', DATA_RVA + 0x700), last, ('ret',)], name=name, sym={})
    for at, name, last in ((0x700, 'reads', ('inc', 'EAX')), (0x720, 'adds', ('add_ri', 'EAX', 3)))
)


def test_another_number_of_cases_is_explained_by_the_comparison(tmp_path):
    """Both tables are complete, and the changed limit says why one is longer."""
    sides = []
    for stamp, last in enumerate((5, 4)):
        body = [('cmp_ri', 'ECX', last), *msvc(1, 'RCX')[1:]]
        data = entries('rvas', ORDER[: last + 1], body, TEXT)
        sides.append(Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, data=data, others=READERS))
    assert [cases(side) for side in sides] == [[[list(ORDER)]], [[list(ORDER[:-1])]]]
    assert outcome(compare(tmp_path, *sides)) == ('review', None, ('constant',), ())


# --- a case that leads to no block --------------------------------------------------------------------------


@pytest.mark.parametrize('place', ['inside an instruction', 'nowhere'])
@pytest.mark.parametrize('form', FORMS)
def test_a_case_that_no_longer_leads_to_a_block_is_never_equal(tmp_path, form, place):
    """The table was read up to the damaged entry, and only that part was compared: `unchanged`."""
    body = [*FRONT, *dispatch(form), *TAIL]
    old = entries(form, ORDER, body, TEXT)
    width = len(old) // len(ORDER)
    labels = assemble(TEXT, body, {})[1]
    value = labels['one'] + 2 if place == 'inside an instruction' else 0
    value += {'offsets': -DATA_RVA, 'rvas': 0, 'addresses': BASE}[form]
    new = old[: 4 * width] + (value % (1 << 8 * width)).to_bytes(width, 'little') + old[5 * width :]
    sides = [Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, data=data, others=READERS)
             for stamp, data in enumerate((old, new))]  # fmt: skip
    r = compare(tmp_path, *sides)
    if form != 'rvas' and place == 'inside an instruction':  # six cases, all of them known
        assert outcome(r) == ('review', None, ('cfg',), ())
        assert '(entry 4 of its jump table: ' in r.facts.deltas[0].old
    else:
        assert_not_compared(r)


# --- the table of bytes -------------------------------------------------------------------------------------


@pytest.mark.parametrize('index', ['RCX', 'RAX'])
def test_the_registers_of_the_byte_operand_can_stand_in_either_order(tmp_path, index):
    """`[RAX + RDX]` and `[RDX + RAX]` are the same address when neither register is scaled."""
    old = msvc_side(tmp_path, 'old', 2, index, SELECT, pair=(index, 'RDX'))
    assert cases(old) == [[list(ORDER)]]
    new = msvc_side(tmp_path, 'new', 2, index, b'\1\0' + SELECT[2:], stamp=1, pair=(index, 'RDX'))
    assert outcome(compare(tmp_path, old, new)) == ('review', None, ('cfg',), ())


# --- a switch that Ghidra did not recover -------------------------------------------------------------------


def lost(tmp_path, label: str, body: list, targets=None, *, stamp: int = 0, rest: bytes = CASES) -> Side:
    """A jump without known targets, with a table of offsets. Without `targets` it leads to the code in
    `rest`, which is not part of the analysed function."""
    end = TEXT + len(function(TEXT, body, sym={})['raw']) // 2
    data = struct.pack('<2i', *(rva - DATA_RVA for rva in targets or (end, end + 4)))
    return Side(tmp_path, label, body, rest, stamp=stamp, data=data, others=READERS)


READ = [('load_rel', 'RAX', 'RBX', 'RCX'), ('add_rr64', 'RAX', 'RBX')]
LOOPS = {
    # clang and GCC load the address of the table once, in front of the loop around the `switch`.
    'loop': [('lea_g', 'RBX', DATA_RVA), ('label', 'again'), ('inc', 'ECX'), *FRONT, *READ,
             ('switch_jmp', 'RAX', ()), ('label', 'other'), ('cmp_ri', 'EDX', 9), ('jcc', 'NZ', 'again'),
             ('ret',)],
    # The compiler put something between the entry and the jump.
    'apart': [('lea_g', 'RBX', DATA_RVA), *FRONT, *READ, ('cmp_ri', 'EDX', 9), ('jcc', 'Z', 'go'),
              ('add_ri', 'ESI', 1), ('label', 'go'), ('switch_jmp', 'RAX', ()), ('label', 'other'), ('ret',)],
}  # fmt: skip


@pytest.mark.parametrize('shape', sorted(LOOPS))
def test_the_address_of_the_table_can_be_loaded_far_from_the_jump(tmp_path, shape):
    old = lost(tmp_path, 'old', LOOPS[shape])
    assert cases(old) == [[]]
    r = compare(tmp_path, old, lost(tmp_path, 'new', LOOPS[shape], stamp=1))
    assert r.facts.proof is None and 'switch-not-compared' in r.facts.limits_hit


@pytest.mark.parametrize('shape', sorted(LOOPS))
def test_a_far_array_of_functions_keeps_the_proof(tmp_path, shape):
    handlers = [item['rva'] for item in READERS]
    old, new = (
        lost(tmp_path, label, LOOPS[shape], order, stamp=stamp, rest=b'')
        for stamp, (label, order) in enumerate((('old', handlers), ('new', handlers[::-1])))
    )
    assert outcome(compare(tmp_path, old, new)) == PROVED


def test_the_table_of_another_switch_says_nothing_about_a_tail_call(tmp_path):
    """`return object->handlers[i](x)` beside a `switch` with a known table."""
    body = [
        *FRONT,
        *dispatch('offsets'),
        *TAIL[:-3],
        ('label', 'other'),
        ('load_s64', 'RDX', 8),
        ('switch_mem', 'RDX', 'RCX', ()),
    ]
    old, new = (
        Side(
            tmp_path,
            label,
            body,
            b'',
            stamp=stamp,
            data=entries('offsets', ORDER, body, TEXT),
            others=READERS,
        )
        for stamp, label in enumerate(('old', 'new'))
    )
    assert cases(old) == [[list(ORDER)]] and outcome(compare(tmp_path, old, new)) == PROVED


# --- what it costs ------------------------------------------------------------------------------------------


def hostile(entry: int, count: int) -> tuple[FnRec, list[int]]:
    """A function with `count` two-level switches that all use the same tables."""

    def memory(scale: int, base: int) -> RawOp:
        return RawOp(0x2000, None, (('reg', 'RDX'), ('reg', 'RAX'), ('scalar', scale), ('scalar', base)), ())

    register = RawOp(0x200, None, (('reg', 'RAX'),), ())
    code = [
        RawInsn(0, 8, 'MOVZX', None, (register, memory(1, DATA_RVA + 8)), 'FALL_THROUGH'),
        RawInsn(0, 7, 'MOV', None, (register, memory(4, DATA_RVA)), 'FALL_THROUGH'),
        RawInsn(0, 2, 'JMP', None, (register,), 'COMPUTED_JUMP'),
    ]
    starts = [entry + 17 * number for number in range(count)]
    blocks = [Block(rva, 17, 3, (TEXT, TEXT + 17), ('switch', 'switch')) for rva in starts]
    record = FnRec(
        entry, [(entry, 17 * count)], 'f', 'DEFAULT', [], 'normal', None, None, False, b'\x0f\xb6', False,
        blocks, code * count, [], [], []
    )  # fmt: skip
    return record, [rva + at for rva in starts for at in (0, 8, 15)]


def read_all(records) -> tuple[int, switches.Work]:
    """(cases that would be stored, what is left of the limits)."""
    data, work, total = struct.pack('<2I', TEXT, TEXT + 17) + b'\0\1' * 2000, switches.Work(), 0
    for record, rvas in records:
        found = switches.switches(
            record,
            rvas,
            lambda rva, size: data[rva - DATA_RVA :][:size],
            BASE,
            lambda rva: rva >= TEXT,
            lambda rva: TEXT <= rva < DATA_RVA,
            work=work,
        )
        assert [item.ord for item in found] == list(range(len(record.blocks)))
        total += sum(len(table) for item in found for table in item.tables)
    return total, work


def test_a_table_of_bytes_counts_against_the_limit_of_the_function():
    assert read_all([hostile(TEXT, 2)])[0] == 8000
    start = time.process_time()
    total, work = read_all([hostile(TEXT, 1000)])
    assert (total, work.exceeded) == (0, True) and time.process_time() - start < 2


def test_many_functions_share_the_limit_of_the_image(monkeypatch):
    monkeypatch.setattr(switches, 'MAX_IMAGE_WORK', 100_000)
    start = time.process_time()
    total, work = read_all([hostile(TEXT, 1)] * 1000)
    assert 0 < total <= 100_000 and work.exceeded and time.process_time() - start < 2


def test_an_image_beyond_the_limit_says_so(tmp_path, monkeypatch):
    side = msvc_side(tmp_path, 'all', 2, 'RCX', SELECT)
    assert side.reader.manifest.limits_hit == ()
    monkeypatch.setattr(switches, 'MAX_IMAGE_WORK', 8)
    side = msvc_side(tmp_path, 'cut', 2, 'RCX', SELECT)
    assert cases(side) == [[]] and side.reader.manifest.limits_hit == ('jump-tables',)
    assert any(text.startswith('jump-tables: ') for text in side.reader.manifest.warnings)


def test_a_jump_that_cannot_be_traced_within_the_limit_counts_as_a_switch(tmp_path, monkeypatch):
    """Nothing tells whether a table feeds it, so nothing is proved."""
    monkeypatch.setattr(switches, 'MAX_WORK', 0)
    body = [*FRONT, ('load_s64', 'RAX', 8), ('switch_jmp', 'RAX', ()), ('label', 'other'), ('ret',)]
    assert cases(Side(tmp_path, 'old', body, b'', others=READERS)) == [[]]


def test_a_record_whose_blocks_do_not_hold_its_instructions_is_refused_by_name(tmp_path, monkeypatch):
    def damaged(*args, **kw):
        record = function(*args, **kw)
        if record['name'] == 'parse':
            record['blocks'][-1][2] += 1
        return record

    monkeypatch.setattr('test_unified_uncovered_code.function', damaged)
    with pytest.raises(UnifiedError) as error:
        msvc_side(tmp_path, 'old', 1, 'RCX', SELECT)
    assert (error.value.code, error.value.reason) == ('PT-UNIFIED-IR', 'bad-record-blocks')


def test_the_range_of_a_function_in_many_parts_is_searched_quickly():
    """Every entry of a table can ask whether it lies in the function."""
    chunks = tuple((low, low + 8) for low in range(0x2000, 0x2000 + 16 * 50_000, 16))
    tables = PeTables(image_base=BASE, size_of_image=1 << 24)
    tables.primaries[TEXT] = Primary(TEXT, TEXT + 0x20, DATA_RVA, chunks)
    start = time.process_time()
    found = [tables.in_range_of(TEXT, rva) for rva in range(0x2000, 0x2000 + 40_000)]
    assert found == [rva % 16 < 8 for rva in range(40_000)] and time.process_time() - start < 2
    assert [tables.in_range_of(TEXT, rva) for rva in (TEXT - 1, TEXT, TEXT + 0x1F, TEXT + 0x20)] == [
        False,
        True,
        True,
        False,
    ]
    assert not tables.in_range_of(TEXT + 1, TEXT + 1)
