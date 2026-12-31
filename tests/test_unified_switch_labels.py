"""Arrays with addresses of a function's own code that no known jump reads (SPEC-31 03 s12.10, "Labels").

A jump table was compared only for a jump that Ghidra lists with its targets, or for one that is known to read
it. Entries that lead into the cold part of the function, arrays behind other numbers and tables whose jump
lies in code outside the body were in no table, so two builds with other cases were `unchanged` without a
word. The shapes are those of mingw-w64 GCC and clang in records of real Ghidra 12.0.4. The code and the
records here are hand-built."""

from __future__ import annotations

import sqlite3
import struct
from types import SimpleNamespace

import pytest
from test_unified_switch_ends import PROVED, outcome
from test_unified_switch_gaps import FRONTS, LOAD
from test_unified_switch_tables import NAMES, READERS, TAIL, entries
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import BASE, assemble, function

from patchtrace.unified import read_text
from patchtrace.unified.ir import labels, schema, switches
from patchtrace.unified.ir.ingest import _near_labels
from patchtrace.unified.ir.labels import (
    CODE,
    FOREIGN,
    GAP,
    MAX_RUN,
    MAYBE,
    OWN,
    PART,
    REACH,
    label_runs,
    pieces,
)
from patchtrace.unified.ir.pe_tables import PeTables, Primary
from patchtrace.unified.ir.reader import IrReader
from patchtrace.unified.ir.switches import MAX_LEADS
from patchtrace.unified.limits import UnifiedError

COLD = TEXT + 0x240  # behind the two readers, at the same place in every build
PARTS = tuple(
    function(COLD + 0x10 * number, [('mov_ri', 'EAX', number), ('ret',)], name=f'parse.cold.{number}', sym={})
    for number in range(4)
)
PLACES = {f'cold{number}': COLD + 0x10 * number for number in range(4)}
COLD_CASES = tuple(PLACES)
MOVED = ('cosmetic', 'COS-ADDR/1', (), ())


def image(tmp_path, label: str, body: list, table: tuple, *, begin: int = TEXT, stamp: int = 0) -> Side:
    """`table`: 8 bytes each, a label of the body, a cold part or a number."""
    places = {**assemble(begin, body, {})[1], **PLACES}
    data = [BASE + places[item] if isinstance(item, str) else item for item in table]
    return Side(
        tmp_path, label, body, b'', begin=begin, stamp=stamp, data=struct.pack(f'<{len(data)}Q', *data),
        others=(*READERS, *PARTS),
    )  # fmt: skip


def exchanged(table: tuple, one: int, two: int) -> tuple:
    out = list(table)
    out[one], out[two] = out[two], out[one]
    return tuple(out)


def assert_changed_and_same(tmp_path, body: list, table: tuple, changed: tuple) -> None:
    """Another case proves nothing and says so, and names no change. The same one keeps the proof, moved or
    not."""
    old = image(tmp_path, 'old', body, table)
    r = compare(tmp_path, old, image(tmp_path, 'new', body, changed, stamp=1))
    assert outcome(r) == ('review', None, (), ('switch-not-compared',))
    for stamp, (begin, proof) in enumerate(((TEXT, PROVED), (TEXT + 0x40, MOVED)), 2):
        (tmp_path / 'result').rename(tmp_path / f'before-{stamp}')
        same = image(tmp_path, f'same{stamp}', body, table, begin=begin, stamp=stamp)
        assert outcome(compare(tmp_path, old, same)) == proof


# --- cases in another part of the function ------------------------------------------------------------------


@pytest.mark.parametrize('place', [(4, 5), (3, 4)], ids=['two-cold-ones', 'one-of-each'])
def test_cases_behind_the_last_own_one_are_compared(tmp_path, place):
    """`goto *L[*p++ % 6]`: no number, and the compiler moved the last cases into the cold part. The table
    ended at the last entry that leads into the function."""
    body = [*LOAD, ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    table = (*NAMES, 'cold0', 'cold1')
    assert_changed_and_same(tmp_path, body, table, exchanged(table, *place))


NEAR_JUMP = [*LOAD, ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'far'), ('and_ri', 'ECX', 3),
             ('switch_mem', 'RBX', 'RCX', NAMES)]  # fmt: skip


def test_a_second_jump_goes_on_into_the_cold_part(tmp_path):
    """`goto *L[k & 3]` with listed targets, and `goto *L[k & 7]` without any."""
    far = [('label', 'far'), ('and_ri', 'ECX', 7), ('switch_mem', 'RBX', 'RCX', ())]
    body = [*NEAR_JUMP, *far, *TAIL]
    table = (*NAMES, *COLD_CASES)
    assert_changed_and_same(tmp_path, body, table, exchanged(table, 5, 6))


def test_a_jump_can_have_cold_cases_only(tmp_path):
    """`goto *L[(k & 3) + 4]`: every case of the jump is in the cold part."""
    far = [('label', 'far'), ('and_ri', 'ECX', 3), ('switch_mem', 'RBX', 'RCX', (), (), 32)]
    body = [*NEAR_JUMP, *far, *TAIL]
    table = (*NAMES, *COLD_CASES)
    assert_changed_and_same(tmp_path, body, table, exchanged(table, 4, 7))


@pytest.mark.parametrize('first', ['cold0', 'zero'])
def test_a_table_of_offsets_can_begin_with_a_cold_case(tmp_path, first):
    """GCC moves `case 0` into the cold part. With 4 bytes for each entry the first one decided alone whether
    the table is an array of functions."""
    body = [*LOAD, *FRONTS['mask'], ('load_rel', 'RAX', 'RBX', 'RCX'), ('add_rr64', 'RAX', 'RBX'),
            ('switch_jmp', 'RAX', ()), *TAIL]  # fmt: skip
    places = {**assemble(TEXT, body, {})[1], **PLACES}
    table = (first, 'one', 'two', 'other', 'two', 'one', 'other', 'cold1')
    old, new = (
        Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, others=(*READERS, *PARTS),
             data=struct.pack('<8i', *(places[name] - DATA_RVA for name in order)))
        for stamp, order in enumerate((table, exchanged(table, 1, 2)))
    )  # fmt: skip
    assert outcome(compare(tmp_path, old, new)) == ('review', None, (), ('switch-not-compared',))


def test_the_labels_of_the_next_function_are_none_of_this_one(tmp_path):
    """The compiler puts the two arrays one behind the other, and no jump of the two functions has a number.
    Only the function whose cases changed loses its proof."""
    body = [*LOAD, ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    second = [('lea_g', 'RBX', DATA_RVA + 32), ('switch_mem', 'RBX', 'RCX', ()), *TAIL]
    begin = COLD + 0x100
    near, there, here = (function(begin, second, name='next', sym={}), *(
        assemble(rva, code, {})[1] for rva, code in ((begin, second), (TEXT, body))))  # fmt: skip
    old, new = (
        Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, others=(*READERS, near), data=struct.pack(
            '<8Q', *(BASE + here[name] for name in NAMES), *(BASE + there[name] for name in order)))
        for stamp, order in enumerate((NAMES, NAMES[::-1]))
    )  # fmt: skip
    assert outcome(compare(tmp_path, old, new)) == PROVED
    (tmp_path / 'result').rename(tmp_path / 'first')
    old.begin = begin
    assert outcome(compare(tmp_path, old, new)) == ('review', None, (), ('switch-not-compared',))


def test_an_array_of_functions_stays_data(tmp_path):
    """`return handlers[i](x);` reads no case, so its contents are outside of the comparison (D-35)."""
    body = [*LOAD, *FRONTS['mask'], ('switch_mem', 'RBX', 'RCX', ()), *TAIL]
    old, new = (
        image(tmp_path, f'side{stamp}', body, table, stamp=stamp)
        for stamp, table in enumerate((COLD_CASES, COLD_CASES[::-1]))
    )
    assert outcome(compare(tmp_path, old, new)) == PROVED


def test_the_rest_of_an_array_is_no_case_when_every_number_is_known(tmp_path):
    """`goto *L[k & 3]` alone can read none of the entries behind the fourth one."""
    body = [*LOAD, ('and_ri', 'ECX', 3), ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    old, new = (
        image(tmp_path, f'side{stamp}', body, table, stamp=stamp)
        for stamp, table in enumerate(((*NAMES, *COLD_CASES), (*NAMES, *COLD_CASES[::-1])))
    )
    assert outcome(compare(tmp_path, old, new)) == PROVED


# --- labels behind other values -----------------------------------------------------------------------------


@pytest.mark.parametrize('count', [MAX_LEADS, MAX_LEADS + 1, 40, 200])
def test_labels_behind_many_numbers_are_no_data(tmp_path, count):
    """`static struct {long id[40]; void *next[8];} t; goto *t.next[k & 7]`: only the first 8 values were
    looked at."""
    body = [*LOAD, *FRONTS['mask'], ('mov_ri', 'EDX', count), ('add_rr64', 'RCX', 'RDX'),
            ('switch_mem', 'RBX', 'RCX', ()), *TAIL]  # fmt: skip
    table = (*range(0x501, 0x501 + count), *NAMES, *NAMES[::-1])
    assert_changed_and_same(tmp_path, body, table, exchanged(table, count, count + 1))


# --- a jump outside the body --------------------------------------------------------------------------------

JUMPS = {
    'addresses': bytes.fromhex('ff24cb'),  # JMP qword ptr [RBX + RCX*8]
    'offsets': bytes.fromhex('4863048b4801d8ffe0'),  # MOVSXD RAX,[RBX + RCX*4]; ADD RAX,RBX; JMP RAX
}


def around(form: str) -> list:
    """Nothing leads to the jump for Ghidra, so the body does not have it. Other branches lead to the
    blocks."""
    pairs = [(('cmp_ri', 'EDX', number), ('jcc', 'Z', name)) for number, name in enumerate(NAMES[:3])]
    hole = [('jmp', 'other'), *[('nop',)] * len(JUMPS[form])]
    return [*LOAD, *FRONTS['mask'], *(item for pair in pairs for item in pair), *hole, *TAIL]


ORDERS = (('zero', 'one', 'two', 'other', 'two', 'one'), ('zero', 'two', 'one', 'other', 'two', 'one'))


@pytest.mark.parametrize('form', sorted(JUMPS))
def test_a_table_whose_jump_is_outside_the_body_is_compared(tmp_path, form):
    """The code that the body leaves out is equal, and the body names the table. Its contents are not
    equal."""
    body, size = around(form), len(JUMPS[form])
    # The labels are those of the code with the hole in it, where the NOPs keep its place.
    sides = [
        Side(tmp_path, name, body, b'', stamp=stamp, begin=begin, hole=JUMPS[form], others=(*READERS, *PARTS),
             data=entries(form, order, body, begin))
        for stamp, (name, order, begin) in enumerate((
            ('old', ORDERS[0], TEXT), ('new', ORDERS[1], TEXT), ('same', ORDERS[0], TEXT),
            ('moved', ORDERS[0], TEXT + 0x40)))
    ]  # fmt: skip
    limits = (f'uncovered-older-{size}', f'uncovered-newer-{size}', 'uncovered-equal')
    changed = 'review', None, (), (*limits, 'switch-not-compared')
    expected = changed, (*PROVED[:3], limits), (*MOVED[:3], limits)
    for number, (new, result) in enumerate(zip(sides[1:], expected, strict=True)):
        assert outcome(compare(tmp_path, sides[0], new)) == result
        (tmp_path / 'result').rename(tmp_path / f'result{number}')


def test_labels_in_uncovered_code_that_is_equal_keep_the_proof(tmp_path):
    """All of it lies outside the body: the jump and the blocks to which it leads."""
    rest = b'\xcc' + JUMPS['addresses'] + b'\x31\xc0\xc3\x90\xc3'
    body = [('lea_g', 'RBX', DATA_RVA), ('load_m64', 'RAX', 'RBX', 0), ('ret',)]
    size = len(function(TEXT, body, sym={})['raw']) // 2

    def with_labels(label: str, order: tuple, begin: int, stamp: int) -> Side:
        data = struct.pack('<3Q', *(BASE + begin + size + place for place in order))
        return Side(tmp_path, label, body, rest, begin=begin, stamp=stamp, data=data, others=READERS)

    old = with_labels('old', (4, 8, 4), TEXT, 0)
    assert old.eh['uncovered_spans']  # the places to which the labels lead
    for stamp, (order, begin, proof) in enumerate(
        (((4, 8, 4), TEXT, 'UNCH/1'), ((4, 8, 4), TEXT + 0x40, 'COS-ADDR/1'), ((8, 4, 4), TEXT, None)), 1
    ):
        r = compare(tmp_path, old, with_labels(f'new{stamp}', order, begin, stamp))
        assert (r.facts.proof, 'switch-not-compared' in r.facts.limits_hit) == (proof, proof is None)
        (tmp_path / 'result').rename(tmp_path / f'result{stamp}')


FRAGMENT = TEXT + 0x100


def fragment(tmp_path, label: str, order: tuple, stamp: int, *, inside: bool, width: int = 8) -> Side:
    """A function at `FRAGMENT` that names an array of labels and has no jump. `inside`: it is a block of the
    function at `TEXT`, by the `.pdata`; else it has no `.pdata`, and Ghidra knows no function between it and
    the next one."""
    first, second = TEXT + 0x20, TEXT + 0x28
    if not inside:
        first, second = FRAGMENT + 0x40, FRAGMENT + 0x48
    body = [('lea_g', 'RBX', DATA_RVA), ('load_m64', 'RAX', 'RBX', 0), ('ret',)]
    named = function(FRAGMENT, body, name='part', sym={})
    count_from, form = (-BASE, '<4Q') if width == 8 else (DATA_RVA, '<4i')
    data = struct.pack(form, *((first, second)[place] - count_from for place in order))
    side = Side(
        tmp_path, label, [('xor_rr', 'EAX', 'EAX'), ('ret',)], b'', stamp=stamp, data=data,
        end=FRAGMENT + 0x20 if inside else None, others=(named, *READERS),
    )  # fmt: skip
    side.begin = FRAGMENT  # the row to look at
    return side


@pytest.mark.parametrize('width', [8, 4], ids=['addresses', 'offsets'])
@pytest.mark.parametrize('inside', [True, False], ids=['block-of-another-function', 'without-pdata'])
def test_a_function_can_have_labels_without_any_jump(tmp_path, inside, width):
    old = fragment(tmp_path, 'old', (0, 1, 0, 1), 0, inside=inside, width=width)
    r = compare(tmp_path, old, fragment(tmp_path, 'new', (1, 0, 0, 1), 1, inside=inside, width=width))
    assert (r.facts.verdict, r.facts.proof, r.facts.deltas) == ('review', None, ())
    assert 'switch-not-compared' in r.facts.limits_hit
    # the analysed code has no jump at all, so the sentence must not claim one
    assert read_text.row_limitations(r.facts)[-1] == (
        'This function has or may have an indirect jump, such as a switch, whose targets could not all be '
        'compared. It may lead to other code in the newer build.')


# --- how the labels are found -------------------------------------------------------------------------------


def found(values: list, starts: list, kinds: dict[int, str], *, read=None) -> tuple[list, int]:
    """(the runs, the work) for an array of 8-byte values at 0x4000. The names in `kinds` are the RVAs of
    code."""
    data, spent = struct.pack(f'<{len(values)}Q', *(BASE + v if v in kinds else v for v in values)), []
    read = read or (lambda rva, size: data[max(rva - 0x4000, 0) :][:size])
    return label_runs(starts, read, BASE, kinds.get, spent.append), sum(spent)


OWN_CODE = {0x1010: OWN, 0x1020: OWN, 0x3000: CODE, 0x3100: FOREIGN, 0x3200: PART, 0x1200: MAYBE}


def places(runs: list) -> list[list[int]]:
    return [[(item.at - 0x4000) // 8 for item in run.addresses] for run in runs]


def test_a_run_holds_what_stands_around_its_labels():
    """Entries in front of the first label count, and so do those behind the last one: they can be cold
    cases."""
    runs, _work = found([0x3000, 0x1010, 0, 0x3000, 5, 0x1020, 0x3000], [0x4000], OWN_CODE)
    assert places(runs) == [[0, 1, 3, 5, 6]]
    assert runs[0].table({0x4028}) == ([0x3000, 0x1010, None, 0x3000, None, None, 0x3000], 6)
    assert not runs[0].left({0x4008, 0x4028}, False) and runs[0].left({0x4008, 0x4028}, True)


@pytest.mark.parametrize(('between', 'count'), [(GAP - 1, 1), (GAP, 2)])
def test_many_other_values_end_a_run(between, count):
    runs, _work = found([0x1010, *[7] * between, 0x1020], [0x4000], OWN_CODE)
    assert len(runs) == count


def test_empty_values_do_not_end_a_run():
    assert places(found([0x1010, *[0] * 200, 0x1020], [0x4000], OWN_CODE)[0]) == [[0, 201]]


@pytest.mark.parametrize('distance', [REACH // 8 - 1, REACH // 8])
def test_labels_are_looked_for_so_far_behind_a_named_address(distance):
    runs, _work = found([*[7] * distance, 0x1010, *[7] * 300], [0x4000], OWN_CODE)
    assert bool(runs) == (distance < REACH // 8)


def test_a_place_in_another_function_counts_when_that_can_be_a_part_of_this_one():
    """Else it is a label of the other function, and what stands with it on this side ends there."""
    assert places(found([0x3200, 0x3000, 0], [0x4000], OWN_CODE)[0]) == [[0, 1]]
    assert places(found([7, 0x3200, 8, 0x3200], [0x4000], OWN_CODE)[0]) == [[1, 3]]
    assert places(found([0x1010, 0x3000, 0x3100, 0x3000, 0x1020], [0x4000], OWN_CODE)[0]) == [[0, 1], [3, 4]]
    assert found([0x3100, 0x3000, 0], [0x4000], OWN_CODE)[0] == []
    assert found([7, 0x3100, 0x3000], [0x4000], OWN_CODE)[0] == []
    assert found([0x3000, 0x3000], [0x4000], OWN_CODE)[0] == []


@pytest.mark.parametrize(('names', 'loose', 'expected'), [
    ('own code own code', False, [(0, 3, 3, 3)]),  # an entry of another function behind the last label is none
    ('own code own code', True, [(0, 4, 3, 3)]),
    ('own part code', False, [(0, 2, 1, 2)]),
    ('part part', False, [(0, 2, 0, 2)]),
    ('code code', True, []),
    ('maybe code', True, []),  # nothing surely leads into the function or a part of it
    ('own foreign none none part', False, [(0, 1, 1, 1), (4, 1, 0, 1)]),
    ('foreign foreign', True, []),
    ('compared compared', True, []),  # there is nothing left to compare
    ('compared code', False, []),
    ('compared code', True, [(0, 2, 1, 1)]),
])  # fmt: skip
def test_the_pieces_of_an_array_between_the_labels_of_others(names, loose, expected):
    names = names.split()
    compared = {place for place, name in enumerate(names) if name == 'compared'}
    kinds = [None if name in ('none', 'compared') else name for name in names]
    table = [None if kind is None else 7 for kind in kinds]
    assert [(piece.first, len(piece.entries), piece.own, piece.labels)
            for piece in pieces(table, kinds, compared, loose)] == expected  # fmt: skip


def test_a_place_that_may_be_inside_is_unsure_alone_only():
    alone, both = (found(values, [0x4000], OWN_CODE)[0][0] for values in ([0x1200], [0x1200, 0x1010]))
    assert alone.unsure and not both.unsure


def test_the_labels_can_have_two_alignments():
    data = struct.pack('<Q4xQ', BASE + 0x1010, BASE + 0x1020)
    runs, _work = found([], [0x4000, 0x400C], OWN_CODE, read=lambda rva, size: data[rva - 0x4000 :][:size])
    assert [run.addresses[0].at for run in runs] == [0x4000, 0x400C]


def test_a_run_that_is_not_followed_to_its_end_says_so():
    size = MAX_RUN // 8
    (run,), _work = found([0x1010] * (size + 1), [0x4000], OWN_CODE)
    assert run.cut
    (run,), _work = found([0x1010] * size, [0x4000], OWN_CODE)
    assert not run.cut


def test_a_start_behind_the_end_of_the_file_is_still_looked_at():
    """The first section ends in front of the second one, so the read is short."""
    first, second = (struct.pack('<Q', BASE + rva) for rva in (7, 0x1010))

    def read(rva: int, size: int) -> bytes:
        return first[rva - 0x4000 :][:size] if rva < 0x4100 else second[rva - 0x4100 :][:size]

    runs, _work = found([], [0x4000, 0x4100], OWN_CODE, read=read)
    assert [run.addresses[0].at for run in runs] == [0x4100]


def test_data_without_an_address_cost_little():
    _runs, work = found([7] * 4096, [0x4000 + 8 * at for at in range(4096)], OWN_CODE)
    assert work < 1000


@pytest.mark.parametrize('starts', [1, 2048])
def test_twice_the_labels_cost_twice_the_work(starts):
    """Each address is looked at once, however many of them the function names."""
    named = [0x4000 + 16 * at for at in range(starts)]
    used = [found([0x1010, 7] * size, named, OWN_CODE)[1] for size in (1000, 2000)]
    assert used[1] < 2.2 * used[0]


# --- the parts around it ------------------------------------------------------------------------------------


def test_the_function_that_holds_an_address_includes_its_chained_parts():
    tables = PeTables(
        image_base=BASE, size_of_image=0x9000, sections=(), primaries={
            TEXT: Primary(TEXT, TEXT + 0x20, 0x3000, [(0x2000, 0x2010)]),
            0x1800: Primary(0x1800, 0x1810, 0x3010),
        }
    )  # fmt: skip
    inside = {TEXT: TEXT, TEXT + 0x1F: TEXT, 0x1805: 0x1800, 0x2008: TEXT}
    expected = {**inside, **dict.fromkeys((0, TEXT + 0x20, 0x2010))}
    assert {rva: tables.function_at(rva) for rva in expected} == expected


def test_labels_without_a_jump_are_looked_for_at_relocated_addresses():
    """The other data that a function names hold no address, so they are not read."""
    pe = SimpleNamespace(size_of_image=0x9000, reloc_in=lambda low, high: low <= 0x5000 < high)
    assert _near_labels(pe, [0x4000, 0x5000 - REACH + 1, 0x5000, 0x5008]) == [0x5000 - REACH + 1, 0x5000]
    data = {0x4000: BASE + TEXT, 0x4008: 7}
    pe = SimpleNamespace(size_of_image=0x9000, reloc_in=lambda _low, _high: False, image_base=BASE,
                         prefix_loader=lambda rva, _size: struct.pack('<Q', data[rva]),
                         is_executable=lambda rva: rva == TEXT)  # fmt: skip
    assert _near_labels(pe, [0x4000, 0x4008]) == [0x4000]


@pytest.mark.parametrize('limit', [0, 40])
def test_labels_that_take_too_much_work_are_not_known(tmp_path, monkeypatch, limit):
    """The same function then proves nothing."""
    monkeypatch.setattr(switches, 'MAX_WORK', limit)
    old, new = (fragment(tmp_path, f'side{stamp}', (0, 1, 0, 1), stamp, inside=False) for stamp in (0, 1))
    stored = [block.labels for block in old.reader.blocks(1)]
    r = compare(tmp_path, old, new)
    if limit:
        # The place behind the function has no counterpart.
        assert len(stored[0][0]) == 4 and r.facts.proof is None
    else:
        assert stored[0] == ((),) and 'switch-not-compared' in r.facts.limits_hit


@pytest.mark.parametrize('item', ['{"labels":[[99]]}', '{"labels":[["3"]]}', '{"labels":5}', '{"labels":[5]}',
                                  '{"labels":[]}', '{"labels":[[true]]}'])  # fmt: skip
def test_damaged_labels_are_a_named_error(tmp_path, item):
    side = image(tmp_path, 'old', [*LOAD, ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL], NAMES)
    with sqlite3.connect(side.reader.directory / schema.DB_NAME) as db:
        db.execute('UPDATE bb SET succ=? WHERE fid=0 AND ord=0', (f'[[1,0],{item}]',))
    with pytest.raises(UnifiedError) as error:
        IrReader.open(side.reader.directory, verify=False).blocks(0)
    assert error.value.code == 'PT-UNIFIED-STORE' and error.value.reason == 'ir-corrupt'


def test_the_upper_half_of_an_address_is_that_of_the_image():
    """What tells quickly whether data can hold an address: an image can lie across a 4 GB boundary."""
    base = 0x1_FFFF_0000
    search = labels._Search([0], None, base, None, None)
    assert search.marks == {struct.pack('<Q', base + rva)[4:] for rva in (0, 0x20000)}
