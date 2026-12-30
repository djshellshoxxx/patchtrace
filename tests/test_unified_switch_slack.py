"""A check in front of a `switch` that allows more values than the jump table has entries (SPEC-31 03 s12.10).

`if (x > 19) return -1; switch (x) { case 0..15: ..; default: __builtin_unreachable(); }`: GCC and clang write 16
entries and leave the check as it is, so entries 16 to 19 are whatever follows: mostly the table of the next
function. The machine code follows theirs; the records are hand-built, so this is no evidence about real Ghidra
output."""

from __future__ import annotations

import struct

import pytest
from test_unified_switch_ends import PROVED, msvc, outcome
from test_unified_switch_tables import (
    FORMS,
    NAMES,
    READERS,
    TAIL,
    assert_not_compared,
    cases,
    dispatch,
    entries,
)
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import function

from patchtrace.unified.ir.switches import MAX_ENTRIES, End, settle

ORDER = NAMES * 4  # 16 cases; the first four lead to all blocks
ALLOWED = 19  # of the check: 20 values
SWAPPED = (*ORDER[:13], 'other', 'two', 'other')  # case 13 goes to another block, behind the first four
NEAR = TEXT + 0x30


def body(form: str, limit: int = ALLOWED, targets: tuple = NAMES, table: int = DATA_RVA) -> list:
    jump = dispatch(form, table)
    if form == 'rvas':
        jump = [('load_tab', 'ECX', 'RDX', 'RCX', table), ('switch_jmp', 'RCX', ())]
    jump[-1] = (*jump[-1][:-1], targets)
    return [('add_ri', 'EDX', 1), ('cmp_ri', 'ECX', limit), ('jcc', 'A', 'other'), *jump, *TAIL]


def masked(form: str) -> list:
    """`switch (x & 31) { case 0..15: ..; default: __builtin_unreachable(); }`"""
    code = body(form)
    return [code[0], ('and_ri', 'ECX', 31), *code[3:]]


def neighbour(
    form: str, begin: int, step: int, targets: tuple = NAMES, order: tuple = NAMES[:3] + NAMES[:0:-1]
) -> tuple[dict, bytes]:
    """The next function and its table, which follows the one of the first. A `step` of 5000 instead of 5 makes the
    code 3 bytes longer."""
    table = DATA_RVA + len(entries(form, ORDER, body(form), TEXT))
    code = [('add_ri', 'ECX', step, step > 127), *body(form, len(order) - 1, targets, table)[1:]]
    return function(begin, code, name='near', sym={}), entries(form, order, code, begin, table)


def wide(tmp_path, label: str, form: str, order=ORDER, *, step: int = 5, moved: int = 0, stamp: int = 0,
         targets: tuple = NAMES, behind: bytes | None = None) -> Side:  # fmt: skip
    """`behind`: these data follow the table, in place of the table of the next function."""
    near, table = neighbour(form, NEAR + moved, step, targets)
    data = entries(form, order, body(form), TEXT + moved) + (table if behind is None else behind)
    others = READERS if behind is not None else (near, *READERS)
    return Side(tmp_path, label, body(form), b'', begin=TEXT + moved, stamp=stamp, data=data, others=others)


def test_the_entries_behind_the_table_look_like_cases(tmp_path):
    """What makes this shape dangerous: read as offsets from the first table, the entries of the second one lead
    into the first function, and one of them to the beginning of a block. After the change it no longer does."""
    found = []
    for step in (5, 5000):
        _near, table = neighbour('offsets', NEAR, step)
        found.append([DATA_RVA + value - TEXT for (value,) in struct.iter_unpack('<i', table)][:4])
    first = function(TEXT, body('offsets'), sym={})
    starts = [block[0] - TEXT for block in first['blocks']]
    assert [[place in starts for place in places] for places in found] == [[True, False, False, False], [False] * 4]
    assert all(0 <= place < len(first['raw']) // 2 for places in found for place in places)


@pytest.mark.parametrize('moved', [0, 0x40], ids=['in-place', 'moved'])
@pytest.mark.parametrize('form', FORMS)
def test_a_change_in_the_next_function_is_no_change_of_this_one(tmp_path, form, moved):
    """The bytes and all 16 entries of the first function are the same. It was `review` with a `cfg` delta."""
    old = wide(tmp_path, 'old', form)
    assert cases(old)[0] == [list(ORDER)]
    r = compare(tmp_path, old, wide(tmp_path, 'new', form, step=5000, moved=moved, stamp=1))
    proof = ('cosmetic', 'COS-ADDR/1', (), ()) if moved and form != 'rvas' else PROVED
    assert outcome(r) == proof


@pytest.mark.parametrize('form', FORMS)
def test_a_mask_allows_more_values_than_there_are_cases(tmp_path, form):
    """The table of the next function is as long as the mask allows."""
    sides = []
    for stamp, step in enumerate((5, 5000)):
        near, table = neighbour(form, NEAR, step, order=ORDER)
        data = entries(form, ORDER, masked(form), TEXT) + table
        sides.append(Side(tmp_path, f'side{stamp}', masked(form), b'', stamp=stamp, data=data, others=(near, *READERS)))
    blocks = {name: number for number, name in enumerate(NAMES, 1)}
    first = [block.tables for block in sides[0].reader.blocks(0) if block.tables is not None]
    assert first == [(tuple(blocks[name] for name in ORDER),)]
    assert outcome(compare(tmp_path, *sides)) == PROVED


@pytest.mark.parametrize('form', FORMS)
def test_every_entry_in_front_of_the_next_table_is_a_certain_case(tmp_path, form):
    old = wide(tmp_path, 'old', form)
    r = compare(tmp_path, old, wide(tmp_path, 'new', form, SWAPPED, step=5000, stamp=1))
    assert outcome(r) == ('review', None, ('cfg',), ())
    assert '(entry 13 of its jump table: ' in r.facts.deltas[0].old


def test_a_case_that_was_added_under_the_same_check_is_not_hidden(tmp_path):
    """The code is equal, and all entries that both tables have are equal. One table is longer."""
    old = wide(tmp_path, 'old', 'rvas')
    longer = wide(tmp_path, 'new', 'rvas', (*ORDER, 'one'), behind=b'', stamp=1)
    assert_not_compared(compare(tmp_path, old, longer))


# --- the next table is not known ------------------------------------------------------------------------------


@pytest.mark.parametrize('form', FORMS)
def test_unknown_entries_within_the_check_are_doubtful(tmp_path, form):
    """The jump of the next function has no known targets, so nothing says that a table begins there. The entries
    are compared as doubtful cases: no delta, and no proof when they differ."""
    old = wide(tmp_path, 'old', form, targets=())
    r = compare(tmp_path, old, wide(tmp_path, 'new', form, targets=(), step=5000, stamp=1))
    assert_not_compared(r)
    (tmp_path / 'result').rename(tmp_path / 'first')
    assert outcome(compare(tmp_path, old, wide(tmp_path, 'same', form, targets=(), stamp=2))) == PROVED


@pytest.mark.parametrize('behind', [(3, 1, 4, 1), (9, 2, 6, 5)], ids=['same', 'other'])
@pytest.mark.parametrize('form', ['offsets', 'rvas'])
def test_an_entry_that_leads_to_no_code_ends_the_table(tmp_path, form, behind):
    """Constants follow the table. The function counted as not read, although all its entries can be read."""
    old = wide(tmp_path, 'old', form, behind=struct.pack('<4i', 3, 1, 4, 1))
    assert cases(old) == [[list(ORDER)]]
    new = wide(tmp_path, 'new', form, behind=struct.pack('<4i', *behind), stamp=1)
    assert outcome(compare(tmp_path, old, new)) == PROVED


@pytest.mark.parametrize(('case', 'classes'), [(2, ('cfg',)), (13, ())], ids=['certain', 'doubtful'])
def test_only_the_beginning_that_leads_to_all_targets_is_certain(tmp_path, case, classes):
    """The number of the check is too large, so it does not say where the table ends."""
    data = struct.pack('<4i', 3, 1, 4, 1)
    other = [*ORDER]
    other[case] = 'zero' if case == 13 else 'one'
    r = compare(
        tmp_path,
        wide(tmp_path, 'old', 'offsets', behind=data),
        wide(tmp_path, 'new', 'offsets', other, behind=data, stamp=1),
    )
    if classes:
        assert outcome(r) == ('review', None, classes, ()) and '(entry 2 of ' in r.facts.deltas[0].old
    else:
        assert_not_compared(r)


def test_a_case_behind_an_unknown_one_is_compared(tmp_path):
    """Case 16 leads to code that nobody analysed, and case 17 changed. The check allows both."""
    unknown = TEXT + 0x280
    sides = []
    for stamp, last in enumerate(('one', 'two')):
        begin = entries('rvas', (last,), body('rvas'), TEXT)
        sides.append(wide(tmp_path, f'side{stamp}', 'rvas', behind=struct.pack('<I', unknown) + begin, stamp=stamp))
    assert_not_compared(compare(tmp_path, *sides))


# --- the end of a table, when all tables of the image are known -----------------------------------------------


def end(cases: int, targets: int, needed: int, most: int, sure: int | None) -> End:
    return End(0x1000, 4, cases, targets, needed, most, sure)


@pytest.mark.parametrize(
    ('table', 'following', 'found'),
    [
        # 20 values pass the check. The first 16 entries are targets, and 4 lead to all blocks.
        (end(20, 16, 4, 20, 4), 16, (16, 16)),
        (end(20, 16, 4, 20, 4), 18, (18, 4)),  # two entries in front of the next table are no targets
        (end(20, 16, 4, 20, 4), 14, (14, 14)),  # two entries of the next table look like targets by chance
        (end(20, 16, 4, 20, 4), 21, (20, 4)),
        (end(20, 16, 4, 20, 4), 3, (20, 3)),  # only the fourth entry leads to the last block
        (end(16, 16, 4, MAX_ENTRIES + 1, 4), 16, (16, 16)),  # no check; the next value was not read
        # All that the check allows are targets.
        (end(6, 6, 4, 6, None), 6, (6, None)),
        (end(6, 6, 4, 6, None), 9, (6, None)),
        (end(6, 6, 4, 6, None), 5, (6, 5)),  # two tables claim the last entry
        (end(6, 6, 4, 6, None), 3, (6, 3)),
        # The extractor found a target that only the ninth entry leads to. The check allows six.
        (end(9, 9, 9, 6, 6), 9, (9, 6)),
        (end(9, 9, 9, 6, 6), 8, (9, 6)),
        (end(9, 9, 9, 6, 6), 6, (6, None)),  # the check and the next table say that it read too far
        (end(20, 16, 4, 20, 4), 20, (20, None)),  # they say that it missed a target
        (end(9, 9, 9, 6, 6), 5, (9, 5)),
    ],
)
def test_the_next_table_of_the_image_ends_a_table(table, following, found):
    assert settle(table, [0x800, 0x1000, 0x1000 + 4 * following, 0x9000], alone=True) == found


def test_one_of_several_tables_is_no_more_certain_where_the_next_one_begins():
    """Two tables lead to all targets of the jump, and nothing tells which one it uses."""
    assert settle(end(20, 16, 0, MAX_ENTRIES + 1, 0), [0x1000, 0x1040], alone=False) == (16, 0)


# --- the table of bytes of a two-level switch -----------------------------------------------------------------


def two_level(tmp_path, label: str, select: bytes, stamp: int, inner=NAMES, targets: tuple = NAMES) -> Side:
    code = [('cmp_ri', 'ECX', 9), *msvc(2, 'RCX')[1:]]
    code[code.index(('switch_jmp', 'RCX', NAMES))] = ('switch_jmp', 'RCX', targets)
    data = b''.join(entry if type(entry) is bytes else entries('rvas', (entry,), code, TEXT) for entry in inner)
    return Side(tmp_path, label, code, b'', stamp=stamp, data=data + select, others=READERS)


@pytest.mark.parametrize('behind', [b'\x48\x89\x5c\x24', b'\x40\x53\x48\x83'], ids=['same', 'other'])
def test_a_table_of_bytes_ends_at_a_byte_that_selects_no_entry(tmp_path, behind):
    old = two_level(tmp_path, 'old', b'\0\1\2\3\2\1' + b'\x48\x89\x5c\x24', 0)
    assert cases(old) == [[['zero', 'one', 'two', 'other', 'two', 'one']]]
    assert outcome(compare(tmp_path, old, two_level(tmp_path, 'new', b'\0\1\2\3\2\1' + behind, 1))) == PROVED


def test_a_byte_that_selects_an_unknown_entry_does_not_end_the_table(tmp_path):
    """The third entry leads to code that nobody analysed. The cases behind the first one that uses it count."""
    inner = ('zero', 'one', struct.pack('<I', TEXT + 0x280), 'two')
    sides = [
        two_level(tmp_path, f'side{stamp}', bytes((0, 1, 2, last, 1, 0)) + b'\xcc' * 6, stamp, inner, NAMES[:2])
        for stamp, last in enumerate((0, 1))
    ]
    assert_not_compared(compare(tmp_path, *sides))
