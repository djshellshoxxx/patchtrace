"""Jump tables whose entries are not all cases (SPEC-31 03 s12.10): arrays of structs with a label and other
fields (`goto *ops[i].handler`), and tables of labels with empty entries (`[5] = &&b` leaves null pointers
in front of it).

Such a table ended at the first entry that leads nowhere, so two builds with other cases behind it were
`unchanged` without a word. The shapes are those of clang (MSVC target) and mingw-w64 GCC in records of
real Ghidra 12.0.4. The machine code and the records here are hand-built after them."""

from __future__ import annotations

import struct

import pytest
from test_unified_switch_bounds import walk_of
from test_unified_switch_ends import PROVED, outcome
from test_unified_switch_start import BYTES, CHECK, SELECT, TAIL
from test_unified_switch_tables import NAMES, READERS, assert_not_compared, entries
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import BASE, assemble, function

from patchtrace.unified.facts.eh import uncovered_spans
from patchtrace.unified.ir.switches import SIGHT, room
from patchtrace.unified.limits import UnifiedError

LOAD = [('lea_g', 'RBX', DATA_RVA), ('label', 'again')]
FRONTS = {'check': [('cmp_ri', 'ECX', 7), ('jcc', 'A', 'other')], 'mask': [('and_ri', 'ECX', 7)], 'none': []}
OPS = ('zero', 'one', 'two', 'other', 'two', 'one', 'zero', 'other')
SWAPPED = ('zero', 'one', 'two', 'other', 'one', 'two', 'zero', 'other')  # the cases 4 and 5 changed places


def side(tmp_path, label: str, body: list, table: list, *, begin: int = TEXT, stamp: int = 0) -> Side:
    """`table`: 8 bytes each, a label or a number. A number at the end is what follows the table."""
    labels = assemble(begin, body, {})[1]
    data = b''.join(
        struct.pack('<Q', BASE + labels[item] if isinstance(item, str) else item) for item in table
    )
    return Side(tmp_path, label, body, b'', begin=begin, stamp=stamp, data=data, others=READERS)


def stored(found: Side) -> list:
    """(names of the cases, certain cases) for every table of every jump."""
    blocks = found.reader.blocks(0)
    names = [''] * (len(blocks) - 5) + [*NAMES, 'ret']
    return [
        ([None if case is None else names[case] for case in table], sure)
        for block in blocks
        for table, sure in zip(block.tables or (), block.sure, strict=True)
    ]


def check(tmp_path, body: list, old: list, new: list, expected: tuple | None, text: str = '') -> None:
    """The changed table gives `expected` (None: not compared), and the same one keeps the proof, moved or
    not."""
    first = side(tmp_path, 'old', body, old)
    r = compare(tmp_path, first, side(tmp_path, 'new', body, new, stamp=1))
    if expected is None:
        assert_not_compared(r)
    else:
        assert outcome(r) == expected
        assert all(text in delta.old for delta in r.facts.deltas)
    for stamp, (begin, proof) in enumerate(
        ((TEXT, PROVED), (TEXT + 0x40, ('cosmetic', 'COS-ADDR/1', (), ()))), 2
    ):
        (tmp_path / 'result').rename(tmp_path / f'before-{stamp}')
        same = side(tmp_path, f'same-{stamp}', body, old, begin=begin, stamp=stamp)
        assert outcome(compare(tmp_path, first, same)) == proof


CHANGED = ('review', None, ('cfg',), ())

# --- an array of structs ------------------------------------------------------------------------------------

STRUCTS = {
    # name -> (bytes of a struct, place of the label in it, instructions from the number to the jump)
    'shl': (16, 0, [('shl_ri64', 'RCX', 4), ('switch_mem', 'RBX', 'RCX', NAMES, (), 0, 1)]),
    'shl-other-order': (16, 0, [('shl_ri64', 'RCX', 4), ('switch_mem', 'RCX', 'RBX', NAMES, (), 0, 1)]),
    'second-field': (16, 8, [('shl_ri64', 'RCX', 4), ('switch_mem', 'RBX', 'RCX', NAMES, (), 8, 1)]),
    'gcc': (16, 0, [('shl_ri64', 'RCX', 4), ('add_rr64', 'RCX', 'RBX'), ('switch_ptr', 'RCX', NAMES)]),
    'gcc-second-field': (16, 8, [('shl_ri64', 'RCX', 4), ('add_rr64', 'RCX', 'RBX'),
                                 ('switch_ptr', 'RCX', NAMES, 8)]),
    'loaded': (16, 0, [('shl_ri64', 'RCX', 4), ('add_rr64', 'RCX', 'RBX'), ('load_m64', 'RAX', 'RCX', 0),
                       ('switch_jmp', 'RAX', NAMES)]),
    'three-fields': (24, 0, [('lea_x', 'RCX', 'RCX', 'RCX', 2), ('switch_mem', 'RBX', 'RCX', NAMES)]),
    'copied': (24, 0, [('lea_x', 'RAX', 'RCX', 'RCX', 2), ('shl_ri64', 'RAX', 3), ('mov_rr64', 'RDX', 'RAX'),
                       ('switch_mem', 'RBX', 'RDX', NAMES, (), 0, 1)]),
}  # fmt: skip


def structs(order: tuple, size: int, field: int, other: int = 0x500) -> list:
    """The other fields hold small numbers, and one is 0."""
    out = []
    for number, name in enumerate(order):
        out += [other * number + at for at in range(size // 8)]
        out[-size // 8 + field // 8] = name
    return out


@pytest.mark.parametrize('front', sorted(FRONTS))
@pytest.mark.parametrize('shape', sorted(STRUCTS))
def test_the_labels_in_an_array_of_structs_are_the_cases(tmp_path, shape, front):
    """`goto *ops[i].handler`: with 16 bytes from one label to the next only case 0 was read."""
    size, field, jump = STRUCTS[shape]
    body = [*LOAD, *FRONTS[front], *jump, *TAIL]
    old, new = structs(OPS, size, field), structs(SWAPPED, size, field)
    assert stored(side(tmp_path, 'first', body, old, stamp=9)) == [
        (list(OPS), None if front != 'none' else 4)
    ]
    if front == 'none':  # the first four cases lead to all targets, and the others are doubtful
        check(tmp_path, body, old, new, None)
    else:
        check(tmp_path, body, old, new, CHANGED, ' ; entry 4 of its jump table: ')


def test_the_other_fields_of_the_structs_are_data(tmp_path):
    """Their contents are outside of the comparison (D-35)."""
    size, field, jump = STRUCTS['shl']
    body = [*LOAD, *FRONTS['mask'], *jump, *TAIL]
    check(tmp_path, body, structs(OPS, size, field), structs(OPS, size, field, 0x700), PROVED)


@pytest.mark.parametrize('field', ['first', 'second'])
def test_two_fields_of_one_array_are_two_tables(tmp_path, field):
    """`struct {void *start, *next;}`. The table of the second field does not end that of the first one."""
    body = [
        *LOAD, *FRONTS['check'], ('shl_ri64', 'RCX', 4), ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'next'),
        ('switch_mem', 'RBX', 'RCX', NAMES, (), 0, 1), ('label', 'next'),
        ('switch_mem', 'RBX', 'RCX', NAMES, (), 8, 1), *TAIL,
    ]  # fmt: skip
    old = [name for pair in zip(OPS, OPS[::-1], strict=True) for name in pair]
    assert [names for names, _sure in stored(side(tmp_path, 'first', body, old, stamp=9))] == [
        list(OPS),
        list(OPS[::-1]),
    ]
    fields = (SWAPPED, OPS[::-1]) if field == 'first' else (OPS, SWAPPED[::-1])
    new = [name for pair in zip(*fields, strict=True) for name in pair]
    check(tmp_path, body, old, new, CHANGED, ' ; entry 4 of ' if field == 'first' else ' ; entry 2 of ')


def test_an_array_of_structs_is_read_when_the_step_is_not_known(tmp_path):
    """The compiler keeps `i * 16` in the loop, so no instruction multiplies. Every eighth byte counts then,
    and what is no label is no case."""
    body = [*LOAD, ('load_s64', 'RCX', 32), ('switch_mem', 'RBX', 'RCX', NAMES, (), 0, 1), *TAIL]
    old, new = structs(OPS, 16, 0), structs(SWAPPED, 16, 0)
    first = stored(side(tmp_path, 'first', body, old, stamp=9))
    assert [name for name in first[0][0] if name] == list(OPS) and len(first[0][0]) == 15 and first[0][1] == 1
    check(tmp_path, body, old, new, None)


def test_a_table_of_every_second_label_still_has_all_entries(tmp_path):
    """`goto *labels[2 * i]` with a check of `2 * i`. The number is that of the entries, not of the values
    of `i`."""
    body = [*LOAD, ('lea_x', 'RCX', 'RCX', 'RCX', 1), ('cmp_ri', 'ECX', 7), ('jcc', 'A', 'other'),
            ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]  # fmt: skip
    assert stored(side(tmp_path, 'first', body, list(OPS), stamp=9)) == [(list(OPS), None)]
    check(tmp_path, body, list(OPS), list(SWAPPED), CHANGED, ' ; entry 4 of ')


# --- a table with empty entries -----------------------------------------------------------------------------

GAPS = ['zero', 'one', 'two', 'other', 0, 0, 'one', 'two', 0, 'zero']
# The cases behind the first gap changed.
BEHIND = ['zero', 'one', 'two', 'other', 0, 0, 'two', 'one', 0, 'zero']


def labels(front: str) -> list:
    """`if (x > 9 || !labels[x]) return -1; goto *labels[x];`"""
    front = {
        'check': [('cmp_ri', 'ECX', 9), ('jcc', 'A', 'other')],
        'wide': [('and_ri', 'ECX', 15)],
        'none': [],
    }[front]
    return [*LOAD, *front, ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]


@pytest.mark.parametrize('front', ['check', 'wide', 'none'])
def test_an_empty_entry_does_not_end_a_table(tmp_path, front):
    body = labels(front)
    first = side(tmp_path, 'first', body, GAPS, stamp=9)
    names = [name or None for name in GAPS]
    # The mask allows 16 cases, and the last six are empty. Without a number the first four lead to all
    # targets.
    assert stored(first) == [(names, {'check': None, 'wide': len(GAPS), 'none': 4}[front])]
    if front == 'none':
        check(tmp_path, body, GAPS, BEHIND, None)
    else:
        check(tmp_path, body, GAPS, BEHIND, CHANGED, ' ; entry 6 of its jump table: ')


@pytest.mark.parametrize('front', ['check', 'wide', 'none'])
@pytest.mark.parametrize('place', [4, 9], ids=['filled', 'emptied'])
def test_a_case_that_is_new_or_gone_is_never_equal(tmp_path, front, place):
    """What an empty entry does is up to the code in front of the jump, so nothing is claimed."""
    changed = [*GAPS]
    changed[place] = 0 if changed[place] else 'zero'
    check(tmp_path, labels(front), GAPS, changed, None)


@pytest.mark.parametrize('front', ['check', 'none'])
def test_the_first_entries_can_be_empty(tmp_path, front):
    """`[2] = &&zero, ..`: the table begins where the code says, not at its first label."""
    old, new = [0, 0, *OPS], [0, 0, *SWAPPED]
    assert stored(side(tmp_path, 'first', labels(front), old, stamp=9))[0][0] == [None, None, *OPS]
    check(
        tmp_path,
        labels(front),
        old,
        new,
        CHANGED if front == 'check' else None,
        ' ; entry 6 of its jump table: ',
    )


@pytest.mark.parametrize('front', ['check', 'none'])
@pytest.mark.parametrize('value', [1, (1 << 64) - 1, 0x3FF0000000000000], ids=['one', 'minus-one', 'float'])
def test_an_entry_that_leads_nowhere_makes_what_follows_doubtful(tmp_path, front, value):
    """It can be a mark for a case without label, or the first of other data."""
    old, new = (
        [value if item == 0 else item for item in GAPS],
        [value if item == 0 else item for item in BEHIND],
    )
    assert stored(side(tmp_path, 'first', labels(front), old, stamp=9)) == [
        ([name or None for name in GAPS], 4)
    ]
    check(tmp_path, labels(front), old, new, None)


def test_data_behind_a_table_with_empty_entries_are_no_cases(tmp_path):
    """The numbers behind it differ, and the proof stays."""
    old, new = [*GAPS, 0, 7, 9], [*GAPS, 0, 8, 9]
    check(tmp_path, labels('wide'), old, new, PROVED)


def test_without_a_number_a_table_ends_where_no_case_is_in_sight(tmp_path):
    """The bound of the search. A label behind it belongs to another table."""
    near = [*OPS, *[7] * SIGHT, 'zero']
    far = [*OPS, *[7] * (SIGHT + 1), 'zero']
    lengths = [len(stored(side(tmp_path, f'side{at}', labels('none'), table, stamp=at))[0][0])
               for at, table in enumerate((near, far))]  # fmt: skip
    assert lengths == [len(near), len(OPS)]


def test_empty_entries_between_two_arrays_belong_to_neither(tmp_path):
    """The compiler puts an array on an address that 32 divides, and nothing checks the index. What stands
    in front of the second array is the end of the first one."""
    second = DATA_RVA + 64 + 32
    body = [
        ('lea_g', 'RBX', DATA_RVA), ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'again'),
        ('switch_mem', 'RBX', 'RCX', NAMES),
        ('label', 'again'), ('lea_g', 'RSI', second), ('switch_mem', 'RSI', 'RCX', NAMES), *TAIL,
    ]  # fmt: skip
    old, new = [*OPS, 0, 0, 0, 0, *OPS], [*OPS, 0, 0, 0, 0, *SWAPPED[1::-1], *OPS[2:]]
    assert [names for names, _sure in stored(side(tmp_path, 'first', body, old, stamp=9))] == [list(OPS)] * 2
    check(tmp_path, body, old, new, CHANGED, ' ; entry 0 of its jump table: ')


# --- cases that Ghidra missed -------------------------------------------------------------------------------

EXTRA = bytes.fromhex('b805000000c3b806000000c3')  # MOV EAX,5; RET; MOV EAX,6; RET


def missed(
    tmp_path, label: str, places: tuple, *, begin: int = TEXT, stamp: int = 0, rest: bytes = EXTRA
) -> Side:
    """Behind an empty entry two cases lead to code in the .pdata range that is no part of the body."""
    body = labels('check')
    behind = begin + len(function(begin, body, sym={})['raw']) // 2
    table = [*NAMES, 0, *(BASE + behind + place for place in places), 'zero', 'one', 'two']
    order = assemble(begin, body, {})[1]
    data = b''.join(
        struct.pack('<Q', BASE + order[item] if isinstance(item, str) else item) for item in table
    )
    return Side(tmp_path, label, body, rest, begin=begin, stamp=stamp, data=data, others=READERS)


@pytest.mark.parametrize('moved', [0, 0x40], ids=['in-place', 'moved'])
def test_a_case_in_equal_uncovered_code_keeps_the_proof(tmp_path, moved):
    """The bytes that the body leaves out are equal and lie at the same place, so the same place in them is
    the same case. The proof was there as long as the table ended at the empty entry."""
    old = missed(tmp_path, 'old', (0, 6))
    r = compare(tmp_path, old, missed(tmp_path, 'new', (0, 6), begin=TEXT + moved, stamp=1))
    assert (r.facts.verdict, r.facts.proof) == (
        ('cosmetic', 'COS-ADDR/1') if moved else ('unchanged', 'UNCH/1')
    )
    assert r.facts.limits_hit == ('uncovered-older-12', 'uncovered-newer-12', 'uncovered-equal')


@pytest.mark.parametrize(
    ('places', 'rest'),
    [((6, 0), EXTRA), ((0, 5), EXTRA), ((0, 12), EXTRA), ((0, 6), EXTRA[:-5] + b'\7' + EXTRA[-4:])],
    ids=['swapped', 'middle', 'behind', 'other-code'],
)
def test_another_place_in_uncovered_code_is_not_the_same_case(tmp_path, places, rest):
    r = compare(
        tmp_path, missed(tmp_path, 'old', (0, 6)), missed(tmp_path, 'new', places, stamp=1, rest=rest)
    )
    assert (r.facts.verdict, r.facts.proof) == ('review', None)
    assert 'switch-not-compared' in r.facts.limits_hit


def test_the_place_of_uncovered_code_is_kept(tmp_path):
    """Without a `switch`, too: the labels of another part of the function can lead there."""
    old, plain = missed(tmp_path, 'old', (0, 6)), Side(tmp_path, 'plain', [('ret',)], EXTRA)
    assert old.eh['uncovered_spans'] == [[old.size, old.size + 12]]
    assert plain.eh['uncovered_spans'] == [[plain.size, plain.size + len(EXTRA)]]


@pytest.mark.parametrize('value', ['5', '[5]', '[[1]]', '[[1,true]]', '[["1",2]]', '{}'])
def test_a_malformed_place_of_uncovered_code_is_refused(value):
    with pytest.raises(UnifiedError) as caught:
        uncovered_spans('{"v":1,"uncovered":[3,"aa"],"uncovered_spans":' + value + '}')
    assert caught.value.reason == 'ir-corrupt'


# --- a target that the table does not reach -----------------------------------------------------------------


@pytest.mark.parametrize('front', ['check', 'none'])
def test_a_table_that_does_not_lead_to_all_targets_needs_a_number(tmp_path, front):
    """With one, the cases that it allows are compared, and a change among them is named. But something leads to the
    target that no case leads to, and nothing says what: the same table proves nothing. Without a number the missing
    case can stand anywhere, and the jump counts as not read."""
    body = [*LOAD, *FRONTS[front], ('switch_mem', 'RBX', 'RCX', (*NAMES, 'again')), *TAIL]
    found = side(tmp_path, 'first', body, list(OPS), stamp=9)
    assert [block.tables for block in found.reader.blocks(0) if block.tables == ()] == (
        [()] if front == 'none' else []
    )
    if front == 'check':
        r = compare(tmp_path, found, side(tmp_path, 'new', body, list(SWAPPED), stamp=2))
        assert outcome(r) == ('review', None, ('cfg',), ('switch-not-compared',))
        assert ' ; entry 4 of ' in r.facts.deltas[0].old
        (tmp_path / 'result').rename(tmp_path / 'changed')
    same = side(tmp_path, 'same', body, list(OPS), stamp=1)
    assert_not_compared(compare(tmp_path, found, same))


# --- an address that the code computes before the jump ------------------------------------------------------

COMPUTED = {
    # clang: `LEA RCX,[R15 + RDX*0x8]; JMP qword ptr [RCX]`
    'lea': [*LOAD, *CHECK, ('lea_x', 'RAX', 'RBX', 'RCX', 8), ('switch_ptr', 'RAX', ('zero',))],
    'lea-in-two-steps': [*LOAD, *CHECK, ('lea_x', 'RAX', 'RBX', 'RCX', 8), ('lea_m', 'RDX', 'RAX', 32),
                         ('add_ri64', 'RDX', -16), ('switch_ptr', 'RDX', ('zero',), -16)],
    # clang for `i % 12`: the multiple of 12 is taken off from the table
    'sub': [*LOAD, ('shl_ri64', 'RCX', 3), ('mov_rr64', 'RAX', 'RBX'), ('sub_rr64', 'RAX', 'RCX'),
            ('switch_ptr', 'RAX', ('zero',))],
    # a pointer that a loop moves over the table
    'moved': [('lea_g', 'RBX', DATA_RVA), ('label', 'step'), ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'again'),
              ('add_ri64', 'RBX', 8), ('jmp', 'step'), ('label', 'again'), ('switch_ptr', 'RBX', ('zero',))],
}  # fmt: skip


@pytest.mark.parametrize('shape', sorted(COMPUTED))
def test_the_address_of_the_entry_can_be_computed_before_the_jump(tmp_path, shape):
    """Ghidra followed a constant and lists the target of one entry only. The jump counted as a tail call
    without a table, so other entries were not compared and nothing said so."""
    body = [*COMPUTED[shape], *TAIL]
    old, new = (side(tmp_path, name, body, [*order, 0, 0], stamp=stamp)
                for stamp, (name, order) in enumerate((('old', OPS), ('new', SWAPPED))))  # fmt: skip
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('review', None)
    assert 'cfg' in r.row.change_classes or 'switch-not-compared' in r.facts.limits_hit
    if shape.startswith('lea'):
        (tmp_path / 'result').rename(tmp_path / 'first')
        assert outcome(compare(tmp_path, old, side(tmp_path, 'same', body, [*OPS, 0, 0], stamp=2))) == PROVED


@pytest.mark.parametrize('shape', sorted(COMPUTED))
def test_a_computed_address_in_an_array_of_functions_is_no_switch(tmp_path, shape):
    """`return handlers[i](x);`: the array is data (D-35)."""
    handlers = [item['rva'] for item in READERS] * 4
    code = [(*item[:-1], (handlers[0],)) if item[0] == 'switch_ptr' and shape != 'lea-in-two-steps' else item
            for item in COMPUTED[shape]]  # fmt: skip
    if shape == 'lea-in-two-steps':
        code[-1] = ('switch_ptr', 'RDX', (handlers[0],), -16)
    body = [*code, *TAIL]
    old = side(tmp_path, 'old', body, [BASE + rva for rva in handlers])
    new = side(tmp_path, 'new', body, [BASE + rva for rva in handlers[::-1]], stamp=1)
    assert outcome(compare(tmp_path, old, new)) == PROVED


# --- the image base in two registers ------------------------------------------------------------------------


def two_level(tmp_path, label: str, base: list, select: bytes, stamp: int) -> Side:
    """The table of bytes is read through RSI and the table of targets through RBX."""
    body = [
        *base, ('label', 'again'), ('cmp_ri', 'ECX', len(select) - 1), ('jcc', 'A', 'other'),
        ('load_byte_tab', 'EAX', 'RSI', 'RCX', BYTES), ('load_tab', 'EAX', 'RBX', 'RAX', DATA_RVA),
        ('add_rr64', 'RAX', 'RBX'), ('switch_jmp', 'RAX', NAMES), *TAIL,
    ]  # fmt: skip
    data = entries('rvas', NAMES, body, TEXT) + select + b'\xcc' * 4
    return Side(tmp_path, label, body, b'', stamp=stamp, data=data, others=READERS)


BASES = {
    'copy': [('lea_g', 'RBX', 0), ('mov_rr64', 'RSI', 'RBX')],
    'twice': [('lea_g', 'RBX', 0), ('lea_g', 'RSI', 0)],
    'spilled': [('lea_g', 'RBX', 0), ('store_s64', 32, 'RBX'), ('load_s64', 'RSI', 32)],
}


@pytest.mark.parametrize('how', sorted(BASES))
def test_a_table_of_bytes_is_known_by_the_address_in_its_register(tmp_path, how):
    """The two reads were tied by the name of the register. Else the table of targets alone stood for the
    cases."""
    old = two_level(tmp_path, 'old', BASES[how], SELECT, 0)
    r = compare(tmp_path, old, two_level(tmp_path, 'new', BASES[how], b'\1\0' + SELECT[2:], 1))
    if how == 'spilled':  # nothing says what RSI holds, but the displacement is the address of a table
        assert_not_compared(r)
        return
    assert outcome(r) == CHANGED and ' ; entry 0 of its jump table: ' in r.facts.deltas[0].old
    (tmp_path / 'result').rename(tmp_path / 'first')
    assert outcome(compare(tmp_path, old, two_level(tmp_path, 'same', BASES[how], SELECT, 2))) == PROVED


def test_a_byte_of_a_text_at_a_known_address_selects_no_entry(tmp_path):
    """`static const char text[]; switch (text[i])`: the register holds another address than the image
    base."""
    base = [('lea_g', 'RBX', 0), ('lea_g', 'RSI', DATA_RVA + 0x100)]
    old = two_level(tmp_path, 'old', base, SELECT, 0)
    new = two_level(tmp_path, 'new', base, b'\1\0' + SELECT[2:], 1)
    assert [names for names, _sure in stored(old)] == [list(NAMES)]
    assert outcome(compare(tmp_path, old, new)) == PROVED


# --- the parts ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ('code', 'step'),
    [
        (['MOV RCX,RDI', 'JMP [RBX + RCX*8]'], 8),
        (['SHL RCX,4', 'JMP [RBX + RCX*1]'], 16),
        (['SHL RCX,4', 'MOV RSI,RCX', 'JMP [RBX + RSI*1]'], 16),
        (['SHL RCX,4', 'MOVSXD RSI,ECX', 'JMP [RSI + RBX*1]'], 16),
        (['LEA RCX,[RCX + RCX*2]', 'JMP [RBX + RCX*8]'], 24),
        (['LEA RCX,[RCX + RCX*4]', 'SHL RCX,3', 'JMP [RBX + RCX*1]'], 40),
        (['LEA RCX,[RCX*8]', 'JMP [RBX + RCX*1]'], 8),
        (['IMUL RCX,RDI,56', 'JMP [RBX + RCX*1]'], 56),
        (['IMUL RCX,56', 'JMP [RBX + RCX*1]'], 56),
        (['ADD RCX,RCX', 'JMP [RBX + RCX*8]'], 16),
        (['ADD RCX,RDI', 'JMP [RBX + RCX*8]'], 8),
        (['LEA RCX,[RDI + RCX*2]', 'JMP [RBX + RCX*8]'], 8),
        (['SHL RCX,CL', 'JMP [RBX + RCX*8]'], 8),
        (['IMUL RCX,RDI', 'JMP [RBX + RCX*8]'], 8),
        (['SHL RCX,4', 'MOVZX RCX,CL', 'JMP [RBX + RCX*8]'], 8),
        (['SHL RCX,4', 'SHL RBX,4', 'JMP [RBX + RCX*1]'], 1),  # both can be the index
        (['MOV RCX,[RSP + 8]', 'JMP [RBX + RCX*1]'], 1),
    ],
)
def test_the_step_is_what_the_code_multiplies_the_number_with(code, step):
    walk, size = walk_of((code, {}))
    (read,), complete = walk.table_reads(size - 1)
    assert complete and [number.step for number in walk.numbers(read)][-1] == step


def test_a_number_that_two_ways_multiply_in_another_way_has_no_step():
    walk, size = walk_of(
        (['JZ'], {'fall': 1, 'cond': 2}), (['SHL RCX,4'], {'fall': 3}), (['SHL RCX,3'], {'fall': 3}),
        (['JMP [RBX + RCX*1]'], {}),
    )  # fmt: skip
    (read,), _complete = walk.table_reads(size - 1)
    assert [number.step for number in walk.numbers(read)] == [1]


@pytest.mark.parametrize(
    ('following', 'cases'),
    [(8, 20), (15, 20), (16, 1), (24, 2), (128, 8), (120, 8), (4, 0)],
)
def test_a_table_that_begins_within_one_step_is_another_field(following, cases):
    """Entries of 8 bytes that lie 16 bytes apart. The last one needs no more than its own bytes."""
    assert min(20, room([0x1000, 0x1000 + following], 0x1000, 8, 16)) == cases
