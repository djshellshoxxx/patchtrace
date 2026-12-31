"""Where a jump table begins (SPEC-31 03 s12.10): at the address that the code puts into the base register plus the
displacement of the read, not at a reference of the read.

Ghidra follows constants. When it reaches the read with a known number of the case, for instance in the first round
of a loop, it writes a READ reference to that one entry, one for each number that it met, and sometimes none to the
beginning of the table. The references here are those of real Ghidra 12.0.4 records of code from mingw-w64 GCC and
clang (`JMP qword ptr [R15 + RAX*0x8]` with READ to the entries 4, 5 and so on), and of assembled code in the form
of cl.exe. The machine code and the records are hand-built after them."""

from __future__ import annotations

import struct

import pytest
from test_unified_switch_bounds import walk_of
from test_unified_switch_ends import PROVED, outcome
from test_unified_switch_tables import CASES, FORMS, NAMES, READERS, assert_not_compared, entries
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import BASE, assemble

from patchtrace.unified.ir.index_bound import MAX_WRITERS, OUTSIDE

ORDER = NAMES * 3
SWAPPED = ('one', 'zero', *ORDER[2:])
LATE = (*ORDER[:9], 'two', 'one', 'other')  # the entries 9 and 10 changed places
CHECK = [('cmp_ri', 'ECX', len(ORDER) - 1), ('jcc', 'A', 'other')]
TAIL = [
    ('label', 'zero'), ('xor_rr', 'EAX', 'EAX'), ('ret',),
    ('label', 'one'), ('mov_ri', 'EAX', 70), ('ret',),
    ('label', 'two'), ('mov_ri', 'EAX', 90), ('ret',),
    ('label', 'other'), ('inc', 'ECX'), ('cmp_ri', 'EDX', 9), ('jcc', 'NZ', 'again'), ('ret',),
]  # fmt: skip
WIDTH = {'offsets': 4, 'rvas': 4, 'addresses': 8}
# The numbers of the entries that have a READ reference, and whether the table has one, too.
REFERENCES = {'one': ((4,), ()), 'several': ((4, 5, 6), ()), 'and-the-table': ((4,), (0,)), 'none': ((), ())}


def references(form: str, names: str, table: int = DATA_RVA) -> tuple:
    entry, start = REFERENCES[names]
    return tuple(('READ', table + WIDTH[form] * number) for number in entry) + tuple(('DATA', table) for _ in start)


def read(form: str, refs: tuple = (), base: str = 'RBX', targets: tuple = NAMES) -> list:
    """The instructions from the read of the table to the jump. For RVAs the base is the image base."""
    return {
        'offsets': [('load_rel', 'RAX', base, 'RCX', 4, refs), ('add_rr64', 'RAX', base), ('switch_jmp', 'RAX', targets)],
        'rvas': [('load_tab', 'EAX', base, 'RCX', DATA_RVA, refs), ('add_rr64', 'RAX', base), ('switch_jmp', 'RAX', targets)],
        'addresses': [('switch_mem', base, 'RCX', targets, refs)],
    }[form]  # fmt: skip


def loop(form: str, refs: tuple = (), check: list = CHECK, targets: tuple = NAMES) -> list:
    """The base is loaded once, in front of the loop."""
    base = 0 if form == 'rvas' else DATA_RVA
    return [('lea_g', 'RBX', base), ('label', 'again'), *check, *read(form, refs, targets=targets), *TAIL]


def side_of(tmp_path, label: str, form: str, body: list, order=ORDER, *, stamp: int = 0, begin: int = TEXT,
            behind: bytes = b'\xcc' * 8, front: tuple = (), rest: bytes = b'') -> Side:  # fmt: skip
    """`front`: entries that stand in front of `order`, at the same address."""
    data = entries(form, (*front, *order), body, begin) + behind
    return Side(tmp_path, label, body, rest, begin=begin, stamp=stamp, data=data, others=READERS)


def tables(side: Side) -> list:
    """(names of the cases, certain cases) of every jump table."""
    number = {block.rva: name for name, block in zip(NAMES, side.reader.blocks(0)[-5:], strict=False)}
    names = [number.get(block.rva) for block in side.reader.blocks(0)]
    return [
        [[names[case] if case >= 0 else case for case in table] for table in block.tables]
        for block in side.reader.blocks(0)
        if block.tables is not None
    ]


@pytest.mark.parametrize('names', sorted(REFERENCES))
@pytest.mark.parametrize('form', FORMS)
def test_a_case_in_front_of_the_entry_that_ghidra_names_is_compared(tmp_path, form, names):
    """`int i = 4; do { goto *labels[i & 15]; .. }`: with tables of addresses the entries behind number 4 lead to all
    targets, too. They counted as the table, and the pair was `unchanged` without a word."""
    body = loop(form, references(form, names))
    old = side_of(tmp_path, 'old', form, body)
    assert tables(old) == [[list(ORDER)]]
    r = compare(tmp_path, old, side_of(tmp_path, 'new', form, body, SWAPPED, stamp=1))
    assert outcome(r) == ('review', None, ('cfg',), ())
    assert ' ; entry 0 of its jump table: ' in r.facts.deltas[0].old


@pytest.mark.parametrize('moved', [0, 0x40], ids=['in-place', 'moved'])
@pytest.mark.parametrize('names', sorted(REFERENCES))
@pytest.mark.parametrize('form', FORMS)
def test_an_equal_switch_with_references_to_entries_keeps_the_proof(tmp_path, form, names, moved):
    """A table of offsets that was looked for at an entry counted as not read, and the proof was gone."""
    body = loop(form, references(form, names))
    old = side_of(tmp_path, 'old', form, body)
    r = compare(tmp_path, old, side_of(tmp_path, 'new', form, body, stamp=1, begin=TEXT + moved))
    assert outcome(r) == (('cosmetic', 'COS-ADDR/1', (), ()) if moved else PROVED)


# --- the table of bytes of cl.exe -----------------------------------------------------------------------------

BYTES = DATA_RVA + 16
SELECT = bytes((0, 1, 2, 3, 2, 1, 0, 3))


def two_level(tmp_path, label: str, select: bytes, stamp: int, behind: bytes = b'\1\2\3\xcc', load: tuple = ('RBX', 0)) -> Side:
    """`MOVZX EAX,byte ptr [RBX + RCX + BYTES]` in a loop whose first state is 3."""
    body = [
        ('lea_g', *load), ('label', 'again'), ('cmp_ri', 'ECX', len(select) - 1), ('jcc', 'A', 'other'),
        ('load_byte_tab', 'EAX', 'RBX', 'RCX', BYTES, (('READ', BYTES + 3), ('DATA', BYTES))),
        ('load_tab', 'EAX', 'RBX', 'RAX', DATA_RVA, (('READ', DATA_RVA + 12), ('DATA', DATA_RVA))),
        ('add_rr64', 'RAX', 'RBX'), ('switch_jmp', 'RAX', NAMES), *TAIL,
    ]  # fmt: skip
    data = entries('rvas', NAMES, body, TEXT) + select + behind
    return Side(tmp_path, label, body, b'', stamp=stamp, data=data, others=READERS)


def test_a_table_of_bytes_begins_at_the_displacement(tmp_path):
    """It was read from the byte that Ghidra names, so the cases 0 to 2 were not compared."""
    old = two_level(tmp_path, 'old', SELECT, 0)
    assert tables(old) == [[[NAMES[number] for number in SELECT]]]
    r = compare(tmp_path, old, two_level(tmp_path, 'new', b'\1\0' + SELECT[2:], 1))
    assert outcome(r) == ('review', None, ('cfg',), ()) and ' ; entry 0 of its jump table: ' in r.facts.deltas[0].old


def test_data_behind_a_table_of_bytes_are_no_cases(tmp_path):
    """Three bytes behind the end counted as cases."""
    old, new = two_level(tmp_path, 'old', SELECT, 0), two_level(tmp_path, 'new', SELECT, 1, b'\3\1\2\xcc')
    assert outcome(compare(tmp_path, old, new)) == PROVED


def test_a_table_of_bytes_whose_address_is_not_known_makes_the_jump_unread(tmp_path):
    """The base register holds something else than the image base, so the displacement is no address. The table of
    targets alone must not stand for the cases."""
    side = two_level(tmp_path, 'old', SELECT, 0, load=('RBX', DATA_RVA + 0x600))
    assert tables(side) == [[]]


def test_a_byte_of_a_text_is_no_table_of_bytes(tmp_path):
    """`switch (text[i])` of libstdc++: the register of `i` gets the address of the table behind the read of the
    byte. It is no base register that both reads share."""
    body = [('label', 'again'), ('load_byte_tab', 'EAX', 'RSI', 'RBX', 0), ('lea_g', 'RBX', DATA_RVA),
            ('load_rel', 'RAX', 'RBX', 'RAX', 4), ('add_rr64', 'RAX', 'RBX'), ('switch_jmp', 'RAX', NAMES), *TAIL]  # fmt: skip
    old = side_of(tmp_path, 'old', 'offsets', body)
    assert tables(old) == [[list(ORDER)]]
    assert outcome(compare(tmp_path, old, side_of(tmp_path, 'new', 'offsets', body, stamp=1))) == PROVED
    (tmp_path / 'result').rename(tmp_path / 'first')
    r = compare(tmp_path, old, side_of(tmp_path, 'swapped', 'offsets', body, SWAPPED, stamp=2))
    assert outcome(r) == ('review', None, ('cfg',), ())


# --- a jump with one known target -----------------------------------------------------------------------------

SECOND = DATA_RVA + 0x100  # another table


def one_target(tmp_path, label: str, form: str, order: tuple, stamp: int, targets: tuple = ('zero',)) -> Side:
    """Two dispatches with a table each, as when the compiler repeats that of a loop. Ghidra followed a constant to
    the first one, so it lists the target of entry 4 only. The second one goes to all blocks."""
    begin = [('label', 'top'), ('lea_g', 'RBX', 0 if form == 'rvas' else DATA_RVA), *CHECK,
             *read(form, references(form, 'one'), targets=targets)]  # fmt: skip
    body = [*begin, ('label', 'again'), ('lea_g', 'RSI', SECOND), *CHECK, *read('offsets', base='RSI'), *TAIL]
    data = entries(form, order, body, TEXT).ljust(SECOND - DATA_RVA, b'\0') + entries('offsets', ORDER, body, TEXT, SECOND)
    return Side(tmp_path, label, body, b'', stamp=stamp, data=data, others=READERS)


@pytest.mark.parametrize('form', FORMS)
def test_one_known_target_of_a_table_does_not_make_the_others_equal(tmp_path, form):
    """It counted as a jump with one target, which has no order."""
    old = one_target(tmp_path, 'old', form, ORDER, 0)
    r = compare(tmp_path, old, one_target(tmp_path, 'new', form, SWAPPED, 1))
    assert (r.facts.verdict, r.facts.proof) == ('review', None)
    assert 'cfg' in r.row.change_classes or 'switch-not-compared' in r.facts.limits_hit
    (tmp_path / 'result').rename(tmp_path / 'first')
    assert outcome(compare(tmp_path, old, one_target(tmp_path, 'same', form, ORDER, 2))) == PROVED


@pytest.mark.parametrize('form', FORMS)
def test_the_first_case_can_lead_to_the_entry_of_the_function(tmp_path, form):
    """Case 0 starts again. The entry of a function alone would be a handler in an array of functions."""
    order = ('top', *ORDER[1:])
    old, new, same = (
        one_target(tmp_path, f'side{stamp}', form, cases, stamp)
        for stamp, cases in enumerate((order, ('top', 'two', 'one', *order[3:]), order))
    )
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and 'switch-not-compared' in r.facts.limits_hit
    (tmp_path / 'result').rename(tmp_path / 'first')
    assert outcome(compare(tmp_path, old, same)) == PROVED


@pytest.mark.parametrize('form', FORMS)
def test_cases_that_ghidra_did_not_analyse_are_not_compared(tmp_path, form):
    """The first round of a loop again, and no other jump leads to the rest: it is no part of the analysed code."""
    body = [('lea_g', 'RBX', 0 if form == 'rvas' else DATA_RVA), ('label', 'again'), *CHECK,
            *read(form, references(form, 'one'), targets=('zero',)), *TAIL[:3], ('label', 'other'), ('ret',)]  # fmt: skip
    labels = assemble(TEXT, body, {})[1]
    sides = []
    for stamp, (one, two) in enumerate(((1, 5), (5, 1))):
        places = {'zero': labels['zero'], 'one': labels['other'] + one, 'two': labels['other'] + two}
        values = [{'offsets': -DATA_RVA, 'rvas': 0, 'addresses': BASE}[form] + places[name] for name in
                  ('one', 'two', 'one', 'two', 'zero', 'one', 'two', 'zero', 'one', 'two', 'one', 'one')]  # fmt: skip
        data = b''.join((value % (1 << 8 * WIDTH[form])).to_bytes(WIDTH[form], 'little') for value in values)
        sides.append(Side(tmp_path, f'side{stamp}', body, CASES, stamp=stamp, data=data, others=READERS))
    r = compare(tmp_path, *sides)
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and 'switch-not-compared' in r.facts.limits_hit


@pytest.mark.parametrize('first', [0, 1], ids=['entry-0', 'entry-1'])
def test_one_known_handler_of_an_array_of_functions_is_no_switch(tmp_path, first):
    """`return handlers[i](x);`: Ghidra knows the handler of the first number. The array is data (D-35)."""
    handlers = [item['rva'] for item in READERS]
    body = [('lea_g', 'RBX', DATA_RVA), *CHECK, ('switch_mem', 'RBX', 'RCX', (handlers[first],)), ('label', 'other'), ('ret',)]
    old, new = (
        Side(tmp_path, label, body, b'', stamp=stamp, data=struct.pack('<2Q', *(BASE + rva for rva in order)), others=READERS)
        for stamp, (label, order) in enumerate((('old', handlers), ('new', handlers[::-1])))
    )  # fmt: skip
    assert outcome(compare(tmp_path, old, new)) == PROVED


# --- the address in the base register -------------------------------------------------------------------------

CHOICES = {
    # `void **t = a ? A : B; goto *t[i];`
    'cmov': [('lea_g', 'RBX', DATA_RVA), ('lea_g', 'RAX', SECOND), ('cmp_ri', 'EDX', 0), ('cmov64', 'NZ', 'RBX', 'RAX')],
    'branch': [('lea_g', 'RBX', DATA_RVA), ('cmp_ri', 'EDX', 0), ('jcc', 'Z', 'again'), ('lea_g', 'RBX', SECOND)],
    'copy': [('lea_g', 'RSI', SECOND), ('lea_g', 'RBX', DATA_RVA), ('cmp_ri', 'EDX', 0), ('jcc', 'Z', 'again'),
             ('mov_rr64', 'RBX', 'RSI')],
}  # fmt: skip


@pytest.mark.parametrize('choice', sorted(CHOICES))
def test_a_table_that_one_way_uses_counts_beside_one_that_leads_everywhere(tmp_path, choice):
    """Table A leads to all targets of the jump and B to three of them. Only A was read."""
    body = [*CHOICES[choice], ('label', 'again'), *CHECK, *read('addresses'), *TAIL]
    found = []
    for stamp, second in enumerate((('zero', 'one', 'two') * 4, ('one', 'zero', 'two') * 4, ('zero', 'one', 'two') * 4)):
        data = entries('addresses', ORDER, body, TEXT).ljust(0x100, b'\0') + entries('addresses', second, body, TEXT)
        found.append(Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, data=data, others=READERS))
    assert sorted(map(len, tables(found[0])[0])) == [12, 12]
    r = compare(tmp_path, *found[:2])
    assert (r.facts.verdict, r.facts.proof) == ('review', None)
    assert 'cfg' in r.row.change_classes or 'switch-not-compared' in r.facts.limits_hit
    (tmp_path / 'result').rename(tmp_path / 'first')
    assert outcome(compare(tmp_path, found[0], found[2])) == PROVED


UNKNOWN = {
    'spilled': [('lea_g', 'RBX', DATA_RVA), ('store_s64', 32, 'RBX'), ('load_s64', 'RBX', 32)],
    'added': [('lea_g', 'RBX', DATA_RVA), ('add_rr64', 'RBX', 'RSI')],
    'argument': [('lea_g', 'RSI', DATA_RVA)],
}


@pytest.mark.parametrize('how', sorted(UNKNOWN))
@pytest.mark.parametrize('form', ['offsets', 'addresses'])
def test_a_table_that_the_function_names_is_read_when_the_base_is_not_known(tmp_path, form, how):
    """No instruction says which address the register holds. One named address leads to all targets, and what stands
    in front of it leads nowhere."""
    body = [*UNKNOWN[how], ('label', 'again'), *CHECK, *read(form, references(form, 'one')), *TAIL]
    old = side_of(tmp_path, 'old', form, body)
    assert tables(old) == [[list(ORDER)]]
    r = compare(tmp_path, old, side_of(tmp_path, 'new', form, body, SWAPPED, stamp=1))
    assert outcome(r) == ('review', None, ('cfg',), ())
    (tmp_path / 'result').rename(tmp_path / 'first')
    assert outcome(compare(tmp_path, old, side_of(tmp_path, 'same', form, body, stamp=2))) == PROVED


def test_a_reference_alone_names_no_table(tmp_path):
    """The address comes from the caller, and Ghidra knows one entry."""
    body = [('label', 'again'), *CHECK, *read('addresses', references('addresses', 'one')), *TAIL]
    old = side_of(tmp_path, 'old', 'addresses', body)
    assert tables(old) == [[]]
    assert_not_compared(compare(tmp_path, old, side_of(tmp_path, 'new', 'addresses', body, stamp=1)))


# --- an index that can be negative ----------------------------------------------------------------------------


@pytest.mark.parametrize('shape', ['label', 'displacement'])
def test_entries_in_front_of_the_named_one_can_be_cases(tmp_path, shape):
    """`goto *labels[i + 4]` without a check of `i`: the code names entry 4, and `i` can be -4."""
    at, shift = (DATA_RVA + 32, 0) if shape == 'label' else (DATA_RVA, 32)
    body = [('lea_g', 'RBX', at), ('label', 'again'), ('switch_mem', 'RBX', 'RCX', NAMES, (), shift), *TAIL]
    old = side_of(tmp_path, 'old', 'addresses', body)
    assert tables(old) == [[]]
    assert_not_compared(compare(tmp_path, old, side_of(tmp_path, 'new', 'addresses', body, SWAPPED, stamp=1)))


def test_a_check_says_that_the_named_entry_is_the_first_one(tmp_path):
    """The same with `if (i > 7) ..`: the entries 0 to 3 of the array are no cases of this jump."""
    body = [('lea_g', 'RBX', DATA_RVA), ('label', 'again'), ('cmp_ri', 'ECX', 7), ('jcc', 'A', 'other'),
            ('switch_mem', 'RBX', 'RCX', NAMES, (), 32), *TAIL]  # fmt: skip
    old = side_of(tmp_path, 'old', 'addresses', body)
    assert tables(old) == [[list(ORDER[4:])]]
    assert outcome(compare(tmp_path, old, side_of(tmp_path, 'new', 'addresses', body, SWAPPED, stamp=1))) == PROVED
    (tmp_path / 'result').rename(tmp_path / 'first')
    r = compare(tmp_path, old, side_of(tmp_path, 'late', 'addresses', body, LATE, stamp=2))
    assert outcome(r) == ('review', None, ('cfg',), ()) and ' ; entry 5 of its jump table: ' in r.facts.deltas[0].old


def test_two_arrays_of_labels_one_behind_the_other_are_read(tmp_path):
    """Neither jump checks its index. What stands in front of the second array belongs to the first one."""
    second = DATA_RVA + 8 * len(ORDER)
    body = [
        ('lea_g', 'RBX', DATA_RVA), ('cmp_ri', 'EDX', 3), ('jcc', 'Z', 'again'), *read('addresses'),
        ('label', 'again'), ('lea_g', 'RSI', second), *read('addresses', base='RSI'), *TAIL,
    ]  # fmt: skip
    old, new = (
        Side(tmp_path, label, body, b'', stamp=stamp, others=READERS,
             data=entries('addresses', (*ORDER, *ORDER[::-1]), body, TEXT))
        for stamp, label in enumerate(('old', 'new'))
    )  # fmt: skip
    assert sorted(map(len, (table for found in tables(old) for table in found))) == [12, 12]
    assert outcome(compare(tmp_path, old, new)) == PROVED


# --- a target that Ghidra did not list ------------------------------------------------------------------------


@pytest.mark.parametrize(('case', 'classes'), [(0, ('cfg',)), (9, ())], ids=['in-front-of-it', 'behind-it'])
@pytest.mark.parametrize('form', FORMS)
def test_a_missed_target_does_not_hide_the_table(tmp_path, form, case, classes):
    """The code says where the table begins. Entry 5 leads to a block that is no target of the jump by Ghidra's
    account, so only the entries in front of it are certain."""
    order = (*('zero', 'one', 'two', 'zero', 'one'), 'other', *('zero', 'one', 'two', 'zero', 'one', 'two'))
    body = loop(form, targets=NAMES[:3])
    old = side_of(tmp_path, 'old', form, body, order)
    assert tables(old) == [[list(order)]]
    changed = [*order]
    changed[case : case + 2] = changed[case + 1], changed[case]
    r = compare(tmp_path, old, side_of(tmp_path, 'new', form, body, changed, stamp=1))
    if classes:
        assert outcome(r) == ('review', None, classes, ())
    else:
        assert_not_compared(r)
    (tmp_path / 'result').rename(tmp_path / 'first')
    assert outcome(compare(tmp_path, old, side_of(tmp_path, 'same', form, body, order, stamp=2))) == PROVED


@pytest.mark.parametrize('form', FORMS)
def test_a_target_that_the_table_does_not_have_does_not_hide_it(tmp_path, form):
    """Ghidra read the table too far, or took a way that is none. The table does not lead to all targets then. The
    cases are compared all the same, and a change among them is named. The same table proves nothing: another one that
    was not read can lead to that target."""
    body = loop(form, targets=(*NAMES, 'again'))
    old = side_of(tmp_path, 'old', form, body)
    assert tables(old) == [[list(ORDER), []]]
    r = compare(tmp_path, old, side_of(tmp_path, 'new', form, body, SWAPPED, stamp=1))
    assert outcome(r) == ('review', None, ('cfg',), ('switch-not-compared',))
    (tmp_path / 'result').rename(tmp_path / 'first')
    r = compare(tmp_path, old, side_of(tmp_path, 'same', form, body, stamp=2))
    assert outcome(r) == ('review', None, (), ('switch-not-compared',))


# --- which instruction gave a register its value --------------------------------------------------------------


@pytest.mark.parametrize(
    ('code', 'writer'),
    [
        (['LEA RBX,[0x5000]', 'MOV RCX,RAX'], 0),
        (['LEA RBX,[0x5000]', 'CALL'], 0),  # the called function gives RBX back
        (['LEA RBX,[0x5000]', 'MOV BL,1'], 1),
        (['LEA RBX,[0x5000]', 'XCHG RAX,RBX'], 1),
        (['LEA RBX,[0x5000]', 'XADD.LOCK RAX,RBX'], 1),
        (['LEA RBX,[0x5000]', 'CMP RBX,1', 'PUSH RBX', 'MOV [RSP + 8],RBX'], 0),
        (['LEA RBX,[0x5000]', 'POP RBX'], 1),
    ],
)
def test_the_last_instruction_that_changes_a_register_gives_its_value(code, writer):
    walk, size = walk_of(([*code, 'JMP RAX'], {}))
    assert walk.writers(size - 1, 'RBX') == {writer}


@pytest.mark.parametrize('name', ['CDQE', 'MUL RCX', 'CPUID', 'CMPXCHG.LOCK [RCX + 8],RDX', 'STOSQ.REP', 'CALL'])
def test_an_instruction_can_change_a_register_that_it_does_not_name(name):
    walk, size = walk_of((['LEA RAX,[0x5000]', name, 'JMP RAX'], {}))
    assert walk.writers(size - 1, 'RAX') == {1}


def test_a_value_can_come_over_every_way_to_the_instruction():
    """Block 0 -> 1 or 2, both -> 3, which is a loop."""
    ways = (['LEA RBX,[0x5000]', 'JZ'], {'fall': 1, 'cond': 2}), (['LEA RBX,[0x6000]'], {'fall': 3}), (['NOP'], {'fall': 3})
    walk, size = walk_of(*ways, (['MOV RCX,RAX', 'JMP RAX'], {'switch': 3}))
    assert walk.writers(size - 1, 'RBX') == {0, 2}
    assert walk.writers(size - 1, 'RSI') == {OUTSIDE}


def test_a_value_that_no_known_way_brings_comes_from_outside():
    """The entry of the function can be the target of a jump back, and nothing says how a handler is reached."""
    walk, size = walk_of((['NOP'], {'fall': 1}), (['LEA RBX,[0x5000]', 'JZ'], {'fall': 2, 'cond': 0}), (['JMP RAX'], {}))
    assert walk.writers(size - 1, 'RBX') == {1} and walk.writers(0, 'RBX') == {OUTSIDE, 1}
    walk, size = walk_of((['LEA RBX,[0x5000]'], {'fall': 2}), (['NOP'], {'fall': 2}), (['JMP RAX'], {}))
    assert walk.writers(size - 1, 'RBX') == {0, OUTSIDE}


def test_nothing_is_known_in_a_loop_that_no_way_enters():
    read = ['MOVSXD RAX,[RDX + RCX*1]', 'ADD RAX,RDX', 'JMP RAX']
    walk, size = walk_of((['RET'], {}), (read, {'switch': 1}))
    (found,), complete = walk.table_reads(size - 1)
    assert complete and walk.writers(found.at, 'RDX') == set() and walk.cases(found, 4) is None


@pytest.mark.parametrize('count', [MAX_WRITERS, MAX_WRITERS + 1, 40])
def test_a_register_with_too_many_values_never_seems_to_have_few(count):
    """Each branch goes around one more load, and the last block does not write the register."""
    blocks = [code for at in range(count) for code in (
        (['JZ'], {'fall': 2 * at + 1, 'cond': 2 * at + 2}), ([f'LEA RBX,[{0x5000 + at}]'], {'fall': 2 * at + 2}))]  # fmt: skip
    walk, size = walk_of((['LEA RBX,[0x4000]'], {'fall': 1}), *(
        (code, {kind: to + 1 for kind, to in ways.items()}) for code, ways in blocks), (['NOP'], {'fall': 2 * count + 2}),
        (['JMP RAX'], {}))  # fmt: skip
    found = walk.writers(size - 1, 'RBX')
    assert len(found) > MAX_WRITERS and len(found) == min(count, MAX_WRITERS) + 1
