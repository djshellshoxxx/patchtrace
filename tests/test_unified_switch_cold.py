"""One part of a function loads a label and the other one jumps to it (SPEC-31 03 s12.10, "Parts of a function").

GCC moves cold code into `f.cold`, with an entry of its own in the `.pdata`. When all labels of an array stand
there, the addresses in it lead into another function for the extractor. The array was then taken for one of
that function and nobody compared it. The shapes are those of mingw-w64 GCC -O2 in records of real Ghidra
12.0.4. The code and the records here are hand-built."""

from __future__ import annotations

import struct

import pytest
from test_unified_switch_ends import PROVED, outcome
from test_unified_switch_gaps import LOAD
from test_unified_switch_labels import exchanged
from test_unified_switch_parts import PART, unwind
from test_unified_switch_tables import NAMES, READERS, TAIL
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import BASE, assemble, function

from patchtrace.unified.ir import ingest as ingest_module
from patchtrace.unified.ir import switches
from patchtrace.unified.ir.records import parse_fn
from patchtrace.unified.limits import DEFAULT_LIMITS, UnifiedError

COLD, SECOND, OTHER_COLD = TEXT + 0x300, TEXT + 0x400, TEXT + 0x500
NOT_COMPARED = ('review', None, (), ('switch-not-compared',))
SAME_FRAME = unwind(4, '0442')  # that of the function at `TEXT`, with a prologue
COLD_LABELS = ('cold0', 'cold1', 'cold2', 'cold0')
COLD_BLOCKS = [
    ('label', 'cold0'), ('mov_ri', 'EAX', 3), ('ret',),
    ('label', 'cold1'), ('mov_ri', 'EAX', 5), ('ret',),
    ('label', 'cold2'), ('inc', 'EAX'), ('ret',),
]  # fmt: skip
COLD_JUMP = [('inc', 'ECX'), ('switch_jmp', 'RAX', ()), *COLD_BLOCKS]  # it names no array


def places(rva: int, code: list) -> dict[str, int]:
    return assemble(rva, code, {})[1]


def load_label(table: int) -> list:
    """`p = labels[k & 3]`"""
    return [('lea_g', 'RBX', table), ('and_ri', 'ECX', 3), ('load_x64', 'RAX', 'RBX', 'RCX')]


def side(tmp_path, stamp: int, body: list, others: list, data: bytes, end: int | None = None) -> Side:
    """`others`: (rva, code, unwind data or None) for the functions behind the one at `TEXT`, which ends at `end`. The
    bytes behind the unwind data, if any, are code of the function that is not in its body."""
    others = sorted([*((reader['rva'], reader, None) for reader in READERS), *(
        (rva, function(rva, code, name=f'at_{rva:x}', sym={}), *info) for rva, code, *info in others
    )], key=lambda item: item[0])  # fmt: skip
    entries = tuple((place, *info) for place, (_rva, _code, *info) in enumerate(others) if info[0])
    return Side(
        tmp_path, f'side{stamp}', body, b'', stamp=stamp, others=tuple(code for _rva, code, *_info in others),
        entries=entries, data=data, end=end,
    )  # fmt: skip


def row(tmp_path, old: Side, new: Side, rva: int = TEXT) -> tuple:
    old.begin = rva
    out = tmp_path / f'row{len(list(tmp_path.iterdir()))}'
    out.mkdir()
    return outcome(compare(out, old, new))


def pointers(*items) -> bytes:
    return struct.pack(f'<{len(items)}Q', *items)


def array(labels: dict[str, int], names: tuple) -> bytes:
    return pointers(*(BASE + labels[name] for name in names))


# --- the array is named by one part and read by a jump of the other ------------------------------------------


SWITCH = [('lea_g', 'RDX', DATA_RVA + 0x100), ('and_ri', 'ECX', 3), ('switch_mem', 'RDX', 'RCX', (*NAMES[:3], COLD))]


@pytest.mark.parametrize('way', [[('tail_call', COLD)], SWITCH], ids=['jump', 'case'])
def test_labels_that_all_stand_in_the_cold_part_are_compared(tmp_path, way):
    """The hot part loads the label and goes to the cold one, where the jump is. It gets there by a direct jump, or
    by a case of a `switch`, whose table the extractor knows."""
    body = [*load_label(DATA_RVA), *way, *TAIL]
    here, there = {**places(TEXT, body), 'cold': COLD}, places(COLD, COLD_JUMP)
    cases = array(here, (*NAMES[:3], 'cold')) if way == SWITCH else b''
    old, same, new = (
        side(tmp_path, stamp, body, [(COLD, COLD_JUMP, PART)], array(there, names).ljust(0x100, b'\0') + cases)
        for stamp, names in enumerate((COLD_LABELS, COLD_LABELS, exchanged(COLD_LABELS, 1, 2)))
    )
    for rva in (TEXT, COLD):  # the part that names the array and the one whose jump reads it
        assert row(tmp_path, old, new, rva) == NOT_COMPARED
        assert row(tmp_path, old, same, rva) == PROVED


def test_labels_in_code_of_the_cold_part_that_is_in_no_body_are_compared(tmp_path):
    """Ghidra did not find where the jump leads, so the blocks of the labels are missing from the body of `f.cold`,
    too. Its bytes are equal in both builds, and so are the places in it."""
    body = [*load_label(DATA_RVA), ('tail_call', COLD), *TAIL]
    jump = COLD_JUMP[:2]
    # `mov eax,3; ret; mov eax,5; ret; inc eax; ret`: the blocks of `COLD_BLOCKS`
    rest = bytes.fromhex('b803000000c3' 'b805000000c3' 'ffc0c3')
    first = COLD + len(function(COLD, jump, sym={})['raw']) // 2
    there = {'cold0': first, 'cold1': first + 6, 'cold2': first + 12}
    old, same, new = (
        side(tmp_path, stamp, body, [(COLD, jump, PART, rest)], array(there, names))
        for stamp, names in enumerate((COLD_LABELS, COLD_LABELS, exchanged(COLD_LABELS, 1, 2)))
    )
    same_code = (*(f'uncovered-{which}-{len(rest)}' for which in ('older', 'newer')), 'uncovered-equal')
    assert row(tmp_path, old, new, COLD) == ('review', None, (), (*same_code, 'switch-not-compared'))
    assert row(tmp_path, old, same, COLD) == (*PROVED[:3], same_code)


def test_labels_of_the_hot_part_that_the_cold_one_loads_are_compared(tmp_path):
    """The other direction: the jump is in the hot part. The extractor makes a function of the place to which the cold
    part jumps."""
    jump, here = TEXT + 0x80, places(TEXT, TAIL)
    others = [(jump, [('switch_jmp', 'RAX', ())], None), (COLD, [*load_label(DATA_RVA), ('tail_call', jump)], PART)]
    old, same, new = (
        side(tmp_path, stamp, TAIL, others, array(here, names), jump + 0x10)
        for stamp, names in enumerate((NAMES, NAMES, exchanged(NAMES, 1, 2)))
    )
    for rva in (jump, COLD):
        assert row(tmp_path, old, new, rva) == NOT_COMPARED
        assert row(tmp_path, old, same, rva) == PROVED
    # Some code between the two is in no body, and a jump can be there.
    assert row(tmp_path, old, new)[1] is None and 'switch-not-compared' in row(tmp_path, old, new)[3]
    assert row(tmp_path, old, same)[1] == PROVED[1]


def test_a_part_without_a_jump_and_a_leaf_function_keep_the_proof(tmp_path):
    """The labels are those of the hot part. The cold one has no computed jump. The third function has one, but its
    unwind data describe no frame, so any function without one could be a part of it."""
    body = [*load_label(DATA_RVA), ('jcc_near', 'Z', 'cold'), ('switch_jmp', 'RAX', ()), *TAIL, ('label', 'cold'), ('tail_call', COLD)]
    here = places(TEXT, body)
    leaf = [('inc', 'ECX'), ('switch_jmp', 'RAX', ())]
    old, new = (
        side(tmp_path, stamp, body, [(COLD, [('inc', 'EAX'), ('ret',)], PART), (SECOND, leaf, unwind(0, ''))], array(here, names))
        for stamp, names in enumerate((NAMES, exchanged(NAMES, 1, 2)))
    )
    assert row(tmp_path, old, new) == NOT_COMPARED
    assert row(tmp_path, old, new, COLD) == PROVED
    assert row(tmp_path, old, new, SECOND) == PROVED


def test_labels_that_two_leaf_functions_could_share_count_for_the_one_that_names_them(tmp_path):
    """Neither function has a frame or a direct jump to the other one. That is no reason to call both parts of one."""
    leaf = unwind(0, '')
    first = [('switch_jmp', 'RAX', ()), *TAIL]
    second = [*load_label(DATA_RVA), ('switch_jmp', 'RAX', ()), *TAIL]
    old, new = (
        side(tmp_path, stamp, [('ret',)], [(SECOND, first, leaf), (OTHER_COLD, second, leaf)], array(places(SECOND, first), names))
        for stamp, names in enumerate((NAMES, exchanged(NAMES, 1, 2)))
    )
    assert row(tmp_path, old, new, OTHER_COLD) == NOT_COMPARED
    assert row(tmp_path, old, new, SECOND) == PROVED


GO = [*LOAD, ('and_ri', 'ECX', 3), ('load_x64', 'RAX', 'RBX', 'RCX'), ('label', 'go'), ('switch_jmp', 'RAX', NAMES), *TAIL]


def back_to_go(table: int) -> list:
    """`p = labels[i & 3]; goto go;`"""
    return [*load_label(table), ('tail_call', places(TEXT, GO)['go'])]


@pytest.mark.parametrize('order', [(COLD, SECOND), (SECOND, COLD)], ids=['one-place', 'other-place'])
def test_a_jump_whose_table_is_read_can_get_a_label_from_the_cold_part(tmp_path, order):
    """`p = L[i & 3]` in the hot part and `p = G[i & 3]` in the cold one, which goes back to the `goto *p` there. All
    cases in `L` are compared for the jump. The cold part can stand elsewhere in the other build."""
    here = places(TEXT, GO)
    old, same, new = (
        side(tmp_path, stamp, GO, [(place, back_to_go(DATA_RVA + 32), PART)], array(here, (*NAMES, *names)))
        for stamp, (place, names) in enumerate(zip((COLD, *order), (NAMES, NAMES, exchanged(NAMES, 1, 2)), strict=True))
    )
    assert row(tmp_path, old, new) == NOT_COMPARED
    assert row(tmp_path, old, same)[1:] == PROVED[1:]
    (labels,) = old.reader.blocks(0)[0].labels
    assert min(labels) >= 0  # the blocks of the part that has the jump


def test_a_case_that_is_compared_for_the_jump_is_not_said_to_be_missing(tmp_path):
    """Both parts read the same array. The row of the hot part names the change, so it has no word beside it."""
    here = places(TEXT, GO)
    old, new = (
        side(tmp_path, stamp, GO, [(COLD, back_to_go(DATA_RVA), PART)], array(here, names))
        for stamp, names in enumerate((NAMES, exchanged(NAMES, 1, 2)))
    )
    assert row(tmp_path, old, new) == ('review', None, ('cfg',), ())
    assert row(tmp_path, old, new, COLD) == NOT_COMPARED


def test_a_switch_that_is_read_does_not_hide_the_labels_of_the_cold_part(tmp_path):
    """Every jump of the hot part is known, with the number of its cases. That was taken for the end of the matter."""
    body = [
        ('cmp_ri', 'EDX', 9), ('jcc', 'Z', 'cold'), ('lea_g', 'RBX', DATA_RVA + 0x100), ('and_ri', 'ECX', 3),
        ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL, ('label', 'cold'), *load_label(DATA_RVA), ('tail_call', COLD),
    ]  # fmt: skip
    here, there = places(TEXT, body), places(COLD, COLD_JUMP)
    old, same, new = (
        side(tmp_path, stamp, body, [(COLD, COLD_JUMP, PART)], array(there, names).ljust(0x100, b'\0') + array(here, NAMES))
        for stamp, names in enumerate((COLD_LABELS, COLD_LABELS, exchanged(COLD_LABELS, 1, 2)))
    )
    for rva in (TEXT, COLD):
        assert row(tmp_path, old, new, rva) == NOT_COMPARED
        assert row(tmp_path, old, same, rva) == PROVED


# --- the labels of another function --------------------------------------------------------------------------


@pytest.mark.parametrize('count', [None, ('and_ri', 'ECX', 3)], ids=['no-number', 'number'])
def test_the_array_of_the_next_function_changes_nothing_here(tmp_path, count):
    """Both functions have the same frame, and the cold part jumps back into its own one. Only the row of the function
    that names the array says that it is not compared."""
    body = [*LOAD, *([count] if count else []), ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    second = [*load_label(DATA_RVA + 32), ('tail_call', OTHER_COLD), *TAIL]
    here, there = places(TEXT, body), places(OTHER_COLD, COLD_JUMP)
    old, new = (
        side(tmp_path, stamp, body, [(SECOND, second, SAME_FRAME), (OTHER_COLD, COLD_JUMP, PART)],
             array(here, NAMES) + array(there, names))
        for stamp, names in enumerate((COLD_LABELS, exchanged(COLD_LABELS, 1, 2)))
    )  # fmt: skip
    assert row(tmp_path, old, new) == PROVED
    assert row(tmp_path, old, new, SECOND) == NOT_COMPARED


@pytest.mark.parametrize('why', ['no-jump', 'has-a-cold-part'])
def test_a_cold_part_that_nothing_connects_is_not_that_of_every_function(tmp_path, why):
    """The second function gets into its cold part by a label alone. The first one names data in front of that array.
    It has no computed jump, so it could go there by a direct one only, or it has a cold part already."""
    own = [('jcc_near', 'Z', 'one'), ('tail_call', COLD)] if why == 'has-a-cold-part' else []
    body = [('lea_g', 'RBX', DATA_RVA), ('load_m64', 'RDX', 'RBX', 0), *own, *TAIL]
    if why == 'has-a-cold-part':
        body = [*body, ('label', 'far'), ('load_x64', 'RAX', 'RBX', 'RCX'), ('switch_jmp', 'RAX', ())]
    second = [*load_label(DATA_RVA + 32), ('switch_jmp', 'RAX', ()), *TAIL]
    there = places(OTHER_COLD, COLD_JUMP)
    old, new = (
        side(tmp_path, stamp, body,
             [(COLD, COLD_JUMP, PART), (SECOND, second, SAME_FRAME), (OTHER_COLD, COLD_JUMP, PART)],
             pointers(BASE + READERS[0]['rva'], 2, 3, 4) + array(there, names))
        for stamp, names in enumerate((COLD_LABELS, exchanged(COLD_LABELS, 1, 2)))
    )  # fmt: skip
    assert row(tmp_path, old, new) == PROVED
    assert row(tmp_path, old, new, SECOND) == NOT_COMPARED


def test_a_function_without_pdata_has_no_cold_part_when_others_have_one(tmp_path):
    """MSVC and clang leave out what needs no unwind data. GCC does not, and it alone writes cold parts with labels. The
    jump at the end is a tail call then, and the labels behind the table are those of the next function."""
    begin = TEXT + 0x100
    code = [('cmp_ri', 'EDX', 1), ('jcc', 'Z', 'away'), ('lea_g', 'RBX', DATA_RVA), ('and_ri', 'ECX', 3),
            ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL, ('label', 'away'), ('tail_call', READERS[0]['rva'])]  # fmt: skip
    here, there = places(begin, code), places(SECOND, TAIL)
    old, new = (
        side(tmp_path, stamp, [('ret',)], [(begin, code, None), (SECOND, TAIL, None)], array(here, NAMES) + array(there, names))
        for stamp, names in enumerate((NAMES, NAMES[::-1]))
    )
    assert row(tmp_path, old, new, begin) == PROVED


def test_functions_behind_the_labels_stay_data(tmp_path):
    """`static void *a[] = {&&zero, &&one}`, and behind it pointers to functions, one of them to this function."""
    body = [('lea_g', 'RBX', DATA_RVA), ('load_m64', 'RAX', 'RBX', 0), ('jcc', 'Z', 'one'), *TAIL]
    here = {**places(TEXT, body), 'itself': TEXT, **{item['name']: item['rva'] for item in READERS}}
    old, new, other = (
        side(tmp_path, stamp, body, [], array(here, names))
        for stamp, names in enumerate((
            ('zero', 'one', 'reads', 'itself'), ('zero', 'one', 'adds', 'itself'), ('one', 'zero', 'reads', 'itself')))
    )  # fmt: skip
    assert row(tmp_path, old, new) == PROVED
    assert row(tmp_path, old, other) == NOT_COMPARED


def test_a_short_table_ends_at_the_first_entry_of_another_function(tmp_path):
    """Two tables with 4 bytes for each entry. No jump is known for the second one, so its beginning is not certain."""
    body = [('lea_g', 'RBX', DATA_RVA), ('load_rel', 'RAX', 'RBX', 'RCX'), ('add_rr64', 'RAX', 'RBX'),
            ('switch_jmp', 'RAX', NAMES), *TAIL]  # fmt: skip
    second = [('nop',)] * 32 + [('lea_g', 'RBX', DATA_RVA + 16), ('load_m64', 'RAX', 'RBX', 0), *TAIL]
    here, there = places(TEXT, body), places(SECOND, second)
    old, new = (
        side(tmp_path, stamp, body, [(SECOND, second, SAME_FRAME)], struct.pack(
            '<8i', *(here[name] - DATA_RVA for name in NAMES), *(there[name] - DATA_RVA - 16 for name in names)))
        for stamp, names in enumerate((NAMES, NAMES[::-1]))
    )  # fmt: skip
    assert row(tmp_path, old, new) == PROVED


def test_what_another_function_may_read_does_not_end_the_labels(tmp_path):
    """The array begins with labels of the first function, and the last two lead into its cold part. For the second
    function, which names data in front of it, these two can be labels as well. That is no array of its own."""
    first = [('lea_g', 'RBX', DATA_RVA + 16), ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    second = [('lea_g', 'RBX', DATA_RVA), ('load_x64', 'RAX', 'RBX', 'RCX'), ('switch_jmp', 'RAX', ()), *TAIL]
    here, there = places(TEXT, first), places(COLD, COLD_JUMP)
    old, new = (
        side(tmp_path, stamp, first, [(COLD, COLD_JUMP, PART), (SECOND, second, SAME_FRAME)],
             pointers(1, 2) + array({**here, **there}, (*NAMES, *names)))
        for stamp, names in enumerate((('cold1', 'cold2'), ('cold2', 'cold1')))
    )  # fmt: skip
    assert row(tmp_path, old, new) == NOT_COMPARED


@pytest.mark.parametrize(('sure', 'expected'), [(None, [TEXT, COLD + 4]), (1, [TEXT, COLD + 4]), (0, None)])
def test_where_the_computed_jumps_of_a_function_can_lead(sure, expected):
    """A table that is not certain from the first case on can be another one than the jump reads."""
    code = function(TEXT, [('switch_jmp', 'RAX', ())], name='f', sym={})
    record = parse_fn(code, 0x10000, DEFAULT_LIMITS)
    assert switches.reached(record, [TEXT], [switches.Switch(0, ((0, -COLD - 4),), (sure,))]) == expected
    assert switches.reached(record, [TEXT], []) is None  # the jump is not read


@pytest.mark.parametrize('more', [1, -1])
def test_a_record_whose_blocks_hold_other_instructions_is_refused_by_name(tmp_path, monkeypatch, more):
    """The jumps are looked at before that is found out."""
    parsed = ingest_module.parse_fn

    def damaged(item, *args):
        if item['rva'] == TEXT:
            item['blocks'][-1][2] += more
        return parsed(item, *args)

    monkeypatch.setattr(ingest_module, 'parse_fn', damaged)
    with pytest.raises(UnifiedError) as caught:
        side(tmp_path, 0, [*TAIL, ('inc', 'EAX'), ('switch_jmp', 'RAX', ())], [], b'')
    assert 'bad-record-blocks' in str(caught.value)
