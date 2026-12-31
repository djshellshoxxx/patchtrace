"""A jump table that two parts of one function read (SPEC-31 03 s12.10, "The next table"; 05 s2.5).

GCC puts the cold code of a function in another place, with an entry of its own in the `.pdata`. When that code
reads the same array from a later entry on, its table was taken for that of the next function: it ended the table
of the hot code, and the cases behind that place were compared for nobody. The shapes are those of mingw-w64 GCC
-O2 in records of real Ghidra 12.0.4. The code and the records here are hand-built."""

from __future__ import annotations

import json
import struct

import pytest
from test_unified_switch_ends import PROVED, outcome
from test_unified_switch_gaps import LOAD
from test_unified_switch_labels import MOVED, exchanged
from test_unified_switch_tables import NAMES, READERS, TAIL
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import BASE, assemble, function

from patchtrace.unified.ir.labels import CODE, FOREIGN, OWN
from patchtrace.unified.ir.labels import PART as MAY_BE
from patchtrace.unified.ir.operands import stack_frame
from patchtrace.unified.ir.parts import Parts

COLD = TEXT + 0x300  # behind the two readers
FIRST = 5  # the entry with which the table of the cold code begins
TABLE = (*NAMES, 'one', 'cold0', 'cold1', 'cold2')
COLD_CODE = [
    ('lea_g', 'RBX', DATA_RVA + 8 * FIRST),
    ('and_ri', 'ECX', 3),
    ('switch_mem', 'RBX', 'RCX', ('cold0', 'cold1', 'cold2')),
    ('label', 'cold0'), ('mov_ri', 'EAX', 3), ('ret',),
    ('label', 'cold1'), ('mov_ri', 'EAX', 5), ('ret',),
    ('label', 'cold2'), ('inc', 'EAX'), ('ret',),
]  # fmt: skip


def unwind(prologue: int, codes: str) -> bytes:
    raw = bytes.fromhex(codes)
    return bytes([1, prologue, len(raw) // 2, 0]) + raw.ljust((len(raw) + 3) // 4 * 4, b'\0')


# `Side` gives the function at `TEXT` a prologue of 4 bytes with `SUB RSP,0x28`.
PART = unwind(0, '0042')
OTHERS = {'a-prologue': unwind(4, '0442'), 'another-frame': unwind(0, '0062')}
FRONTS = {
    'table': [*LOAD, ('and_ri', 'ECX', 7), ('switch_mem', 'RBX', 'RCX', NAMES)],
    # The extractor has no jump for the array. Other branches lead to the blocks.
    'labels': [*LOAD, ('load_m64', 'RAX', 'RBX', 0), *(
        item for number, name in enumerate(NAMES[:3]) for item in (('cmp_ri', 'EDX', number), ('jcc', 'Z', name))
    ), ('jmp', 'other')],
}  # fmt: skip


def image(tmp_path, label: str, front: str, table: tuple, *, info: bytes = PART, move: int = 0,
          cold: tuple = COLD_CODE, stamp: int = 0) -> Side:  # fmt: skip
    body = [*FRONTS[front], *TAIL]
    places = {**assemble(TEXT + move, body, {})[1], **assemble(COLD + move, cold, {})[1]}
    part = function(COLD + move, cold, name='parse.cold', sym={})
    return Side(
        tmp_path, label, body, b'', begin=TEXT + move, stamp=stamp, others=(*READERS, part), entries=((2, info),),
        data=struct.pack(f'<{len(table)}Q', *(BASE + places[name] for name in table)),
    )  # fmt: skip


@pytest.mark.parametrize('front', sorted(FRONTS))
def test_the_cases_that_the_cold_part_reads_too_are_compared(tmp_path, front):
    """`goto *L[k & 7]` in the hot part and `goto *L[(k & 3) + 5]` in the cold one. Which of the two parts reads a
    case is not certain, so another case names no change."""
    old = image(tmp_path, 'old', front, TABLE)
    new = image(tmp_path, 'new', front, exchanged(TABLE, 6, 7), stamp=1)
    assert outcome(compare(tmp_path, old, new)) == ('review', None, (), ('switch-not-compared',))


@pytest.mark.parametrize(('move', 'proof'), [(0, PROVED), (0x40, MOVED)], ids=['in-place', 'moved'])
@pytest.mark.parametrize('front', sorted(FRONTS))
def test_equal_cases_in_the_cold_part_keep_the_proof(tmp_path, front, move, proof):
    """When the code moved, the cold part names the array with another displacement, so its bytes differ."""
    old = image(tmp_path, 'old', front, TABLE)
    new = image(tmp_path, 'new', front, TABLE, move=move, stamp=1)
    assert outcome(compare(tmp_path, old, new)) == proof


def test_a_case_in_a_cold_part_with_other_code_proves_nothing(tmp_path):
    """The places cannot be told to be the same ones when more than the addresses of its operands differ."""
    changed = [('mov_ri', 'EAX', 4) if item == ('mov_ri', 'EAX', 3) else item for item in COLD_CODE]
    old = image(tmp_path, 'old', 'table', TABLE)
    r = compare(tmp_path, old, image(tmp_path, 'new', 'table', TABLE, cold=changed, move=0x40, stamp=1))
    assert r.facts.proof is None and 'switch-not-compared' in r.facts.limits_hit


@pytest.mark.parametrize('info', sorted(OTHERS))
@pytest.mark.parametrize('front', sorted(FRONTS))
def test_the_table_of_another_function_still_ends_this_one(tmp_path, front, info):
    """`k & 7` allows more numbers than the table has cases. A function with a prologue or with another frame is
    no part of this one, and a case of its table is none of this one."""
    old = image(tmp_path, 'old', front, TABLE, info=OTHERS[info])
    new = image(tmp_path, 'new', front, exchanged(TABLE, 6, 7), info=OTHERS[info], stamp=1)
    assert outcome(compare(tmp_path, old, new)) == PROVED


@pytest.mark.parametrize('front', sorted(FRONTS))
def test_without_pdata_every_function_can_be_a_part(tmp_path, front):
    """GCC writes none with `-fno-asynchronous-unwind-tables`. Nothing tells then whether the other function has
    the same frame."""
    begin = TEXT + 0x100
    body = [*FRONTS[front], *TAIL]
    places = {**assemble(begin, body, {})[1], **assemble(COLD, COLD_CODE, {})[1]}
    both = function(begin, body, name='hot', sym={}), function(COLD, COLD_CODE, name='cold', sym={})
    old, new = (
        Side(tmp_path, f'side{stamp}', [('ret',)], b'', stamp=stamp, others=both,
             data=struct.pack('<8Q', *(BASE + places[name] for name in table)))
        for stamp, table in enumerate((TABLE, exchanged(TABLE, 6, 7)))
    )  # fmt: skip
    old.begin = begin  # the row to look at
    r = compare(tmp_path, old, new)
    assert r.facts.proof is None and 'switch-not-compared' in r.facts.limits_hit


# --- a table of the next function behind the data of this one -------------------------------------------------


@pytest.mark.parametrize('order', [NAMES, NAMES[::-1]], ids=['equal', 'exchanged'])
def test_the_end_of_an_array_is_no_table_of_this_function(tmp_path, order):
    """`for (p = data; p != data + 4; p++)` names the address behind the array. There the compiler put the labels
    of the next function, which are the labels of that function alone."""
    body = [('lea_g', 'RBX', DATA_RVA), ('lea_g', 'RDX', DATA_RVA + 32), ('load_m64', 'RAX', 'RBX', 0), ('ret',)]
    code = [('lea_g', 'RBX', DATA_RVA + 32), ('and_ri', 'ECX', 3), ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    places = assemble(COLD, code, {})[1]
    old, new = (
        Side(tmp_path, f'side{stamp}', body, b'', stamp=stamp, others=(function(COLD, code, name='next', sym={}),),
             entries=((0, OTHERS['a-prologue']),),
             data=struct.pack('<8Q', 1, 2, 3, 4, *(BASE + places[name] for name in names)))
        for stamp, names in enumerate((NAMES, order))
    )  # fmt: skip
    assert outcome(compare(tmp_path, old, new)) == PROVED


# --- which functions are parts of one -------------------------------------------------------------------------

HOT, OWN_COLD, NEXT, NEXT_COLD, FLAT = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000  # 0x100 bytes each


def eh(prologue: int, codes: str = '0442', handler: int | None = None) -> str:
    return json.dumps({'prolog': prologue, 'codes': codes, 'handler': handler})


def known_parts(**changed) -> Parts:
    """Two functions and two cold parts with one frame, and `FLAT` without any frame."""
    frames = {HOT: eh(4), OWN_COLD: eh(0, '0042'), NEXT: eh(4), NEXT_COLD: eh(0, '0042'), FLAT: eh(0, '')}
    frames |= {globals()[name]: text for name, text in changed.items()}
    return Parts(lambda rva: rva & ~0xFF if rva & ~0xFF in frames else None, frames.get, True)


def test_a_direct_jump_makes_two_functions_parts_of_one():
    parts = known_parts()
    assert parts.related(HOT, OWN_COLD) is None and parts.related(HOT, NEXT) is False
    parts.link(HOT + 8, OWN_COLD)
    parts.link(NEXT_COLD + 8, NEXT + 0x20)  # either part can hold the jump
    assert parts.related(HOT, OWN_COLD) is True and parts.related(NEXT, NEXT_COLD) is True
    assert parts.related(HOT, NEXT_COLD) is False and parts.related(OWN_COLD, NEXT) is False


@pytest.mark.parametrize('target', [NEXT, FLAT, 0x9000])
def test_a_jump_to_the_beginning_of_a_function_tells_nothing(target):
    """It can be a tail call. The code at 0x9000 has no `.pdata`."""
    parts = known_parts()
    parts.link(HOT + 8, target)
    assert not parts.links


def test_a_function_has_one_cold_part():
    parts = known_parts()
    parts.link(HOT + 8, OWN_COLD)
    assert parts.related(HOT, NEXT_COLD) is False and parts.related(NEXT, NEXT_COLD) is None


def test_one_question_does_not_look_at_all_jumps(monkeypatch):
    """A function can jump into thousands of others, and every label of it asks."""
    parts = known_parts()
    parts.links[HOT] = set(range(0x10000, 0x20000, 0x100))
    parts.reach(HOT, [])
    asked, frame, eh_for = [], parts.frame, parts.eh_for
    monkeypatch.setattr(parts, 'frame', lambda home: asked.append(home) or frame(home))
    assert parts.related(HOT, NEXT_COLD) is False
    assert len(asked) < 20
    monkeypatch.setattr(parts, 'eh_for', lambda home: asked.append(home) or eh_for(home))
    asked.clear()
    assert parts.handles(HOT) is parts.handles(HOT) is False and not asked  # read once


@pytest.mark.parametrize(('reached', 'changed', 'expected'), [
    ([], {}, None),  # the extractor has no such function
    ([[]], {}, False),
    ([[NEXT_COLD + 4]], {}, None),
    ([None], {}, None),  # a jump that is not read
    ([[], None, []], {}, None),  # the extractor made several functions of it
    ([[]], {'HOT': eh(4, handler=0x7000)}, None),  # an exception can lead there
    ([[]], {'HOT': '{"trunc":true,"v":1}'}, None),
    ([None], {'NEXT_COLD': '{"trunc":true,"v":1}'}, None),
    ([None], {'NEXT_COLD': eh(0, '0062')}, False),
    ([None], {'NEXT_COLD': eh(4)}, False),
])  # fmt: skip
def test_a_cold_part_without_a_direct_jump_is_reached_by_a_computed_one(reached, changed, expected):
    parts = known_parts(**changed)
    for rvas in reached:
        parts.reach(HOT, rvas)
    assert parts.related(HOT, NEXT_COLD) is parts.related(NEXT_COLD, HOT) is expected


def test_functions_without_unwind_data_are_no_parts_of_those_with_them():
    parts = known_parts()
    assert parts.related(None, None) is None and parts.related(HOT, None) is parts.related(None, HOT) is False


def test_what_an_address_is_for_a_function():
    parts = known_parts()
    parts.link(HOT + 8, OWN_COLD)
    kinds = [parts.kind(HOT, rva) for rva in (HOT + 4, HOT, OWN_COLD + 4, OWN_COLD, NEXT_COLD + 4, NEXT, NEXT + 4, 0x9000)]
    assert kinds == [OWN, CODE, OWN, OWN, FOREIGN, CODE, FOREIGN, None]
    assert parts.kind(HOT, NEXT_COLD + 4, final=False) == MAY_BE  # the direct jumps are not all known yet


# --- the frame of a function ----------------------------------------------------------------------------------


@pytest.mark.parametrize(('codes', 'size', 'saved'), [
    ('', 0, ()),
    ('0442', 0x28, ()),
    ('0532013004600370', 0x38, (3, 6, 7)),  # 0x20 bytes, and 8 for each of RBX, RSI and RDI
    ('07011100', 0x88, ()),
    ('071100000100', 0x10000, ()),
    ('0a5405000b680200', 0, (5, 22)),
    ('0a5505000000' '0b6902000000', 0, (5, 22)),
    ('0403', 0, ()),  # the frame register takes no bytes
])  # fmt: skip
def test_the_frame_by_the_unwind_codes(codes, size, saved):
    assert stack_frame(json.dumps({'prolog': 5, 'codes': codes})) == (5, size, frozenset(saved))


@pytest.mark.parametrize('eh', [None, '', '{"trunc":true,"v":1}', '{', '[]', '{"prolog":4,"codes":"zz"}'])
def test_a_frame_that_is_not_known(eh):
    assert stack_frame(eh) is None
