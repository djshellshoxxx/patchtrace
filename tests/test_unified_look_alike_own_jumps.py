"""SPEC-31 05 s2.7 rule 5, *intra-function targets*: a jump of a function into itself is `mapped` when it
reaches the aligned instruction, wherever the compiler put that block, and nothing else is such a jump. Two
look-alikes with such a jump are proven by it like by any other reference.
Hand-assembled x86-64; synthetic, never live evidence."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import unified_wire_support as wire  # noqa: E402
from unified_facts_builder import BASE, build_pair, function  # noqa: E402
from unified_s0_fixtures import make_project  # noqa: E402

from patchtrace.unified import pipeline, store  # noqa: E402
from patchtrace.unified.facts.datamap import CONFLICT, MAPPED, UNMAPPED, TargetMap  # noqa: E402
from patchtrace.unified.pipeline import UnifiedOptions  # noqa: E402

CALLER, PAIR = (0x1000, 0x1000), (0x1200, 0x1280)
SLEEP, BEEP = 'kernel32.dll!Sleep', 'kernel32.dll!Beep'


def wrapper(rva, *, gap=0, entry=0, key=SLEEP, other=None, target=None, name='wrap'):
    """`gap` bytes that are no part of the function stand in front of its last block, `entry` bytes of it in
    front of its entry. It jumps to that block, or to the label `target`, and calls the import `key` and, if
    there is one, the function `other`."""
    items = [('jmp', 'top'), ('label', 'low'), ('mov_ri', 'EAX', 9), ('ret',)] if entry else []
    items += [('label', 'top'), ('xor_rr', 'EAX', 'EAX'), ('test_rr', 'ECX', 'ECX'),
              ('jcc', 'Z', target or ('low' if entry else 'end'))]
    items += [('call', 'other')] if other is not None else []
    items += [('call_iat', 'slot', key), ('ret',), ('gap', gap),
              ('label', 'end'), ('sub_ri', 'EAX', 1), ('ret',)]
    built = function(rva - entry, items, name=name, sym={'slot': 0x2100, 'other': other})
    return {**built, 'rva': rva}


def target_map(tmp_path, old, new, *, others=((), ()), pairs=()):
    """The map of a look-alike pair 0x1200 -> 0x1280 that only the call of one caller supports. A second
    look-alike in each image, which calls another import, keeps the bytes from saying which one it is."""
    sides = []
    for shape, rva, extra in ((old, 0x1200, others[0]), (new, 0x1280, others[1])):
        twin = wrapper(rva + 0x100, name='twin', **{**shape, 'key': BEEP})
        sides.append(sorted([function(CALLER[0], [('call', 'x'), ('ret',)], name='f', sym={'x': rva}),
                             wrapper(rva, **shape), twin, *extra], key=lambda fn: fn['rva']))
    readers = build_pair(tmp_path, *sides)
    assert len({reader.functions.get('h1', reader.functions.rva_to_fid[rva]) for reader, rvas in
                zip(readers, ((0x1200, 0x1300), (0x1280, 0x1380)), strict=True) for rva in rvas}) == 1
    return TargetMap(*readers, [CALLER, PAIR, *pairs], call_pairs={PAIR: CALLER})


@pytest.mark.parametrize('old, new', [
    ({}, {}), ({'gap': 0x30}, {'gap': 0x30}), ({'gap': 0x30}, {'gap': 0x38}), ({}, {'gap': 0x30}),
    ({'entry': 8}, {'entry': 8}),
], ids=['no-gap', 'padded', 'other-padding', 'padded-in-one-build', 'in-front-of-the-entry'])
def test_a_jump_to_the_aligned_instruction_maps_wherever_the_block_stands(tmp_path, old, new):
    """The byte count of a function says nothing about how far its last block is away."""
    assert target_map(tmp_path, old, new).function_state(*PAIR, CALLER) == MAPPED


def test_a_jump_to_another_instruction_does_not_map(tmp_path):
    targets = target_map(tmp_path, {'entry': 8}, {'entry': 8, 'target': 'top'})
    assert targets.function_state(*PAIR, CALLER) == UNMAPPED


def test_a_function_that_stands_between_the_blocks_is_no_jump_into_itself(tmp_path):
    """The two call different functions, which stand at the same distance and within the byte count."""
    distance = 0x12
    old, new = ({'gap': 0x30, 'other': rva + distance, 'target': 'top'} for rva in PAIR)
    first, second = wrapper(0x1200, **old)['ranges']
    assert first[1] == distance < first[1] + second[1]
    one, two = ([('mov_ri', 'EAX', value), ('ret',)] for value in (1, 2))
    here, there = (rva + distance for rva in PAIR)
    others = ([function(here, one, name='one'), function(0x1400, two, name='two')],
              [function(there, two, name='two'), function(0x1400, one, name='one')])
    targets = target_map(tmp_path, old, new, others=others, pairs=[(here, 0x1400), (0x1400, there)])
    assert targets.function_state(here, there) == CONFLICT
    assert targets.function_state(*PAIR, CALLER) != MAPPED


# --- through the pipeline -----------------------------------------------------------------------------------

WRAPPERS = {'text': 'user32.dll!OemToCharBuffA', 'name': 'user32.dll!CharToOemBuffA'}


def image(second, *, moved, gap):
    """Three callers; the one in the middle calls the wrapper `second`."""
    sym = {'text': 0x1200 + moved, 'name': 0x1280 + moved, 'i_text': 0x1f00, 'i_name': 0x1f08}
    marks = [('inc', 'ECX')], [('test_rr', 'EDX', 'EDX')], [('xor_rr', 'EBX', 'EBX')]
    out = [function(0x1000 + 0x40 * i,
                    [('mov_ri', 'EDX', 3 + 5 * i), *mark, ('call', name), ('mov_rr', 'ECX', 'EAX'), ('ret',)],
                    name=f'load_{i}', sym=sym)
           for i, (name, mark) in enumerate(zip(('text', second, 'name'), marks, strict=True))]
    for name, key in WRAPPERS.items():
        out.append(function(sym[name], [
            ('test_rr', 'ECX', 'ECX'), ('jcc', 'Z', 'bad'), ('mov_rr', 'EAX', 'EDX'),
            ('test_rr', 'EAX', 'EAX'), ('jcc', 'Z', 'bad'), ('call_iat', f'i_{name}', key), ('ret',),
            ('gap', gap), ('label', 'bad'), ('xor_rr', 'EAX', 'EAX'), ('ret',)],
            name=f'FUN_{BASE + sym[name]:x}', name_src='DEFAULT', sym=sym))
    return out


@pytest.mark.parametrize('gap', [0, 0x18])
def test_a_call_that_was_switched_between_two_wrappers_is_shown(tmp_path, gap):
    """The wrappers name different imports, so it is known which is which, and the caller in the middle calls
    another one now. Its row has to say so, and the callers that nobody touched say nothing."""
    images = {'older': image('text', moved=0, gap=gap), 'newer': image('name', moved=0x40, gap=gap)}
    service = make_project(tmp_path / 'project')
    try:
        for side, functions in images.items():
            wire.place(service, side, functions, scratch=tmp_path)
        pipeline.run_unified(service, UnifiedOptions(isolate=False, sources=('manual',)))
        loaded = pipeline.load_current(service, pipeline.make_plan(service, ('manual',)))
        facts = {f.row_id: f for f in store.read_facts(loaded.directory, loaded.manifest)}
        rows = {r.older[0].rva: r for r in store.read_rows(loaded.directory, loaded.manifest)
                if r.older and r.newer}
    finally:
        service.close()
    assert [rows[rva].newer[0].rva for rva in (0x1200, 0x1280)] == [0x1240, 0x12c0]
    found = {rva: facts[row.row_id] for rva, row in rows.items()}
    said = {rva: [(d.cls, d.older_rva, d.newer_rva) for d in one.deltas] for rva, one in found.items()}
    assert said == {0x1000: [], 0x1040: [('callee', 0x1047, 0x1047)], 0x1080: [], 0x1200: [], 0x1280: []}
    switched = found.pop(0x1040)
    assert (switched.verdict, switched.second_channel) == ('material', 'C4')
    assert dict(switched.channels)['C4'] == 'differs'
    assert {one.proof for one in found.values()} == {'COS-ADDR/1'}
