"""SPEC-31 05 s2.7 rule 5(i), look-alike pairs: two look-alikes that one changed function calls never prove each
other. Accessors `get_x`, `set_x` and `wrap_x` of an object x are unnamed and differ only in what they refer to.
Through the real pipeline over hand-assembled x86-64, plus the target map alone. Synthetic: never live evidence."""
from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import unified_wire_support as wire  # noqa: E402
from test_unified_followup_datamap import StubReader, mirror_label  # noqa: E402
from unified_facts_builder import BASE, function  # noqa: E402
from unified_s0_fixtures import make_project  # noqa: E402

from patchtrace.unified import pipeline, store  # noqa: E402
from patchtrace.unified.facts import datamap  # noqa: E402
from patchtrace.unified.facts.channels import body_pairs, call_graph_pairs  # noqa: E402
from patchtrace.unified.facts.datamap import CONFLICT, MAPPED, UNMAPPED, TargetMap  # noqa: E402
from patchtrace.unified.fusion.arbiter import decided_from_match  # noqa: E402
from patchtrace.unified.ir.pe_tables import PeTables, Section  # noqa: E402
from patchtrace.unified.ir.reader import RefRow  # noqa: E402
from patchtrace.unified.limits import Budget, UnifiedLimits  # noqa: E402
from patchtrace.unified.pipeline import UnifiedOptions  # noqa: E402
from patchtrace.unified.read_model import is_collapsed  # noqa: E402

CODE, DATA = 0x1600, 0x1c00
BODY = {'get': [('xor_rr', 'EDX', 'EDX'), ('test_rr', 'ECX', 'ECX'), ('mov_rr', 'EAX', 'ECX'), ('add_ri', 'EAX', 3)],
        'set': [('xor_rr', 'ECX', 'ECX'), ('test_rr', 'EDX', 'EDX'), ('mov_rr', 'EAX', 'EDX'), ('sub_ri', 'EAX', 7)],
        'wrap': [('xor_rr', 'EAX', 'EAX'), ('test_rr', 'EBX', 'EBX'), ('mov_rr', 'EBX', 'ECX'), ('add_ri', 'EBX', 5)]}
A, B = 'ab'
UNNAMED = 'FUN'


def calls(*names):
    return [('call', name) for name in names]


def store_to(obj, register='EAX'):
    return [('store_g', f'g_{obj}', register)]


def image(callers, *, kinds=('get', 'set'), step=0x40, code=0, data=0):
    """`callers`: (name, operations) in address order; a name starting with FUN is a default one. The accessors
    follow every 0x40, their objects every `step` in `.data` (0x40: the accessors of one kind have equal bytes);
    `code` and `data` move both."""
    sym = {f'{kind}_{obj}': CODE + code + 0x40 * i
           for i, (kind, obj) in enumerate((kind, obj) for kind in kinds for obj in (A, B))}
    sym |= {f'g_{obj}': DATA + data + step * i for i, obj in enumerate((A, B))}
    out = []
    for i, (name, ops) in enumerate(callers):
        rva = 0x1000 + 0x40 * i
        named = {} if not name.startswith(UNNAMED) else {'name_src': 'DEFAULT'}
        out.append(function(rva, [('mov_ri', 'EAX', 1), ('cmp_ri', 'ECX', 6 + i), ('jcc', 'A', 'd'), *ops, ('label', 'd'),
                                  ('mov_rr', 'EDX', 'EAX'), ('ret',)], sym=sym,
                            name=f'FUN_{BASE + rva:x}' if named else name, **named))
    for name, rva in sym.items():
        kind, obj = name.split('_')
        if kind != 'g':
            last = {'get': ('load_g', 'EAX', f'g_{obj}'), 'set': ('store_g', f'g_{obj}', 'EAX'),
                    'wrap': ('call', f'get_{obj}')}[kind]
            out.append(function(rva, [*BODY[kind], last, ('ret',)], name=f'FUN_{BASE + rva:x}', name_src='DEFAULT',
                                sym=sym))
    return out


@pytest.fixture
def judged(tmp_path, monkeypatch):
    """`judged(old callers, new callers, ...)` -> [(row, facts)] of the callers, in address order. The ladder is
    the only automatic source; `code` and `data` move the accessors and their objects in the newer image."""
    sections = (Section('.text', 0x1000, DATA, True), Section('.data', DATA, wire.SIZE, False))
    monkeypatch.setattr(wire, 'pe_tables', lambda: PeTables(image_base=BASE, size_of_image=wire.SIZE, sections=sections))

    def run(old, new, *, code=0, data=0, **both):
        service = make_project(tmp_path / 'project')
        try:
            wire.place(service, 'older', image(old, **both), scratch=tmp_path)
            wire.place(service, 'newer', image(new, code=code, data=data, **both), scratch=tmp_path)
            pipeline.run_unified(service, UnifiedOptions(isolate=False, sources=('manual',)))
            loaded = pipeline.load_current(service, pipeline.make_plan(service, ('manual',)))
            facts = {f.row_id: f for f in store.read_facts(loaded.directory, loaded.manifest)}
            rows = {(r.older or r.newer)[0].rva: r for r in store.read_rows(loaded.directory, loaded.manifest)}
        finally:
            service.close()
        run.rows = rows
        found = [rows[0x1000 + 0x40 * i] for i in range(len(old))]
        return [(row, facts[row.row_id]) for row in found]
    return run


def hidden(judgement) -> bool:
    row, facts = judgement
    return is_collapsed(row.decision, facts.verdict, facts.proof)


READERS = [('reads_a', store_to(A, 'EDX')), ('reads_b', store_to(B, 'EDX'))]
USERS = [(UNNAMED, calls('get_a', 'set_a')), (UNNAMED, calls('get_b', 'set_b'))]
BOTH_OLD, BOTH_NEW = ('main', calls('get_b', 'set_b')), ('main', calls('get_a', 'set_a'))
LAYOUTS = [{'step': step, 'code': code, 'data': data} for step in (0x30, 0x40) for code in (0, 0x40)
           for data in (0, 0x24)]


@pytest.mark.parametrize('layout', LAYOUTS)
@pytest.mark.parametrize('others', [[], READERS, USERS, [*READERS, *USERS]])
def test_a_function_that_switches_getter_and_setter_is_shown(judged, others, layout):
    """The wrong lock was taken: `get_b` + `set_b` -> `get_a` + `set_a`. Both callee pairs come from this one
    function, so the reference of one is no evidence for the other."""
    changed, *_unchanged = judged([BOTH_OLD, *others], [BOTH_NEW, *others], **layout)
    assert changed[0].decision == 'matched' and changed[1].proof is None and not hidden(changed)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_the_own_references_of_the_changed_function_prove_nothing_either(judged, layout):
    """`main` switches one call and its own direct store to the object."""
    changed, _user = judged([('main', calls('get_b') + store_to(B)), (UNNAMED, calls('get_a'))],
                            [('main', calls('get_a') + store_to(A)), (UNNAMED, calls('get_a'))], **layout)
    assert changed[1].proof is None and not hidden(changed)


def test_the_unchanged_users_are_not_called_changed(judged):
    """They contradict the pairs that the changed function produced: nobody knows whose callee changed, and what
    the wrong pairs refer to must not make the unchanged readers of the objects dissenters."""
    others = [*USERS, ('resets_a', store_to(A, 'EDX')), ('resets_b', store_to(B, 'EDX'))]
    changed, *unchanged = judged([BOTH_OLD, *others], [BOTH_NEW, *others], data=0x24)
    assert not hidden(changed)
    for _row, facts in unchanged:
        assert facts.verdict != 'material' and facts.deltas == ()


def test_a_pair_that_is_left_over_is_checked_like_the_pair_it_was_left_over_by(judged):
    """`main` B -> A and `worker` A -> B: the ladder pairs `get_a` with `get_b` because the call of `main` took
    `get_b`. Two readers of each object show that both pairs are wrong."""
    readers = [(f'reads_{obj}{i}', store_to(obj, reg)) for obj in (A, B) for i, reg in enumerate(('EDX', 'ECX'))]
    main, worker, *others = judged(
        [('main', calls('get_b')), (UNNAMED, calls('get_a')), *readers],
        [('main', calls('get_a')), (UNNAMED, calls('get_b')), *readers], data=0x24)
    assert judged.rows[CODE].newer[0].rva == CODE + 0x40 and judged.rows[CODE].atoms[0].cls == 'E-BODY'
    assert not hidden(main) and not hidden(worker)
    assert all(hidden(other) for other in others)


def test_a_table_that_moved_by_one_entry_does_not_hide_the_switched_call(judged):
    """Accessors and objects moved by one slot: `get_a` now has the bytes and the address that `get_b` had. The
    readers of the objects show that the function there is another one."""
    readers = [(f'reads_{obj}{i}', store_to(obj, reg)) for obj in (A, B) for i, reg in enumerate(('EDX', 'ECX'))]
    changed, *_others = judged([('main', calls('get_b')), *readers], [('main', calls('get_a')), *readers],
                               kinds=('get',), step=0x30, code=0x40, data=0x30)
    row, facts = changed
    assert judged.rows[CODE + 0x40].newer[0].rva == CODE + 0x40 and dict(facts.channels)['C0'] == 'equal'
    assert facts.proof is None and not hidden(changed)


@pytest.mark.parametrize('count', [1, 2, 3])
def test_switched_calls_stay_changed_calls_when_nothing_moved(judged, count):
    """Both look-alikes kept their bytes and address: however many callers switch, their callee did change."""
    old = [(f'caller{i}', calls('get_b')) for i in range(count)]
    new = [(f'caller{i}', calls('get_a')) for i in range(count)]
    for _row, facts in judged(old, new, step=0x30):
        assert facts.verdict == 'material' and [d.cls for d in facts.deltas] == ['callee']


@pytest.mark.parametrize('others', [READERS, USERS])
def test_a_rebuild_without_a_change_is_hidden(judged, others):
    """The cost side: one independent function per object, or a second caller, is enough for an unchanged caller."""
    callers = [('main', calls('get_a', 'set_a')), ('other', calls('get_b', 'set_b')), *others]
    assert all(hidden(judgement) for judgement in judged(callers, callers, code=0x40, data=0x24))


def test_the_left_over_pairs_survive_the_store(judged):
    """The second judging pass (05 s2.8) reads the stored rows, not the ladder."""
    judged([('main', calls('get_b')), (UNNAMED, calls('get_a'))], [('main', calls('get_a')), (UNNAMED, calls('get_b'))],
           kinds=('get',), data=0x24)
    stored = [decided_from_match(type(row).model_validate_json(row.model_dump_json())) for row in judged.rows.values()]
    assert call_graph_pairs(stored) == {(CODE + 0x40, CODE): (0x1000, 0x1000)}
    assert (CODE, CODE + 0x40) in body_pairs(stored)


# --- the target map alone ------------------------------------------------------------------------------------------


def random_images(rng, *, thunks=False):
    """Callers with calls and data references, look-alike callees with one data reference each; the pairs of
    the callees are a random permutation with random anchors. With `thunks`, one jump thunk leads to each
    callee, and the first of them to another thunk; the callers call these too, and some of them are in a
    pair."""
    count, data = rng.randrange(2, 7), [0x9000 + 0x10 * i for i in range(4)]
    callees = [0x5000 + 0x40 * i for i in range(count)]
    moved, shift = rng.choice((0, 0x40, 0x800)), rng.choice((0, 0x10, 0x100))
    old, new = [], []
    for i, rva in enumerate(callees):
        target = rng.choice(data)
        for rows, at, to in ((old, rva, target), (new, rva + moved, target + shift)):
            rows.append({'rva': at, 'h1': 7, 'h0': 70 + i * rng.randrange(2), 'kind': 0, 'size': 0x20,
                         'refs': [RefRow(0, 0, 'data', to, None)]})
    called = list(callees)
    if thunks:
        jumps = [0x6000 + 0x40 * i for i in range(count)]
        ends = [rng.choice(jumps[1:]), *callees[1:]]
        called += jumps
        for rows, by in ((old, 0), (new, moved)):
            rows += [{'rva': rva + by, 'h1': 8, 'h0': end - rva, 'kind': datamap.KIND_THUNK, 'size': 5,
                      'thunk_target': end + by, 'refs': [RefRow(0, 0, 'code', end + by, None)]}
                     for rva, end in zip(jumps, ends, strict=True)]
    callers = [0x1000 + 0x40 * i for i in range(rng.randrange(1, 6))]
    for i, rva in enumerate(callers):
        refs = ([], [])
        for k in range(rng.randrange(1, 4)):
            kind, choice, offset = rng.choice((('code', called, moved), ('data', data, shift)))
            target = rng.choice(choice)
            after = rng.choice(choice) if rng.random() < 0.2 else target
            refs[0].append(RefRow(k, 0, kind, target, None))
            refs[1].append(RefRow(k, 0, kind, after + offset, None))
        for rows, found in zip((old, new), refs, strict=True):
            rows.append({'rva': rva, 'h1': 100 + i, 'h0': 100 + i, 'kind': 0, 'size': 0x20, 'refs': found})
    partners = [c + moved for c in callees]
    if rng.random() < 0.7:
        rng.shuffle(partners)
    pairs = dict(zip(callees, partners, strict=True))
    if thunks:
        partners = [rva + moved for rva in jumps]
        if rng.random() < 0.5:
            rng.shuffle(partners)
        pairs |= {rva: partner for rva, partner in zip(jumps, partners, strict=True) if rng.random() < 0.6}
    anchors = {pair: rng.choice([None, *((c, c) for c in callers)]) for pair in pairs.items()}
    return old, new, [*pairs.items(), *((c, c) for c in callers)], anchors, data, shift


@pytest.mark.parametrize('thunks', [False, True])
def test_look_alikes_are_judged_the_same_in_both_directions(thunks):
    """A-30, p11: older against newer mirrors newer against older."""
    seen = set()
    for seed in range(300):
        old, new, pairs, anchors, data, shift = random_images(random.Random(seed), thunks=thunks)
        sections = ((0x9000, 0xa000),)
        forward = TargetMap(StubReader(old), StubReader(new), pairs, older_sections=sections, newer_sections=sections,
                            call_pairs=anchors)
        flipped = {(n, o): None if a is None else (a[1], a[0]) for (o, n), a in anchors.items()}
        mirror = TargetMap(StubReader(new), StubReader(old), [(n, o) for o, n in pairs], older_sections=sections,
                           newer_sections=sections, call_pairs=flipped)
        for voter in pairs:
            for t in {row['rva'] for row in old}:
                for u in {row['rva'] for row in new}:
                    state = forward.function_state(t, u, voter)
                    assert state == mirror.function_state(u, t, voter[::-1]), (seed, t, u, voter)
                    unknown = forward.undecided(t, u, voter)
                    assert unknown == mirror.undecided(u, t, voter[::-1]), (seed, t, u, voter)
                    assert not unknown or state == UNMAPPED
                    seen.add((state, unknown))
            for t in data:
                for u in data:
                    assert (forward.data_state(t, u + shift, voter)
                            == mirror.data_state(u + shift, t, voter[::-1])), (seed, t, u, voter)
        for t in data:
            assert forward.data_token('older', t) == mirror_label(mirror.data_token('newer', t))
    assert seen >= {(MAPPED, False), (CONFLICT, False), (UNMAPPED, True)}


@pytest.mark.parametrize('cap', [1, 2, 3, 4])
def test_a_capped_table_of_the_votes_that_only_contradict_is_reported(cap):
    """05 s8: the votes of what callers claim come on top of the others and may be the ones that do not
    fit."""
    capped = 0
    for seed in range(300):
        old, new, pairs, anchors, _data, _shift = random_images(random.Random(seed))
        targets = TargetMap(StubReader(old), StubReader(new), pairs, call_pairs=anchors,
                            limits=UnifiedLimits(l40_data_pairs=cap))
        contradicting = targets._all is not None and targets._all._votes.capped
        assert ('datamap-cap' in targets.limits_hit) == (targets._votes.capped or contradicting), seed
        capped += contradicting and not targets._votes.capped
    assert capped


def test_a_chain_of_small_functions_that_call_each_other_is_bounded():
    """Functions with the same bytes and no row are compared by what they call, a few calls deep, and once."""
    count = 60
    calls_all = [RefRow(k, 0, 'code', 0x1000 + 0x40 * k, None) for k in range(count)]
    rows = [{'rva': 0x1000 + 0x40 * i, 'h1': i, 'h0': i, 'kind': 0, 'size': 0x20, 'refs': calls_all}
            for i in range(count)]
    budget = Budget()
    targets = TargetMap(StubReader(rows), StubReader(rows), [], budget=budget)
    assert {targets.function_state(row['rva'], row['rva']) for row in rows} == {MAPPED}
    assert budget.used <= 10 * datamap.MAX_THUNK_DEPTH * count * count


def test_a_long_chain_of_look_alikes_is_bounded():
    """Look-alikes that call each other are proven one level per round, at most `MAX_SAME_CODE_ROUNDS` levels."""
    depth = datamap.MAX_SAME_CODE_ROUNDS + 4
    rows = {side: [] for side in ('old', 'new')}
    for side, moved in (('old', 0), ('new', 0x100)):
        for i in range(depth):
            rva = 0x5000 + 0x1000 * i + moved
            ref = RefRow(0, 0, 'code', rva - 0x1000, None) if i else RefRow(0, 0, 'import', None, 'k!f')
            for twin in (0, 0x40):
                rows[side].append({'rva': rva + twin, 'h1': i, 'h0': rva + twin, 'kind': 0, 'size': 0x20, 'refs': [ref]})
    levels = [(0x5000 + 0x1000 * i, 0x5100 + 0x1000 * i) for i in range(depth)]
    caller = (0x1000, 0x1000)
    targets = TargetMap(StubReader(rows['old']), StubReader(rows['new']), levels, call_pairs=dict.fromkeys(levels, caller))
    states = [targets.function_state(*pair, caller) for pair in levels]
    assert states == [MAPPED] * datamap.MAX_SAME_CODE_ROUNDS + [UNMAPPED] * 4
