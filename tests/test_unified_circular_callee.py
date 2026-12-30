"""SPEC-31 05 s2.7 rule 5(i): a callee pair that rests on one call never proves that call (circular evidence).
Through the real pipeline over hand-assembled x86-64, plus the target map alone. Synthetic: never live
evidence."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import unified_wire_support as wire  # noqa: E402
from unified_facts_builder import BASE, function  # noqa: E402
from unified_s0_fixtures import make_project  # noqa: E402

from patchtrace.unified import pipeline, store  # noqa: E402
from patchtrace.unified.contracts import Atom, UnifiedMatch, ladder_ref  # noqa: E402
from patchtrace.unified.facts.channels import call_graph_pairs  # noqa: E402
from patchtrace.unified.fusion.arbiter import decide, decided_from_match  # noqa: E402
from patchtrace.unified.ir.pe_tables import PeTables, Section  # noqa: E402
from patchtrace.unified.pipeline import UnifiedOptions  # noqa: E402
from patchtrace.unified.read_model import is_collapsed  # noqa: E402
from patchtrace.unified.registry import CHANNEL_VERSIONS  # noqa: E402

DATA = 0x1900
PAD = [('xor_rr', 'EDX', 'EDX'), ('test_rr', 'ECX', 'ECX'), ('mov_rr', 'EAX', 'ECX'), ('add_ri', 'EAX', 3)]


def caller(rva: int, name: str, target: str, sym: dict, limit: int = 6) -> dict:
    return function(rva, [('mov_ri', 'EAX', 1), ('cmp_ri', 'ECX', limit), ('jcc', 'A', 'd'), ('call', target),
                          ('label', 'd'), ('mov_rr', 'EDX', 'EAX'), ('ret',)], name=name, sym=sym)


def image(target: str, *, shift: int = 0, others: tuple[str, ...] = (), users: bool = True,
          read: str = 'load_g') -> list[dict]:
    """`dispatch` calls `target`; `get_a` and `get_b` are unnamed and differ only in the global they read;
    with `users` two more functions write each global (votes of the data map)."""
    sym = {'get_a': 0x1200, 'get_b': 0x1280, 'g_a': DATA + shift, 'g_b': DATA + 0x40 + shift}
    out = [caller(0x1000, 'dispatch', target, sym)]
    for name, datum in (('get_a', 'g_a'), ('get_b', 'g_b')):
        out.append(function(sym[name], [*PAD, (read, 'EAX', datum), ('ret',)], sym=sym,
                            name=f'FUN_{BASE + sym[name]:x}', name_src='DEFAULT'))
    out += [caller(0x1300 + 0x40 * i, f'other{i}', t, sym, limit=20 + i) for i, t in enumerate(others)]
    writers = (('g_a', 'ECX'), ('g_a', 'EDX'), ('g_b', 'ECX'), ('g_b', 'EDX')) if users else ()
    return out + [function(0x1600 + 0x20 * i, [('store_g', g, r), ('ret',)], name=f'init{i}', sym=sym)
                  for i, (g, r) in enumerate(writers)]


@pytest.fixture
def judged(tmp_path, monkeypatch):
    """`judged(old, new)` -> {older name or RVA: (row, facts)} of a run whose only automatic source is the
    ladder."""
    sections = (Section('.text', 0x1000, DATA, True), Section('.data', DATA, wire.SIZE, False))
    monkeypatch.setattr(wire, 'pe_tables', lambda: PeTables(image_base=BASE, size_of_image=wire.SIZE,
                                                            sections=sections))

    def run(old, new):
        service = make_project(tmp_path / 'project')
        try:
            wire.place(service, 'older', old, scratch=tmp_path)
            wire.place(service, 'newer', new, scratch=tmp_path)
            pipeline.run_unified(service, UnifiedOptions(isolate=False, sources=('manual',)))
            loaded = pipeline.load_current(service, pipeline.make_plan(service, ('manual',)))
            facts = {f.row_id: f for f in store.read_facts(loaded.directory, loaded.manifest)}
            rows = list(store.read_rows(loaded.directory, loaded.manifest))
        finally:
            service.close()
        return {(r.older or r.newer)[0].rva: (r, facts.get(r.row_id)) for r in rows}
    return run


def hidden(row, facts) -> bool:
    return is_collapsed(row.decision, facts.verdict, facts.proof)


def test_a_retargeted_call_is_shown_when_the_look_alikes_did_not_move(judged):
    rows = judged(image('get_b'), image('get_a'))
    row, facts = rows[0x1000]
    assert row.decision == 'matched' and facts.proof is None and not hidden(row, facts)
    assert facts.verdict == 'material' and [d.cls for d in facts.deltas] == ['callee']
    assert [rows[rva][0].newer[0].rva for rva in (0x1200, 0x1280)] == [0x1200, 0x1280]


@pytest.mark.parametrize('users', [True, False])
def test_a_callee_pair_that_rests_on_one_call_does_not_prove_that_call(judged, users):
    """The globals moved, so no accessor is byte-identical and the ladder pairs `get_b` with `get_a` from the
    call."""
    rows = judged(image('get_b', users=users), image('get_a', shift=0x20, users=users))
    assert rows[0x1280][0].newer[0].rva == 0x1200                       # derived from the call of `dispatch`
    row, facts = rows[0x1000]
    assert facts.verdict == 'review' and facts.proof is None and not hidden(row, facts)
    assert facts.targets[1:] == (1, 0) and 'address-only' in row.change_classes
    assert facts.deltas == () and dict(facts.channels)['C4'] == 'unavailable'     # and no claim


def test_a_datum_without_a_reference_does_not_make_two_look_alikes_the_same_code(judged):
    """The operand of the load is an address, but Ghidra made no reference for it."""
    rows = judged(image('get_b', read='load_g_bare'), image('get_a', shift=0x20, read='load_g_bare'))
    assert rows[0x1280][0].newer[0].rva == 0x1200                       # derived from the call of `dispatch`
    assert not hidden(*rows[0x1000]) and rows[0x1000][1].deltas == ()


def test_an_unprovable_caller_is_not_called_changed(judged):
    row, facts = judged(image('get_b', users=False), image('get_b', shift=0x20, users=False))[0x1000]
    assert (facts.verdict, facts.proof, facts.deltas) == ('review', None, ())


def test_a_callee_pair_with_the_same_references_is_the_same_code(judged):
    """The writers of the global map what `get_b` reads: old and new callee are the same code, whoever paired
    them."""
    facts = judged(image('get_b'), image('get_b', shift=0x20))[0x1000][1]
    assert (facts.verdict, facts.proof) == ('unchanged', 'UNCH/1')


def test_two_callers_do_not_prove_each_other_against_the_data(judged):
    """Both callers were retargeted together; the writers of the globals show that `get_b` and `get_a`
    differ."""
    rows = judged(image('get_b', others=('get_b',)), image('get_a', shift=0x20, others=('get_a',)))
    assert rows[0x1280][0].newer[0].rva == 0x1200
    assert not any(hidden(*rows[rva]) for rva in (0x1000, 0x1300))


def test_another_caller_vouches_for_the_callee_pair(judged):
    rows = judged(image('get_b', others=('get_b',), users=False),
                  image('get_b', shift=0x20, others=('get_b',), users=False))
    assert [(rows[r][1].verdict, rows[r][1].proof) for r in (0x1000, 0x1300)] == [('unchanged', 'UNCH/1')] * 2


def test_a_caller_that_disagrees_leaves_the_pair_unproven(judged):
    """`dispatch` was retargeted, `other0` still calls the same function: the two calls cannot both be
    mapped."""
    rows = judged(image('get_b', others=('get_b',)), image('get_a', shift=0x20, others=('get_b',)))
    assert not any(hidden(*rows[rva]) for rva in (0x1000, 0x1300))


def test_the_data_map_version_moved():
    assert dict(CHANNEL_VERSIONS)['datamap'] == 6


def test_the_only_anchor_survives_the_store(judged):
    """The second judging pass (05 s2.8) reads the stored rows, not the ladder."""
    rows = judged(image('get_b'), image('get_a', shift=0x20))
    texts = [row.model_dump_json() for row, _facts in rows.values()]
    stored = [decided_from_match(UnifiedMatch.model_validate_json(text)) for text in texts]
    assert call_graph_pairs(stored) == {(0x1280, 0x1200): (0x1000, 0x1000)}


@pytest.mark.parametrize(('name', 'step', 'tier', 'expected'), [
    ('ghidriff', 'ExactInstructionsFunctionHasher', 'A', {}),
    ('bindiff', 'function: call sequence matching(exact)', 'C', {(0x1280, 0x1200): (0x1000, 0x1000)})])
def test_another_source_makes_the_pair_independent_only_at_tier_a(name, step, tier, expected):
    own = Atom(source='pt-ladder', step='P05-masked-exact', tier='A', cardinality='1:1', cls='E-CALL',
               older_rva=0x1280, newer_rva=0x1200, ref=ladder_ref(1, [(0x1000, 0x1000)]))
    other = own.model_copy(update={'source': name, 'step': step, 'tier': tier, 'cls': 'E-BODY', 'ref': None})
    rows = decide([own, other], [])
    assert rows[0].mapped and call_graph_pairs(rows) == expected
