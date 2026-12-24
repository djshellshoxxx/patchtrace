"""SPEC-31 05 s1.3-s1.4 (D-32, L-39): a row accepted on tier B evidence keeps and names the two atoms that justify
it, at any cap and in both orientations. SYNTHETIC atoms only: rule tests, never engine accuracy evidence."""
from __future__ import annotations

import dataclasses
import random
from collections.abc import Sequence
from itertools import combinations

import pytest
from hypothesis import HealthCheck, Phase, find, given, settings
from hypothesis import strategies as st
from test_unified_fusion_mirror import inputs, mirror_atom, mirror_group, outcome
from unified_read_support import publish
from unified_s0_fixtures import make_project

from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.unified import pipeline, store
from patchtrace.unified.contracts import Atom
from patchtrace.unified.fusion import arbiter
from patchtrace.unified.fusion.components import components_for
from patchtrace.unified.limits import DEFAULT_LIMITS, UnifiedError, UnifiedLimits
from patchtrace.unified.registry import REGISTRY

OLD, NEW = 0x1000, 0x1800
CAP = DEFAULT_LIMITS.l39_atoms_per_row
COMPONENTS = components_for(REGISTRY)
PROPERTY = settings(max_examples=300, deadline=None, derandomize=True, database=None,
                    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])


def atom(source='ghidriff', step='ExactMnemonicsFunctionHasher', cls='E-BODY', tier='B', *, old=OLD, new=NEW,
         ref=None, card='1:1', native=()) -> Atom:
    return Atom(source=source, step=step, tier=tier, cls=cls, older_rva=old, newer_rva=new, cardinality=card, ref=ref,
                native=native)


DATA = atom(step='StringsRefsHasher', cls='E-DATA', ref='data')
BYTES = atom('pt-bytes', 'P08-mnemonic-seq', ref='bytes')
AGAINST = atom(new=0x3000, ref='against')


def crowded(copies: int = 70, *extra: Atom) -> list[Atom]:
    """`copies` observations of the class both components share, then the one atom that corroborates."""
    return [*(atom(ref=f'body-{i:03}') for i in range(copies)), DATA, BYTES, *extra]


def row_of(atoms: Sequence[Atom], cap: int = CAP, pair=(OLD, NEW)) -> arbiter.Decided:
    return next(r for r in arbiter.decide(atoms, [], limits=UnifiedLimits(l39_atoms_per_row=cap)) if r.pair == pair)


def named(row) -> list[Atom]:
    return [row.atoms[s.atom_index] for s in row.support]


def corroborates(atoms: Sequence[Atom]) -> bool:
    """The rule of 05 s1.3, written out here so the test does not borrow the code under test."""
    def comp(a: Atom) -> str:
        return COMPONENTS.of(REGISTRY, a.source, a.step)
    usable = [a for a in atoms if a.tier in ('A', 'B') and a.cls != 'E-UNKNOWN']
    return any(comp(x) != comp(y) and x.cls != y.cls for x, y in combinations(usable, 2))


@pytest.mark.parametrize('copies', [1, 70], ids=['small', 'past-the-cap'])
def test_an_accepted_row_keeps_and_names_its_witness(tmp_path, copies):
    atoms = crowded(copies)
    row = row_of(atoms)
    assert row.decision == 'matched' and row.contest is None and not row.mapped
    assert named(row) == [DATA, BYTES] and [(s.component, s.tier) for s in row.support] == [('K1', 'B'), ('K2', 'B')]
    assert len(row.atoms) == min(len(atoms), CAP)
    assert (f'atoms-omitted:{len(atoms) - CAP}' in row.hints) == (len(atoms) > CAP)
    stored = arbiter.to_match(row, {}, 'a' * 64, 'b' * 64)
    loaded = publish(tmp_path / 'result', [stored])
    [restored] = store.read_rows(loaded.directory, loaded.manifest)
    assert restored == stored and corroborates(named(restored))


def test_a_contested_row_keeps_the_witness_and_the_contest():
    row = row_of(crowded(70, AGAINST))
    assert row.decision == 'contested' and 'uncontested:matched' in row.hints and row.contest.strength == 'strong'
    assert corroborates(named(row)) and [row.atoms[i] for i in row.contest.against] == [AGAINST]
    assert len(row.atoms) == CAP


def test_the_witness_ignores_input_order_orientation_and_native_text():
    atoms = crowded(70, AGAINST)
    expected = row_of(atoms)
    assert corroborates(named(expected))
    for seed in (7, 19, 101):
        shuffled = list(atoms)
        random.Random(seed).shuffle(shuffled)
        assert row_of(shuffled) == expected
        swapped = row_of([mirror_atom(a) for a in shuffled], pair=(NEW, OLD))
        assert named(swapped) == [mirror_atom(a) for a in named(expected)]
        assert set(swapped.atoms) == {mirror_atom(a) for a in expected.atoms}
    for text in ('0.00001', '1.0', 'unknown'):
        changed = row_of([a.model_copy(update={'native': (('confidence', text),)}) for a in atoms])
        assert [a.model_copy(update={'native': ()}) for a in named(changed)] == named(expected)
        assert changed.support == expected.support and changed.hints == expected.hints


@pytest.mark.parametrize('extra,fits', [((), 2), ((AGAINST,), 3)], ids=['plain', 'contested'])
def test_a_cap_that_cannot_hold_the_witness_refuses(extra, fits):
    atoms = crowded(70, *extra)
    assert corroborates(named(row_of(atoms, cap=fits))) and len(row_of(atoms, cap=fits).atoms) == fits
    for values in (atoms, [mirror_atom(a) for a in atoms]):
        with pytest.raises(UnifiedError) as caught:
            arbiter.decide(values, [], limits=UnifiedLimits(l39_atoms_per_row=fits - 1))
        assert (caught.value.code, caught.value.reason) == ('PT-UNIFIED-LIMIT', 'atoms-cap')


def test_mirror_twins_of_the_witness_and_of_the_contest_stay_whole():
    """On an edge (x, x) the same evidence can sit once as 1:N and once as N:1: both or neither, never one."""
    data = atom(step='StringsRefsHasher', cls='E-DATA', new=OLD, ref='data', card='1:N')
    against = atom(new=0x3000, ref='against')
    atoms = [*(atom(new=OLD, ref=f'body-{i:03}') for i in range(70)), data, mirror_atom(data),
             atom('pt-bytes', 'P08-mnemonic-seq', new=OLD, ref='bytes'), against, mirror_atom(against)]
    for values in (atoms, [mirror_atom(a) for a in atoms]):
        row = row_of(values, cap=5, pair=(OLD, OLD))
        assert {data, mirror_atom(data), against, mirror_atom(against)} < set(row.atoms) and len(row.atoms) == 5
        assert corroborates(named(row))
        with pytest.raises(UnifiedError):
            row_of(values, cap=4, pair=(OLD, OLD))


@pytest.mark.parametrize('extra,decision,support', [
    ((), 'tentative', [('K1', 'B', 'body-000'), ('K2', 'B', 'bytes')]),
    ((atom(step='SymbolsHash', cls='E-NAME', tier='A', ref='key'),), 'matched', [('K1', 'A', 'key'),
                                                                                 ('K2', 'B', 'bytes')]),
    ((atom('manual', 'manual-correction', 'E-MANUAL', 'M', ref='mm'),), 'matched', [
        ('K0', 'M', 'mm'), ('K1', 'B', 'body-000'), ('K2', 'B', 'bytes')])], ids=['tentative', 'tier-a', 'tier-m'])
def test_rows_decided_without_the_b_b_rule_keep_the_strongest_atom_per_component(extra, decision, support):
    atoms = [a for a in crowded() if a is not DATA or decision == 'matched'] + list(extra)
    row = row_of(atoms)
    assert row.decision == decision
    assert [(s.component, s.tier, row.atoms[s.atom_index].ref) for s in row.support] == support


def _accepted_on_tier_b(row: arbiter.Decided) -> bool:
    base = row.decision == 'matched' or 'uncontested:matched' in row.hints
    return base and row.pair is not None and not any(s.tier in ('A', 'M') for s in row.support)


CASES = st.tuples(inputs(max_atoms=48, max_rvas=3), st.integers(min_value=1, max_value=16))


@PROPERTY
@given(CASES)
def test_every_tier_b_acceptance_names_its_witness_within_the_cap_and_mirrors(case):
    (atoms, groups), cap = case
    limits = UnifiedLimits(l39_atoms_per_row=cap)
    forward = outcome(atoms, groups, mirror=True, limits=limits)
    swapped = outcome([mirror_atom(a) for a in atoms], [mirror_group(g) for g in groups], mirror=False, limits=limits)
    assert forward == swapped
    if forward[0] == 'error':
        assert forward[2] in ('atoms-cap', 'manual-overlap')
        return
    for row in arbiter.decide(atoms, groups, limits=limits):
        assert len(row.atoms) <= cap
        assert not _accepted_on_tier_b(row) or corroborates(named(row))


def test_the_property_reaches_a_cut_row_accepted_on_tier_b():
    def cut(case) -> bool:
        (atoms, groups), cap = case
        try:
            rows = arbiter.decide(atoms, groups, limits=UnifiedLimits(l39_atoms_per_row=cap))
        except UnifiedError:
            return False
        return any(_accepted_on_tier_b(r) and any(h.startswith('atoms-omitted:') for h in r.hints) for r in rows)
    find(CASES, cut, settings=settings(PROPERTY, max_examples=2000, phases=(Phase.generate,)))


def test_a_result_of_the_older_arbiter_is_stale_but_stays_readable(tmp_path):
    """A stored `arbiter` 2 row names two atoms of one class. It is never served as current and never rewritten."""
    old_registry = dataclasses.replace(REGISTRY, channel_versions=tuple(
        (name, 2 if name == 'arbiter' else version) for name, version in REGISTRY.channel_versions))
    service = make_project(tmp_path / 'project')
    try:
        plan = pipeline.make_plan(service, registry=old_registry, use_ir=False)
        tentative = row_of([atom(ref='body'), BYTES])       # the shape version 2 stored for an accepted pair
        old_row = arbiter.to_match(dataclasses.replace(tentative, decision='matched', hints=('atoms-omitted:8',)), {},
                                   plan.older_sha256, plan.newer_sha256)
        assert not corroborates([old_row.atoms[s.atom_index] for s in old_row.support])
        staged = store.new_staging_dir(service.root, plan.run_id)
        manifest = store.write_result(
            staged, older_sha256=plan.older_sha256, newer_sha256=plan.newer_sha256, ghidriff_run_id=plan.run_id,
            ghidriff_raw_sha256=plan.raw_sha256, ir_older=None, ir_newer=None, sources=plan.identity.source_refs,
            manual_digest=plan.identity.manual_digest, config_digest=plan.config_digest, status='complete',
            limitations=(), rows=[old_row], facts=[])
        saved = store.publish_result(EnrichmentStore(service.store), staged, guard=plan.guard(), current=plan.guard(),
                                     revision=service.project.revision)
        current = pipeline.make_plan(service, use_ir=False)
        assert current.result_id != plan.result_id
        stale = pipeline.load_current(service, current)
        assert stale.state == 'stale' and list(pipeline.read_rows(stale)) == [old_row]
        report = pipeline.run_unified(service, pipeline.UnifiedOptions(isolate=False, use_ir=False, decompile=False))
        assert report.status == 'ok' and report.result_id == current.result_id
        assert pipeline.load_current(service, current).state == 'current'
        assert store.verify_result_dir(saved.directory) == manifest
        assert list(store.read_rows(saved.directory, manifest)) == [old_row]
    finally:
        service.close()
