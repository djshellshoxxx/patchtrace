"""SPEC-31 06 s10 item 3: the function a later correction leaves without a counterpart keeps a row. Synthetic
snapshots and a made-up project only; no engine or target binary ran."""
from __future__ import annotations

import dataclasses

import pytest
from unified_s0_fixtures import RAW_SHA, addr_map, func, inputs, make_project, match, raw_ok, va

from patchtrace.unified import pipeline, store
from patchtrace.unified.compute import compute_config_digest
from patchtrace.unified.limits import Budget
from patchtrace.unified.registry import REGISTRY
from patchtrace.unified.sources import RawGhidriff
from patchtrace.unified.sources.ghidriff import GhidriffAdapter

OPTIONS = pipeline.UnifiedOptions(isolate=False, use_ir=False, decompile=False, sources=('ghidriff', 'manual'))


def adapt(matches, raw=None):
    return GhidriffAdapter().atoms(inputs(matches, raw), addr_map(), Budget())


def remainder(mid='rest', older=(), newer=()):
    return match(mid, 'unmatched', older=older, newer=newer)


def shape(out):
    return [(a.step, a.tier, a.cls, a.older_rva, a.newer_rva, a.ref) for a in out.atoms]


@pytest.fixture
def service(tmp_path):
    project = make_project(tmp_path / 'project')
    yield project
    project.close()


def rows(service, **options):
    report = pipeline.run_unified(service, dataclasses.replace(OPTIONS, **options))
    assert report.status == 'ok', report
    loaded = pipeline.load_current(service, pipeline.make_plan(service, OPTIONS.sources, use_ir=False))
    assert loaded.state == 'current'
    table = {(tuple(s.rva for s in r.older), tuple(s.rva for s in r.newer)): r
             for r in store.read_rows(loaded.directory, loaded.manifest)}
    return report.result_id, table, loaded.manifest.limitations


def split_then_repair(service):
    """read_item is split over its counterpart and the added function, then corrected back to one to one."""
    pair = next(m for m in service.project.matches if m.older and m.older[0].name == 'read_item' and m.newer)
    added = next(f for m in service.project.matches for f in m.newer if f.name == 'report_invalid_index')
    old, new = pair.older[0].id, pair.newer[0].id
    if not pair.manual:
        service.correct_match(pair.id, [old], [new, added.id], 'split', 'first')
    service.correct_match(pair.id, [old], [new], 'modified', 'second')
    return pair.id


def test_an_added_function_left_over_by_a_correction_keeps_its_row(service):
    _, before, _ = rows(service)
    split_then_repair(service)
    _, after, limitations = rows(service)
    assert set(after) == set(before)
    row = after[((), (0x1800,))]
    assert row.decision == 'newer-only' and row.hints == ('one-sided-by:ghidriff',) and row.support == ()
    assert [(a.source, a.step, a.tier, a.cls) for a in row.atoms] == [('ghidriff', 'remainder', 'W', 'E-UNKNOWN')]
    assert row.newer[0].name == 'report_invalid_index'
    assert not any('skipped' in x for x in limitations)


def test_repeating_the_same_correction_gives_the_same_result(service):
    """The project gives every remainder match a new id, while the result identity covers only the corrections. An
    id in the row would give one result id two contents, which the store refuses as `result-drift`."""
    target = split_then_repair(service)
    first, before, _ = rows(service)
    left = {m.id for m in service.project.matches if m.category == 'unmatched'}
    override = next(a for a in service.project.annotations
                    if a.kind == 'match-override' and a.target_id == target and not a.stale and 'second' in a.text)
    service.restore_match_override(override.id)
    split_then_repair(service)
    assert left != {m.id for m in service.project.matches if m.category == 'unmatched'}
    again, after, _ = rows(service, refresh=True)
    assert again == first and after == before


@pytest.mark.parametrize('side', ['older', 'newer'])
def test_every_function_of_a_remainder_is_one_weak_one_sided_observation(side):
    out = adapt([remainder(**{side: [func('a', 0x1000), func('b', 0x1100), func('no_address', None)]})])
    ends = [(r, None) if side == 'older' else (None, r) for r in (0x1000, 0x1100)]
    assert shape(out) == [('remainder', 'W', 'E-UNKNOWN', o, n, None) for o, n in ends]
    assert {(n.side, n.rva, n.name) for n in out.nodes} == {(side, 0x1000, 'a'), (side, 0x1100, 'b')}
    assert out.limitations == ('no-address:1',)


@pytest.mark.parametrize('crosswise', [False, True], ids=['forward', 'crosswise'])
def test_a_relation_of_the_raw_table_beats_the_remainder(crosswise):
    """Ghidriff did pair this function, so it is no one-sided observation: only its name is taken."""
    types = [['SymbolsHash']]
    raw = (raw_ok({va(0x1080): [[va(0x1000), *types]]}, older_sha256='b' * 64, newer_sha256='a' * 64) if crosswise
           else raw_ok({va(0x1000): [[va(0x1080), *types]]}))
    out = adapt([remainder(newer=[func('partner', 0x1080)])], raw)
    assert [(a.step, a.older_rva, a.newer_rva) for a in out.atoms] == [('SymbolsHash', 0x1000, 0x1080)]
    assert {(n.side, n.rva, n.name) for n in out.nodes} == {('older', 0x1000, None), ('newer', 0x1080, 'partner')}
    assert out.limitations == ()


def test_a_remainder_without_a_usable_raw_table_is_kept_as_weak_evidence():
    out = adapt([remainder(newer=[func('left', 0x1080)])], RawGhidriff(status='missing', sha256=RAW_SHA))
    assert shape(out) == [('remainder', 'W', 'E-UNKNOWN', None, 0x1080, None)] and out.limitations == ('raw-missing',)


def test_other_unknown_shapes_are_still_counted():
    two_sided = match('odd', 'unmatched', older=[func('a', 0x1000)], newer=[func('b', 0x1080)])
    out = adapt([two_sided, match('odd2', 'split', older=[func('c', 0x1100)])])
    assert out.atoms == () and out.limitations == ('ghidriff-shape-skipped:2',)


def test_the_adapter_version_moves_config_digest():
    """The manual digest does not see this change, so a result of the older adapter must not be served again."""
    versions = dict(REGISTRY.channel_versions)
    assert versions['ghidriff-adapter'] == 2
    before = dataclasses.replace(REGISTRY, channel_versions=tuple(
        row for row in REGISTRY.channel_versions if row[0] != 'ghidriff-adapter'))
    assert compute_config_digest(before) != compute_config_digest(REGISTRY)
