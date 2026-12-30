"""The live evidence of `patchtrace rules propose` (YRX-integration-plan section 12), over a real project store with
SYNTHETIC builds and stored tool runs (`rules_backend_support`). No tool is started and no build is run. Pinned: capture on
the thread of the store and opening without it, where each field and each channel comes from, that a store that cannot be used
is said and costs only its own channel, that nothing is called older-only or newer-only when the other side was not read in
full, and that a proposal changes nothing but the candidates it stores."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import sqlite3
import sys
import threading
import types
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import rules_fixtures as rf
from rules_backend_support import ENGINES, World, analysed
from rules_store_support import engine_scan
from test_rules_live import movs
from test_rules_masks import chained_to, pe_image, runtime_function

from patchtrace import cli
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.intelligence.tools.capa_pairs import compute_pairs
from patchtrace.intelligence.tools.common import (
    EVIDENCE_KIND,
    EvidenceLink,
    FunctionCoverage,
    StringEvidence,
)
from patchtrace.intelligence.tools.snapshot import capture_tool_sources
from patchtrace.intelligence.tools.store import stored_pair_groups
from patchtrace.models import AnalysisRun
from patchtrace.rules import candidates as cd
from patchtrace.rules import cli as rules_cli
from patchtrace.rules import live, runner, view, view_model
from patchtrace.rules.contracts import RuleCandidate
from patchtrace.rules.errors import RuleError
from patchtrace.rules.ports import Coverage
from patchtrace.rules.store import RuleStore
from patchtrace.service import ProjectService
from patchtrace.unified import pipeline
from patchtrace.unified.pipeline import UnifiedOptions, run_unified
from patchtrace.unified.store import ROWS

WHOLE, NOTHING = Coverage('complete', 'complete'), Coverage('unavailable', 'unavailable')
OTHER = {'older': 'newer', 'newer': 'older'}


@pytest.fixture
def bench(tmp_path):
    pytest.importorskip('yara_x', reason='YARA-X (pip install "patchtrace[rules]") is not installed')
    pytest.importorskip('iced_x86')
    bench = rf.Bench(tmp_path)
    yield bench
    bench.close()


@pytest.fixture
def world(bench, tmp_path):
    world = World(bench, tmp_path / 'live')
    yield world
    world.service.close()


@pytest.fixture
def engine(monkeypatch):
    """The real engine in this process instead of the worker child."""
    from patchtrace.rules import engine
    monkeypatch.setattr(runner, 'probe', lambda **kw: runner.Probe(engine.stamp(), ('pe',)))
    monkeypatch.setattr(runner, 'lint', lambda rules, **kw: engine.RuleSet.compile(tuple(rules)).lint)
    monkeypatch.setattr(runner, 'scan', engine_scan)
    monkeypatch.setattr(cd, 'RunnerChecker', lambda builds, **kw: rf.engine_checker(
        {side: Path(path).read_bytes() for side, path in builds.items()}))


def propose(world, name, *, confirm=True) -> cd.Proposal:
    return live.run_proposal(live.capture(world.service, world.ids[name], confirm_material=confirm))


def source(world, name):
    with live.open_pair(live.capture(world.service, world.ids[name])) as loaded:
        return loaded.pair


def channels(proposal) -> dict[str, Coverage]:
    return {item.channel: item.coverage for item in proposal.coverage}


def command(capsys, *argv) -> tuple[int, str, str]:
    code = cli.main(['rules', *map(str, argv)])
    out, err = capsys.readouterr()
    return code, out, err


def result(capsys, *argv, expect=0) -> dict:
    code, out, err = command(capsys, *argv, '--json')
    assert code == expect, (out, err)
    return json.loads(out)['result']


def dump(root: Path, *, without=()) -> list[str]:
    """Every row of the project database except the enrichment rows of the kinds in `without`."""
    db = sqlite3.connect(f'{(root / "project.sqlite3").as_uri()}?mode=ro', uri=True)
    try:
        tables = [name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        rows = [(table, *row) for table in tables for row in db.execute(f'SELECT * FROM "{table}"')]
    finally:
        db.close()
    return sorted(repr(row) for row in rows if not (row[0] == 'enrichment_entries' and set(without) & set(row)))


def files(root: Path) -> dict[str, bytes]:
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob('*'))
            if p.is_file() and not p.name.startswith(('project.sqlite3', '.patchtrace.lock'))}


def refusal(call, *args, **kw) -> tuple[str, str | None]:
    with pytest.raises(RuleError) as caught:
        call(*args, **kw)
    return caught.value.code, caught.value.reason


# --- 1: the command and the shared path ------------------------------------------------------------------------------

def test_propose_stores_what_the_shared_path_proposes(world, engine, capsys):
    world.accept('log')
    world.store_tools()
    expected = propose(world, 'log')
    root, match = world.root, world.ids['log']
    world.service.close()
    code, out, err = command(capsys, 'propose', root, '--match', match)
    assert code == 2 and '--confirm-material' in err and 'no current unified result settles it' in err
    with ProjectService.open(root) as service:
        assert EnrichmentStore(service.store).entries('rule-candidate') == []
    out = result(capsys, 'propose', root, '--match', match, '--confirm-material')
    assert [c['candidate_id'] for c in out['candidates']] == [c.candidate_id for c in expected.candidates] != []
    assert all(c['unvetted'] for c in out['candidates'])
    assert out['notes'] == list(expected.notes)
    with ProjectService.open(root) as service:
        rules = RuleStore(EnrichmentStore(service.store), service.root, service.project.id, service.project.revision)
        assert {c.candidate_id: c for c in rules.candidates()} == {c.candidate_id: c for c in expected.candidates}


def test_a_refused_change_names_its_class_and_the_flag(world, engine, capsys, monkeypatch):
    world.accept('log')
    run_unified(world.service, UnifiedOptions(isolate=False))
    rows = list(pipeline.read_rows(loaded_result(world)))
    monkeypatch.setattr(pipeline, 'read_rows', lambda _loaded: iter(
        row.model_copy(update={'materiality': 'cosmetic'}) for row in rows))
    root, match = world.root, world.ids['log']
    world.service.close()
    code, _, err = command(capsys, 'propose', root, '--match', match)
    assert code == 2 and 'the unified comparison classed it as cosmetic' in err and '--confirm-material' in err


# --- 2: what has no pair ---------------------------------------------------------------------------------------------

def ambiguous(project, world):
    match = next(m for m in project.matches if m.id == world.ids['log'])
    match.category = 'ambiguous'


def split(project, world):
    log, env = (next(m for m in project.matches if m.id == world.ids[name]) for name in ('log', 'env'))
    log.category, log.newer = 'split', [*log.newer, *env.newer]
    project.matches.remove(env)


def another_run(project, world):
    project.runs.append(AnalysisRun(status='identical', backend='synthetic', backend_version='1'))


@pytest.mark.parametrize('review,change,code,reason', [
    ('unreviewed', None, 'PT-RULE-INPUT', 'not-accepted'), ('rejected', None, 'PT-RULE-INPUT', 'not-accepted'),
    ('needs-review', None, 'PT-RULE-INPUT', 'not-accepted'), ('accepted', ambiguous, 'PT-RULE-INPUT', 'not-one-to-one'),
    ('accepted', split, 'PT-RULE-INPUT', 'not-one-to-one'), ('accepted', another_run, 'PT-RULE-STALE', 'older-run')])
def test_a_match_that_is_no_accepted_pair_of_the_current_run_is_refused(world, engine, capsys, review, change, code,
                                                                        reason):
    world.service.review_match(world.ids['log'], review)
    if change:
        world.edit(lambda project: change(project, world))
    assert refusal(live.capture, world.service, world.ids['log'], confirm_material=True) == (code, reason)
    root, match = world.root, world.ids['log']
    world.service.close()
    before = dump(root)
    status, _, err = command(capsys, 'propose', root, '--match', match, '--confirm-material')
    assert status == {'PT-RULE-INPUT': 2, 'PT-RULE-STALE': 3}[code] and f'[{reason}]' in err and dump(root) == before


def test_an_unknown_match_is_refused(world):
    assert refusal(live.capture, world.service, 'no-such-id') == ('PT-RULE-INPUT', 'no-such-match')


@pytest.mark.parametrize('damage', ['removed', 'replaced', 'cut', 'not-a-pe'])
@pytest.mark.parametrize('side', rf.SIDES)
def test_a_build_that_is_not_the_recorded_file_is_stale_for_both_directions(world, side, damage):
    """The rule of each direction is tested on both builds, so either one ends the proposal."""
    world.accept('term')
    request = live.capture(world.service, world.ids['term'], confirm_material=True)
    path = Path(request.builds[side])
    data = path.read_bytes()
    os.chmod(path, 0o600)
    if damage == 'removed':
        path.unlink()
    elif damage == 'replaced':
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    elif damage == 'cut':
        path.write_bytes(data[:-512])
    else:
        path.write_bytes(b'plain text' * 100)
        request = dataclasses.replace(request, hashes={
            **request.hashes, side: hashlib.sha256(path.read_bytes()).hexdigest()})
    assert refusal(live.run_proposal, request) == ('PT-RULE-STALE', 'build-missing')
    if damage != 'not-a-pe':
        assert refusal(live.LiveBackend().load, world.service, world.ids['term']) == ('PT-RULE-STALE', 'build-missing')


def test_a_missing_build_is_stale_also_when_a_unified_result_is_stored(world):
    world.accept('log')
    run_unified(world.service, UnifiedOptions(isolate=False))
    path = world.root / world.project.artifacts[0].relative_path
    os.chmod(path, 0o600)  # Windows refuses to delete a read-only file
    path.unlink()
    assert refusal(live.LiveBackend().load, world.service, world.ids['log']) == ('PT-RULE-STALE', 'build-missing')


def test_a_build_that_changes_after_it_was_opened_is_stale(world, engine, bench, tmp_path, monkeypatch):
    from patchtrace.pe_overview.tables import PeTableError
    world.accept('log')

    def changed(self, *args):
        raise PeTableError('artifact_changed: the file was changed while it was read')
    with live.open_pair(live.capture(world.service, world.ids['log'], confirm_material=True)) as loaded:
        monkeypatch.setattr(loaded.sources.bytes, 'windows', changed)
        assert refusal(live.propose, loaded, check=lambda *a: None) == ('PT-RULE-STALE', 'build-missing')


def test_an_import_table_that_cannot_be_read_costs_the_imports_of_that_build(world, engine, monkeypatch):
    from patchtrace.pe_overview.tables import PeTableError, PeTables
    world.accept('log')
    real = PeTables.exact_imports

    def damaged(self):
        if self.sha256 == world.hashes['older']:
            raise PeTableError('unreadable')
        return real(self)
    monkeypatch.setattr(PeTables, 'exact_imports', damaged)
    proposal = propose(world, 'log')
    assert channels(proposal)['imports'] == Coverage('unavailable', 'complete')


@pytest.mark.parametrize('state', ['not-installed', 'does-not-load'])
def test_without_the_decoder_no_byte_pattern_is_tried_and_that_is_said(world, engine, monkeypatch, state):
    world.accept('log')
    world.store_tools()
    if state == 'not-installed':
        monkeypatch.setattr(live, 'mask_available', lambda: False)
    else:
        monkeypatch.setitem(sys.modules, 'patchtrace.rules.adapters.mask_iced', None)
    proposal = propose(world, 'log')
    assert channels(proposal)['bytes'] == NOTHING and proposal.notes == ('no-decoder',)
    assert not [r for r in proposal.rejected if r.reason == 'bytes-unavailable']


def test_a_function_without_an_address_in_the_build_has_no_pair(world):
    world.accept('term')

    def outside(project):
        match = next(m for m in project.matches if m.id == world.ids['term'])
        match.older[0].address = '0x14fffffff'
    world.edit(outside)
    request = live.capture(world.service, world.ids['term'], confirm_material=True)
    assert refusal(live.run_proposal, request) == ('PT-RULE-INPUT', 'no-address')


def test_a_name_no_rule_can_hold_costs_the_name_and_not_the_pair(world, monkeypatch):
    world.accept('term')
    assert source(world, 'term').older.name == 'term'
    monkeypatch.setattr(live, 'sanitize_text', lambda text, limit: 'a\nb')
    assert source(world, 'term').older.name is None


def test_what_moved_while_the_worker_ran_is_stale(world):
    world.accept('log')
    request = live.capture(world.service, world.ids['log'])
    live.require_current(world.service, request)
    world.accept('term')                                                 # another decision changes nothing here
    live.require_current(world.service, request)
    world.service.review_match(world.ids['log'], 'rejected')
    assert refusal(live.require_current, world.service, request) == ('PT-RULE-STALE', 'match-moved')
    world.accept('log')
    live.require_current(world.service, request)
    other = {**request.hashes, 'newer': 'f' * 64}
    assert refusal(live.require_current, world.service,
                   dataclasses.replace(request, hashes=other)) == ('PT-RULE-STALE', 'match-moved')
    world.edit(lambda project: another_run(project, world))
    assert refusal(live.require_current, world.service, request) == ('PT-RULE-STALE', 'match-moved')


def test_a_correction_made_while_the_worker_ran_is_stale(world):
    world.accept('log')
    request = live.capture(world.service, world.ids['log'])
    log, main = (next(m for m in world.project.matches if m.id == world.ids[n]) for n in ('log', 'main'))
    world.service.correct_match(log.id, [log.older[0].id], [main.newer[0].id], 'modified', 'authored')
    world.accept('log')                                                  # the id is the same, the functions are not
    assert refusal(live.require_current, world.service, request) == ('PT-RULE-STALE', 'match-moved')


def test_the_command_stores_nothing_when_the_pair_moved_before_it_could(world, engine, monkeypatch, capsys):
    world.accept('log')
    world.store_tools()
    root, match = world.root, world.ids['log']
    world.service.close()
    load, services = live.LiveBackend.load, []

    def noted(self, service, match_id):
        services.append(service)
        return load(self, service, match_id)

    def checker(builds, **kw):   # the decision changes while the worker runs
        services[0].review_match(match, 'rejected')
        return rf.engine_checker({side: Path(path).read_bytes() for side, path in builds.items()})
    monkeypatch.setattr(live.LiveBackend, 'load', noted)
    monkeypatch.setattr(cd, 'RunnerChecker', checker)
    code, _, err = command(capsys, 'propose', root, '--match', match, '--confirm-material')
    assert code == 3 and '[match-moved]' in err and 'rule-candidate' not in ' '.join(dump(root))


# --- 3: who calls the change material --------------------------------------------------------------------------------

def loaded_result(world):
    from patchtrace.unified.read_model import capture_candidates, resolve_best
    return pipeline.load_current(world.service, resolve_best(capture_candidates(world.service)))


def test_a_current_material_verdict_needs_no_confirmation(world, engine):
    world.accept('log', 'main', 'env')
    world.store_tools()
    assert source(world, 'log').materiality == 'unknown'                 # nothing was compared yet
    run_unified(world.service, UnifiedOptions(isolate=False))
    assert source(world, 'log').materiality == 'material' and not source(world, 'log').analyst_confirmed_material
    proposal = propose(world, 'log', confirm=False)
    assert proposal.candidates and not any(c.unvetted for c in proposal.candidates)
    assert source(world, 'env').materiality == 'unknown'                 # one-sided: the verdict is not-applicable
    request = live.capture(world.service, world.ids['env'])
    assert refusal(live.run_proposal, request) == ('PT-RULE-INPUT', 'not-material')


@pytest.mark.parametrize('change', [
    {'decision': 'contested'}, {'decision': 'tentative'}, {'materiality': 'not-applicable'}, {'materiality': 'unknown'},
    {'ghidriff_match_id': 'another-match'}, 'other-rva', 'two-functions', 'no-row', 'two-rows'],
    ids=lambda c: c if isinstance(c, str) else '-'.join(c.values()))
def test_a_row_that_does_not_settle_this_pair_leaves_it_unknown(world, monkeypatch, change):
    world.accept('log')
    run_unified(world.service, UnifiedOptions(isolate=False))
    rows = list(pipeline.read_rows(loaded_result(world)))
    (at,) = [i for i, row in enumerate(rows) if row.ghidriff_match_id == world.ids['log']]
    row, side = rows[at], rows[at].newer[0]
    if change == 'other-rva':
        rows[at] = row.model_copy(update={'newer': (side.model_copy(update={'rva': side.rva + 1}),)})
    elif change == 'two-functions':
        rows[at] = row.model_copy(update={'newer': (side, side.model_copy(update={'rva': side.rva + 1}))})
    elif change == 'no-row':
        del rows[at]
    elif change == 'two-rows':
        rows.append(row)
    else:
        rows[at] = row.model_copy(update=change)
    monkeypatch.setattr(pipeline, 'read_rows', lambda _loaded: iter(rows))
    assert source(world, 'log').materiality == 'unknown'


def test_a_stale_or_damaged_unified_result_is_said_and_settles_nothing(world):
    world.accept('log')
    run_unified(world.service, UnifiedOptions(isolate=False))
    directory = loaded_result(world).directory
    store = EnrichmentStore(world.service.store)
    entry = store.entries('unified-result')[0]
    part = directory / ROWS
    whole = part.read_bytes()
    os.chmod(part, 0o600)
    part.write_bytes(whole[:-7])
    pair, notes = both(world, 'log')
    assert pair.materiality == 'unknown' and [n.partition(':')[0] for n in notes if n.startswith('unified')] == [
        'unified-unusable']
    part.write_bytes(whole)
    assert both(world, 'log')[0].materiality == 'material'
    store.publish(entry.kind, entry.guard, dataclasses.replace(entry.guard, input_digest='0' * 64),
                  entry.project_revision, entry.status, entry.body, entry.id)
    pair, notes = both(world, 'log')
    assert pair.materiality == 'unknown' and 'unified-stale' in notes


def damage(world, how):
    """The pointer row of the unified result: `row` fails its own hash, `body` no longer fits its contract."""
    (row,) = EnrichmentStore(world.service.store).entries('unified-result')
    text = json.dumps({**row.body, 'relative_dir': None}) if how == 'body' else row.body_json
    digest = 'f' * 64 if how == 'row' else hashlib.sha256(text.encode()).hexdigest()
    db = world.service.store.connection
    db.execute('UPDATE enrichment_entries SET body=?,body_sha256=? WHERE id=?', (text, digest, row.id))
    db.commit()


@pytest.mark.parametrize('how', ['row', 'body'])
def test_a_unified_result_whose_row_cannot_be_read_is_said_and_not_taken_for_none(world, capsys, how):
    world.accept('log')
    run_unified(world.service, UnifiedOptions(isolate=False))
    assert both(world, 'log')[0].materiality == 'material'
    damage(world, how)
    pair, notes = both(world, 'log')
    assert pair.materiality == 'unknown' and notes[0] == 'unified-unusable:pointer-unreadable'
    root, match = world.root, world.ids['log']
    world.service.close()
    code, _, err = command(capsys, 'propose', root, '--match', match)
    assert code == 2 and 'The stored unified comparison could not be used (pointer-unreadable)' in err


def test_a_damaged_row_beside_an_older_result_is_said_too(world):
    """The older result is out of date and the newer one cannot be read: neither hides the other."""
    world.accept('log')
    run_unified(world.service, UnifiedOptions(isolate=False))
    store = EnrichmentStore(world.service.store)
    (row,) = store.entries('unified-result')
    damage(world, 'body')
    other = dataclasses.replace(row.guard, raw_sha256='0' * 64)
    store.publish(row.kind, row.guard, other, row.project_revision, row.status, row.body, 'older-result')
    notes = both(world, 'log')[1]
    assert notes[:2] == ('unified-stale', 'unified-unusable:pointer-unreadable')


def both(world, name):
    with live.open_pair(live.capture(world.service, world.ids[name])) as loaded:
        return loaded.pair, loaded.notes


def test_a_manual_correction_uses_its_row_by_the_addresses(world):
    log = next(m for m in world.project.matches if m.id == world.ids['log'])
    world.service.correct_match(log.id, [log.older[0].id], [log.newer[0].id], 'modified', 'authored')
    world.accept('log')
    run_unified(world.service, UnifiedOptions(isolate=False))
    (row,) = [r for r in pipeline.read_rows(loaded_result(world)) if [s.rva for s in r.older] == [0x108b]]
    assert row.ghidriff_match_id is None and row.decision == 'matched' and row.materiality != 'not-applicable'
    assert source(world, 'log').materiality == row.materiality


# --- 4 and 5: the six stored tool sets -------------------------------------------------------------------------------

USED_BY = {'floss': 'strings', 'capa': 'capabilities'}


def offered(loaded):
    """(channel, side, separation) of everything the two tool channels offer for this pair."""
    strings = loaded.sources.strings.strings(loaded.pair) if loaded.sources.strings else None
    capabilities = loaded.sources.capabilities.capabilities(loaded.pair) if loaded.sources.capabilities else None
    return ([('strings', item.side, item.separation) for item in (strings.items if strings else ())]
            + [('capabilities', item.rule_id, item.classification) for item in (capabilities.items if capabilities else ())])


def test_six_sound_sets_make_every_channel_complete(world, engine):
    world.accept('log', 'term')
    world.store_tools()
    proposal = propose(world, 'log')
    assert channels(proposal) == {'strings': WHOLE, 'capabilities': WHOLE, 'imports': WHOLE, 'bytes': NOTHING}
    assert proposal.notes == ()
    for candidate in proposal.candidates:
        gates = {gate.gate_id: gate for gate in candidate.gates}
        assert (gates['dist'].state, gates['dist'].detail) == ('pass', 'same toolchain on both builds')
    with live.open_pair(live.capture(world.service, world.ids['log'])) as loaded:
        found = offered(loaded)
        (seen,) = loaded.sources.capabilities.capabilities(loaded.pair).items
    assert ('strings', 'older', 'older-only') in found and ('strings', 'newer', 'newer-only') in found
    assert [api.name for api in seen.api_gates] == ['WriteFile'] and seen.classification == 'newly-introduced'


def corrupted(world, engine, side):
    """The stored evidence row holds other content than its identity says."""
    db = world.service.store.connection
    store = EnrichmentStore(world.service.store)
    (row,) = [e for e in store.entries(EVIDENCE_KIND) if (e.body['engine'], e.body['side']) == (engine, side)]
    text = json.dumps({**row.body, 'anomalies': ['not what was stored']})
    db.execute('UPDATE enrichment_entries SET body=?,body_sha256=? WHERE id=?',
               (text, hashlib.sha256(text.encode()).hexdigest(), row.id))


@pytest.mark.parametrize('side', rf.SIDES)
@pytest.mark.parametrize('tool,damage', [
    *((tool, damage) for tool in ENGINES for damage in ('removed', 'truncated', 'corrupted')),
    ('floss', 'other-base'), ('capa', 'other-base')])   # Detect It Easy reports no image base
def test_one_unusable_tool_set_costs_its_own_channel_and_is_said(world, engine, tool, side, damage):
    world.accept('log')
    change = {'truncated': {'truncated': True}, 'other-base': {'image_base': rf.BASE + 0x10000}}.get(damage)
    world.store_tools(without=[(tool, side)] if damage == 'removed' else (),
                      **({f'{tool}_{side}': lambda e: e.model_copy(update=change)} if change else {}))
    if damage == 'corrupted':
        corrupted(world, tool, side)
    proposal = propose(world, 'log')
    seen = channels(proposal)
    expected = {'strings': WHOLE, 'capabilities': WHOLE, 'imports': WHOLE, 'bytes': NOTHING}
    if tool != 'diec':
        expected[USED_BY[tool]] = (Coverage(**{side: 'partial', OTHER[side]: 'complete'}) if damage == 'truncated'
                                   else NOTHING)
    assert seen == expected
    slug = {'removed': f'tool-missing:{tool}:{side}', 'corrupted': f'tool-refused:{tool}:{side}:PT-TOOL-STALE',
            'other-base': f'tool-other-base:{tool}:{side}', 'truncated': f'tool-cut:{tool}:{side}'}[damage]
    assert [n for n in proposal.notes if n.startswith('tool-')] == [slug]
    assert proposal.candidates or proposal.rejected
    for candidate in proposal.candidates:
        dist = next(gate for gate in candidate.gates if gate.gate_id == 'dist')
        assert dist.detail == ('toolchain not checked' if tool == 'diec' else 'same toolchain on both builds')
        assert dist.state == ('unknown' if tool == 'diec' else 'pass')
    with live.open_pair(live.capture(world.service, world.ids['log'])) as loaded:
        found = offered(loaded)
    if tool != 'diec':
        mine = [item for item in found if item[0] == USED_BY[tool]]
        if damage != 'truncated':
            assert mine == []                                            # a channel that is unavailable offers nothing
        else:   # what the cut side lacks may lie beyond the cut
            assert not {'newer-only', 'newly-introduced'} & {item[2] for item in mine} or side == 'newer'
            assert not {'older-only', 'removed-with-code'} & {item[2] for item in mine} or side == 'older'


def test_a_cut_set_still_says_that_a_build_is_packed(world, engine):
    """What a cut Detect It Easy list has is there; what it lacks proves nothing."""
    world.accept('log')

    def packed(evidence):
        item = evidence.environment[0].model_copy(update={'category': 'packer', 'raw_type': 'packer',
                                                          'toolchain': None, 'packer': 'UPX', 'detector_rule': 'upx'})
        return evidence.model_copy(update={'environment': (*evidence.environment, item), 'truncated': True})
    world.store_tools(diec_older=packed)
    proposal = propose(world, 'log')
    assert {(r.direction, r.detail) for r in proposal.rejected if r.reason == 'bytes-unavailable'} == {
        (side, 'the build is packed or protected') for side in rf.SIDES}
    assert proposal.candidates and {(gate.state, gate.detail) for c in proposal.candidates for gate in c.gates
                                    if gate.gate_id == 'dist'} == {('fail', 'packed')}


def test_runs_with_other_options_are_not_compared(world, engine):
    world.accept('log')
    world.store_tools(without=[('floss', 'newer')])
    world.store_tool('floss', 'newer', options={'min_length': '8'})
    proposal = propose(world, 'log')
    assert channels(proposal)['strings'] == NOTHING and channels(proposal)['capabilities'] == WHOLE
    assert proposal.notes == ('tool-not-comparable:floss',)


def test_a_row_that_fails_its_own_hash_takes_the_tool_channels_and_nothing_else(world, engine):
    """The shared reader cannot trust any row of a kind that has a damaged one."""
    world.accept('log')
    world.store_tools()
    world.service.store.connection.execute('UPDATE enrichment_entries SET body_sha256=? WHERE id IN '
                                           '(SELECT id FROM enrichment_entries WHERE kind=? LIMIT 1)',
                                           ('f' * 64, EVIDENCE_KIND))
    proposal = propose(world, 'log')
    assert channels(proposal) == {'strings': NOTHING, 'capabilities': NOTHING, 'imports': WHOLE, 'bytes': NOTHING}
    assert sorted({n.split(':')[0] for n in proposal.notes}) == ['tool-refused']


def test_without_the_raw_diff_the_capabilities_are_partial_and_that_is_said(world, engine):
    world.accept('log')
    world.store_tools()
    raw = world.root / world.project.runs[-1].raw_path
    os.chmod(raw, 0o600)
    raw.write_bytes(raw.read_bytes() + b' ')
    proposal = propose(world, 'log')
    assert channels(proposal)['capabilities'] == Coverage('partial', 'partial')
    assert channels(proposal)['strings'] == WHOLE and proposal.notes == ('raw-pairs-unknown',)


# --- 4: the changed function, where capa did not look or the delta does not show ----------------------------

AT = {'log': (0x108b, 0x1096), 'env': (None, 0x1030), 'term': (0x104d, None)}
UNREAD = {
    'library-function': 'capa took the changed function in the {side} build for library code and did not '
                        'evaluate it; a capability missing there is unknown, not absent',
    'function-not-recovered': 'The stored capa result for the {side} build does not list the changed '
                              'function as evaluated; a capability missing there is unknown, not absent',
    'no-coverage': 'The stored capa result for the {side} build does not say which functions were evaluated; '
                   'capabilities were not compared. To record it, run `patchtrace intel-tools run --no-cache` and '
                   'propose again'}


def skipped(rva, reason, *, matches=True):
    """The evidence set of a capa run that did not evaluate the function at `rva`."""
    def change(evidence):
        seen = evidence.coverage
        assert rva in seen.evaluated
        coverage = None if reason == 'no-coverage' else FunctionCoverage(
            evaluated=tuple(x for x in seen.evaluated if x != rva), truncated=reason == 'cut-list',
            library=(rva,) if reason == 'library-function' else ())
        kept = [c for c in evidence.capabilities if matches or c.location.function_id != f'rva:0x{rva:x}']
        return holding(evidence, kept).model_copy(update={'coverage': coverage})
    return change


def holding(evidence, capabilities):
    return evidence.model_copy(update={'capabilities': tuple(capabilities),
                                       'counts': {**evidence.counts, 'capabilities': len(capabilities)}})


def writing(world):
    """The older `log` writes a file as the newer one does."""
    def change(evidence):
        newer = world.evidence('capa', 'newer', evidence.run_id, evidence.cache_key, evidence.config_digest)
        mine = next(c for c in newer.capabilities if c.rule_id == WRITES[0])
        rva = AT['log'][0]
        link = mine.location.model_copy(update={'artifact_sha256': evidence.artifact_sha256,
                                                'function_id': f'rva:0x{rva:x}', 'rva': rva})
        return holding(evidence, [*evidence.capabilities, mine.model_copy(update={'location': link})])
    return change


def pair_rows(world, name):
    """What `intel-tools pairs` says of the same stored rows for one match: (rule, change)."""
    tools = capture_tool_sources(world.service)
    latest = {side: tools.latest('capa', side) for side in rf.SIDES}
    groups, _ = stored_pair_groups(world.service, latest)
    found = compute_pairs(*latest['older'], *latest['newer'], groups)
    return found.comparable and [(row.rule_id, row.change) for row in found.changes
                                 if row.match_id == world.ids[name]]


def capability_view(world, name):
    with live.open_pair(live.capture(world.service, world.ids[name])) as loaded:
        channel = loaded.sources.capabilities.capabilities(loaded.pair)
    return channel.coverage, [(item.rule_id, item.classification) for item in channel.items], loaded.notes


WRITES = ('write file on Windows', 'newly-introduced')


@pytest.mark.parametrize('reason', ['library-function', 'function-not-recovered', 'cut-list'])
def test_what_capa_did_not_evaluate_in_the_other_build_is_not_called_newer_only(world, engine, reason):
    """The older `log` was skipped: that the older build has no `write file` there is not known."""
    world.accept('log')
    world.store_tools(capa_older=skipped(AT['log'][0], reason))
    assert pair_rows(world, 'log') == [(WRITES[0], 'not-compared')]
    note = f'capa-{"function-not-recovered" if reason == "cut-list" else reason}:older'
    assert capability_view(world, 'log') == (Coverage('partial', 'complete'), [], (note,))
    proposal = propose(world, 'log')
    assert channels(proposal)['capabilities'] == Coverage('partial', 'complete') and note in proposal.notes
    assert live.note_sentence(note) == UNREAD[note.split(':')[0].removeprefix('capa-')].format(side='older')
    assert proposal.candidates and not any(f.kind == 'capability' or 'write file' in c.rule_text
                                           for c in proposal.candidates for f in c.features)


def test_a_capability_that_left_with_a_function_nobody_read_is_not_called_older_only(world):
    """The mirror: `write file` is in the older `log`, and the newer one was not evaluated."""
    world.accept('log')
    world.store_tools(capa_older=writing(world),
                      capa_newer=skipped(AT['log'][1], 'library-function', matches=False))
    assert pair_rows(world, 'log') == [(WRITES[0], 'not-compared')]
    note = 'capa-library-function:newer'
    assert capability_view(world, 'log') == (Coverage('complete', 'partial'), [], (note,))


def test_a_function_that_neither_build_evaluated_is_not_a_complete_channel(world, engine):
    world.accept('log')
    none = {'floss_older': no_strings, 'floss_newer': no_strings}
    world.store_tools(capa_older=skipped(AT['log'][0], 'library-function'),
                      capa_newer=skipped(AT['log'][1], 'function-not-recovered', matches=False), **none)
    proposal = propose(world, 'log')
    assert channels(proposal)['capabilities'] == Coverage('partial', 'partial') and not proposal.candidates
    assert proposal.notes == ('capa-library-function:older', 'capa-function-not-recovered:newer')
    assert all('in the evidence that could be read' in refusal.sentence() for refusal in proposal.rejected
               if refusal.reason == 'no-feature')


def no_strings(evidence):
    return evidence.model_copy(update={'strings': (), 'counts': {}})


@pytest.mark.parametrize('name,side,offered', [
    ('env', 'newer', ('query environment variable', 'newly-introduced')),
    ('term', 'older', ('terminate process', 'removed-with-code'))])
def test_only_a_build_that_has_the_function_is_asked_about_it(world, name, side, offered):
    """An added function has no older one that capa could have skipped."""
    world.accept(name)
    other = OTHER[side]
    world.store_tools(**{f'capa_{other}': skipped(AT['log'][rf.SIDES.index(other)], 'library-function')})
    assert capability_view(world, name) == (WHOLE, [offered], ())


@pytest.mark.parametrize('sides', [('older',), ('newer',), rf.SIDES], ids='-'.join)
def test_a_row_stored_before_capa_said_what_it_evaluated_compares_nothing(world, engine, sides):
    """Such a row opens as before; `intel-tools pairs` refuses the comparison for the same reason."""
    world.accept('log')
    world.store_tools(**{f'capa_{side}': skipped(rva, 'no-coverage')
                         for side, rva in zip(rf.SIDES, AT['log'], strict=True) if side in sides})
    assert pair_rows(world, 'log') is False
    notes = tuple(f'capa-no-coverage:{side}' for side in sides)
    assert capability_view(world, 'log') == (NOTHING, [], notes)
    proposal = propose(world, 'log')
    assert channels(proposal)['capabilities'] == NOTHING and channels(proposal)['strings'] == WHOLE
    assert live.note_sentence(notes[0]) == UNREAD['no-coverage'].format(side=sides[0])


def crowded(rule, rva, count, *, also=()):
    """`count` more matches of `rule`, at lower addresses than its match at `rva`, and one at each of `also`:
    the delta shows the first 16 places of a change."""
    def change(evidence):
        mine = next(c for c in evidence.capabilities
                    if (c.rule_id, c.location.function_id) == (rule, f'rva:0x{rva:x}'))

        def at(place):
            link = mine.location.model_copy(update={'function_id': f'rva:0x{place:x}', 'rva': place})
            return mine.model_copy(update={'address': rf.BASE + place, 'location': link})
        return holding(evidence, [*(at(0x100 + 4 * i) for i in range(count)), *map(at, also),
                                  *evidence.capabilities])
    return change


@pytest.mark.parametrize('count', [15, 16, 40])
@pytest.mark.parametrize('name,side,offered', [
    ('log', 'newer', WRITES), ('env', 'newer', ('query environment variable', 'newly-introduced')),
    ('term', 'older', ('terminate process', 'removed-with-code'))])
def test_a_capability_with_many_places_is_found_in_the_changed_function(world, engine, name, side, offered,
                                                                        count):
    """`delta.compute` keeps the first 16 places of a change; the function of the pair may be the 17th."""
    world.accept(name)
    rva = AT[name][rf.SIDES.index(side)]
    world.store_tools(**{f'capa_{side}': crowded(offered[0], rva, count)})
    assert capability_view(world, name) == (WHOLE, [offered], ())
    proposal = propose(world, name)
    assert [f.rule_id for c in proposal.candidates if c.direction == side for f in c.features
            if f.kind == 'capability'] == [offered[0]]


def test_a_capability_that_both_functions_have_is_not_offered_for_its_places_elsewhere(world):
    """More than 16 new places, one of them in an added function: the change is real, but not in `log`."""
    world.accept('log')
    world.store_tools(capa_older=writing(world),
                      capa_newer=crowded(WRITES[0], AT['log'][1], 20, also=[AT['env'][1]]))
    assert capability_view(world, 'log') == (WHOLE, [], ())


def test_a_string_in_two_encodings_still_makes_a_rule(world, engine):
    """FLOSS lists the new string as ASCII and as UTF-16LE; the place of the second holds other bytes."""
    text = 'GetEnvironmentVariableA'
    world.accept('log')

    def newer(evidence):
        (mine,) = (s for s in evidence.strings if s.display_value == text)
        wide = mine.model_copy(update={'encoding': 'UTF-16LE'})
        return evidence.model_copy(update={'strings': (wide, *evidence.strings)})
    world.store_tools(floss_newer=newer, without=[('capa', side) for side in rf.SIDES])
    proposal = propose(world, 'log')
    (candidate,) = (c for c in proposal.candidates if c.direction == 'newer')
    assert (text, 'ascii', True) in [(f.text, f.encoding, f.included) for f in candidate.features
                                     if f.kind == 'string']
    assert channels(proposal)['strings'] == WHOLE and 'string-unverified:1' in proposal.notes


def gates_of(world, name):
    with live.open_pair(live.capture(world.service, world.ids[name])) as loaded:
        (item,) = loaded.sources.capabilities.capabilities(loaded.pair).items
        return [api.name for api in item.api_gates], loaded.notes


def test_a_cached_capa_run_finds_its_raw_document_through_the_run_that_made_it(world):
    world.accept('log')
    world.store_tools()
    for side in rf.SIDES:
        assert world.store_tool('capa', side, run_id=f'capa-{side}-again', cached=True).raw_sidecar is None
    assert gates_of(world, 'log') == (['WriteFile'], ())
    raw = next((world.root / 'intel-tools' / 'raw').glob('capa-*.json'))
    names = {path.name: path.read_bytes() for path in (world.root / 'intel-tools' / 'raw').glob('capa-*.json')}
    newer = next(name for name, data in names.items() if world.hashes['newer'].encode() in data)
    raw = world.root / 'intel-tools' / 'raw' / newer
    raw.write_bytes(names[newer] + b' ')
    assert gates_of(world, 'log') == ([], ('capa-document:newer',))
    raw.unlink()
    assert gates_of(world, 'log') == ([], ('capa-document:newer',))


# --- 6: findings -----------------------------------------------------------------------------------------------------

def test_only_one_accepted_current_finding_is_named(world):
    world.accept('log')
    assert (source(world, 'log').finding_id, source(world, 'log').cwe) == (None, None)
    world.finding('log', 'finding-1', review='unreviewed')
    world.finding('main', 'finding-other')
    assert source(world, 'log').finding_id is None
    world.service.review_finding('finding-1', 'accepted')
    assert (source(world, 'log').finding_id, source(world, 'log').cwe) == ('finding-1', 'CWE-787')
    world.finding('log', 'finding-2', cwe='CWE-20')
    assert (source(world, 'log').finding_id, source(world, 'log').cwe) == (None, None)


def test_a_finding_whose_id_no_record_can_hold_is_left_out(world):
    world.accept('log')
    world.finding('log', 'a finding / 1')
    assert (source(world, 'log').finding_id, source(world, 'log').cwe) == (None, None)


@pytest.mark.parametrize('cwe', [None, 'CWE-0', 'cwe-787', 'CWE-787: Out-of-bounds Write', 'none'])
def test_a_cwe_that_is_no_cwe_id_is_left_out(world, cwe):
    world.accept('log')
    world.finding('log', 'finding-1', cwe=cwe)
    assert (source(world, 'log').finding_id, source(world, 'log').cwe) == ('finding-1', None)


def test_a_stale_finding_is_not_used(world):
    world.accept('log')
    world.finding('log', 'finding-1')
    term = next(m for m in world.project.matches if m.id == world.ids['term'])
    world.service.correct_match(term.id, [term.older[0].id], [], 'removed', 'authored')   # every finding is stale now
    assert world.project.interpretations[0].findings[0].stale
    assert source(world, 'log').finding_id is None


def test_the_cwe_of_a_finding_is_not_in_the_exported_file(world, engine, capsys, tmp_path):
    world.accept('log')
    world.store_tools()
    world.finding('log', 'finding-1')
    root, match = world.root, world.ids['log']
    world.service.close()
    candidate = result(capsys, 'propose', root, '--match', match, '--confirm-material')['candidates'][0]
    stored = result(capsys, 'show', root, '--candidate', candidate['candidate_id'])['candidate']
    accepted = result(capsys, 'decide', root, '--candidate', candidate['candidate_id'], '--accept', '--label', 'Log')['version']
    out = tmp_path / 'rule.yar'
    code, _, err = command(capsys, 'export', root, '--version', accepted['version_id'], '--out', out, '--with-warnings')
    assert out.is_file(), (code, err)
    for text in (stored['rule_text'], out.read_text(encoding='ascii')):
        assert '787' not in text and 'finding-1' not in text


# --- 7: functions in parts and without exception data ----------------------------------------------------------------

def pdata_project(tmp_path, *, chained: bool):
    """A project over two built DLLs whose one function is all of `.text`; `chained` cuts its exception data in two."""
    head = movs(1, 12) + movs(2, 6)
    folder = tmp_path / 'dlls'
    folder.mkdir()
    for side, seed in (('older', 3), ('newer', 4)):
        text = head + movs(seed, 5) + b'\xc3'
        end, cut = 0x1000 + len(text), 0x1000 + (60 if chained else len(text))
        first = runtime_function(0x1000, cut)
        tables, reader, _ = pe_image(folder, text=text, name=f'{side}.dll', imports={'KERNEL32.dll': ['CloseHandle']},
                                     pdata=first + (runtime_function(cut, end, 0x2004) if chained else b''),
                                     xdata=b'\x01\0\0\0' + chained_to(first))
        base = tables.overview.image_base
        reader.close()
    service = ProjectService.create(folder / 'older.dll', folder / 'newer.dll', 'parts', folder / 'case')
    shas = {a.side: a.sha256 for a in service.project.artifacts}
    function = {'name': 'f', 'fullname': 'f', 'address': f'{base + 0x1000:x}', 'code': 'int f(void) { return 1; }',
                'calling': [], 'called': [], 'sig': 'int f(void)'}
    analysed(service, {
        'old_meta': {'Executable SHA256': shas['older']}, 'new_meta': {'Executable SHA256': shas['newer']},
        'functions': {'added': [], 'deleted': [], 'modified': [
            {'old': function, 'new': {**function, 'code': 'int f(void) { return 2; }'}, 'diff_type': ['code'],
             'ratio': 0.9, 'match_types': ['SymbolsHash']}]},
        'matches': {'address_matches': {}}, 'stats': {}}, folder)
    (match,) = service.project.matches
    service.review_match(match.id, 'accepted')
    service.close()
    return folder / 'case', match.id


def test_a_function_in_parts_is_partial_in_the_coverage_and_the_text(bench, engine, tmp_path, capsys):
    root, match = pdata_project(tmp_path, chained=True)
    code, text, _ = command(capsys, 'propose', root, '--match', match, '--confirm-material')
    assert code == 4 and 'the bytes that were read may not be the whole function' in text
    out = result(capsys, 'propose', root, '--match', match, '--confirm-material', expect=4)
    assert {'channel': 'bytes', 'older': 'partial', 'newer': 'partial'} in out['coverage']
    assert 'function-bytes-partial:2' in out['notes']


def test_a_function_in_one_part_gives_byte_rules(bench, engine, tmp_path, capsys):
    root, match = pdata_project(tmp_path, chained=False)
    out = result(capsys, 'propose', root, '--match', match, '--confirm-material')
    assert {c['direction'] for c in out['candidates']} == {'older', 'newer'}
    assert {'channel': 'bytes', 'older': 'complete', 'newer': 'complete'} in out['coverage']


def test_without_exception_data_the_other_channels_still_make_rules_or_say_why_not(world, engine, capsys):
    world.accept('log')
    root, match = world.root, world.ids['log']
    world.service.close()
    code, text, _ = command(capsys, 'propose', root, '--match', match, '--confirm-material')
    assert code == 4 and 'in the evidence that could be read' in text and 'Bytes are unavailable' in text
    assert 'The project has no FLOSS result for either build' in text.splitlines()
    with ProjectService.open(root) as service:
        world.service = service
        world.store_tools()
    out = result(capsys, 'propose', root, '--match', match, '--confirm-material')
    assert out['candidates'] and {r['reason'] for r in out['rejected']} == {'bytes-unavailable'}


def test_a_rule_of_file_level_strings_only_says_that_nothing_ties_it_to_the_function(world, engine, capsys):
    """`TerminateProcess` left the older file with another function than `log`; `WriteFile` came with it."""
    world.accept('log')
    world.store_tools()
    root, match = world.root, world.ids['log']
    world.service.close()
    says = ('  Not tied to the changed function: made only of strings that can come from any part of the '
            'file')
    _, older, _ = command(capsys, 'propose', root, '--match', match, '--confirm-material', '--direction', 'older')
    _, newer, _ = command(capsys, 'propose', root, '--match', match, '--confirm-material', '--direction', 'newer')
    assert '1 rules proposed' in older and says in older.splitlines()
    assert '1 rules proposed' in newer and says not in newer.splitlines()   # it has an import of the function
    assert 'pe.imports("KERNEL32.dll", "WriteFile")' in newer_rule(root)


def newer_rule(root) -> str:
    """The text of the one newer rule that is stored, without its metadata."""
    with ProjectService.open(root) as service:
        rules = RuleStore(EnrichmentStore(service.store), service.root, service.project.id,
                          service.project.revision)
        (rule,) = (c.rule_text for c in rules.candidates() if c.direction == 'newer')
    assert ' = "write file on Windows"' in rule
    return rule[rule.index('strings:'):]


def test_a_capability_in_the_metadata_does_not_tie_the_condition_to_the_function(world, engine, capsys):
    """Without the raw capa document no import goes with the capability: the condition is strings only."""
    world.accept('log')
    world.store_tools()
    for raw in (world.root / 'intel-tools' / 'raw').glob('capa-*.json'):
        raw.unlink()
    root, match = world.root, world.ids['log']
    world.service.close()
    options = ['--match', match, '--confirm-material', '--direction', 'newer']
    _, text, _ = command(capsys, 'propose', root, *options)
    assert '1 rules proposed' in text and 'pe.imports' not in newer_rule(root)
    assert rules_cli.FILE_LEVEL_TEXT in text.splitlines()


# --- 9: what the text says of a string that the other file also holds -------------------------------------------

MESSAGE, SECOND = 'Patched path check failed', 'Second message of this build'
ASCII, UTF16 = MESSAGE.encode(), MESSAGE.encode('utf-16-le')


class WithStrings:
    """A bench whose builds also hold `held[side]` bytes."""

    def __init__(self, bench, held):
        self.bench, self.held = bench, held

    def build(self, name, side):
        built = self.bench.build(name, side)
        extra = b''.join(b'\0' * 4 + raw for raw in self.held[side]) + b'\0' * 4
        return types.SimpleNamespace(data=built.data + extra, copy=built.copy, pe_map=built.pe_map)


def string_world(bench, folder, listed):
    """A project whose FLOSS rows list `listed[side]`: (encoding, the text, the bytes that hold it)."""
    world = World(WithStrings(bench, {side: [raw for _, _, raw in listed[side]] for side in rf.SIDES}), folder)
    world.accept('log')
    for side in rf.SIDES:
        data = (world.scratch / f'{side}.exe').read_bytes()

        def change(evidence, side=side, data=data):
            strings = tuple(StringEvidence(
                value_hash=hashlib.sha256(text.encode()).hexdigest(), length=len(text), display_value=text,
                encoding=encoding, type='static', confidence_class='verified-bytes',
                extraction_method='floss-static', source_run_id=evidence.run_id,
                source_location=EvidenceLink(tool_run_id=evidence.run_id,
                                             artifact_sha256=evidence.artifact_sha256,
                                             file_offset=data.rindex(raw))) for encoding, text, raw in listed[side])
            return evidence.model_copy(update={'strings': strings, 'counts': {}})
        world.store_tool('floss', side, change=change)
    return world


def shown_strings(world, capsys):
    """The caution of `propose`, the string lines of `show` and the string rows of both panel models."""
    root, match = world.root, world.ids['log']
    world.service.close()
    _, text, _ = command(capsys, 'propose', root, '--match', match, '--confirm-material', '--direction', 'newer')
    (ident,) = (line.split()[0] for line in text.splitlines() if ' (newer)' in line)
    _, shown, _ = command(capsys, 'show', root, '--candidate', ident)
    lines = sorted(line for line in shown.splitlines() if line.startswith('  [x] string'))
    with ProjectService.open(root) as service:
        candidate = RuleStore(EnrichmentStore(service.store), service.root, service.project.id,
                              service.project.revision).candidate(ident)
    panel = [(row.older, row.newer) for row in view_model.feature_rows(candidate) if row.kind == 'String']
    plain = [(row.older, row.newer) for row in view.feature_rows(candidate) if row.kind == 'string']
    return text, lines, panel, plain


@pytest.mark.parametrize(('older', 'newer', 'named'), [
    ([('ASCII', MESSAGE, ASCII)], [('UTF-16LE', MESSAGE, UTF16)], ['UTF-16LE']),
    ([], [('ASCII', MESSAGE, ASCII), ('UTF-16LE', MESSAGE, UTF16)], ['ASCII', 'UTF-16LE']),
    ([('ASCII', f'{MESSAGE}: %s', f'{MESSAGE}: %s'.encode())],
     [('ASCII', MESSAGE, ASCII), ('ASCII', SECOND, SECOND.encode())], ['ASCII', 'ASCII'])],
    ids=['other-encoding', 'new-in-both', 'inside-a-longer-string'])
def test_the_text_of_a_string_says_no_more_than_the_floss_lists_do(bench, engine, tmp_path, capsys, older, newer,
                                                                   named):
    """The older file holds the message in two of the three cases: it is not said that only one file has it."""
    world = string_world(bench, tmp_path / 'live', {'older': older, 'newer': newer})
    text, lines, panel, plain = shown_strings(world, capsys)
    assert ('  Not tied to the changed function: made only of strings that can come from any part of the file'
            in text.splitlines())
    assert lines == sorted(
        f'  [x] string "{string}" as {encoding} (newer-only in the FLOSS lists)'
        for (_, string, _), encoding in zip(newer, named, strict=False))
    assert set(panel) == {('Not listed', 'Present')} and set(plain) == {('not listed', 'present')}


def also_in(world, side, places):
    """The evidence set of `side` matching the `write file` rule in the functions at `places` as well."""
    def change(evidence):
        donor = world.evidence('capa', 'newer', evidence.run_id, evidence.cache_key, evidence.config_digest)
        mine = next(c for c in donor.capabilities if c.rule_id == WRITES[0])
        return holding(evidence, [*evidence.capabilities, *(mine.model_copy(update={
            'address': rf.BASE + rva, 'location': mine.location.model_copy(update={
                'artifact_sha256': evidence.artifact_sha256, 'function_id': f'rva:0x{rva:x}', 'rva': rva})})
            for rva in places)])
    return change


@pytest.mark.parametrize(('older', 'newer'), [([0x1030], [0x1053]), ([0x1000], [])],
                         ids=['also-in-an-unchanged-function', 'moved-from-main'])
def test_the_text_of_a_capability_speaks_of_the_changed_function_only(world, engine, capsys, older, newer):
    """The older build has the capability in another function: it is not said that only the newer build has it."""
    world.accept('log')
    world.store_tools(capa_older=also_in(world, 'older', older), capa_newer=also_in(world, 'newer', newer))
    root, match = world.root, world.ids['log']
    world.service.close()
    _, text, _ = command(capsys, 'propose', root, '--match', match, '--confirm-material', '--direction', 'newer')
    (ident,) = (line.split()[0] for line in text.splitlines() if ' (newer)' in line)
    _, shown, _ = command(capsys, 'show', root, '--candidate', ident)
    assert [line for line in shown.splitlines() if line.startswith('  [x] capability')] == [
        f'  [x] capability {WRITES[0]} (newer-only in the changed function)']
    with ProjectService.open(root) as service:
        candidate = RuleStore(EnrichmentStore(service.store), service.root, service.project.id,
                              service.project.revision).candidate(ident)
    assert [(row.older, row.newer) for row in view_model.feature_rows(candidate) if row.kind == 'Capability'] == [
        ('Not matched in this function', 'Present')]
    assert [(row.older, row.newer) for row in view.feature_rows(candidate) if row.kind == 'capability'] == [
        ('not matched in this function', 'present')]


def test_a_new_capa_run_brings_back_what_a_row_without_coverage_could_not_say(world):
    """The advice of the note: a run from the cache reuses the old row, a new run stores its coverage."""
    world.accept('log')
    world.store_tools(**{f'capa_{side}': skipped(rva, 'no-coverage')
                         for side, rva in zip(rf.SIDES, AT['log'], strict=True)})
    for side in rf.SIDES:
        world.store_tool('capa', side, run_id=f'capa-{side}-cached', cached=True)
    assert capability_view(world, 'log')[0] == NOTHING
    for side in rf.SIDES:
        world.store_tool('capa', side, run_id=f'capa-{side}-no-cache')
    assert capability_view(world, 'log')[0] == WHOLE


# --- 8: threads and open files ---------------------------------------------------------------------------------------

def test_capture_belongs_to_the_thread_of_the_store(world):
    world.accept('log')
    with ThreadPoolExecutor(1) as pool:
        with pytest.raises(RuleError) as caught:
            pool.submit(live.capture, world.service, world.ids['log']).result()
    assert (caught.value.code, caught.value.reason) == ('PT-RULE-STORAGE', 'wrong-thread')
    world.service.close()
    assert refusal(live.capture, world.service, world.ids['log']) == ('PT-RULE-STORAGE', 'project-closed')


def test_opening_reads_files_and_no_database(world, engine, monkeypatch):
    world.accept('log')
    world.store_tools()
    expected = propose(world, 'log')
    request = live.capture(world.service, world.ids['log'], confirm_material=True)
    world.service.close()

    def no_database(*args, **kw):
        raise AssertionError('the worker opened a database')
    monkeypatch.setattr(sqlite3, 'connect', no_database)
    with ThreadPoolExecutor(1) as pool:
        found = pool.submit(live.run_proposal, request).result()
    assert [c.candidate_id for c in found.candidates] == [c.candidate_id for c in expected.candidates] != []
    assert found.coverage == expected.coverage and found.notes == expected.notes


def handles_on(paths) -> list[str]:
    """Open handles of this process on the files (Linux; on Windows the rename below is the check)."""
    table = Path('/proc/self/fd')
    names = [os.path.realpath(entry) for entry in table.iterdir()] if table.is_dir() else []
    return [name for name in names if name in {os.path.realpath(path) for path in paths}]


@pytest.mark.parametrize('end', ['done', 'failed', 'cancelled', 'crashed', 'not-material'])
def test_both_builds_can_be_replaced_after_a_proposal_ends(world, engine, capsys, monkeypatch, end):
    world.accept('log')
    world.store_tools()
    root, match = world.root, world.ids['log']
    paths = [root / artifact.relative_path for artifact in world.project.artifacts]
    world.service.close()
    failure = {'failed': RuleError('PT-RULE-ENGINE', 'The worker failed'), 'crashed': ZeroDivisionError(),
               'cancelled': RuleError('PT-RULE-CANCEL', 'Cancelled')}.get(end)
    held = []

    def check(builds, **kw):
        held.extend(handles_on(paths))
        if failure is not None:
            raise failure
        return rf.engine_checker({side: Path(path).read_bytes() for side, path in builds.items()})
    monkeypatch.setattr(cd, 'RunnerChecker', check)
    confirm = [] if end == 'not-material' else ['--confirm-material']
    code, _, _ = command(capsys, 'propose', root, '--match', match, *confirm)
    assert code == {'done': 0, 'failed': 3, 'cancelled': 5, 'crashed': 3, 'not-material': 2}[end]
    assert len(held) == 2 or not Path('/proc/self/fd').is_dir()          # the test would see an open handle
    assert handles_on(paths) == []
    for path in paths:
        moved = path.with_suffix('.moved')
        os.replace(path, moved)
        os.replace(moved, path)


def test_a_cancel_while_the_builds_are_read_stores_nothing(world, engine, monkeypatch, capsys):
    world.accept('log')
    root, match = world.root, world.ids['log']
    world.service.close()
    cancel = threading.Event()
    real = live.open_pair

    def opened(request, *args, **kw):
        loaded = real(request, *args, **kw)
        cancel.set()
        return loaded
    monkeypatch.setattr(live, 'open_pair', opened)
    before = dump(root)
    args = cli._parser(['rules']).parse_args(['rules', 'propose', str(root), '--match', match, '--confirm-material'])
    assert rules_cli.run(args, cancel) == 5 and dump(root) == before


# --- 9: old projects, and what a proposal leaves alone ---------------------------------------------------------------

def test_a_proposal_changes_nothing_but_the_candidates_it_stores(world, engine, capsys):
    world.accept('log')
    world.store_tools()
    run_unified(world.service, UnifiedOptions(isolate=False))
    world.finding('log', 'finding-1')
    root, match = world.root, world.ids['log']
    world.service.close()
    rows, held = dump(root), files(root)
    out = result(capsys, 'propose', root, '--match', match)
    assert out['candidates'] and dump(root, without=('rule-candidate',)) == rows and files(root) == held


def test_a_project_of_an_earlier_release_opens_proposes_and_shows_its_rules(world, engine, capsys):
    """An earlier release wrote `reviewed as material` into the check of a candidate; that row stays what it is."""
    world.accept('log')
    world.store_tools()
    candidate = propose(world, 'log').candidates[0]
    old = json.loads(candidate.model_dump_json())
    for gate in old['gates']:
        if gate['gate_id'] == 'elig':
            gate['detail'] = 'reviewed as material'
    old['candidate_id'] = 'a' * 64
    old = RuleCandidate.model_validate_json(json.dumps(old))
    service = world.service
    RuleStore(EnrichmentStore(service.store), service.root, service.project.id,
              service.project.revision).add_candidate(old)
    root, match = world.root, world.ids['log']
    service.close()
    shown = result(capsys, 'show', root)['candidates']
    assert [c['candidate_id'] for c in shown] == ['a' * 64]
    out = result(capsys, 'propose', root, '--match', match, '--confirm-material')
    assert candidate.candidate_id in {c['candidate_id'] for c in out['candidates']}
    shown = {c['candidate_id']: c for c in result(capsys, 'show', root)['candidates']}
    assert 'a' * 64 in shown and len(shown) == 1 + len(out['candidates'])
    assert any(g['text'].endswith('reviewed as material') for g in shown['a' * 64]['gates'])


# --- the sentences ---------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('note,text', [
    ('tool-missing:floss:older', 'The project has no FLOSS result for the older build'),
    ('tool-missing:diec:both', 'The project has no Detect It Easy result for either build'),
    ('no-decoder', 'The x86 decoder is not available; no byte pattern was tried'),
    ('tool-refused:capa:newer:PT-TOOL-STALE',
     'The stored capa result for the newer build could not be used (PT-TOOL-STALE)'),
    ('tool-other-base:capa:older',
     'The stored capa result for the older build names another image base than the file and was not used'),
    ('tool-cut:diec:newer', 'The stored Detect It Easy result for the newer build was cut at a limit'),
    ('tool-not-comparable:floss', 'The two stored FLOSS results were made with different versions, rules or options '
                                  'and were not compared'),
    ('capa-document:older', 'The stored capa document of the older build could not be read; no import was tied to its '
                            'capabilities'),
    ('raw-pairs-unknown', 'The stored raw diff gave no unchanged function pairs; a capability that also matches in '
                          'such a function may be missing here'),
    ('unified-stale', 'The stored unified comparison is out of date and did not decide whether the change is material'),
    ('unified-unusable:manifest-invalid', 'The stored unified comparison could not be used (manifest-invalid)'),
    ('window-search-limit:2', cd.note_sentence('window-search-limit:2')), ('something-new:3', 'something-new:3')])
def test_every_evidence_note_reads_as_a_sentence(note, text):
    assert live.note_sentence(note) == text
