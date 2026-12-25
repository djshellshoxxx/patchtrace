"""A stored Leads result is out of date when its gate logic, or the unified result it used, moved on.

Every result is computed by the production path over the authored sample project. A result of an earlier
build is modelled by what such a build wrote: the same record without the gate version. Nothing is analyzed.
"""
from __future__ import annotations

import json
import shutil
import threading
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from pilot_freshness_support import CVE, add_advisory, advisory_document, loaded, sidecar_bytes
from test_unified_cor_pipeline import _spent_deadline_after_the_ladder
from test_unified_wire_refacts import KEEP_SAME, SHOWN
from unified_s0_fixtures import make_project
from unified_wire_support import fake_backend, place_gzfs, place_pair

from patchtrace import cli
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.intelligence.storage import AdvisoryStore
from patchtrace.kev import store as kev_store
from patchtrace.pilot import collect, keys, read_model, review, store
from patchtrace.pilot.service import localize
from patchtrace.pilot.sources import advisory as advisory_source
from patchtrace.report2.adapters import collect_from_service
from patchtrace.service import ProjectService
from patchtrace.unified import compute
from patchtrace.unified import store as unified_store
from patchtrace.unified.pipeline import UnifiedOptions, run_unified

CONFIG = keys.default_config()
S0 = UnifiedOptions(isolate=False)
ROUTES = pytest.mark.parametrize('route', ['cli', 'desktop'])


@pytest.fixture(autouse=True)
def catalog(tmp_path, monkeypatch):
    monkeypatch.setattr(kev_store, 'default_kev_dir', lambda: tmp_path / 'catalog')


def prepare(service, *, legacy=False, unified=True, clock=None):
    """What `pilot leads` and the dock store; `legacy` leaves out what an earlier build did not write."""
    enrichment = EnrichmentStore(service.store)
    collected = collect.collect(service, enrichment, unified=unified, cancel=threading.Event())
    if legacy:
        collected.advisory.gate_version = None
        if collected.pairing.unified_result_id() is not None:
            collected.pairing.unified_manifest_sha256 = None
    assessment = localize(collected, CONFIG, threading.Event(), clock=clock)
    store.publish(enrichment, assessment, CONFIG,
                  current=store.current_guard(service.project, assessment.result_id))
    return assessment


@pytest.fixture
def service(tmp_path):
    with ProjectService.sample(tmp_path / 'case') as opened:
        add_advisory(opened)
        yield opened


@pytest.fixture
def unified_service(tmp_path):
    with make_project(tmp_path / 'case') as opened:
        add_advisory(opened)
        run_unified(opened, S0)
        yield opened


def newest_unified(service):
    return EnrichmentStore(service.store).entries('unified-result')[0]


# --- the gate logic ----------------------------------------------------------------------------------------

@ROUTES
def test_a_result_of_an_earlier_gate_logic_is_stale_with_its_reason_and_still_readable(service, route):
    old = prepare(service, legacy=True)
    files = sidecar_bytes(service)
    after = loaded(service, route)
    assert (after.state, after.changed) == ('stale', ('advisory_gate_version',))
    assert after.assessment == old and after.assessment.leads and sidecar_bytes(service) == files


def test_a_result_without_the_gate_version_keeps_the_id_and_bytes_an_earlier_build_gave_it(service):
    """The absent input is not written as null: ids and digests of stored results were made without it."""
    old = prepare(service, legacy=True)
    assert old.inputs.advisory_gate_version is None
    assert b'advisory_gate_version' not in keys.canonical_bytes(old)
    assert 'advisory_gate_version' not in old.inputs.model_dump(mode='json')
    new = prepare(service)
    assert new.inputs.advisory_gate_version == advisory_source.ADVISORY_GATE_VERSION
    assert new.result_id != old.result_id  # one id never covers two results
    assert keys.changed_inputs(old.inputs, new.inputs) == ('advisory_gate_version',)


@ROUTES
def test_preparing_again_makes_leads_current_and_keeps_the_old_result_and_the_reviews(service, route):
    old = prepare(service, legacy=True)
    files = sidecar_bytes(service)
    enrichment = EnrichmentStore(service.store)
    lead = next(x for x in old.leads if x.cve == CVE)
    for action, text in (('pin', ''), ('note', 'Checked against the older listing.')):
        review.append(enrichment, project_id=service.project.id, revision=service.project.revision,
                      candidate_key=lead.candidate_key, cve=CVE, action=action, text=text)
    events = review.read(enrichment).events
    assert loaded(service, route).state == 'stale'  # nothing recomputed it on read
    new = prepare(service)
    now = loaded(service, route)
    assert (now.state, now.changed, now.assessment.result_id) == ('current', (), new.result_id)
    assert files.items() <= sidecar_bytes(service).items()  # the earlier result is still stored, unchanged
    assert review.read(enrichment).events == events
    state = review.fold(events)[(lead.candidate_key, CVE)]
    assert state.pinned and [e.text for e in state.statements] == ['Checked against the older listing.']


@ROUTES
def test_a_newer_gate_logic_makes_a_recorded_version_stale(service, route, monkeypatch):
    prepare(service)
    assert loaded(service, route).state == 'current'
    from patchtrace.pilot import current_inputs
    monkeypatch.setattr(current_inputs, 'ADVISORY_GATE_VERSION', advisory_source.ADVISORY_GATE_VERSION + 1)
    after = loaded(service, route)
    assert (after.state, after.changed) == ('stale', ('advisory_gate_version',))


def test_the_command_line_and_the_report_name_the_changed_gate_logic(service, capsys, tmp_path):
    old = prepare(service, legacy=True)
    lead = next(x for x in old.leads if x.cve == CVE)
    sections = collect_from_service(service)
    assert sections.leads is None
    assert any('stored pilot result is stale' in u and 'leads omitted' in u for u in sections.unknowns)
    root = service.root
    service.close()
    for verb, extra in (('why', []), ('review', ['--action', 'note', '--text', 'Historical review'])):
        assert cli.main(['pilot', verb, str(root), '--json', '--candidate', lead.candidate_key, '--cve', CVE,
                         *extra]) == 0
        value = json.loads(capsys.readouterr().out)
        assert value['result']['stale'] and value['result']['changed'] == ['advisory_gate_version']
        warning, = value['warnings']
        assert 'the advisory applicability rules changed' in warning and 'reference only' in warning


def test_the_dock_words_cover_both_reasons():
    said = read_model.changed_words(('advisory_gate_version', 'unified_result_id'))
    assert said == 'the advisory applicability rules, the unified result'


def test_a_changed_gate_needs_a_new_gate_version(service):
    """The gates of a few authored advisory states, pinned to the version they were released with. When one
    changes on purpose, raise ADVISORY_GATE_VERSION so that results made by the older logic read as stale."""
    enrichment = EnrichmentStore(service.store)

    def gate():
        found = collect.collect(service, enrichment, cancel=threading.Event())
        return next(c.gate for c in found.contexts if c.cve == CVE)

    gates = {'listed': gate()}
    add_advisory(service, revision=2, cves=('CVE-2099-39999',))
    gates['dropped by a newer revision'] = gate()
    other = advisory_document()
    other['document']['tracking']['id'] += '-OTHER'
    AdvisoryStore(service.root, enrichment, service.project.id, service.project.revision).add(
        json.dumps(other).encode(), origin='local-import', uri=None, file_name='other.json',
        retrieved_at='2099-03-03T00:00:00Z')
    gates['listed by another current document'] = gate()
    status = other['vulnerabilities'][0]['product_status']
    status['known_not_affected'] = status.pop('known_affected')
    other['document']['tracking']['id'] += '-AGAINST'
    AdvisoryStore(service.root, enrichment, service.project.id, service.project.revision).add(
        json.dumps(other).encode(), origin='local-import', uri=None, file_name='against.json',
        retrieved_at='2099-03-04T00:00:00Z')
    gates['two current documents disagree'] = gate()
    assert (advisory_source.ADVISORY_GATE_VERSION, gates) == (1, {
        'listed': 'applies', 'dropped by a newer revision': 'unverified',
        'listed by another current document': 'applies', 'two current documents disagree': 'conflict'})


# --- the unified result ------------------------------------------------------------------------------------

@ROUTES
def test_leads_on_the_current_unified_result_are_current(unified_service, route):
    assessment = prepare(unified_service)
    assert assessment.inputs.unified_result_id == newest_unified(unified_service).body['result_id']
    after = loaded(unified_service, route)
    assert (after.state, after.changed) == ('current', ())


@ROUTES
def test_a_changed_unified_configuration_makes_leads_built_on_it_stale(unified_service, route, monkeypatch):
    old = prepare(unified_service)
    files = sidecar_bytes(unified_service)
    released = compute.compute_config_digest

    def newer(*args, **kwargs):
        from patchtrace.enrichment.identity import domain_id
        return domain_id('unified-config', 1, {'newer engine over': released(*args, **kwargs)})

    monkeypatch.setattr(compute, 'compute_config_digest', newer)
    from patchtrace.unified.read_model import request_from_service
    assert 'config_digest' in request_from_service(unified_service).changed_inputs  # `unified status` agrees
    after = loaded(unified_service, route)
    assert (after.state, after.changed) == ('stale', ('unified_result_id',))
    assert after.assessment == old and sidecar_bytes(unified_service) == files


@ROUTES
def test_a_different_unified_result_makes_the_leads_built_on_the_earlier_one_stale(unified_service, route):
    old = prepare(unified_service, clock=lambda: datetime.now(UTC) - timedelta(seconds=2))
    run_unified(unified_service, replace(S0, residual=False))
    assert newest_unified(unified_service).body['result_id'] != old.inputs.unified_result_id
    after = loaded(unified_service, route)
    assert (after.state, after.changed) == ('stale', ('unified_result_id',)) and after.assessment == old
    new = prepare(unified_service, clock=lambda: datetime.now(UTC) + timedelta(seconds=2))
    assert new.inputs.unified_result_id == newest_unified(unified_service).body['result_id']
    assert loaded(unified_service, route).state == 'current'


@ROUTES
@pytest.mark.parametrize('loss', ['removed', 'stale', 'corrupt'])
def test_a_unified_result_that_can_no_longer_be_used_makes_its_leads_stale(unified_service, route, loss):
    prepare(unified_service)
    entry, db = newest_unified(unified_service), unified_service.store.connection
    with db:
        if loss == 'removed':
            db.execute('DELETE FROM enrichment_entries WHERE id=?', (entry.id,))
        elif loss == 'stale':
            db.execute('UPDATE enrichment_entries SET stale=1 WHERE id=?', (entry.id,))
        else:
            db.execute('UPDATE enrichment_entries SET body_sha256=? WHERE id=?', ('0' * 64, entry.id))
    after = loaded(unified_service, route)
    assert (after.state, after.changed) == ('stale', ('unified_result_id',))


@pytest.fixture(params=['a run cut short by its deadline', 'a decompile that adds a second channel'])
def replaced(request, tmp_path, monkeypatch):
    """(project, run): a unified result with instructions, and the run that replaces it under the same id."""
    keep = 0x78  # an edit in a constant, of a pair whose C text Ghidriff did not write
    with make_project(tmp_path / 'case') as opened:
        add_advisory(opened)
        place_pair(opened, scratch=tmp_path, keep_same=keep)
        if 'deadline' in request.param:
            restore = _spent_deadline_after_the_ladder(monkeypatch)
            first, again = run_unified(opened, S0), S0
            assert first.result_status == 'partial' and 'timeout' in first.limitations
            restore()
        else:
            place_gzfs(opened)
            first = run_unified(opened, S0)
            texts = {side: {KEEP_SAME[side]: text} for side, text in SHOWN.items()}
            again = replace(S0, refresh=True, backend=fake_backend(tmp_path, texts))

        def run():
            second = run_unified(opened, again)
            assert second.status == 'ok' and second.result_id == first.result_id
        yield opened, run


@ROUTES
def test_a_unified_result_replaced_under_its_own_id_makes_its_leads_stale(replaced, route):
    """The id of a unified result binds its inputs, not its rows, so the id alone cannot say that it is current."""
    service, run = replaced
    old = prepare(service)
    files = sidecar_bytes(service)
    assert loaded(service, route).state == 'current'
    run()
    after = loaded(service, route)
    assert (after.state, after.changed) == ('stale', ('unified_manifest_sha256',))
    assert after.assessment == old and sidecar_bytes(service) == files
    new = prepare(service)
    now = loaded(service, route)
    assert (now.state, now.changed, now.assessment.result_id) == ('current', (), new.result_id)
    assert new.inputs.unified_result_id == old.inputs.unified_result_id
    assert new.result_id != old.result_id  # one id never covers two results
    assert files.items() <= sidecar_bytes(service).items()  # so the earlier leads are kept beside the new ones


def test_the_command_line_and_the_report_name_a_replaced_unified_result(replaced, capsys):
    service, run = replaced
    old = prepare(service)
    lead = next(x for x in old.leads if x.cve == CVE)
    run()
    sections = collect_from_service(service)
    assert sections.leads is None and any('stored pilot result is stale' in u for u in sections.unknowns)
    root = service.root
    service.close()
    assert cli.main(['pilot', 'why', str(root), '--json', '--candidate', lead.candidate_key, '--cve', CVE]) == 0
    warning, = json.loads(capsys.readouterr().out)['warnings']
    assert '(the unified result changed)' in warning
    assert read_model.changed_words(('unified_manifest_sha256',)) == 'the unified result'


@ROUTES
def test_computing_the_same_unified_result_again_keeps_its_leads_current(unified_service, route):
    prepare(unified_service, clock=lambda: datetime.now(UTC) - timedelta(seconds=2))
    before = newest_unified(unified_service)
    run_unified(unified_service, replace(S0, refresh=True))
    after = newest_unified(unified_service)
    assert after.created > before.created and after.body == before.body
    assert loaded(unified_service, route).state == 'current'


class Later(datetime):
    """The clock of a later run; a manifest records whole seconds."""
    @classmethod
    def now(cls, tz=None):
        return datetime.now(tz) + timedelta(seconds=5)


@ROUTES
@pytest.mark.parametrize('damage', ['lost', 'damaged'])
def test_the_same_unified_result_in_a_new_folder_makes_its_leads_stale_until_prepared_again(
        unified_service, route, damage, monkeypatch):
    """The digest covers the manifest's creation time, so equal content written anew is not taken for the same."""
    old = prepare(unified_service, clock=lambda: datetime.now(UTC) - timedelta(seconds=2))
    before = newest_unified(unified_service)
    folder = unified_service.root / before.body['relative_dir']
    manifest = json.loads((folder / 'manifest.json').read_text(encoding='utf-8'))
    if damage == 'lost':
        shutil.rmtree(folder)
    else:
        (folder / 'manifest.json').write_text('{}', encoding='utf-8')
    monkeypatch.setattr(unified_store, 'datetime', Later)
    run_unified(unified_service, replace(S0, refresh=True))
    again = json.loads((folder / 'manifest.json').read_text(encoding='utf-8'))
    assert again['created_utc'] != manifest['created_utc']
    assert {**again, 'created_utc': None} == {**manifest, 'created_utc': None}
    after = loaded(unified_service, route)
    assert (after.state, after.changed) == ('stale', ('unified_manifest_sha256',)) and after.assessment == old
    prepare(unified_service)
    assert loaded(unified_service, route).state == 'current'


def test_a_result_of_an_earlier_build_does_not_claim_that_the_unified_result_changed(unified_service):
    old = prepare(unified_service, legacy=True)
    assert old.inputs.unified_result_id is not None and old.inputs.unified_manifest_sha256 is None
    assert b'unified_manifest_sha256' not in keys.canonical_bytes(old)
    assert loaded(unified_service, 'cli').changed == ('advisory_gate_version',)


def test_an_unused_newer_result_seen_at_preparation_does_not_make_leads_stale_forever(unified_service):
    """Another stored result can be newer than the one that fits the project (made before a correction was
    undone). The collector saw it and chose the fitting one, so preparing again could not change anything."""
    assessment = prepare(unified_service)
    entry = newest_unified(unified_service)
    other = json.loads(json.dumps(entry.body))
    other['result_id'] = 'f' * 64
    other['relative_dir'] = other['relative_dir'].rsplit('/', 1)[0] + '/' + 'f' * 16
    enrichment = EnrichmentStore(unified_service.store)
    guard = replace(entry.guard, input_digest='f' * 64)
    enrichment.publish('unified-result', guard, guard, entry.project_revision, entry.status, other, 'f' * 64)
    before = (datetime.fromisoformat(assessment.created_utc) - timedelta(seconds=1)).isoformat()
    with unified_service.store.connection as db:
        db.execute('UPDATE enrichment_entries SET created=? WHERE id=?', (before, 'f' * 64))
    assert loaded(unified_service, 'cli').state == 'current'


@ROUTES
def test_leads_that_used_no_unified_result_claim_nothing_about_one(unified_service, route):
    assessment = prepare(unified_service, unified=False)
    assert assessment.inputs.unified_result_id is None
    assert loaded(unified_service, route).state == 'current'


def test_the_report_omits_leads_whose_unified_result_was_replaced(unified_service):
    prepare(unified_service, clock=lambda: datetime.now(UTC) - timedelta(seconds=2))
    assert collect_from_service(unified_service).leads
    run_unified(unified_service, replace(S0, residual=False))
    sections = collect_from_service(unified_service)
    assert sections.leads is None
    assert any('stored pilot result is stale' in u and 'leads omitted' in u for u in sections.unknowns)
