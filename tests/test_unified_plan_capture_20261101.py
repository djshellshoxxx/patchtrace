"""Captured plans have no placeholder identity; complete immutable manual inputs alone permit cache reuse."""
from __future__ import annotations

import dataclasses
import threading

import pytest
from unified_s0_fixtures import bd, bindiff_set, make_project, rz, rzdiff_set

from patchtrace import artifact_bytes
from patchtrace.enrichment.storage import EnrichmentStore, Guard
from patchtrace.secondary.store import publish_engine_set
from patchtrace.unified import keys, pipeline
from patchtrace.unified.compute import plan_identity
from patchtrace.unified.limits import Budget, BudgetExhausted, UnifiedError


@pytest.fixture
def project(tmp_path):
    service = make_project(tmp_path / 'project')
    removed = next(m for m in service.project.matches if m.category == 'removed')
    added = next(m for m in service.project.matches if m.category == 'added')
    service.correct_match(removed.id, [removed.older[0].id], [added.newer[0].id], 'modified', 'synthetic correction')
    yield service
    service.close()


def watch_hash(monkeypatch):
    calls = []
    original = keys.source_content_digest

    def hashing(source, snapshot, **kwargs):
        if source == 'manual':
            calls.append(snapshot)
        return original(source, snapshot, **kwargs)

    monkeypatch.setattr(keys, 'source_content_digest', hashing)
    return calls


def test_capture_has_no_identity_and_repeated_resolve_reuses_only_completed_manual_digest(project, monkeypatch):
    calls = watch_hash(monkeypatch)
    capture = pipeline.capture_plan(project)
    assert calls == [] and capture.identity is None
    with pytest.raises(UnifiedError, match='plan-unresolved'):
        _ = capture.result_id
    first = pipeline.resolve_plan(capture)
    second = pipeline.resolve_plan(pipeline.capture_plan(project), previous=first)
    assert first.identity == second.identity and len(calls) == 1
    assert first.inputs()._manual_digest == first.identity.manual_digest
    assert first.inputs(raw_status='missing')._manual_digest == first.identity.manual_digest
    observed = plan_identity(first.inputs(raw_status='missing'), first.addr(), first.sources)
    assert observed.result_id != first.result_id and observed.manual_digest == first.identity.manual_digest
    assert first.inputs(matches=())._manual_digest is None
    assert dataclasses.replace(first).inputs()._manual_digest is None


@pytest.mark.parametrize('field,value', [('name', 'changed name'), ('code', 'return 57;'), ('address', '180001401')])
def test_changed_manual_content_never_reuses_previous_digest(project, monkeypatch, field, value):
    calls = watch_hash(monkeypatch)
    capture = pipeline.capture_plan(project)
    first = pipeline.resolve_plan(capture)
    [manual] = capture.manual
    altered = manual.model_copy(update={'older': (manual.older[0].model_copy(update={field: value}),)})
    changed = pipeline.resolve_plan(dataclasses.replace(capture, manual=(altered,)), previous=first)
    assert len(calls) == 2 and changed.result_id != first.result_id
    assert changed.identity.manual_digest != first.identity.manual_digest


def test_prior_selection_without_manual_cannot_seed_empty_digest_for_manual_evidence(project, monkeypatch):
    calls = watch_hash(monkeypatch)
    previous = pipeline.make_plan(project, sources=('ghidriff',))
    # The corrections are a key input whatever the sources (follow-up p9: correct_match reshapes the non-manual
    # matches too), so even a plan without the manual source holds the real digest, computed once; it can never seed
    # an empty one.
    digest = previous._identity_inputs._manual_digest
    assert digest not in (None, keys.manual_digest([])) and len(calls) == 1
    resolved = pipeline.resolve_plan(pipeline.capture_plan(project), previous=previous)
    assert len(calls) == 1 and resolved.identity.manual_digest == digest
    assert any(ref.source == 'manual' for ref in resolved.identity.source_refs)


def test_cancelled_resolution_publishes_no_identity_or_digest_cache(project, monkeypatch):
    capture = pipeline.capture_plan(project)
    cancel = threading.Event()
    original = keys.source_content_digest

    def hashing(*args, **kwargs):
        cancel.set()
        return original(*args, **kwargs)

    monkeypatch.setattr(keys, 'source_content_digest', hashing)
    with pytest.raises(BudgetExhausted) as rejected:
        pipeline.resolve_plan(capture, budget=Budget(cancel=cancel))
    assert rejected.value.code == 'PT-UNIFIED-CANCEL'
    assert capture.identity is None and capture._identity_inputs is None


def test_resolve_request_observes_the_original_capture_deadline(project):
    captured = pipeline.capture_request(project)
    expired = dataclasses.replace(captured, started_monotonic=-captured.timeout_s)
    with pytest.raises(BudgetExhausted) as rejected:
        pipeline.resolve_request(expired)
    assert rejected.value.code == 'PT-UNIFIED-TIMEOUT'
    assert captured.plan.identity is None and captured.plan._identity_inputs is None


def test_synchronous_run_cancels_before_identity_is_completed_or_a_run_is_published(project, monkeypatch):
    cancel = threading.Event()
    completed = []
    original = keys.source_content_digest

    def hashing(*args, **kwargs):
        cancel.set()
        digest = original(*args, **kwargs)
        completed.append(digest)
        return digest

    monkeypatch.setattr(keys, 'source_content_digest', hashing)
    with pytest.raises(BudgetExhausted) as rejected:
        pipeline.run_unified(project, pipeline.UnifiedOptions(isolate=False), cancel=cancel)
    assert rejected.value.code == 'PT-UNIFIED-CANCEL'
    assert completed == [] and pipeline.recent_runs(project) == []


def watch_raw(monkeypatch, after=None):
    verdicts, original = [], pipeline.load_raw

    def load(*args, **kwargs):
        loaded = original(*args, **kwargs)
        verdicts.append(loaded.status)
        return after(loaded) if after else loaded

    monkeypatch.setattr(pipeline, 'load_raw', load)
    return verdicts


def test_the_verdict_on_the_raw_output_is_kept_for_the_same_bytes_and_sides(project, monkeypatch):
    verdicts = watch_raw(monkeypatch)
    first = pipeline.resolve_plan(pipeline.capture_plan(project))
    second = pipeline.resolve_plan(pipeline.capture_plan(project), previous=first)
    assert verdicts == ['ok'] and (second.identity, second.raw_verdict, second.raw_identity) == (
        first.identity, first.raw_verdict, first.raw_identity)
    third = pipeline.resolve_plan(pipeline.capture_plan(project), previous=second)
    assert verdicts == ['ok'] and third.identity == first.identity
    other = dataclasses.replace(pipeline.capture_plan(project), older_sha256='0' * 64)  # judged against its sides
    assert pipeline.resolve_plan(other, previous=first).raw_verdict == 'identity-mismatch'
    path = project.root / project.project.runs[-1].raw_path
    path.chmod(0o600)
    path.write_bytes(path.read_bytes() + b' ')
    changed = pipeline.resolve_plan(pipeline.capture_plan(project), previous=first)
    assert (changed.raw_status, changed.raw_verdict) == ('hash-mismatch', None)


def test_a_raw_output_that_could_not_be_read_is_read_again(project, monkeypatch):
    verdicts = watch_raw(monkeypatch, lambda loaded: dataclasses.replace(loaded, status='missing', address_matches=None)
                         if len(verdicts) == 1 else loaded)
    first = pipeline.resolve_plan(pipeline.capture_plan(project))
    second = pipeline.resolve_plan(pipeline.capture_plan(project), previous=first)
    assert (first.raw_verdict, second.raw_verdict, len(verdicts)) == ('missing', 'ok', 2)


@pytest.mark.parametrize('sources', [('ghidriff',), ('manual', 'bindiff'), ('ghidriff', 'rz-diff'), pipeline.ALL_SOURCES])
def test_fewer_sources_of_a_capture_are_a_capture_of_fewer_sources(project, sources):
    sides = {a.side: a.sha256 for a in project.project.artifacts}
    run = project.project.runs[-1]
    for engine_set in (bindiff_set([bd(0x1000, 0x1080)], **sides), rzdiff_set([rz(0x1600, 0x1700)], **sides)):
        guard = Guard(project.project.id, run.id, run.raw_sha256, engine_set.file_sha256)
        publish_engine_set(EnrichmentStore(project.store), guard, guard, project.project.revision, engine_set)
    everything = pipeline.capture_plan(project)
    assert len(everything.secondary) == 2
    assert pipeline.with_sources(everything, sources) == pipeline.capture_plan(project, sources)


def test_a_deferred_capture_opens_no_file_and_reads_to_the_same_plan(project, monkeypatch):
    whole = pipeline.capture_plan(project)

    def refuse(*_args, **_kwargs):
        raise AssertionError('the owner half must not read a file')

    with monkeypatch.context() as patched:
        patched.setattr(pipeline, '_layouts', refuse)
        patched.setattr(pipeline, '_raw_state', refuse)
        patched.setattr(pipeline, '_find_ir', refuse)
        captured = pipeline.capture_plan(project, read_files=False)
    assert pipeline.read_plan(captured) == whole


@pytest.mark.parametrize('change', ['changed', 'missing'])
def test_a_deferred_capture_refuses_a_replaced_input(project, change):
    captured = pipeline.capture_plan(project, read_files=False)
    path = project.root / captured.artifacts[0].relative_path
    path.chmod(0o600)
    if change == 'missing':
        path.unlink()
    else:
        path.write_bytes(path.read_bytes() + b'x')
    with pytest.raises(UnifiedError, match='unreadable') as refused:
        pipeline.read_plan(captured)
    with pytest.raises(UnifiedError) as synchronous:
        pipeline.capture_plan(project)
    assert (refused.value.code, str(refused.value)) == (synchronous.value.code, str(synchronous.value))


@pytest.mark.parametrize('read', ['input', 'raw'])
def test_reading_a_capture_stops_between_chunks_when_cancelled(project, monkeypatch, read):
    captured = pipeline.capture_plan(project, read_files=False)
    cancel = threading.Event()
    budget = Budget(cancel=cancel)
    if read == 'input':
        monkeypatch.setattr(artifact_bytes, 'HASH_CHUNK', 64)
        real = artifact_bytes._read_exact

        def then_cancel(*args):
            cancel.set()
            return real(*args)

        monkeypatch.setattr(artifact_bytes, '_read_exact', then_cancel)
    else:
        monkeypatch.setattr(pipeline, '_layouts', lambda *_args: (cancel.set(), (None, None))[1])
    with pytest.raises(BudgetExhausted):
        pipeline.read_plan(captured, budget=budget)
