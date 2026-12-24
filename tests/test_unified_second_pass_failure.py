"""SPEC-31 05 s5: the on-demand decompile and the second judging pass (S3b) are optional. When either fails,
the complete first result is kept, unchanged, and the result says that this step did not run. A cancel still
ends the run. The extractor is the fake one of tests/unified_wire_support.py; everything is synthetic."""
from __future__ import annotations

import threading

import pytest
from test_unified_wire_refacts import SHOWN, keep_same, options, project, stage  # noqa: F401 (fixture)
from unified_wire_support import place_gzfs

from patchtrace.jobs import run_process
from patchtrace.unified import pipeline, store
from patchtrace.unified.limits import BudgetExhausted, UnifiedError


def staged_dirs(service):
    results = service.root / 'runs' / service.project.runs[-1].id / 'unified' / 'results'
    return [p for p in results.iterdir() if p.name.startswith('tmp-')] if results.exists() else []


def contents(directory):
    """Every part of a result, and its manifest without the fields that differ between two runs."""
    manifest = store.verify_result_dir(directory)
    return ({p.name: p.read_bytes() for p in directory.iterdir() if p.name != store.MANIFEST},
            manifest.model_copy(update={'created_utc': '', 'limitations': ()}))


FAILURES = {
    'oom': (MemoryError(), 'worker-oom'),
    'worker-oom': (pipeline.fail('PT-UNIFIED-LIMIT', 'worker-oom'), 'worker-oom'),
    'timeout': (BudgetExhausted('PT-UNIFIED-TIMEOUT', 'The deadline passed'), 'timeout'),
    'worker-timeout': (pipeline.fail('PT-UNIFIED-TIMEOUT', 'worker-deadline'), 'worker-deadline'),
    'io': (OSError('disk full: /secret/path'), 'oserror'),
    'validation': (ValueError('bad text'), 'valueerror')}


@pytest.mark.parametrize('failure', FAILURES)
def test_a_failing_second_pass_keeps_the_first_result_and_says_so(
        project, tmp_path, monkeypatch, failure):  # noqa: F811
    place_gzfs(project)
    plain = pipeline.execute(pipeline.prepare(project, options(tmp_path, decompile=False)))
    raised, reason = FAILURES[failure]
    first = pipeline.run_request

    def second_fails(request_path, result_dir, **kwargs):
        if request_path.name == 'request.json':
            return first(request_path, result_dir, **kwargs)
        # a pass that is stopped halfway may already have replaced a part
        (result_dir / store.ROWS).write_bytes(b'half written')
        raise raised

    monkeypatch.setattr(pipeline, 'run_request', second_fails)
    report = pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    manifest, _row, facts = keep_same(project)
    assert report.status == 'ok' and manifest.status == 'complete' and facts.verdict == 'review'
    assert (stage(report, 'decompile').status, stage(report, 'decompile').reason) == ('failed', reason)
    assert [x for x in report.limitations if 'decompile' in x] == [f'decompile-skipped:{reason}']
    assert contents(report.directory) == contents(plain.staged)                    # exactly the first result
    pipeline._discard(plain.staged)
    assert staged_dirs(project) == []


def test_a_worker_child_that_dies_in_the_second_pass_costs_only_that_pass(project, tmp_path):  # noqa: F811
    place_gzfs(project)

    def runner(argv, **kwargs):
        if any(str(a).endswith('request-refacts.json') for a in argv):
            kwargs['timeout_seconds'] = 0.05  # the child is killed at its deadline
        return run_process(argv, **kwargs)

    report = pipeline.run_unified(project, options(tmp_path, texts=SHOWN, isolate=True, timeout_s=300,
                                                   runner=runner))
    assert report.status == 'ok' and keep_same(project)[2].verdict == 'review'
    assert 'decompile-skipped:worker-deadline' in report.limitations and staged_dirs(project) == []


@pytest.mark.parametrize('raised', [BudgetExhausted('PT-UNIFIED-CANCEL', 'Cancelled'),
                                    OSError('interrupted read')])
def test_a_cancel_in_the_second_pass_still_ends_the_run(project, tmp_path, monkeypatch, raised):  # noqa: F811
    place_gzfs(project)
    cancel, first = threading.Event(), pipeline.run_request

    def cancelled(request_path, result_dir, **kwargs):
        if request_path.name == 'request.json':
            return first(request_path, result_dir, **kwargs)
        cancel.set()
        raise raised

    monkeypatch.setattr(pipeline, 'run_request', cancelled)
    with pytest.raises(UnifiedError) as error:
        pipeline.run_unified(project, options(tmp_path, texts=SHOWN), cancel=cancel)
    assert error.value.code == 'PT-UNIFIED-CANCEL'
    assert pipeline.load_current(project).state == 'none' and staged_dirs(project) == []


def test_an_interrupt_in_the_second_pass_leaves_no_directory(project, tmp_path, monkeypatch):  # noqa: F811
    place_gzfs(project)
    first = pipeline.run_request

    def interrupted(request_path, result_dir, **kwargs):
        if request_path.name == 'request.json':
            return first(request_path, result_dir, **kwargs)
        raise KeyboardInterrupt

    monkeypatch.setattr(pipeline, 'run_request', interrupted)
    with pytest.raises(KeyboardInterrupt):
        pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    assert staged_dirs(project) == []


def test_a_decompile_out_of_memory_keeps_the_first_result(project, tmp_path, monkeypatch):  # noqa: F811
    place_gzfs(project)

    def oom(*args, **kwargs):
        raise MemoryError

    monkeypatch.setattr(pipeline, 'decompile_side', oom)
    report = pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    assert report.status == 'ok' and keep_same(project)[2].verdict == 'review'
    assert 'decompile-skipped:worker-oom' in report.limitations
    assert stage(report, 'decompile').status == 'failed'


def test_a_failed_second_pass_replaces_no_committed_decompile(project, tmp_path, monkeypatch):  # noqa: F811
    place_gzfs(project)
    done = pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    committed = {p.name: p.read_bytes() for p in done.directory.iterdir()}
    first = pipeline.run_request

    def second_fails(request_path, result_dir, **kwargs):
        if request_path.name == 'request.json':
            return first(request_path, result_dir, **kwargs)
        raise MemoryError

    monkeypatch.setattr(pipeline, 'run_request', second_fails)
    with pytest.raises(UnifiedError) as error:
        pipeline.run_unified(project, options(tmp_path, texts=SHOWN, refresh=True))
    assert error.value.reason == 'result-drift' and keep_same(project)[2].verdict == 'material'
    assert {p.name: p.read_bytes() for p in done.directory.iterdir()} == committed
