"""`patchtrace compare` (docs/specs/cli-project-compare.md section 4): the primary analysis for one pair.

The backend is the fake runtime of tests/test_jobs.py with the fake Ghidriff of tests/test_nway_series.py: a small
script stands in for `python -m ghidriff`, so the real `backend.run_comparison`, the real service and the real
project files are exercised but no Ghidra runs. Evidence class: mocked, never live.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from test_jobs import fake_runtime, write_backend  # noqa: F401  (fixture reuse: never real Ghidra)
from test_nway_series import FAKE_GHIDRIFF
from unified_wire_support import DAMAGE, bundle_next_to, damage_bundle, lead_to_bundled_java

from patchtrace import backend, cli, jobs, runtime_discovery, series_run
from patchtrace.backend_bundle import BundleCancelled
from patchtrace.cli_commands import discover
from patchtrace.sample import synthetic_pe
from patchtrace.service import ProjectService

SRC = Path(cli.__file__).resolve().parents[1]
LOCK = '.patchtrace.lock'
# A result Ghidriff could have written for some other pair: the backend accepts its shape, the service refuses it.
FOREIGN_RESULT = ('raw = {"old_meta": {"SHA256": "a" * 64}, "new_meta": {"SHA256": "b" * 64},\n'
                  '       "functions": {"added": [], "deleted": [], "modified": []}}\n'
                  '(out/"json"/"a-b.ghidriff.json").write_text(json.dumps(raw))\n')


def run(args, capsys):
    code = cli.main([str(a) for a in args])
    out, err = capsys.readouterr()
    return code, out, err


def jrun(args, capsys):
    code, out, err = run([*args, '--json'], capsys)
    assert out.count('\n') == 1 and out.endswith('\n'), out  # exactly one document
    doc = json.loads(out)
    assert doc['contract'] == 'enrichment-cli/1' and doc['command'] == 'compare'
    return code, doc, err


def tree(root: Path) -> dict[str, str]:
    return {path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file()
            else 'dir' for path in sorted(root.rglob('*')) if path.name != LOCK}


def new_project(tmp: Path, name: str = 'proj', variants: tuple[int, int] = (0, 1)) -> Path:
    files = []
    for side, variant in zip(('older', 'newer'), variants, strict=True):
        path = tmp / f'{name}-{side}.dll'
        path.write_bytes(synthetic_pe(variant))
        files.append(path)
    ProjectService.create(files[0], files[1], name, tmp / name).close()
    return tmp / name


def runs_of(root: Path):
    with ProjectService.open(root, maintenance=False) as service:
        return service.project.model_copy(deep=True)


@pytest.fixture
def runtime(fake_runtime):  # noqa: F811
    tmp, package, _, config = fake_runtime
    write_backend(package, FAKE_GHIDRIFF)
    root = new_project(tmp)
    return root, package, ['--python', config.python_executable, '--ghidra-dir', config.ghidra_dir]


# --- success ------------------------------------------------------------------------------------------------

def test_the_verb_is_discovered_and_has_help(capsys):
    verbs, failed = discover()
    assert 'compare' in verbs and 'compare' not in failed
    code, out, err = run(['compare', '--help'], capsys)
    assert code == 0 and err == '' and 'usage: patchtrace compare' in out
    for flag in ('--python', '--ghidra-dir', '--timeout', '--cache-dir', '--symbols', '--symbol-dir',
                 '--consent-online-symbols', '--force', '--json'):
        assert flag in out
    assert 'for --run' not in out  # the shared symbol help is written for `series create --run`


def test_compare_runs_one_pair_with_a_fake_backend(runtime, capsys):
    """F-D01: the single-pair analysis runs headless; `rank` then works on the same project."""
    root, _, flags = runtime
    code, doc, err = jrun(['compare', root, *flags], capsys)
    assert code == 0 and doc['status'] == 'complete' and doc['warnings'] == []
    result = doc['result']
    project = runs_of(root)
    [recorded] = project.runs
    assert result == {
        'ran': True, 'forced': False, 'run_id': recorded.id, 'status': 'completed', 'backend': 'ghidriff',
        'backend_version': 'fake-test-only', 'raw_path': recorded.raw_path, 'raw_sha256': recorded.raw_sha256,
        'revision': 1, 'matches': {'total': 1, 'by_category': {
            'modified': 1, 'added': 0, 'removed': 0, 'unmatched': 0, 'ambiguous': 0, 'split': 0, 'merged': 0,
            'unchanged': 0}}}
    assert recorded.status == 'completed' and (root / recorded.raw_path).is_file()
    assert hashlib.sha256((root / recorded.raw_path).read_bytes()).hexdigest() == recorded.raw_sha256
    assert [m.category for m in project.matches] == ['modified'] and project.matches[0].run_id == recorded.id
    stages = [line.split(': ')[1] for line in err.splitlines() if line.startswith('compare: ')]
    assert stages[0] == 'preflight' and stages[-1] == 'completed'
    code, ranked, _ = jrun_rank(root, capsys)
    assert code == 0 and ranked['status'] == 'complete'
    assert [entry['function'] for entry in ranked['result']['entries']] == ['f']
    code, listing, _ = run(['project', 'runs', root], capsys)
    assert code == 0 and f'* {recorded.id}  completed' in listing


def jrun_rank(root, capsys):
    code, out, err = run(['rank', root, '--json'], capsys)
    return code, json.loads(out), err


def test_compare_text_output(runtime, capsys):
    root, _, flags = runtime
    code, out, err = run(['compare', root, *flags], capsys)
    run_id = runs_of(root).runs[0].id
    assert code == 0 and out.splitlines()[0] == f'compared: run {run_id} completed (ghidriff fake-test-only)'
    assert 'matches: 1 (modified 1)' in out and 'compare: preflight: ' in err


def test_a_compared_project_is_a_no_op_unless_forced(runtime, capsys):
    root, _, flags = runtime
    assert run(['compare', root, *flags], capsys)[0] == 0
    first = runs_of(root)
    before = tree(root)
    code, doc, err = jrun(['compare', root, *flags], capsys)
    assert code == 0 and doc['status'] == 'complete'
    assert doc['result'] == {'ran': False, 'forced': False, 'run_id': first.runs[0].id, 'status': 'completed',
                             'revision': 1, 'matches': doc['result']['matches']}
    assert doc['result']['matches']['total'] == 1 and 'compare: ' not in err
    assert tree(root) == before
    code, out, _ = run(['compare', root, *flags], capsys)
    assert code == 0 and 'nothing was run' in out and '--force' in out
    code, doc, _ = jrun(['compare', root, *flags, '--force'], capsys)
    assert code == 0 and doc['result']['ran'] is True and doc['result']['forced'] is True
    again = runs_of(root)
    assert [r.status for r in again.runs] == ['completed', 'completed']
    assert again.runs[0] == first.runs[0] and again.runs[1].id == doc['result']['run_id'] != first.runs[0].id
    assert (root / first.runs[0].raw_path).is_file()  # the earlier raw result is kept
    assert {m.run_id for m in again.matches} == {again.runs[1].id} and again.revision == 2


def test_identical_inputs_are_a_no_op_that_says_so(fake_runtime, capsys):  # noqa: F811
    tmp, package, _, config = fake_runtime
    write_backend(package, 'sys.exit(9)\n')  # would fail if it ran
    root = new_project(tmp, 'same', (0, 0))
    code, doc, _ = jrun(['compare', root, '--python', config.python_executable, '--ghidra-dir', config.ghidra_dir],
                        capsys)
    assert code == 0 and doc['result']['ran'] is False and doc['result']['status'] == 'identical'
    code, out, _ = run(['compare', root, '--python', config.python_executable, '--ghidra-dir', config.ghidra_dir],
                       capsys)
    assert code == 0 and 'identical' in out


# --- failure and cancellation -------------------------------------------------------------------------------

def test_a_backend_failure_records_the_run_keeps_its_output_and_exits_3(runtime, capsys):
    root, package, flags = runtime
    write_backend(package, '(out/"partial.txt").write_text("keep me")\nsys.exit(7)\n')
    code, doc, err = jrun(['compare', root, *flags], capsys)
    assert code == 3 and doc['status'] == 'failed'
    result = doc['result']
    project = runs_of(root)
    [recorded] = project.runs
    assert recorded.status == 'failed' and recorded.error.startswith('PT-BACKEND')
    assert result == {'ran': True, 'forced': False, 'run_id': recorded.id, 'status': 'failed',
                      'error': recorded.error, 'error_code': 'PT-BACKEND',
                      'output_dir': f'runs/quarantine-{recorded.id}'}
    quarantine = root / 'runs' / f'quarantine-{recorded.id}'
    assert (quarantine / 'raw' / 'partial.txt').read_text() == 'keep me'
    assert (quarantine / 'failure.txt').read_text(encoding='utf-8') == recorded.error
    assert project.matches == [] and project.revision == 0
    assert f'error: {recorded.error}'[:60] in err and 'Traceback' not in err
    code, listing, _ = run(['project', 'runs', root, '--json'], capsys)
    assert code == 0 and json.loads(listing)['result']['runs'][0]['quarantined'] is True
    # A failed run is not a result: the next compare runs again without --force.
    write_backend(package, FAKE_GHIDRIFF)
    code, doc, _ = jrun(['compare', root, *flags], capsys)
    assert code == 0 and doc['result']['ran'] is True
    assert [r.status for r in runs_of(root).runs] == ['failed', 'completed']


def test_a_result_the_service_rejects_is_quarantined_and_exits_3(runtime, capsys):
    root, package, flags = runtime
    write_backend(package, FOREIGN_RESULT)
    code, doc, _ = jrun(['compare', root, *flags], capsys)
    assert code == 3 and doc['status'] == 'failed'
    [recorded] = runs_of(root).runs
    assert recorded.status == 'failed' and doc['result']['error_code'] == 'PT-SCHEMA'
    assert 'diff input hash does not match this project' in doc['result']['error']
    assert recorded.raw_path.startswith(f'runs/quarantine-{recorded.id}/') and (root / recorded.raw_path).is_file()
    assert not (root / 'runs' / recorded.id).exists()


def test_a_cancelled_comparison_exits_5_and_records_a_cancelled_run(runtime, capsys, monkeypatch):
    root, _, flags = runtime
    original = threading.Event

    class Preset(original):
        def __init__(self):
            super().__init__()
            self.set()
    monkeypatch.setattr(cli.threading, 'Event', Preset)
    code, doc, _ = jrun(['compare', root, *flags], capsys)
    assert code == 5 and doc['status'] == 'cancelled'
    [recorded] = runs_of(root).runs
    assert recorded.status == 'cancelled' and recorded.error.startswith('PT-CANCEL')
    assert doc['result']['run_id'] == recorded.id and doc['result']['error_code'] == 'PT-CANCEL'
    assert doc['result']['status'] == 'cancelled'


def full_disk(monkeypatch, *, save=False):
    """The writes of the backend log and failure note fail as on a full disk; with `save` the project commit too."""
    original = Path.write_text

    def write_text(path, *args, **kwargs):
        if path.name in {'analysis.log', 'failure.txt'}:
            raise OSError(errno.ENOSPC, 'No space left on device')
        return original(path, *args, **kwargs)

    def record(self, run):
        raise ValueError('PT-STORAGE: project save failed; prior snapshot retained')

    monkeypatch.setattr(Path, 'write_text', write_text)
    if save:
        monkeypatch.setattr(ProjectService, 'record_terminal_run', record)


@pytest.mark.parametrize(('cancelled', 'code', 'status', 'reason'), [
    (False, 3, 'failed', 'PT-BACKEND'), (True, 5, 'cancelled', 'PT-CANCEL')], ids=['exit', 'cancel'])
@pytest.mark.parametrize('save', [False, True], ids=['saved', 'unsaved'])
def test_a_full_disk_keeps_the_runs_own_reason(runtime, capsys, monkeypatch, cancelled, code, status, reason, save):
    root, package, flags = runtime
    write_backend(package, 'print("java.io.IOException: No space left on device")\nsys.exit(1)\n')
    full_disk(monkeypatch, save=save)
    if cancelled:
        original = threading.Event

        class Preset(original):
            def __init__(self):
                super().__init__()
                self.set()
        monkeypatch.setattr(cli.threading, 'Event', Preset)
    got, doc, err = jrun(['compare', root, *flags], capsys)
    assert (got, doc['status']) == (code, status)
    assert doc['result']['error'].startswith(reason) and 'Traceback' not in err
    kept = f'runs/quarantine-{doc["result"]["run_id"]}'
    assert doc['result']['output_dir'] == kept and (root / kept).is_dir()
    assert [r.status for r in runs_of(root).runs] == ([] if save else [status])
    assert ('could not be recorded' in err) is save


@pytest.mark.parametrize('cancelled', [False, True], ids=['refused', 'late-cancel'])
@pytest.mark.parametrize('save', [False, True], ids=['saved', 'unsaved'])
def test_a_completed_result_refused_on_a_full_disk_is_still_quarantined(runtime, capsys, monkeypatch, cancelled, save):
    """The failure note of a refused or late-cancelled result is best effort: the run keeps its own reason."""
    root, _, flags = runtime
    full_disk(monkeypatch, save=save)

    def refuse(self, *args, **kwargs):
        if cancelled:
            events[0].set()   # the command's own cancel event
            raise ValueError('PT-CANCEL: cancelled during normalization')
        raise OSError(errno.ENOSPC, 'No space left on device')

    events: list = []
    original = threading.Event

    class Spy(original):
        def __init__(self):
            super().__init__()
            events.append(self)
    monkeypatch.setattr(cli.threading, 'Event', Spy)
    monkeypatch.setattr(ProjectService, 'prepare_analysis', refuse)
    code, doc, _ = jrun(['compare', root, *flags], capsys)
    status, reason = ('cancelled', 'PT-CANCEL') if cancelled else ('failed', 'PT-STORAGE')
    assert (code, doc['status']) == (5 if cancelled else 3, status)
    assert doc['result']['error'].startswith(reason)
    run_id = doc['result']['run_id']
    assert [p.name for p in (root / 'runs').iterdir()] == [f'quarantine-{run_id}']
    assert [r.status for r in runs_of(root).runs] == ([] if save else [status])
    assert any('could not be recorded' in w for w in doc['warnings']) is save


def test_a_result_that_cannot_be_moved_to_quarantine_keeps_its_reason_and_says_where_it_is(runtime, capsys, monkeypatch):
    root, _, flags = runtime
    full_disk(monkeypatch, save=True)
    original = Path.rename

    def rename(path, target):
        if Path(target).name.startswith('quarantine-') and path.parent.name == 'runs' and \
                not path.name.startswith('quarantine-'):
            raise PermissionError(errno.EACCES, 'Access is denied')
        return original(path, target)

    def refuse(self, *args, **kwargs):
        raise ValueError('PT-SCHEMA: refused for the test')
    monkeypatch.setattr(Path, 'rename', rename)
    monkeypatch.setattr(ProjectService, 'prepare_analysis', refuse)
    code, doc, err = jrun(['compare', root, *flags], capsys)
    run_id = doc['result']['run_id']
    assert code == 3 and doc['result']['error'] == 'PT-SCHEMA: refused for the test'
    assert doc['result']['output_dir'] == f'runs/{run_id}'
    [warning] = doc['warnings']
    assert f'runs/{run_id}' in warning and 'quarantine-' not in warning


def test_an_identical_pair_that_cannot_be_recorded_says_so_in_the_document(fake_runtime, capsys, monkeypatch):  # noqa: F811
    tmp, package, _, config = fake_runtime
    write_backend(package, FAKE_GHIDRIFF)
    root = new_project(tmp, 'same', (0, 0))
    full_disk(monkeypatch, save=True)
    flags = ['--python', config.python_executable, '--ghidra-dir', config.ghidra_dir, '--force']
    code, doc, _ = jrun(['compare', root, *flags], capsys)
    assert (code, doc['status']) == (3, 'failed')
    assert doc['result']['status'] == 'identical' and doc['result']['error_code'] == 'PT-STORAGE'
    assert 'could not be recorded' in doc['result']['error']
    assert any('could not be recorded' in w for w in doc['warnings'])
    code, out, err = run(['compare', root, *flags], capsys)
    assert code == 3 and '\\x0a' not in err and 'identical' in err and 'could not be recorded' in err


def test_the_first_ctrl_c_during_a_comparison_cancels_it_cleanly(runtime, capsys, monkeypatch):
    """Ctrl+C sets the cancel event instead of unwinding, so the backend stops and the cancelled run is recorded."""
    root, _, flags = runtime
    real = backend.run_comparison
    previous = signal.getsignal(signal.SIGINT)
    seen = {}

    def interrupted(config, project, project_root, cancel, on_event):
        setters, real_set = [], cancel.set
        monkeypatch.setattr(cancel, 'set', lambda: (setters.append(threading.current_thread()), real_set()))
        signal.raise_signal(signal.SIGINT)  # the analyst presses Ctrl+C while the backend runs
        seen['cancel'] = cancel.wait(20)
        # This thread can hold the event's lock when the signal arrives, so setting it here could block for ever.
        seen['other thread'] = threading.main_thread() not in setters
        seen['restored'] = signal.getsignal(signal.SIGINT) is previous  # a second Ctrl+C interrupts as usual
        return real(config, project, project_root, cancel, on_event)
    monkeypatch.setattr(backend, 'run_comparison', interrupted)
    code, doc, _ = jrun(['compare', root, *flags], capsys)
    assert seen == {'cancel': True, 'restored': True, 'other thread': True}
    assert code == 5 and doc['status'] == 'cancelled'
    assert [r.status for r in runs_of(root).runs] == ['cancelled']
    assert signal.getsignal(signal.SIGINT) is previous


def test_a_second_ctrl_c_exits_5_unrecorded_and_keeps_its_partial_output_in_quarantine(runtime, capsys, monkeypatch):
    """The second Ctrl+C interrupts as everywhere else in the CLI: exit 5, no run recorded, nothing committed, and the
    partial output stays under runs/quarantine-<id> for inspection."""
    root, package, flags = runtime
    write_backend(package, FAKE_GHIDRIFF + '\n(out/"partial.txt").write_text("keep me")\n')
    real = backend.run_process

    def interrupted(argv, **kwargs):
        real(argv, **kwargs)  # the child finishes; the analyst's second Ctrl+C lands during supervision
        raise KeyboardInterrupt()
    monkeypatch.setattr(backend, 'run_process', interrupted)
    code, doc, err = jrun(['compare', root, *flags], capsys)
    assert code == 5 and doc['status'] == 'cancelled' and doc['result'] is None and 'Traceback' not in err
    project = runs_of(root)
    assert project.runs == [] and project.revision == 0 and project.matches == []
    [quarantine] = (root / 'runs').glob('quarantine-*')
    assert (quarantine / 'raw' / 'partial.txt').read_text(encoding='utf-8') == 'keep me'


def test_a_second_ctrl_c_while_the_result_is_committed_keeps_it_out_of_the_runs(runtime, capsys, monkeypatch):
    """The backend finished, then the second Ctrl+C lands during the commit. Nothing is recorded, and the completed
    output must not stay under runs/<id> looking like a result: it moves to runs/quarantine-<id>."""
    root, _, flags = runtime

    def interrupted(self, prepared):
        raise KeyboardInterrupt()
    monkeypatch.setattr(ProjectService, 'apply_import', interrupted)
    code, doc, err = jrun(['compare', root, *flags], capsys)
    assert code == 5 and doc['status'] == 'cancelled' and 'Traceback' not in err
    project = runs_of(root)
    assert project.runs == [] and project.revision == 0 and project.matches == []
    [quarantine] = (root / 'runs').glob('quarantine-*')
    assert [p.name for p in (root / 'runs').iterdir()] == [quarantine.name]
    assert (quarantine / 'raw' / 'json' / 'a-b.ghidriff.json').is_file()
    assert (quarantine / 'failure.txt').read_text(encoding='utf-8').startswith('PT-CANCEL')


def test_an_interrupt_after_the_commit_never_moves_the_committed_output(runtime, capsys, monkeypatch):
    root, _, flags = runtime
    committed_by = ProjectService.apply_import

    def committed_then_interrupted(self, prepared):
        committed_by(self, prepared)
        raise KeyboardInterrupt()  # the snapshot is saved; only the return is lost
    monkeypatch.setattr(ProjectService, 'apply_import', committed_then_interrupted)
    jrun(['compare', root, *flags], capsys)
    [kept] = runs_of(root).runs
    assert kept.status == 'completed' and (root / 'runs' / kept.id).is_dir()
    assert list((root / 'runs').glob('quarantine-*')) == []


def test_a_forced_compare_saves_and_names_the_corrections_it_replaces(runtime, capsys):
    """docs/specs/manual-corrections-exchange.md section 9: the new result starts without the analyst's corrections,
    so they are saved under its run directory and the command says how many and where."""
    root, _, flags = runtime
    assert run(['compare', root, *flags], capsys)[0] == 0
    with ProjectService.open(root) as service:
        [match] = service.project.matches
        service.correct_match(match.id, [match.older[0].id], [match.newer[0].id], 'unchanged', 'checked by hand')
    code, doc, _ = jrun(['compare', root, *flags, '--force'], capsys)
    saved = doc['result']['superseded_corrections']
    assert code == 0 and (saved['corrections'], saved['reviewed_matches']) == (1, 0)
    assert saved['path'] == f'runs/{doc["result"]["run_id"]}/superseded-corrections.json'
    assert json.loads((root / saved['path']).read_text(encoding='ascii'))['corrections'][0]['note'] == 'checked by hand'
    assert len(doc['warnings']) == 1 and saved['path'] in doc['warnings'][0]
    assert not any(m.manual for m in runs_of(root).matches)


def test_a_forced_compare_says_where_the_notes_are(runtime, capsys):
    """Section 10 of the same specification: the same function pair of the new result has the note."""
    root, _, flags = runtime
    assert run(['compare', root, *flags], capsys)[0] == 0
    with ProjectService.open(root) as service:
        service.annotate(service.project.matches[0].id, 'checked by hand')
    code, doc, _ = jrun(['compare', root, *flags, '--force'], capsys)
    assert code == 0 and doc['warnings'] == [] and doc['result']['notes'] == {
        'on_replaced_matches': 1, 'on_the_same_pair': 1, 'without_a_current_function': 0, 'with_a_function_again': 0}
    code, out, _ = run(['compare', root, *flags, '--force'], capsys)
    assert 'notes on the replaced matches: 1; on the same function pair of the new result: 1' in out


def test_a_forced_compare_says_when_the_saved_corrections_cannot_be_imported(runtime, capsys, monkeypatch):
    root, _, flags = runtime
    assert run(['compare', root, *flags], capsys)[0] == 0
    with ProjectService.open(root) as service:
        [match] = service.project.matches
        service.review_match(match.id, 'accepted')
    monkeypatch.setattr('patchtrace.corrections_exchange.import_capacity', lambda project: 0)
    code, doc, _ = jrun(['compare', root, *flags, '--force'], capsys)
    assert code == 0 and doc['result']['superseded_corrections']['reviewed_matches'] == 1
    assert 'does not accept a project snapshot over 16 MiB' in doc['warnings'][0]


def test_a_failed_forced_compare_keeps_the_committed_result(runtime, capsys):
    """A forced run that fails is recorded beside the committed result: that run, its raw file, its matches and the
    project revision are untouched, and the committed run stays the current one."""
    root, package, flags = runtime
    assert run(['compare', root, *flags], capsys)[0] == 0
    committed = runs_of(root)
    [kept] = committed.runs
    raw = (root / kept.raw_path).read_bytes()
    write_backend(package, 'sys.exit(7)\n')
    code, doc, _ = jrun(['compare', root, *flags, '--force'], capsys)
    assert code == 3 and doc['status'] == 'failed' and doc['result']['forced'] is True
    after = runs_of(root)
    assert [r.status for r in after.runs] == ['completed', 'failed']
    assert after.runs[0] == kept and (root / kept.raw_path).read_bytes() == raw
    assert after.revision == committed.revision and after.matches == committed.matches
    code, listing, _ = run(['project', 'runs', root, '--json'], capsys)
    listed = json.loads(listing)['result']
    assert code == 0 and listed['latest_completed'] == kept.id
    assert [row['current'] for row in listed['runs']] == [False, True]


def test_a_cancelled_forced_compare_keeps_the_committed_result(runtime, capsys, monkeypatch):
    root, _, flags = runtime
    assert run(['compare', root, *flags], capsys)[0] == 0
    committed = runs_of(root)
    original = threading.Event

    class Preset(original):
        def __init__(self):
            super().__init__()
            self.set()
    monkeypatch.setattr(cli.threading, 'Event', Preset)
    code, doc, _ = jrun(['compare', root, *flags, '--force'], capsys)
    assert code == 5 and doc['status'] == 'cancelled' and doc['result']['forced'] is True
    after = runs_of(root)
    assert [r.status for r in after.runs] == ['completed', 'cancelled']
    assert after.runs[0] == committed.runs[0] and after.revision == committed.revision
    assert after.matches == committed.matches


def test_a_backend_that_raises_exits_3_with_a_json_envelope_and_records_nothing(runtime, capsys, monkeypatch):
    root, _, flags = runtime
    before = tree(root)

    def broken(*args, **kwargs):
        raise RuntimeError('backend exploded')
    monkeypatch.setattr(backend, 'run_comparison', broken)
    code, out, err = run(['compare', root, *flags, '--json'], capsys)
    assert code == 3 and out.count('\n') == 1
    doc = json.loads(out)
    assert doc['command'] == 'compare' and doc['status'] == 'failed' and doc['result'] is None
    assert doc['error'] == 'RuntimeError: backend exploded' and 'Traceback' not in err
    assert tree(root) == before and runs_of(root).runs == []


def test_a_forced_compare_after_an_explicit_swap_hands_the_backend_the_swapped_sides(runtime, capsys):
    """Orientation is explicit: the backend receives the project's current older file first, so after
    `project swap --confirm` the raw result records the exchanged pair, and compare never swaps on its own."""
    root, _, flags = runtime
    with ProjectService.open(root, maintenance=False) as service:
        before = {a.side: a.sha256 for a in service.project.artifacts}
    assert run(['compare', root, *flags], capsys)[0] == 0
    [first] = runs_of(root).runs
    assert json.loads((root / first.raw_path).read_text(encoding='utf-8'))['old_meta']['SHA256'] == before['older']
    assert run(['project', 'swap', root, '--confirm'], capsys)[0] == 0
    code, doc, _ = jrun(['compare', root, *flags, '--force'], capsys)
    assert code == 0 and doc['result']['ran'] is True
    second = runs_of(root).runs[1]
    raw = json.loads((root / second.raw_path).read_text(encoding='utf-8'))
    assert raw['old_meta']['SHA256'] == before['newer'] and raw['new_meta']['SHA256'] == before['older']
    with ProjectService.open(root, maintenance=False) as service:
        assert {a.side: a.sha256 for a in service.project.artifacts} == {'older': before['newer'],
                                                                          'newer': before['older']}


# --- preflight: exit 2 before anything is written -----------------------------------------------------------

def _bad_flags(tmp: Path, good: list[str]) -> dict[str, tuple[list[str], str]]:
    python, ghidra = good[1], good[3]
    return {
        'python-missing': (['--python', str(tmp / 'no-python'), '--ghidra-dir', ghidra], 'PT-BACKEND: select the '
                           'absolute path to an installed external Python executable'),
        'python-relative': (['--python', 'python3', '--ghidra-dir', ghidra], 'PT-BACKEND: select the absolute path'),
        'ghidra-not-a-root': (['--python', python, '--ghidra-dir', str(tmp)],
                              'PT-BACKEND: Ghidra/application.properties is missing'),
        'no-python-flag': (['--ghidra-dir', ghidra], '--python'),
        'no-ghidra-flag': (['--python', python], '--ghidra-dir'),
        'timeout-too-small': ([*good, '--timeout', '9'], '--timeout must be between 10 and 86400 seconds'),
        'timeout-too-large': ([*good, '--timeout', '86401'], '--timeout must be between 10 and 86400 seconds'),
        'online-without-consent': ([*good, '--symbols', 'online'], 'PT-SYMBOL-NETWORK-REFUSED'),
        'symbol-dir-without-local': ([*good, '--symbol-dir', str(tmp)], 'PT-SYMBOL-MODE'),
    }


BAD_FLAG_CASES = ('python-missing', 'python-relative', 'ghidra-not-a-root', 'no-python-flag', 'no-ghidra-flag',
                  'timeout-too-small', 'timeout-too-large', 'online-without-consent', 'symbol-dir-without-local')


@pytest.mark.parametrize('case', BAD_FLAG_CASES, ids=list(BAD_FLAG_CASES))
def test_an_invalid_runtime_exits_2_before_anything_is_written(case, runtime, capsys, monkeypatch):
    root, _, good = runtime
    flags, message = _bad_flags(root.parent, good)[case]
    monkeypatch.setattr(backend, 'run_comparison', lambda *a, **k: pytest.fail('the backend must not start'))
    before = tree(root)
    code, out, err = run(['compare', root, *flags, '--json'], capsys)
    doc = json.loads(out)
    assert code == 2 and doc['status'] == 'failed' and message in doc['error'] and 'Traceback' not in err
    assert tree(root) == before and not (root / 'runs').exists() and runs_of(root).runs == []


def test_a_refused_compare_does_not_even_open_the_project(runtime, capsys):
    root, _, good = runtime
    lock = (root / LOCK).read_bytes()
    assert run(['compare', root, '--python', 'python3', '--ghidra-dir', good[3]], capsys)[0] == 2
    assert (root / LOCK).read_bytes() == lock  # every opener rewrites the lock file; this one never opened


def test_a_project_held_open_elsewhere_exits_3_and_names_the_lock(runtime, capsys):
    root, _, flags = runtime
    before = tree(root)
    holder = ProjectService.open(root)
    try:
        code, doc, err = jrun(['compare', root, *flags], capsys)
    finally:
        holder.close()
    assert code == 3 and doc['status'] == 'failed'
    assert doc['error'].startswith('PT-STORAGE: project is locked by another writer or lock is inaccessible')
    assert LOCK in doc['error'] and 'Traceback' not in err and tree(root) == before


def test_a_path_that_is_not_a_project_exits_2(runtime, capsys):
    root, _, flags = runtime
    code, doc, _ = jrun(['compare', root.parent / 'absent', *flags], capsys)
    assert code == 2 and doc['error'] == 'PT-STORAGE: project directory does not exist'


# --- one source of truth with `series create --run` ---------------------------------------------------------

def _comparable(project) -> dict:
    """What a recorded project must share between the two paths: everything but ids and timestamps."""
    return {'revision': project.revision,
            'runs': [(r.status, r.backend, r.backend_version, r.settings, r.raw_sha256,
                      (r.raw_path or '').replace(r.id, '<id>'), r.error) for r in project.runs],
            'matches': [(m.category, m.match_types, m.quality, [f.name for f in m.older], [f.name for f in m.newer],
                         [f.code for f in m.older + m.newer]) for m in project.matches]}


@pytest.mark.parametrize('body', [FAKE_GHIDRIFF, 'sys.exit(7)\n', FOREIGN_RESULT],
                         ids=['completed', 'backend-failure', 'rejected-result'])
def test_compare_records_what_the_series_pair_runner_records(body, fake_runtime, capsys):  # noqa: F811
    tmp, package, _, config = fake_runtime
    write_backend(package, body)
    via_series, via_compare = new_project(tmp, 'a'), new_project(tmp, 'b')
    series_config = backend.BackendConfig(python_executable=config.python_executable, ghidra_dir=config.ghidra_dir,
                                          timeout_seconds=3600, allow_symbol_downloads=False, symbol_mode='off',
                                          symbol_pdb_dirs=(), cache_dir='')
    error = series_run.run_pair(series_config, via_series, threading.Event())
    code, doc, _ = jrun(['compare', via_compare, '--python', config.python_executable, '--ghidra-dir',
                         config.ghidra_dir], capsys)
    assert (code == 0) == (error is None)
    assert _comparable(runs_of(via_compare)) == _comparable(runs_of(via_series))
    kept = [[p.name.startswith('quarantine-') for p in (root / 'runs').iterdir()] for root in (via_compare, via_series)]
    assert kept[0] == kept[1] == [error is not None]  # one run directory each, quarantined alike
    if error is not None:
        assert doc['result']['error'] == error


def test_compare_builds_the_backend_config_exactly_as_series_create_run_does(runtime, tmp_path, capsys,
                                                                            monkeypatch):
    root, _, flags = runtime
    pdbs = tmp_path / 'pdbs'
    pdbs.mkdir()
    shared = [*flags, '--timeout', '120', '--cache-dir', tmp_path / 'raw-cache', '--symbols', 'local',
              '--symbol-dir', pdbs]
    seen = {}
    monkeypatch.setattr(series_run, 'run_pair', lambda config, path, cancel: seen.setdefault('series', config) and None)

    def record(config, *rest):
        seen['compare'] = config
        raise RuntimeError('stop here')
    monkeypatch.setattr(backend, 'run_comparison', record)
    builds = []
    for index in range(3):
        builds.append(tmp_path / f'b{index}.dll')
        builds[-1].write_bytes(synthetic_pe(index + 2))
    assert run(['series', 'create', '--builds', *builds, '--root', tmp_path / 'series', '--run', *shared],
               capsys)[0] == 0
    assert run(['compare', root, *shared], capsys)[0] == 3  # the stand-in raised: reported, never a traceback
    assert seen['compare'] == seen['series'] and seen['compare'].timeout_seconds == 120
    assert seen['compare'].symbol_mode == 'local' and seen['compare'].cache_dir == str((tmp_path / 'raw-cache').resolve())


# --- import cleanliness -------------------------------------------------------------------------------------

def test_the_compare_verb_never_imports_qt(tmp_path):
    ghidra = tmp_path / 'ghidra'
    (ghidra / 'Ghidra').mkdir(parents=True)
    (ghidra / 'Ghidra' / 'application.properties').write_text('application.version=12.0.4', encoding='utf-8')
    root = tmp_path / 'demo'
    code = ('import sys\nfrom patchtrace import backend, cli\n'
            'def no_probe(*_):\n    raise RuntimeError("PT-BACKEND: dependency probe disabled in this test")\n'
            'backend._probe_backend = no_probe\n'
            f'made = cli.main(["project", "sample", "--project", {str(root)!r}])\n'
            f'flags = ["--python", sys.executable, "--ghidra-dir", {str(ghidra)!r}]\n'
            f'noop = cli.main(["compare", {str(root)!r}, *flags])\n'
            f'failed = cli.main(["compare", {str(root)!r}, *flags, "--force", "--json"])\n'
            'import patchtrace.compare_cli\n'
            'bad = sorted(m for m in sys.modules if m.startswith(("PySide6", "patchtrace.ui")))\n'
            'print([made, noop, failed], bad, file=sys.stderr)')
    result = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, timeout=120,
                            env=dict(os.environ, PYTHONPATH=str(SRC)))
    assert result.returncode == 0, result.stderr
    assert result.stderr.strip().splitlines()[-1] == '[0, 0, 3] []'
    doc = json.loads(result.stdout.strip().splitlines()[-1])
    assert doc['command'] == 'compare' and doc['result']['error_code'] == 'PT-BACKEND'


@pytest.mark.parametrize('failure', [KeyboardInterrupt, OSError])
def test_interrupt_between_database_commit_and_service_assignment_keeps_output(runtime, capsys, monkeypatch, failure):
    from patchtrace.persistence import ProjectStore
    root, _, flags = runtime
    original = ProjectStore.save

    def commit_then_interrupt(store, candidate):
        original(store, candidate)
        raise failure()

    monkeypatch.setattr(ProjectStore, 'save', commit_then_interrupt)
    code, doc, _ = jrun(['compare', root, *flags], capsys)
    assert code == (5 if failure is KeyboardInterrupt else 3)
    assert doc['status'] == ('cancelled' if failure is KeyboardInterrupt else 'failed')
    project = runs_of(root)
    assert len(project.runs) == 1 and project.runs[0].status == 'completed'
    assert (root / project.runs[0].raw_path).is_file()
    assert not list((root / 'runs').glob('quarantine-*'))


@pytest.mark.parametrize('failure', ['unsaved', 'refused', 'committed'])
def test_series_pair_runs_keep_their_reason_when_the_project_cannot_be_saved(failure, fake_runtime, tmp_path, capsys,  # noqa: F811
                                                                           monkeypatch):
    """`series create --run`: each pair shows its own reason and the later pairs still run."""
    tmp, package, _, config = fake_runtime
    write_backend(package, FAKE_GHIDRIFF if failure != 'unsaved' else
                  'print("java.io.IOException: No space left on device")\nsys.exit(1)\n')
    builds = []
    for index in range(3):
        builds.append(tmp_path / f'build{index}.dll')
        builds[-1].write_bytes(synthetic_pe(index))
    full_disk(monkeypatch, save=failure != 'committed')
    apply = ProjectService.apply_import

    def refuse(self, prepared):
        if failure == 'committed':
            apply(self, prepared)
        raise ValueError('PT-STORAGE: project save failed; prior snapshot retained')
    if failure != 'unsaved':
        monkeypatch.setattr(ProjectService, 'apply_import', refuse)
    code = cli.main([str(a) for a in ('series', 'create', '--builds', *builds, '--root', tmp / 'series', '--run',
                                      '--python', config.python_executable, '--ghidra-dir', config.ghidra_dir,
                                      '--json')])
    doc = json.loads(capsys.readouterr().out)
    shown = [w for w in doc['warnings'] if w.startswith('pair-') and ': PT-' in w]
    assert code == 3 and doc['status'] == 'partial' and len(shown) == 2, doc
    assert all('\n' not in w for w in shown)
    pairs = [tmp / 'series' / pair['path'] for pair in doc['result']['pair_projects']]
    if failure == 'committed':   # the output of a committed run is evidence: it is never moved
        for root in pairs:
            [recorded] = runs_of(root).runs
            assert recorded.status == 'completed' and (root / recorded.raw_path).is_file()
    else:
        reason = 'PT-BACKEND' if failure == 'unsaved' else 'PT-STORAGE: project save failed'
        assert all(reason in w and 'could not be recorded' in w for w in shown)
        for root in pairs:
            assert [p.name.startswith('quarantine-') for p in (root / 'runs').iterdir()] == [True]


# --- the bundled runtime next to PatchTrace, given by its own paths -----------------------------------------

@pytest.fixture
def bundled(tmp_path, monkeypatch):
    """The bundle, the flags that name it, and what was started with which Java (nothing really starts)."""
    ref = bundle_next_to(tmp_path / 'app')
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(tmp_path / 'app'))
    started = []

    def popen(argv, **kwargs):
        started.append((argv[0], kwargs['env'].get('JAVA_HOME_OVERRIDE')))
        raise OSError('no process in this test')
    monkeypatch.setattr(jobs.subprocess, 'Popen', popen)
    return ref, ['--python', ref.python, '--ghidra-dir', ref.ghidra], started


def series_create_run(tmp_path, flags, capsys):
    builds = []
    for index in range(3):
        builds.append(tmp_path / f'b{index}.dll')
        builds[-1].write_bytes(synthetic_pe(index + 2))
    code, out, err = run(['series', 'create', '--builds', *builds, '--root', tmp_path / 'series', '--run',
                          *flags, '--json'], capsys)
    pairs = [p for p in (tmp_path / 'series').iterdir() if p.is_dir()]
    return code, json.loads(out) if out else None, err, pairs


GONE = {**DAMAGE, 'no-python': 'PT-BUNDLE-MISSING', 'no-folder': 'PT-BUNDLE-MISSING'}
WAY_OUT = 'extract the complete ZIP again'


def damage_or_remove(ref, damage, aside: Path) -> None:
    if damage == 'no-python':
        ref.python.unlink()
    elif damage == 'no-folder':
        ref.root.rename(aside)
    else:
        damage_bundle(ref, damage)


@pytest.mark.parametrize('damage', GONE)
def test_a_damaged_bundled_runtime_is_refused_and_named(bundled, tmp_path, capsys, damage):
    ref, flags, started = bundled
    root = new_project(tmp_path)
    before = tree(root)
    damage_or_remove(ref, damage, tmp_path / 'aside')
    code, doc, err = jrun(['compare', root, *flags], capsys)
    assert not started and code == 2 and doc['status'] == 'failed'
    assert doc['error'].startswith(GONE[damage] + ':') and doc['error'].endswith(WAY_OUT)
    assert GONE[damage] in err and tree(root) == before and not runs_of(root).runs


@pytest.mark.parametrize('damage', GONE)
def test_a_series_run_names_a_damaged_bundle_for_every_pair(bundled, tmp_path, capsys, damage):
    ref, flags, started = bundled
    damage_or_remove(ref, damage, tmp_path / 'aside')
    code, doc, _, pairs = series_create_run(tmp_path, flags, capsys)
    assert not started and code == 3 and doc['status'] == 'partial' and len(pairs) == 2
    said = [w for w in doc['warnings'] if f': {GONE[damage]}: ' in w and w.endswith(WAY_OUT)]
    assert len(said) == 2 and not any(runs_of(pair).runs for pair in pairs)


def test_an_intact_bundled_runtime_is_started_in_its_own_mode(bundled, tmp_path, capsys):
    ref, flags, started = bundled
    code, doc, _ = jrun(['compare', new_project(tmp_path), *flags], capsys)
    assert code == 3 and doc['result']['status'] == 'failed'      # the stand-in for a start raised
    assert started and set(started) == {(str(ref.python), str(ref.java_home))}
    started.clear()
    assert series_create_run(tmp_path, flags, capsys)[0] == 3
    assert len(started) == 2 and set(started) == {(str(ref.python), str(ref.java_home))}


def test_a_damaged_bundle_is_no_matter_when_nothing_would_run(runtime, tmp_path, monkeypatch, capsys):
    root, _, flags = runtime
    assert run(['compare', root, *flags], capsys)[0] == 0
    ref = bundle_next_to(tmp_path / 'app')
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(tmp_path / 'app'))
    damage_bundle(ref, 'cut-jar')
    code, doc, _ = jrun(['compare', root, '--python', ref.python, '--ghidra-dir', ref.ghidra], capsys)
    assert code == 0 and doc['result']['ran'] is False
    code, doc, _ = jrun(['compare', root, '--force', *flags], capsys)       # another runtime than the bundle
    assert code == 0 and doc['result']['ran'] is True


@pytest.mark.parametrize('name', ['JAVA_HOME', 'PATH'])
def test_an_own_runtime_is_refused_when_its_java_is_the_one_of_a_damaged_bundle(runtime, tmp_path, monkeypatch,
                                                                                capsys, name):
    """Neither verb has a flag for Java: it comes from the environment, here from the bundle."""
    root, _, flags = runtime
    ref = bundle_next_to(tmp_path / 'app')
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(tmp_path / 'app'))
    lead_to_bundled_java(monkeypatch, ref, name)
    assert run(['compare', root, *flags], capsys)[0] == 0        # intact: started as before
    before = tree(root)
    damage_bundle(ref, 'cut-jar')
    code, doc, err = jrun(['compare', root, '--force', *flags], capsys)
    assert code == 2 and doc['status'] == 'failed' and tree(root) == before
    assert doc['error'].startswith('PT-BUNDLE-SIZE: ') and doc['error'].endswith(WAY_OUT)
    assert f'({name} leads to the Java of the bundled runtime)' in doc['error'] and 'PT-BUNDLE-SIZE' in err
    code, doc, _, pairs = series_create_run(tmp_path, flags, capsys)
    assert code == 3 and sum('PT-BUNDLE-SIZE: ' in w and w.endswith(WAY_OUT) for w in doc['warnings']) == 2
    assert len(pairs) == 2 and not any(runs_of(pair).runs for pair in pairs)


def test_a_relative_bundle_directory_starts_the_bundle_that_absolute_flags_name(bundled, tmp_path, monkeypatch, capsys):
    ref, flags, started = bundled
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', 'app')
    code, doc, _ = jrun(['compare', new_project(tmp_path), *flags], capsys)
    assert started and set(started) == {(str(ref.python), str(ref.java_home))}, doc


@pytest.mark.parametrize('verb', ['compare', 'series'])
def test_a_cancel_during_the_bundle_check_records_nothing(bundled, tmp_path, monkeypatch, capsys, verb):
    ref, flags, started = bundled
    root = new_project(tmp_path)

    def interrupted(*args, cancel, **kwargs):
        cancel.set()
        raise BundleCancelled()
    monkeypatch.setattr(runtime_discovery, 'check_bundle', interrupted)
    if verb == 'compare':
        code, doc, _ = jrun(['compare', root, *flags], capsys)
        pairs = [root]
    else:
        code, doc, _, pairs = series_create_run(tmp_path, flags, capsys)
    assert code == 5 and doc['status'] == 'cancelled' and not started
    assert not any(runs_of(pair).runs for pair in pairs)
