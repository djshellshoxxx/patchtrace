"""The project backup runs as a cancellable worker job (architecture.md, persistence)."""
from __future__ import annotations

import hashlib
import os
import threading

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QFileDialog

from patchtrace import backup_job, persistence
from patchtrace.models import AnalysisRun
from patchtrace.service import ProjectService
from patchtrace.ui import MainWindow


@pytest.fixture
def service(tmp_path):
    with ProjectService.sample(tmp_path / 'sample') as current:
        yield current


@pytest.fixture
def window(qtbot, tmp_path, monkeypatch):
    service = ProjectService.sample(tmp_path / 'sample')
    view = MainWindow(service, QSettings(str(tmp_path / 'ui.ini'), QSettings.Format.IniFormat))
    qtbot.addWidget(view)
    view.errors = []
    monkeypatch.setattr(view, 'show_error', view.errors.append)
    view.show()
    yield view
    if view.worker:
        view.cancel_job()
        qtbot.waitUntil(lambda: view.worker is None, timeout=10000)
    view.close()


def run_backup(service, destination, cancel=None, on_stage=None):
    events = []

    def event(value):
        events.append(value)
        if on_stage and isinstance(value, str):
            on_stage(value)

    write = service.prepare_backup(destination)
    result, failure = [], []

    def work():
        try:
            result.append(backup_job.run(write, cancel or threading.Event(), event))
        except Exception as exc:
            failure.append(exc)

    thread = threading.Thread(target=work)
    thread.start()
    thread.join(30)
    if failure:
        raise failure[0]
    return result[0], [e for e in events if isinstance(e, str)]


def test_backup_runs_on_another_thread_with_stage_text(service, tmp_path):
    destination, stages = run_backup(service, tmp_path / 'copy')
    assert destination == (tmp_path / 'copy').resolve()
    assert stages[0] == 'Copying the project database' and 'Copying artifacts' in stages
    assert stages[-2:] == ['Verifying the copy', 'Publishing the backup']
    with ProjectService.open(destination) as copy:
        assert copy.project == service.project


@pytest.mark.parametrize('stage', ['Copying the project database', 'Copying artifacts', 'Publishing the backup'])
def test_cancelled_backup_removes_its_staging_folder(service, tmp_path, stage):
    cancel = threading.Event()
    result, _ = run_backup(service, tmp_path / 'out' / 'copy', cancel,
                           lambda value: cancel.set() if value == stage else None)
    assert result is None and list((tmp_path / 'out').iterdir()) == []
    assert service.backup(tmp_path / 'out' / 'later')   # the service is still usable


@pytest.fixture
def parses(monkeypatch):
    """True for every read of a whole stored snapshot on the thread that owns the project."""
    calls, real = [], persistence.strict_json

    def counted(payload):
        calls.append(threading.current_thread() is threading.main_thread())
        return real(payload)

    monkeypatch.setattr(persistence, 'strict_json', counted)
    return calls


def test_the_owner_does_not_load_its_own_committed_project_again(service, tmp_path, parses):
    service.annotate(service.project.matches[0].id, 'saved before the backup')
    project = service.project
    parses.clear()
    destination, _ = run_backup(service, tmp_path / 'copy')
    assert parses == [False, False]   # the source before the copy, then the copy
    assert service.project is project == service.store.load()
    with ProjectService.open(destination) as copy:
        assert copy.project == project


def test_an_interrupted_run_is_still_recovered_and_committed_before_the_copy(service, tmp_path):
    candidate = service.project.model_copy(deep=True)
    candidate.runs.append(AnalysisRun(status='running'))
    service._commit(candidate)
    destination, _ = run_backup(service, tmp_path / 'copy')
    assert service.project.runs[-1].status == 'failed' and service.project == service.store.load()
    with ProjectService.open(destination) as copy:
        assert copy.project == service.project


def test_a_snapshot_that_the_open_project_does_not_stand_for_is_loaded_by_the_owner(service, tmp_path):
    """The project lock rules it out; the hash of the stored text decides, not that assumption."""
    other = service.project.model_copy(update={'name': 'written by something else'})
    payload = other.model_dump_json()
    service.store.connection.execute('UPDATE current_snapshot SET payload=?, sha256=?',
                                     (payload, hashlib.sha256(payload.encode()).hexdigest()))
    service.store.connection.commit()
    destination, _ = run_backup(service, tmp_path / 'copy')
    assert service.project == other
    with ProjectService.open(destination) as copy:
        assert copy.project == other


def damage(service, what):
    if what == 'payload':
        service.store.connection.execute("UPDATE current_snapshot SET payload=replace(payload, 'sample', 'simple')")
        service.store.connection.commit()
        return 'snapshot hash failed'
    path = service.root / service.project.artifacts[0].relative_path
    path.chmod(0o600)
    path.unlink()
    return 'immutable input is missing'


@pytest.mark.parametrize('what', ['payload', 'artifact'])
def test_a_project_that_no_longer_loads_is_not_copied_and_must_be_reopened(service, tmp_path, what):
    message = damage(service, what)
    with pytest.raises(ValueError, match=message):
        run_backup(service, tmp_path / 'out' / 'copy')
    assert not (tmp_path / 'out').exists()
    with pytest.raises(ValueError, match='PT-STORAGE:.*reopen the project before editing'):
        service.annotate(service.project.matches[0].id, 'after the failure')


def test_an_edit_before_the_job_reads_the_project_is_refused_not_mixed(service, tmp_path):
    write = service.prepare_backup(tmp_path / 'out' / 'copy')
    service.annotate(service.project.matches[0].id, 'edited before the job began')
    with pytest.raises(ValueError, match='the project changed during the backup'):
        write()
    assert not (tmp_path / 'out').exists() or not list((tmp_path / 'out').iterdir())
    service.annotate(service.project.matches[0].id, 'the service is still usable')


def test_an_edit_committed_during_a_backup_is_refused_not_mixed(service, tmp_path):
    write = service.prepare_backup(tmp_path / 'out' / 'copy')

    def checkpoint(stage):
        if stage == 'Verifying the copy':
            service.annotate(service.project.matches[0].id, 'edited mid-backup')

    with pytest.raises(ValueError, match='the project changed during the backup'):
        write(checkpoint)   # owner thread here, so the edit can commit
    assert list((tmp_path / 'out').iterdir()) == []


def test_window_backup_is_a_job_with_edit_controls_off_and_cancel(qtbot, window, tmp_path, monkeypatch):
    release, real = threading.Event(), backup_job.run

    def slow(write, cancel, event):
        release.wait(10)
        return real(write, cancel, event)

    monkeypatch.setattr(backup_job, 'run', slow)
    monkeypatch.setattr(QFileDialog, 'getExistingDirectory', lambda *a, **k: str(tmp_path / 'backups'))
    window.navigator.setCurrentRow(0)
    window.backup_project()
    assert window.worker and window.cancel_action.isEnabled()
    for control in (window.backup_action, window.export_action, window.save_action, window.note_button,
                    window.correct_button):
        assert not control.isEnabled()
    window.cancel_job()
    release.set()
    qtbot.waitUntil(lambda: window.worker is None, timeout=10000)
    assert window.job_label.text().startswith('Cancelled') and not window.errors
    assert not list((tmp_path / 'backups').glob('*'))
    window.backup_project()
    qtbot.waitUntil(lambda: window.worker is None, timeout=10000)
    assert len(list((tmp_path / 'backups').glob('patchtrace-backup-*'))) == 1
    assert 'Backup: ' in window.logs.toPlainText()


def test_closing_the_window_during_a_backup_cancels_and_closes(qtbot, window, tmp_path, monkeypatch):
    release, real = threading.Event(), backup_job.run

    def slow(write, cancel, event):
        release.wait(10)
        return real(write, cancel, event)

    monkeypatch.setattr(backup_job, 'run', slow)
    monkeypatch.setattr(QFileDialog, 'getExistingDirectory', lambda *a, **k: str(tmp_path / 'backups'))
    window.backup_project()
    window.close()
    assert window.isVisible()
    release.set()
    qtbot.waitUntil(lambda: not window.isVisible(), timeout=10000)
    assert not list((tmp_path / 'backups').glob('*'))


def test_the_window_states_a_project_that_no_longer_loads(qtbot, window, tmp_path, monkeypatch):
    monkeypatch.setattr(QFileDialog, 'getExistingDirectory', lambda *a, **k: str(tmp_path / 'backups'))
    message = damage(window.service, 'payload')
    window.backup_project()
    qtbot.waitUntil(lambda: window.worker is None and bool(window.errors), timeout=10000)
    assert len(window.errors) == 1 and message in window.errors[0]
    assert not (tmp_path / 'backups').exists() and 'Backup: ' not in window.logs.toPlainText()
    window.backup_project()   # as after any uncertain state: refused before a job starts
    assert window.worker is None and 'reopen the project before editing' in window.errors[1]
