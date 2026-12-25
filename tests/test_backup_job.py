"""The project backup runs as a cancellable worker job (architecture.md, persistence)."""
from __future__ import annotations

import os
import threading

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QFileDialog

from patchtrace import backup_job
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
