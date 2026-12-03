"""Offscreen New Project action with a real worker, authored PE files and SQLite."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event, get_ident

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from patchtrace.input_readers import InputReadError
from patchtrace.persistence import ProjectLock, ProjectStore
from patchtrace.sample import synthetic_pe
from patchtrace.service import ProjectService
from patchtrace.ui import MainWindow, NewProjectDialog


@dataclass
class Creation:
    window: MainWindow
    previous: ProjectService
    pair: tuple[Path, Path]
    root: Path
    errors: list[str] = field(default_factory=list)
    reached: Event = field(default_factory=Event)
    resume: Event = field(default_factory=Event)

    def pause(self):
        self.reached.set()
        if not self.resume.wait(15):
            raise RuntimeError('test did not release the creation worker')

    def finish(self, qtbot):
        self.resume.set()
        qtbot.waitUntil(lambda: self.window.worker is None, timeout=5000)

    def assert_previous_selected(self):
        assert self.window.service is self.previous
        assert self.previous.store.load().id == self.previous.project.id
        assert self.window.settings.value('recent/project') == str(self.previous.root)
        assert self.window.settings.value('recent/projects', type=list) == [str(self.previous.root)]


@pytest.fixture
def creation(qtbot, tmp_path, monkeypatch):
    window = MainWindow(settings=QSettings(str(tmp_path / 'ui.ini'), QSettings.Format.IniFormat),
                        profile_directory=tmp_path / 'profiles')
    previous = ProjectService.sample(tmp_path / 'previous')
    window.set_service(previous)
    pair = (tmp_path / 'older.sys', tmp_path / 'newer.sys')
    for index, path in enumerate(pair):
        path.write_bytes(synthetic_pe(index))
    operation = Creation(window, previous, pair, tmp_path / 'project')

    def accept(dialog):
        dialog.older.setText(str(pair[0]))
        dialog.newer.setText(str(pair[1]))
        dialog.root.setText(str(operation.root))
        dialog.accept()
        return dialog.result()

    def finish_before_close(view):
        operation.resume.set()
        if worker := view.worker:
            assert worker.wait(5000), 'creation worker survived test cleanup'
        QApplication.processEvents()

    monkeypatch.setattr(NewProjectDialog, 'exec', accept)
    monkeypatch.setattr(window, 'show_error', operation.errors.append)
    qtbot.addWidget(window, before_close_func=finish_before_close)
    window.show()
    return operation


def pause_during_newer_read(creation, monkeypatch):
    original_open = Path.open

    class Reader:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *exc):
            return self.stream.__exit__(*exc)

        def __getattr__(self, name):
            return getattr(self.stream, name)

        def read(self, count=-1):
            data = self.stream.read(count)
            if not creation.reached.is_set():
                assert data
                creation.pause()
            return data

    def open_file(path, mode='r', *args, **kwargs):
        stream = original_open(path, mode, *args, **kwargs)
        return Reader(stream) if path == creation.pair[1] and mode == 'rb' else stream

    monkeypatch.setattr(Path, 'open', open_file)


@pytest.mark.parametrize('phase', ['before-store', 'newer-read', 'precommit'])
def test_cancel_before_commit_rolls_back_and_keeps_current_project(creation, qtbot, monkeypatch, phase):
    root, window = creation.root, creation.window
    original_inputs = tuple(path.read_bytes() for path in creation.pair)
    if phase == 'before-store':
        original_create = ProjectService.create

        def create(cls, *args, **kwargs):
            creation.pause()
            return original_create(*args, **kwargs)

        monkeypatch.setattr(ProjectService, 'create', classmethod(create))
    elif phase == 'newer-read':
        pause_during_newer_read(creation, monkeypatch)
    else:
        original_prune = ProjectStore._prune_history

        def prune(store, digest, project_id):
            original_prune(store, digest, project_id)
            assert store.connection.in_transaction
            assert store.connection.execute('SELECT COUNT(*) FROM current_snapshot').fetchone() == (1,)
            assert store.connection.execute('SELECT COUNT(*) FROM history').fetchone() == (1,)
            creation.pause()

        monkeypatch.setattr(ProjectStore, '_prune_history', prune)
    window.new_action.trigger()
    qtbot.waitUntil(creation.reached.is_set, timeout=5000)
    lock = root / '.patchtrace.lock'
    lock_before = lock.stat() if phase != 'before-store' else None
    assert window.cancel_action.isEnabled()
    window.cancel_action.trigger()
    assert window.job_label.text().startswith('Cancelling') and not window.cancel_action.isEnabled()
    creation.finish(qtbot)

    assert window.job_label.text() == 'Cancelled · project creation stopped'
    assert creation.errors == []
    creation.assert_previous_selected()
    assert tuple(path.read_bytes() for path in creation.pair) == original_inputs
    if phase == 'before-store':
        assert not root.exists()
    else:
        assert list(root.iterdir()) == [lock]
        ProjectLock(root).close()
        assert (lock.stat().st_dev, lock.stat().st_ino) == (lock_before.st_dev, lock_before.st_ino)


def test_cancel_retains_cleanup_diagnostic_without_a_modal(creation, qtbot, monkeypatch):
    pause_during_newer_read(creation, monkeypatch)
    original_unlink = Path.unlink

    def unlink(path, *args, **kwargs):
        if creation.reached.is_set() and path.parent == creation.root / 'artifacts' and path.name.startswith('.input-'):
            raise OSError('untrusted secondary error detail')
        return original_unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'unlink', unlink)
    creation.window.new_action.trigger()
    qtbot.waitUntil(creation.reached.is_set, timeout=5000)
    creation.window.cancel_action.trigger()
    creation.finish(qtbot)

    assert creation.window.job_label.text() == 'Cancelled · project creation stopped'
    assert creation.errors == []
    log = creation.window.logs.toPlainText()
    assert 'Creation cleanup reported a problem. Staged files or resources may remain.' in log
    assert 'untrusted secondary error detail' not in log
    assert list((creation.root / 'artifacts').glob('.input-*'))
    creation.assert_previous_selected()


def test_success_reopens_on_gui_thread_after_worker_close(creation, qtbot, monkeypatch):
    closed = []
    gui_thread = get_ident()
    original_close, original_open = ProjectService.close, ProjectService.open

    def close(service):
        original_close(service)
        if service.root == creation.root:
            closed.append(get_ident())

    def open_project(cls, root, **kwargs):
        assert len(closed) == 1 and closed[0] != gui_thread and get_ident() == gui_thread
        return original_open(root, **kwargs)

    monkeypatch.setattr(ProjectService, 'close', close)
    monkeypatch.setattr(ProjectService, 'open', classmethod(open_project))
    creation.window.new_action.trigger()
    creation.finish(qtbot)

    assert creation.errors == []
    assert creation.window.service.root == creation.root
    assert creation.window.service.store.load().id == creation.window.project.id
    assert creation.window.settings.value('recent/project') == str(creation.root)
    with pytest.raises(ValueError, match='closed'):
        creation.previous.store._check_open()


def test_late_cancel_retains_committed_project_without_adopting(creation, qtbot, monkeypatch):
    original_save = ProjectStore.save

    def save(store, project, **kwargs):
        saved = original_save(store, project, **kwargs)
        assert not store.connection.in_transaction
        creation.pause()
        return saved

    monkeypatch.setattr(ProjectStore, 'save', save)
    creation.window.new_action.trigger()
    qtbot.waitUntil(creation.reached.is_set, timeout=5000)
    creation.window.cancel_action.trigger()
    creation.finish(qtbot)

    assert creation.window.job_label.text() == 'Cancelled · created project retained without opening'
    assert str(creation.root) in creation.window.logs.toPlainText()
    assert creation.errors == []
    creation.assert_previous_selected()
    with ProjectService.open(creation.root, maintenance=False) as reopened:
        assert [a.sha256 for a in reopened.project.artifacts] == [
            hashlib.sha256(path.read_bytes()).hexdigest() for path in creation.pair]


@pytest.mark.parametrize('error_kind', ['storage', 'other-input-stop', 'close'])
def test_cancel_does_not_hide_primary_error(creation, qtbot, monkeypatch, error_kind):
    window = creation.window
    error = InputReadError('limited') if error_kind == 'other-input-stop' else OSError(f'{error_kind} failed')
    if error_kind == 'close':
        original_close = ProjectService.close

        def close(service):
            original_close(service)
            if service.root == creation.root and not creation.reached.is_set():
                creation.pause()
                raise error

        monkeypatch.setattr(ProjectService, 'close', close)
    else:
        def prune(store, digest, project_id):
            creation.pause()
            raise error

        monkeypatch.setattr(ProjectStore, '_prune_history', prune)
    window.new_action.trigger()
    qtbot.waitUntil(creation.reached.is_set, timeout=5000)
    window.cancel_action.trigger()
    creation.finish(qtbot)

    assert creation.errors == [str(error)]
    creation.assert_previous_selected()
    if error_kind == 'close':
        with ProjectService.open(creation.root, maintenance=False) as reopened:
            assert len(reopened.project.artifacts) == 2
    else:
        assert [entry.name for entry in creation.root.iterdir()] == ['.patchtrace.lock']


def test_window_close_waits_for_creation_rollback(creation, qtbot, monkeypatch):
    pause_during_newer_read(creation, monkeypatch)
    view = creation.window
    view.new_action.trigger()
    qtbot.waitUntil(creation.reached.is_set, timeout=5000)
    assert not view.close()
    assert view.isVisible() and view.worker.cancel.is_set()
    creation.assert_previous_selected()
    creation.finish(qtbot)

    assert not view.isVisible() and view.service is None
    assert creation.errors == []
    assert [entry.name for entry in creation.root.iterdir()] == ['.patchtrace.lock']
    with ProjectService.open(creation.previous.root, maintenance=False) as reopened:
        assert reopened.project.id == creation.previous.project.id
