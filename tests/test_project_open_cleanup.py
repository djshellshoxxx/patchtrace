"""An unsuccessful open must retain its failure and release only its owned store."""
from __future__ import annotations

import sqlite3
import traceback
from contextlib import contextmanager

import pytest

from patchtrace import raw_cleanup
from patchtrace.persistence import ProjectLock, ProjectStore
from patchtrace.sample import synthetic_pe
from patchtrace.service import ProjectService


def retained(root):
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in root.rglob('*')
            if path.is_file() and path.name != '.patchtrace.lock'}


@pytest.fixture
def committed(tmp_path):
    older, newer, root = tmp_path / 'older.dll', tmp_path / 'newer.dll', tmp_path / 'project'
    older.write_bytes(synthetic_pe(0))
    newer.write_bytes(synthetic_pe(1))
    with ProjectService.create(older, newer, 'retained project', root) as service:
        project_id = service.project.id
    (root / 'analyst.txt').write_bytes(b'Preserve foreign analyst evidence.')
    return root, project_id, retained(root)


@contextmanager
def opening_attempt(monkeypatch, phase, primary, cleanup='healthy', secondary=None):
    """Run actual load/SQLite/lock ownership, injecting only the selected failing boundary."""
    real_init, real_load, real_close = ProjectStore.__init__, ProjectStore.load, ProjectStore.close
    real_maintenance = raw_cleanup.cleanup_legacy_raw_duplicates
    state = {'stores': [], 'connections': [], 'closes': [], 'loads': [], 'maintenance': []}
    secondary = secondary or OSError('private close detail /secret/path')

    def stop():
        raise primary

    def initialize(store, *args, **kwargs):
        real_init(store, *args, **kwargs)
        state['stores'].append(store)
        state['connections'].append(store.connection)

    def load(store, *args, **kwargs):
        result = real_load(store, *args, **kwargs)
        state['loads'].append(store)
        if phase == 'load':
            stop()
        return result

    def close(store):
        state['closes'].append(store)
        if cleanup != 'before':
            real_close(store)
        if cleanup != 'healthy':
            raise secondary

    def maintenance(root, project):
        state['maintenance'].append((root, project))
        if phase == 'maintenance':
            stop()
        return real_maintenance(root, project)

    class OpeningService(ProjectService):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            if phase == 'service':
                stop()

    with monkeypatch.context() as patch:
        patch.setattr(ProjectStore, '__init__', initialize)
        patch.setattr(ProjectStore, 'load', load)
        patch.setattr(ProjectStore, 'close', close)
        patch.setattr(raw_cleanup, 'cleanup_legacy_raw_duplicates', maintenance)
        try:
            yield OpeningService, state
        finally:
            # Release test-owned resources only after observing the product's outcome.
            for store in state['stores']:
                real_close(store)


@pytest.mark.parametrize('phase', ['load', 'service', 'maintenance'])
@pytest.mark.parametrize('kind', ['ordinary', 'keyboard', 'exit'])
@pytest.mark.parametrize('cleanup', ['healthy', 'before', 'after'])
def test_failed_open_preserves_primary_and_owned_resources(committed, monkeypatch, phase, kind, cleanup):
    root, _project_id, before = committed
    lock_identity = (root / '.patchtrace.lock').stat()
    primary = {'ordinary': ValueError('authored failure'), 'keyboard': KeyboardInterrupt('authored stop'),
               'exit': SystemExit(7)}[kind]
    cause = RuntimeError('original cause')
    primary.__cause__ = cause
    with opening_attempt(monkeypatch, phase, primary, cleanup) as (opening, state):
        with pytest.raises(BaseException) as caught:
            opening.open(root)
        assert caught.value is primary
        assert caught.value.__cause__ is cause
        assert any(frame.name == 'stop' for frame in traceback.extract_tb(caught.value.__traceback__))
        assert len(state['stores']) == len(state['loads']) == len(state['closes']) == 1
        assert state['closes'] == state['stores']
        assert len(state['maintenance']) == int(phase == 'maintenance')
        assert retained(root) == before
        current_lock = (root / '.patchtrace.lock').stat()
        assert (current_lock.st_dev, current_lock.st_ino) == (lock_identity.st_dev, lock_identity.st_ino)
        notes = getattr(caught.value, '__notes__', [])
        if cleanup == 'healthy':
            assert notes == []
        else:
            assert notes == ['PT-STORAGE: project open cleanup failed; resources may remain']
        store = state['stores'][0]
        if cleanup == 'before':
            assert not store.closed and store.connection is not None and store.lock is not None
            assert store.connection.execute('SELECT 1').fetchone()[0] == 1
            with pytest.raises(ValueError, match='project is locked'):
                ProjectLock(root)
        else:
            assert store.closed and store.connection is None and store.lock is None
            with pytest.raises(sqlite3.ProgrammingError, match='closed database'):
                state['connections'][0].execute('SELECT 1')
            lock = ProjectLock(root)
            lock.close()
    with ProjectService.open(root, maintenance=False) as reopened:
        assert reopened.project.id == _project_id
        assert retained(root) == before


@pytest.mark.parametrize('secondary_type', [KeyboardInterrupt, SystemExit])
def test_interrupted_cleanup_does_not_replace_load_failure(committed, monkeypatch, secondary_type):
    root, _project_id, before = committed
    primary = ValueError('authored load failure')
    with opening_attempt(monkeypatch, 'load', primary, 'before', secondary_type('private stop')) as (opening, state):
        with pytest.raises(BaseException) as caught:
            opening.open(root, maintenance=False)
        assert caught.value is primary
        assert state['closes'] == state['stores']
        assert retained(root) == before
        assert primary.__notes__ == ['PT-STORAGE: project open cleanup failed; resources may remain']


@pytest.mark.parametrize('notes_kind', ['hostile-method', 'invalid-notes'])
def test_cleanup_diagnostic_cannot_replace_primary(committed, monkeypatch, notes_kind):
    root, _project_id, before = committed

    class HostilePrimary(ValueError):
        def add_note(self, note):
            raise KeyboardInterrupt('private diagnostic failure')

    primary = HostilePrimary('authored load failure')
    if notes_kind == 'invalid-notes':
        primary.__notes__ = object()
    with opening_attempt(monkeypatch, 'load', primary, 'before') as (opening, state):
        with pytest.raises(BaseException) as caught:
            opening.open(root, maintenance=False)
        assert caught.value is primary
        assert state['closes'] == state['stores']
        assert retained(root) == before


@pytest.mark.parametrize('maintenance', [False, True])
def test_successful_open_transfers_live_store_without_cleanup(committed, monkeypatch, maintenance):
    root, project_id, before = committed
    with opening_attempt(monkeypatch, None, None) as (opening, state):
        opened = opening.open(root, maintenance=maintenance)
        assert opened.project.id == project_id
        assert state['closes'] == []
        assert state['stores'] == state['loads'] == [opened.store]
        assert len(state['maintenance']) == int(maintenance)
        assert not opened.store.closed and opened.store.connection is not None and opened.store.lock is not None
        assert opened.store.connection.execute('SELECT 1').fetchone()[0] == 1
        assert retained(root) == before
        with pytest.raises(ValueError, match='project is locked'):
            ProjectLock(root)
        opened.close()
        assert state['closes'] == [opened.store]
        lock = ProjectLock(root)
        lock.close()
