"""Real file/SQLite cleanup failures cannot replace an active creation failure."""
from __future__ import annotations

import ctypes
import os
import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from patchtrace import ingestion
from patchtrace import service as core
from patchtrace.input_readers import InputReadError
from patchtrace.persistence import ProjectStore
from patchtrace.sample import synthetic_pe
from patchtrace.service import ProjectService


def source(tmp_path):
    path = tmp_path / 'source.dll'
    path.write_bytes(synthetic_pe(0))
    return path


def notes_are_bounded(primary):
    notes = getattr(primary, '__notes__', [])
    assert notes and all(len(note) < 160 for note in notes)
    assert all('private' not in note and '/secret' not in note for note in notes)


class FileProxy:
    def __init__(self, stream):
        self.stream = stream

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def __enter__(self):
        self.stream.__enter__()
        return self

    def __exit__(self, *args):
        return self.stream.__exit__(*args)


@pytest.mark.parametrize('operation', ['copy', 'hash', 'pe'])
@pytest.mark.parametrize('secondary_type', [OSError, KeyboardInterrupt, SystemExit])
def test_reader_exit_keeps_active_primary_after_real_read_and_close(tmp_path, monkeypatch, operation, secondary_type):
    path = source(tmp_path)
    primary = InputReadError('cancelled')
    secondary = secondary_type('private cleanup /secret/path')
    original_open = Path.open
    closed = []

    class InterruptedReader(FileProxy):
        stopped = False

        def read(self, size=-1):
            assert self.stream.read(size)
            self.stopped = True
            raise primary

        def __exit__(self, *args):
            result = self.stream.__exit__(*args)
            if self.stopped:
                closed.append(self.stream.closed)
                raise secondary
            return result

    def open_file(candidate, mode='r', *args, **kwargs):
        stream = original_open(candidate, mode, *args, **kwargs)
        return InterruptedReader(stream) if candidate == path and mode == 'rb' else stream

    monkeypatch.setattr(Path, 'open', open_file)
    with pytest.raises(BaseException) as caught:
        if operation == 'copy':
            ingestion.inspect_artifact(path, 'older', tmp_path / 'case')
        elif operation == 'hash':
            ingestion.sha256_file(path)
        else:
            ingestion.validate_pe(path)
    assert caught.value is primary and closed == [True]
    notes_are_bounded(primary)


@pytest.mark.parametrize('metadata_fails', [False, True])
@pytest.mark.parametrize('secondary_type', [OSError, KeyboardInterrupt])
def test_windows_fingerprint_context_preserves_query_failure(tmp_path, monkeypatch, metadata_fails, secondary_type):
    """Portable fault coverage of the Windows branch; native metadata API acceptance is separate."""
    path = source(tmp_path)
    secondary = secondary_type('private Windows reader cleanup /secret/path')
    original_open = Path.open
    body_failures, queried, closed = [], [], []

    class FailingExit(FileProxy):
        def __exit__(self, kind, value, traceback):
            self.stream.__exit__(kind, value, traceback)
            closed.append(self.stream.closed)
            if value is not None:
                body_failures.append(value)
            raise secondary

    def open_file(candidate, mode='r', *args, **kwargs):
        stream = original_open(candidate, mode, *args, **kwargs)
        return FailingExit(stream) if candidate == path and mode == 'rb' else stream

    def query(handle, _kind, _info, _size):
        queried.append(os.fstat(handle).st_size)
        return 0 if metadata_fails else 1

    with monkeypatch.context() as patch:
        # Replace only the module binding, never the process-wide os.name used by pathlib.
        patch.setattr(ingestion, 'os', SimpleNamespace(name='nt', fstat=os.fstat))
        patch.setitem(sys.modules, 'msvcrt', SimpleNamespace(get_osfhandle=lambda descriptor: descriptor))
        patch.setattr(ctypes, 'WinDLL', lambda *a, **k: SimpleNamespace(GetFileInformationByHandleEx=query), raising=False)
        patch.setattr(ctypes, 'get_last_error', lambda: 5, raising=False)
        patch.setattr(Path, 'open', open_file)
        with pytest.raises(BaseException) as caught:
            ingestion.file_fingerprint(path)
    assert queried == [path.stat().st_size] and closed == [True]
    if metadata_fails:
        assert len(body_failures) == 1 and caught.value is body_failures[0]
        assert isinstance(caught.value, OSError) and caught.value.errno == 5
        notes_are_bounded(caught.value)
    else:
        assert not body_failures and caught.value is secondary


@pytest.mark.parametrize('secondary_type', [OSError, KeyboardInterrupt])
def test_copy_target_exit_keeps_source_failure(tmp_path, monkeypatch, secondary_type):
    path = source(tmp_path)
    primary = InputReadError('cancelled')
    original_open, original_fdopen = Path.open, ingestion.os.fdopen
    closed = []

    class InterruptedReader(FileProxy):
        def read(self, size=-1):
            assert self.stream.read(size)
            raise primary

    class FailingTarget(FileProxy):
        def __exit__(self, *args):
            self.stream.__exit__(*args)
            closed.append(self.stream.closed)
            raise secondary_type('private target cleanup /secret/path')

    def open_file(candidate, mode='r', *args, **kwargs):
        stream = original_open(candidate, mode, *args, **kwargs)
        return InterruptedReader(stream) if candidate == path and mode == 'rb' else stream

    monkeypatch.setattr(Path, 'open', open_file)
    monkeypatch.setattr(ingestion.os, 'fdopen', lambda *a, **k: FailingTarget(original_fdopen(*a, **k)))
    with pytest.raises(BaseException) as caught:
        ingestion.inspect_artifact(path, 'older', tmp_path / 'case')
    assert caught.value is primary and closed == [True]
    notes_are_bounded(primary)


@pytest.mark.parametrize('secondary_type', [OSError, KeyboardInterrupt, SystemExit])
def test_staging_unlink_keeps_primary_and_reports_retained_bytes(tmp_path, monkeypatch, secondary_type):
    path = source(tmp_path)
    primary = InputReadError('cancelled')
    original_unlink = Path.unlink

    def stop(*_args):
        raise primary

    def unlink(candidate, *args, **kwargs):
        if candidate.name.startswith('.input-'):
            raise secondary_type('private staging cleanup /secret/path')
        return original_unlink(candidate, *args, **kwargs)

    monkeypatch.setattr(ingestion, '_validate_pe_prefix', stop)
    monkeypatch.setattr(Path, 'unlink', unlink)
    root = tmp_path / 'case'
    with pytest.raises(BaseException) as caught:
        ingestion.inspect_artifact(path, 'older', root)
    assert caught.value is primary and len(list(root.rglob('.input-*'))) == 1
    notes_are_bounded(primary)


@pytest.mark.parametrize('hostile_notes', [False, True])
def test_failed_cleanup_diagnostics_cannot_replace_the_primary(tmp_path, monkeypatch, hostile_notes):
    path = source(tmp_path)

    class Stop(InputReadError):
        def add_note(self, note):
            raise SystemExit('diagnostic callback must not replace the stop')

    primary = Stop('cancelled')
    if hostile_notes:
        primary.__notes__ = 'not a valid note list'
    original_unlink = Path.unlink

    def stop(*_args):
        raise primary

    def unlink(candidate, *args, **kwargs):
        if candidate.name.startswith('.input-'):
            raise KeyboardInterrupt('secondary cleanup')
        return original_unlink(candidate, *args, **kwargs)

    monkeypatch.setattr(ingestion, '_validate_pe_prefix', stop)
    monkeypatch.setattr(Path, 'unlink', unlink)
    with pytest.raises(BaseException) as caught:
        ingestion.inspect_artifact(path, 'older', tmp_path / 'case')
    assert caught.value is primary


@pytest.mark.parametrize('kind', ['cancel', 'interrupt'])
@pytest.mark.parametrize('secondary_type', [OSError, KeyboardInterrupt])
@pytest.mark.parametrize('phase', ['rollback', 'snapshot-probe', 'connection-before', 'connection-after',
                                  'owned-file', 'store-close'])
def test_creation_cleanup_preserves_primary_and_conservative_retention(
        tmp_path, monkeypatch, kind, secondary_type, phase):
    path, root = source(tmp_path), tmp_path / 'case'
    root.mkdir()
    foreign = root / 'analyst.txt'
    foreign.write_bytes(b'Preserve analyst bytes')
    primary = InputReadError('cancelled') if kind == 'cancel' else KeyboardInterrupt('original stop')
    secondary = secondary_type('private cleanup detail /secret/path')
    real_connect, real_init = sqlite3.connect, ProjectStore.__init__
    real_inspect, real_remove, real_close = core.inspect_artifact, core._remove_owned, ProjectStore.close
    stores, connections, close_calls, stopped, injected = [], [], [], [], []

    class Connection(sqlite3.Connection):
        def rollback(self):
            if phase == 'rollback':
                injected.append(True)
                raise secondary
            return super().rollback()

        def execute(self, statement, *args, **kwargs):
            if phase == 'snapshot-probe' and stopped and statement.startswith('SELECT 1 FROM sqlite_master'):
                injected.append(True)
                raise secondary
            return super().execute(statement, *args, **kwargs)

        def close(self):
            if phase == 'connection-before' and not injected:
                injected.append(True)
                raise secondary
            result = super().close()
            if phase == 'connection-after' and not injected:
                injected.append(True)
                raise secondary
            return result

    def connect(database, *args, **kwargs):
        if 'mode=rw' not in str(database):
            return real_connect(database, *args, **kwargs)
        connection = real_connect(database, *args, factory=Connection, **kwargs)
        connections.append(connection)
        return connection

    def initialize(store, *args, **kwargs):
        real_init(store, *args, **kwargs)
        stores.append(store)

    def inspect(candidate, side, directory, **kwargs):
        if side == 'newer':
            stopped.append(True)
            raise primary
        return real_inspect(candidate, side, directory, **kwargs)

    def remove(candidate, recorded, **kwargs):
        if phase == 'owned-file' and candidate.suffix == '.bin' and not injected:
            injected.append(True)
            raise secondary
        return real_remove(candidate, recorded, **kwargs)

    def close(store):
        close_calls.append(store)
        if phase == 'store-close':
            injected.append(True)
            raise secondary
        return real_close(store)

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, 'connect', connect)
        patch.setattr(ProjectStore, '__init__', initialize)
        patch.setattr(core, 'inspect_artifact', inspect)
        patch.setattr(core, '_remove_owned', remove)
        patch.setattr(ProjectStore, 'close', close)
        try:
            with pytest.raises(BaseException) as caught:
                ProjectService.create(path, path, 'stopped', root)
            assert caught.value is primary and injected and close_calls == stores
            assert foreign.read_bytes() == b'Preserve analyst bytes'
            notes_are_bounded(primary)
            if phase in {'rollback', 'snapshot-probe', 'connection-before', 'connection-after'}:
                assert (root / 'project.sqlite3').is_file() and len(list(root.rglob('*.bin'))) == 1
            elif phase == 'owned-file':
                assert not (root / 'project.sqlite3').exists() and len(list(root.rglob('*.bin'))) == 1
            else:
                assert not (root / 'project.sqlite3').exists() and not list(root.rglob('*.bin'))
            assert (root / '.patchtrace.lock').is_file()
        finally:
            # Close only test-owned resources after observing the product's uncertain outcome.
            for connection in connections:
                sqlite3.Connection.close(connection)
            for store in stores:
                store.connection = None
                if store.lock is not None:
                    store.lock.close()
                    store.lock = None
                store.closed = True


@pytest.mark.parametrize('phase', ['before-rollback', 'after-rollback'])
def test_sqlite_context_cleanup_preserves_precommit_checkpoint_failure(tmp_path, monkeypatch, phase):
    path, root = source(tmp_path), tmp_path / 'case'
    primary = InputReadError('cancelled')
    real_connect, real_init = sqlite3.connect, ProjectStore.__init__
    stores, statements, exits = [], [], []

    class Connection(sqlite3.Connection):
        def __exit__(self, kind, value, traceback):
            if value is primary:
                exits.append(True)
                if phase == 'after-rollback':
                    super().__exit__(kind, value, traceback)
                raise KeyboardInterrupt('private rollback /secret/path')
            return super().__exit__(kind, value, traceback)

    def connect(database, *args, **kwargs):
        return real_connect(database, *args, factory=Connection, **kwargs)

    def initialize(store, *args, **kwargs):
        real_init(store, *args, **kwargs)
        stores.append(store)
        store.connection.set_trace_callback(statements.append)

    def checkpoint(_count):
        if (stores and stores[0].connection.in_transaction
                and any(sql.startswith('INSERT INTO current_snapshot') for sql in statements)):
            raise primary

    monkeypatch.setattr(sqlite3, 'connect', connect)
    monkeypatch.setattr(ProjectStore, '__init__', initialize)
    with pytest.raises(BaseException) as caught:
        ProjectService.create(path, path, 'must roll back', root, checkpoint=checkpoint)
    assert caught.value is primary and exits == [True]
    assert 'ROLLBACK' in statements and 'COMMIT' not in statements
    assert not (root / 'project.sqlite3').exists() and not list(root.rglob('*.bin'))
    notes_are_bounded(primary)


def test_successful_commit_followed_by_exit_failure_remains_observable_and_retained(tmp_path, monkeypatch):
    path, root = source(tmp_path), tmp_path / 'case'
    failure = RuntimeError('authored failure after actual COMMIT')
    real_connect, real_init = sqlite3.connect, ProjectStore.__init__
    statements, committed, stores, counts = [], [], [], []

    class Connection(sqlite3.Connection):
        def __exit__(self, *args):
            result = super().__exit__(*args)
            if args[0] is None and any(sql.startswith('INSERT INTO current_snapshot') for sql in statements):
                committed.append(True)
                raise failure
            return result

    def connect(database, *args, **kwargs):
        return real_connect(database, *args, factory=Connection, **kwargs)

    def initialize(store, *args, **kwargs):
        real_init(store, *args, **kwargs)
        stores.append(store)
        store.connection.set_trace_callback(statements.append)

    def checkpoint(count):
        assert not committed, 'callback ran after actual commit'
        counts.append(count)

    with monkeypatch.context() as patch:
        patch.setattr(sqlite3, 'connect', connect)
        patch.setattr(ProjectStore, '__init__', initialize)
        with pytest.raises(BaseException) as caught:
            ProjectService.create(path, path, 'committed', root, checkpoint=checkpoint)
    assert caught.value is failure and committed == [True] and 'COMMIT' in statements
    assert any(count > 0 for count in counts)
    assert stores[0].closed and (root / 'project.sqlite3').is_file()
    with ProjectService.open(root, maintenance=False) as reopened:
        assert reopened.project.name == 'committed'
