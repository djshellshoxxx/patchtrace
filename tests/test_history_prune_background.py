"""SPEC-07h H2 beside the window: the save does not wait, and no history row goes before its verified copy exists.

Synthetic projects only; real SQLite files, threads and one real process that ends without any cleanup.
"""
from __future__ import annotations

import contextlib
import functools
import os
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
import types
from contextlib import closing

import pytest
from PySide6.QtCore import QEvent, QObject, QSettings

from patchtrace import history_prune, persistence, verified_backup
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.gui.qt.project_adoption import SAVE_WAITS
from patchtrace.persistence import ProjectStore
from patchtrace.sample import synthetic_pe
from patchtrace.service import ProjectService
from patchtrace.ui import MainWindow

WAIT = 30


@pytest.fixture(autouse=True)
def _fresh_cache():
    verified_backup.forget_all()
    yield
    verified_backup.forget_all()


@pytest.fixture
def service(tmp_path, monkeypatch):
    monkeypatch.setattr(persistence, 'HISTORY_KEEP', 3)
    older, newer = tmp_path / 'o.dll', tmp_path / 'n.dll'
    older.write_bytes(synthetic_pe(0))
    newer.write_bytes(synthetic_pe(1))
    svc = ProjectService.create(older, newer, 'Comparison', tmp_path / 'project')
    svc.store.prune_in_background()
    yield svc
    svc.close()


def _save(service, name):
    candidate = service.project.model_copy(deep=True)
    candidate.name = name
    service.project = service.store.save(candidate)


def _settled(service):
    thread = service.store._pruner._thread
    if thread is not None:
        thread.join(WAIT)
        assert not thread.is_alive()


def _rows(source):
    """Every history row in full, by sequence."""
    if isinstance(source, sqlite3.Connection):
        return {row[0]: row for row in source.execute('SELECT sequence,revision,created,payload,sha256 FROM history')}
    with closing(sqlite3.connect(f'{source.as_uri()}?mode=ro', uri=True)) as db:
        assert db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
        return _rows(db)


def _live(service):
    return _rows(service.store.connection)


def _backups(root):
    return sorted((root / 'backups').glob('project-pre-history-prune-*.sqlite3'))


def _parts(root):
    return sorted((root / 'backups').glob('*.part'))


class Seen:
    """Every row a project ever stored, to compare with what is left of it in the end."""

    def __init__(self, service):
        self.service = service
        self.rows = _live(service)

    def save(self, name):
        _save(self.service, name)
        self.rows |= _live(self.service)

    def assert_nothing_lost(self, root=None, live=None):
        root = root or self.service.root
        live = _live(self.service) if live is None else live
        gone = self.rows.keys() - live.keys()
        copied = {}
        for backup in _backups(root):
            copied |= _rows(backup)
        assert {sequence: self.rows[sequence] for sequence in gone} == {
            sequence: copied.get(sequence) for sequence in gone}
        return gone


def _hold(monkeypatch, name='_after_copy'):
    """Hold the thread where it enters `verified_backup.<name>`; returns (entered, release, names of the threads)."""
    entered, release, threads = threading.Event(), threading.Event(), []
    original = getattr(verified_backup, name)

    def held(*args, **kwargs):
        threads.append(threading.current_thread())
        entered.set()
        assert release.wait(WAIT)
        return original(*args, **kwargs)
    monkeypatch.setattr(verified_backup, name, held)
    return entered, release, threads


def test_saves_go_on_while_the_copy_is_made_and_nothing_is_deleted_before_it_is_verified(service, monkeypatch):
    seen = Seen(service)
    entered, release, threads = _hold(monkeypatch, '_verify')
    for number in range(3):
        seen.save(f'first {number}')
    assert entered.wait(WAIT)
    assert threads == [service.store._pruner._thread] and threads[0] is not threading.current_thread()
    for number in range(3):  # the copy exists, but nobody has checked it
        seen.save(f'meanwhile {number}')
    assert _live(service) == seen.rows and len(seen.rows) == 7
    assert _backups(service.root) == [] and service.store.load().name == 'meanwhile 2'
    release.set()
    _settled(service)
    assert len(_live(service)) == 3 and max(_live(service)) == max(seen.rows)
    assert len(seen.assert_nothing_lost()) == 4
    assert len(_backups(service.root)) == 1 and _parts(service.root) == []


def test_a_new_copy_authorizes_only_rows_that_it_holds(service, monkeypatch):
    """Rows saved after the copy was made can put older ones over the byte bound: they wait for the next prune."""
    monkeypatch.setattr(history_prune.HistoryPruner, 'request', lambda *_: None)
    seen = Seen(service)
    for number in range(4):
        seen.save(f'n{number}')
    before = set(seen.rows)
    size = max(len(row[3].encode()) for row in seen.rows.values())
    monkeypatch.setattr(verified_backup, '_after_copy',
                        lambda _path: [seen.save(f'{number}' + 'x' * 4 * size) for number in range(3)])
    pruner = history_prune.HistoryPruner(service.root)
    pruner._prune(service.project.id, 100, 3 * size)
    copied, live = set(_rows(_backups(service.root)[0])), set(_live(service))
    assert copied == before and len(seen.rows) == len(before) + 3
    assert history_prune.excess([(s, r[1], r[4], len(r[3].encode())) for s, r in _live(service).items()],
                                service.store.snapshot_sha256(), 100, 3 * size)  # there is more to drop by now
    gone = set(seen.rows) - live
    assert gone and gone < before


@pytest.mark.parametrize('stage', ['_copy', '_fingerprint', '_verify'])
def test_closing_stops_the_thread_and_leaves_every_row(service, monkeypatch, stage):
    seen, root, store = Seen(service), service.root, service.store
    original = getattr(verified_backup, stage)

    def closing_now(*args, **kwargs):
        store._pruner._stopping.set()  # what close() does first, while this stage is still to be done
        return original(*args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(verified_backup, stage, closing_now)
        for number in range(4):
            seen.save(f'n{number}')
        thread = store._pruner._thread
        if thread is not None:
            thread.join(WAIT)
        assert _live(service) == seen.rows
        service.close()
    assert thread is None or not thread.is_alive()
    assert _backups(root) == [] and _parts(root) == []
    assert not store._pruner.blocked  # a stop is no failed backup
    with ProjectService.open(root) as reopened:  # the lock is free, too
        assert _live(reopened) == seen.rows and reopened.project.name == 'n3'
        reopened.store.prune_in_background()
        reopened_seen = Seen(reopened)
        reopened_seen.save('after reopening')
        _settled(reopened)
        assert len(_live(reopened)) == 3
        reopened_seen.assert_nothing_lost()


def test_close_waits_for_the_thread_and_for_nothing_more(service, monkeypatch):
    seen, root = Seen(service), service.root
    entered = threading.Event()
    step = history_prune.HistoryPruner._step

    def slow(self):
        entered.set()
        self._stopping.wait(WAIT)  # only close() ends this
        step(self)
    monkeypatch.setattr(history_prune.HistoryPruner, '_step', slow)
    seen.save('one')
    assert entered.wait(WAIT)
    thread = service.store._pruner._thread
    started = time.monotonic()
    service.close()
    assert time.monotonic() - started < WAIT and not thread.is_alive()
    with closing(sqlite3.connect(root / 'project.sqlite3')) as db:
        assert _rows(db) == seen.rows
    service.store._pruner.request(service.project.id, 1, 1)
    assert service.store._pruner._thread is None  # a closed project starts nothing


def test_a_stop_after_publication_completes_the_copy_and_deletes_nothing(service, monkeypatch):
    seen, root, store = Seen(service), service.root, service.store
    original, linked = os.link, threading.Event()

    def link_then_close(*args, **kwargs):
        result = original(*args, **kwargs)
        store._pruner._stopping.set()
        linked.set()
        return result
    with monkeypatch.context() as patch:
        patch.setattr(os, 'link', link_then_close)
        for number in range(4):
            seen.save(f'n{number}')
        assert linked.wait(WAIT)
        service.close()
    assert len(_backups(root)) == 1 and _parts(root) == []
    with ProjectService.open(root) as reopened:
        assert _live(reopened) == seen.rows


@pytest.mark.parametrize('failure', ['corrupt copy', 'error', 'no backups folder', 'no space', 'no flush'])
def test_without_a_verified_copy_the_save_stands_and_every_row_stays(service, monkeypatch, caplog, failure):
    seen = Seen(service)
    attempts = []

    def after(path):
        attempts.append(path)
        if failure == 'corrupt copy':
            data = bytearray(path.read_bytes())
            data[100:4096] = b'\xa5' * (4096 - 100)
            path.write_bytes(bytes(data))
        elif failure == 'error':
            raise RuntimeError('authored failure')
        elif failure == 'no space':
            raise sqlite3.OperationalError('database or disk is full')
    monkeypatch.setattr(verified_backup, '_after_copy', after)
    if failure == 'no backups folder':
        (service.root / 'backups').write_text('not a directory', encoding='utf-8')
    if failure == 'no flush':
        def refused(_descriptor):
            raise OSError(28, 'No space left on device')
        monkeypatch.setattr(os, 'fsync', refused)
    with caplog.at_level('WARNING'):
        for number in range(6):
            seen.save(f'n{number}')
            _settled(service)
    assert _live(service) == seen.rows and service.store.load().name == 'n5'
    assert _backups(service.root) == [] and _parts(service.root) == []
    assert service.store._pruner.blocked and len(attempts) <= 1  # one copy per session is enough to know
    assert sum('istory' in record.getMessage() and 'kept' in record.getMessage() for record in caplog.records) == 1


def test_a_backup_that_changed_authorizes_no_deletion(service, monkeypatch):
    seen = Seen(service)
    for number in range(4):
        seen.save(f'n{number}')
        _settled(service)
    first, = _backups(service.root)
    info = first.stat()
    data = bytearray(first.read_bytes())
    data[-1] ^= 0xFF
    first.write_bytes(bytes(data))
    os.utime(first, ns=(info.st_atime_ns, info.st_mtime_ns))
    entered, release, _ = _hold(monkeypatch, '_verify')
    before = _live(service)
    seen.save('after the change')
    assert entered.wait(WAIT)
    assert before.keys() < _live(service).keys()
    release.set()
    _settled(service)
    assert len(_live(service)) == 3


def test_the_copy_starts_again_when_the_owner_commits_in_the_middle(service, monkeypatch):
    seen = Seen(service)
    monkeypatch.setattr(verified_backup, '_COPY_PAGES', 1)
    copying, committed = threading.Event(), threading.Event()
    original, parts = verified_backup._copy, []

    def copy(source, part):
        parts.append(part)
        step = verified_backup._STEP.get()
        count = 0

        def in_the_middle():
            nonlocal count
            count += 1
            if count == 3 and len(parts) == 1:
                copying.set()
                assert committed.wait(WAIT)
            step()
        with verified_backup.beside_the_owner(in_the_middle):
            original(source, part)
    monkeypatch.setattr(verified_backup, '_copy', copy)
    for number in range(3):
        seen.save(f'n{number}')
    assert copying.wait(WAIT)
    seen.save('in the middle')  # the copy holds no lock between its parts
    committed.set()
    _settled(service)
    backup, = _backups(service.root)
    assert len(parts) == 1 and set(_rows(backup)) == set(seen.rows)  # SQLite did it: no second complete copy
    assert len(_live(service)) == 3 and len(seen.assert_nothing_lost()) == 2


def test_a_save_right_after_the_copy_makes_another_one(service, monkeypatch):
    """Its answers are compared with the live database, which has moved on."""
    seen = Seen(service)
    copied, committed = threading.Event(), threading.Event()
    original, parts = verified_backup._copy, []

    def copy(source, part):
        original(source, part)
        parts.append(set(_rows(part)))
        if len(parts) == 1:
            copied.set()
            assert committed.wait(WAIT)
    monkeypatch.setattr(verified_backup, '_copy', copy)
    for number in range(3):
        seen.save(f'n{number}')
    assert copied.wait(WAIT)
    seen.save('right after it')
    committed.set()
    _settled(service)
    backup, = _backups(service.root)
    assert parts == [set(seen.rows) - {max(seen.rows)}, set(seen.rows)] and _rows(backup) == seen.rows
    assert len(_live(service)) == 3 and not service.store._pruner.blocked


def test_saves_go_on_while_the_copy_is_flushed_to_the_disk(service, monkeypatch):
    """SQLite flushed the whole copy in the last step of it, with its lock on the project still held. On a slow
    disk that takes seconds: a save in that time froze the window, or was refused after its timeout."""
    seen = Seen(service)
    entered, release, flush = threading.Event(), threading.Event(), os.fsync

    def slow_disk(descriptor):
        if threading.current_thread() is service.store._pruner._thread:
            entered.set()
            assert release.wait(WAIT)
        flush(descriptor)
    monkeypatch.setattr(os, 'fsync', slow_disk)
    waited = []
    monkeypatch.setattr(service.store._pruner, '_waiting',
                        lambda: waited.append(1) or contextlib.nullcontext())
    for number in range(3):
        seen.save(f'n{number}')
    try:
        assert entered.wait(WAIT)
        flushed, = (part.read_bytes() for part in _parts(service.root))
        service.store.connection.execute('PRAGMA busy_timeout=0')  # any lock of the thread refuses the save
        for number in range(history_prune.OVERTAKEN + 2):
            seen.save(f'meanwhile {number}')
        assert waited == [] and service.store.load().name == f'meanwhile {number}'
        assert _backups(service.root) == [] and _live(service) == seen.rows  # not trusted before the flush
    finally:
        service.store.connection.execute('PRAGMA busy_timeout=5000')
        release.set()
    _settled(service)
    backup, = _backups(service.root)
    assert backup.read_bytes() == flushed and _parts(service.root) == []
    assert len(_live(service)) == 3


@pytest.mark.skipif(sys.platform != 'linux', reason='only Linux can flush a part of a file')
def test_the_flush_leaves_the_disk_to_others_in_between_and_can_be_stopped(service, monkeypatch):
    """A slow disk that has the whole copy to write keeps every save waiting, although nothing is locked."""
    path = verified_backup.write_verified_backup(service.root, service.store.connection, history_prune.LABEL)
    monkeypatch.setattr(verified_backup, '_FLUSH_BYTES', 4096)
    pieces, done, fsync, sleep = path.stat().st_size // 4096, [], os.fsync, time.sleep
    writer = verified_backup._range_writer()
    monkeypatch.setattr(verified_backup, '_range_writer', lambda: lambda descriptor, start, size: (
        done.append(start), sleep(0.002), writer(descriptor, start, size))[2])
    monkeypatch.setattr(time, 'sleep', lambda seconds: done.append(seconds >= 0.002))
    monkeypatch.setattr(os, 'fsync', lambda descriptor: done.append('fsync') or fsync(descriptor))
    verified_backup._flush(path, lambda: None)
    assert pieces >= 3 and done == [
        each for start in range(pieces) for each in (start * 4096, True)] + ['fsync', 'fsync']  # file, folder

    class Stop(Exception):
        pass

    def stop():
        if len(done) >= 4:
            raise Stop
    done.clear()
    with pytest.raises(Stop):
        verified_backup._flush(path, stop)
    assert done == [0, True, 4096, True]
    for unavailable in (None, lambda *_: -1):  # then `fsync` does all of it
        done.clear()
        monkeypatch.setattr(verified_backup, '_range_writer', lambda answer=unavailable: answer)
        verified_backup._flush(path, lambda: None)
        assert done == ['fsync', 'fsync']


@pytest.mark.parametrize('beside', [True, False])
def test_the_copy_beside_the_owner_is_not_flushed_under_the_lock(service, monkeypatch, beside):
    """Python cannot see SQLite flush, but it can ask the connection that writes the copy whether it will."""
    flushes = []

    class Asked(sqlite3.Connection):
        def close(self):
            flushes.append(self.execute('PRAGMA synchronous').fetchone()[0] != 0)
            super().close()
    module = types.SimpleNamespace(**vars(sqlite3))
    module.connect = functools.partial(sqlite3.connect, factory=Asked)
    explicit, flush = [], os.fsync
    monkeypatch.setattr(os, 'fsync', lambda descriptor: explicit.append(descriptor) or flush(descriptor))
    copy = verified_backup._copy

    def only_the_copy(source, part):
        with monkeypatch.context() as patch:
            patch.setattr(verified_backup, 'sqlite3', module)
            copy(source, part)
    monkeypatch.setattr(verified_backup, '_copy', only_the_copy)
    with verified_backup.beside_the_owner((lambda: None) if beside else None):
        verified_backup.write_verified_backup(service.root, service.store.connection, history_prune.LABEL)
    assert flushes == [not beside] and bool(explicit) is beside  # one of the two, never none


def test_a_long_reader_only_postpones_the_deletion_and_blocks_no_read_of_the_owner(service, monkeypatch):
    seen = Seen(service)
    monkeypatch.setattr(history_prune, 'RETRY_AFTER', 0.01)
    entered, release, _ = _hold(monkeypatch)
    for number in range(4):
        seen.save(f'n{number}')
    assert entered.wait(WAIT)
    attempts = []
    trusted = history_prune.HistoryPruner._trusted
    monkeypatch.setattr(history_prune.HistoryPruner, '_trusted',
                        lambda self, project_id: attempts.append(1) or trusted(self, project_id))
    with closing(sqlite3.connect(service.root / 'project.sqlite3')) as reader:
        reader.execute('BEGIN')
        reader.execute('SELECT COUNT(*) FROM history').fetchone()
        release.set()
        _settled(service)
        assert _live(service) == seen.rows  # and the owner reads all the time
        assert len(attempts) >= history_prune.RETRIES  # every attempt hashes the copy again
        assert not service.store._pruner.blocked
    seen.save('after the reader')
    _settled(service)
    assert len(_live(service)) == 3
    seen.assert_nothing_lost()


def _backlog(service, rows):
    """`rows` more history rows, as a project from a PatchTrace without the bound can have them."""
    with service.store.connection as db:
        db.execute('WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?) '
                   'INSERT INTO history(revision,created,payload,sha256) SELECT revision,created,payload,sha256 '
                   'FROM n, (SELECT * FROM history ORDER BY sequence LIMIT 1)', (rows,))


def _on_delete(monkeypatch, then, *, overwrite=False):
    """`then` runs in every deletion of the thread, between the statement and its commit. `overwrite` is what an
    SQLite built with SECURE_DELETE does by itself: it writes every page of the row, not only the free list."""
    class Watched(sqlite3.Connection):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            if overwrite:
                super().execute('PRAGMA secure_delete=ON')

        def execute(self, sql, *args):
            cursor = super().execute(sql, *args)
            if sql.startswith('DELETE'):
                then()
            return cursor
    module = types.SimpleNamespace(**vars(sqlite3))
    module.connect = functools.partial(sqlite3.connect, factory=Watched)
    monkeypatch.setattr(history_prune, 'sqlite3', module)


def _slow_deletes(monkeypatch, seconds):
    """Every deletion of the thread holds the lock this long, as one of a large snapshot does. Returns an event that
    is set in the middle of the first one."""
    deleting = threading.Event()

    def slowly():
        deleting.set()
        time.sleep(seconds)
    _on_delete(monkeypatch, slowly)
    return deleting


def _large_rows(service, count):
    """Rows that do not fit into SQLite's page cache of 2 MB, as every row of a real project."""
    with service.store.connection as db:
        db.execute('DELETE FROM history')
        db.executemany("INSERT INTO history(revision,created,payload,sha256) VALUES(0,'x',?,?)",
                       (('x' * (8 << 20), f'{number:064d}') for number in range(count)))


def test_a_long_reader_blocks_no_read_of_the_owner_when_a_row_is_larger_than_the_cache(service, monkeypatch):
    """SQLite wrote pages to the file in the middle of the DELETE. It waits for readers then, and lets nobody else in:
    a read of the owner was refused after its 5 seconds."""
    _large_rows(service, 6)
    monkeypatch.setattr(history_prune, 'RETRY_AFTER', 0.05)
    deletions = []
    _on_delete(monkeypatch, lambda: deletions.append(1), overwrite=True)
    entered, release, _ = _hold(monkeypatch)
    _save(service, 'starts the thread')
    assert entered.wait(WAIT)
    longest, thread = 0, service.store._pruner._thread
    with closing(sqlite3.connect(service.root / 'project.sqlite3')) as reader:
        reader.execute('BEGIN')
        reader.execute('SELECT COUNT(*) FROM history').fetchone()
        release.set()
        while thread.is_alive():
            started = time.monotonic()
            assert len(service.store.history()) == 7
            longest = max(longest, time.monotonic() - started)
            time.sleep(0.02)
    assert len(deletions) == history_prune.RETRIES and longest < 2
    assert not service.store._pruner.blocked
    _save(service, 'after the reader')
    _settled(service)
    assert len(service.store.history()) == 3


def test_the_owner_can_read_until_a_deletion_is_committed(service, monkeypatch):
    _large_rows(service, 4)
    answers = []

    def read():
        try:
            with closing(sqlite3.connect(service.root / 'project.sqlite3', timeout=0)) as other:
                answers.append(other.execute('SELECT COUNT(*) FROM history').fetchone()[0])
        except sqlite3.OperationalError as exc:
            answers.append(str(exc))
    _on_delete(monkeypatch, read, overwrite=True)
    _save(service, 'starts the thread')
    _settled(service)
    assert answers == [5, 4]


@pytest.mark.parametrize('write', ['a note', 'an enrichment row'])
def test_the_owner_gets_in_between_two_deletions(service, monkeypatch, write):
    """The thread let go of the lock for microseconds only, and a waiting connection looks again every 100 ms: the
    window froze until the last row was gone, or the edit was refused when that took longer than its timeout."""
    EnrichmentStore(service.store).ensure()
    _backlog(service, 80)
    owner = service.store.connection
    owner.execute('PRAGMA busy_timeout=1200')
    deleting = _slow_deletes(monkeypatch, 0.03)  # 2.4 s for all of them
    _save(service, 'starts the thread')
    assert deleting.wait(WAIT)
    if write == 'a note':
        service.annotate(service.project.artifacts[0].id, 'while the thread deletes')
        assert [note.text for note in service.store.load().annotations] == ['while the thread deletes']
    else:  # everything else that belongs to the project is written through the same connection
        with owner:
            owner.execute("INSERT INTO enrichment_meta(key,value) VALUES('test','while the thread deletes')")
    assert owner.execute('SELECT COUNT(*) FROM history').fetchone()[0] > persistence.HISTORY_KEEP + 20
    service.close()  # nor does closing wait for the rest


@pytest.mark.parametrize('ends', ['committed', 'failed', 'stopped'])
def test_a_save_waits_for_a_deletion_longer_than_sqlite_would(service, monkeypatch, ends):
    """One large row on a slow disk can take longer than the owner's connection waits for a lock: the save was
    refused, although nobody but PatchTrace had the project."""
    seen, deleting = Seen(service), threading.Event()

    def long():
        if deleting.is_set():
            return
        deleting.set()
        time.sleep(1)
        if ends == 'failed':
            raise sqlite3.OperationalError('disk I/O error')
        if ends == 'stopped':
            service.store._pruner._stopping.set()  # what close() does first
    _on_delete(monkeypatch, long)
    service.store.connection.execute('PRAGMA busy_timeout=100')
    for number in range(4):
        seen.save(f'n{number}')
        if number == 2:
            assert deleting.wait(WAIT)
    assert service.store.load().name == 'n3'
    _settled(service)
    assert len(seen.assert_nothing_lost()) == {'committed': 2, 'failed': 2, 'stopped': 1}[ends]
    seen.save('goes on')
    service.close()


def test_a_deletion_that_another_program_locks_out_keeps_neither_a_save_nor_a_close_waiting(service, monkeypatch):
    """The thread may wait long for that program to end. The save must not wait for the thread meanwhile, and
    reports the lock itself."""
    seen, begins = Seen(service), threading.Event()
    monkeypatch.setattr(history_prune, 'WRITE_WAIT', WAIT)
    entered, release, _ = _hold(monkeypatch)
    for number in range(4):
        seen.save(f'n{number}')
    assert entered.wait(WAIT)
    observed = history_prune._observed
    monkeypatch.setattr(history_prune, '_observed', lambda path: begins.set() or observed(path))
    service.store.connection.execute('PRAGMA busy_timeout=100')
    with closing(sqlite3.connect(service.root / 'project.sqlite3', isolation_level=None)) as other:
        other.execute('BEGIN IMMEDIATE')
        release.set()
        assert begins.wait(WAIT)
        time.sleep(0.3)  # the thread is waiting by now
        for _ in range(2):
            started = time.monotonic()
            with pytest.raises(ValueError, match='PT-STORAGE: project save failed; prior snapshot retained'):
                _save(service, 'refused')
            assert time.monotonic() - started < 2
        assert _live(service) == seen.rows
        started = time.monotonic()
        service.close()
        assert time.monotonic() - started < 2


@pytest.mark.parametrize('where', ['between', 'inside'])
def test_a_save_on_the_thread_that_deletes_does_not_wait_for_itself(service, monkeypatch, where):
    """No code of PatchTrace does that. If some ever does, it gets an answer and no standstill."""
    monkeypatch.setattr(history_prune.HistoryPruner, 'request', lambda *_: None)
    seen, answers, pruner = Seen(service), [], service.store._pruner
    for number in range(4):
        seen.save(f'n{number}')
    service.store.connection.execute('PRAGMA busy_timeout=100')

    def save():
        try:
            seen.save(f'a save {where}')
            answers.append('saved')
        except ValueError as exc:
            answers.append(str(exc))
    if where == 'inside':
        _on_delete(monkeypatch, save)
    else:
        observed = history_prune._observed
        monkeypatch.setattr(history_prune, '_observed', lambda path: save() or observed(path))
    pruner._prune(service.project.id, 3, persistence.HISTORY_MAX_BYTES)
    refused = 'PT-STORAGE: project save failed; prior snapshot retained'
    assert set(answers) == {'saved' if where == 'between' else refused}
    assert len(seen.assert_nothing_lost()) == 2


def test_a_copy_that_saves_overtake_makes_the_next_save_wait(service, monkeypatch):
    """Each commit starts the copy again. Without a limit an analyst who saves more often than a copy takes kept it
    from ever being finished, and the history grew by a snapshot per click."""
    for number in range(2):
        _save(service, f'n{number}')
    _settled(service)
    seen = Seen(service)
    monkeypatch.setattr(verified_backup, '_COPY_PAGES', 1)
    original, copying, overtaken = verified_backup._copy, threading.Event(), threading.Event()

    def slow(source, part):
        step = verified_backup._STEP.get()

        def slowly():
            copying.set()
            assert overtaken.wait(WAIT)
            time.sleep(0.01)
            step()
        with verified_backup.beside_the_owner(slowly):
            original(source, part)
    monkeypatch.setattr(verified_backup, '_copy', slow)
    seen.save('starts the thread')
    assert copying.wait(WAIT)
    for number in range(12):
        seen.save(f'meanwhile {number}')
        if number + 1 == history_prune.OVERTAKEN:
            overtaken.set()
        elif overtaken.is_set():
            time.sleep(0.05)  # so that a copy under way starts again before the next save
    _settled(service)
    first = _rows(_backups(service.root)[0])
    assert len(first) == 4 + history_prune.OVERTAKEN  # and the save after them waited
    assert len(_backups(service.root)) == 1 and len(_live(service)) == 3
    assert service.store.load().name == 'meanwhile 11'


def test_a_save_that_waits_for_a_copy_goes_on_when_the_copy_fails(service, monkeypatch, caplog):
    seen = Seen(service)
    entered, release = threading.Event(), threading.Event()

    def failing(_source, _part):
        entered.set()
        assert release.wait(WAIT)
        time.sleep(0.2)  # the last save waits by now
        raise sqlite3.OperationalError('database or disk is full')
    monkeypatch.setattr(verified_backup, '_copy', failing)
    for number in range(3):
        seen.save(f'n{number}')
    assert entered.wait(WAIT)
    for number in range(history_prune.OVERTAKEN):
        seen.save(f'meanwhile {number}')
    release.set()
    seen.save('after the failure')
    _settled(service)
    assert service.store._pruner.blocked and _live(service) == seen.rows
    assert service.store.load().name == 'after the failure'


def _overtaken_copy(service, monkeypatch, seen):
    """A copy that stands between two of its parts, without a lock, and that the next save has to wait for.
    Returns the event that lets it go on."""
    monkeypatch.setattr(verified_backup, '_COPY_PAGES', 1)
    original, copying, go_on = verified_backup._copy, threading.Event(), threading.Event()

    def standing(source, part):
        step = verified_backup._STEP.get()

        def stand():
            copying.set()
            assert go_on.wait(WAIT)
            step()
        with verified_backup.beside_the_owner(stand):
            original(source, part)
    monkeypatch.setattr(verified_backup, '_copy', standing)
    for number in range(3):
        seen.save(f'n{number}')
    assert copying.wait(WAIT)
    for number in range(history_prune.OVERTAKEN):
        seen.save(f'meanwhile {number}')
    return go_on


def test_a_save_does_not_wait_for_a_copy_that_another_program_locks_out(service, monkeypatch):
    """The copy cannot go on until that program lets go, which may be never. The save reports the lock itself."""
    seen = Seen(service)
    go_on = _overtaken_copy(service, monkeypatch, seen)
    service.store.connection.execute('PRAGMA busy_timeout=100')
    with closing(sqlite3.connect(service.root / 'project.sqlite3', isolation_level=None,
                                 check_same_thread=False)) as other:
        other.execute('BEGIN EXCLUSIVE')
        lets_go = threading.Timer(10, other.rollback)  # or an unlimited wait would have no end here
        lets_go.start()
        go_on.set()
        with pytest.raises(ValueError, match='PT-STORAGE: project save failed; prior snapshot retained'):
            seen.save('refused')
        lets_go.cancel()
        lets_go.join()
        other.rollback()
    service.store.connection.execute('PRAGMA busy_timeout=5000')
    assert service.project.name == service.store.load().name == f'meanwhile {history_prune.OVERTAKEN - 1}'
    _settled(service)
    assert not service.store._pruner.blocked and len(seen.assert_nothing_lost()) == len(seen.rows) - 3


def test_a_save_waits_no_longer_when_another_program_starts_the_copy_again(service, monkeypatch):
    """A program that writes all the time would let the copy, and with it the save, never end."""
    seen = Seen(service)
    go_on = _overtaken_copy(service, monkeypatch, seen)

    def written_by_another_program():
        with closing(sqlite3.connect(service.root / 'project.sqlite3')) as other, other:
            other.execute('CREATE TABLE of_another_program(x)')
    writes, ends = threading.Timer(0.5, written_by_another_program), threading.Timer(10, go_on.set)
    writes.start()
    ends.start()
    try:
        seen.save('goes on')
        assert not writes.is_alive() and not go_on.is_set()
    finally:
        ends.cancel()
        go_on.set()
    _settled(service)
    assert service.store.load().name == 'goes on' and len(_live(service)) == 3
    seen.assert_nothing_lost()


def test_a_database_that_is_busy_right_after_the_copy_is_no_failed_backup(service, monkeypatch):
    """Its answers are compared with the live database. That another program has it locked says nothing about
    the copy: the thread tries again, and the saves that have overtaken the first attempt still count."""
    seen, retries = Seen(service), []
    monkeypatch.setattr(history_prune, 'READ_WAIT', 0.05)
    monkeypatch.setattr(history_prune, 'RETRY_AFTER', 0.05)
    copied, locked, original = threading.Event(), threading.Event(), verified_backup._copy
    pruner = service.store._pruner

    def copy(source, part):
        retries.append(pruner._overtaken)
        original(source, part)
        if len(retries) == 1:
            copied.set()
            assert locked.wait(WAIT)
    monkeypatch.setattr(verified_backup, '_copy', copy)
    for number in range(3):
        seen.save(f'n{number}')
    assert copied.wait(WAIT)
    seen.save('meanwhile')
    with closing(sqlite3.connect(service.root / 'project.sqlite3', isolation_level=None)) as other:
        other.execute('BEGIN EXCLUSIVE')
        locked.set()
        time.sleep(0.2)
        other.rollback()
    _settled(service)
    assert not pruner.blocked and retries == [0, 1] and pruner._overtaken == 0
    assert len(_live(service)) == 3 and len(_backups(service.root)) == 1 and _parts(service.root) == []
    seen.assert_nothing_lost()


def test_a_backup_that_goes_away_during_the_deletions_ends_them(service, monkeypatch):
    """Its bytes are hashed right before the first deletion, and there are pauses after that one."""
    _backlog(service, 12)
    seen = Seen(service)
    deleting = _slow_deletes(monkeypatch, 0.1)
    seen.save('starts the thread')
    assert deleting.wait(WAIT)
    backup, = _backups(service.root)
    elsewhere = service.root / 'moved away.sqlite3'
    backup.rename(elsewhere)
    _settled(service)
    gone = seen.rows.keys() - _live(service).keys()
    assert len(gone) == 1 and gone < _rows(elsewhere).keys()
    assert not service.store._pruner.blocked
    seen.save('makes another copy')
    _settled(service)
    assert len(_live(service)) == 3 and len(_backups(service.root)) == 1


def test_a_transaction_of_the_owner_does_not_send_the_thread_back_to_the_hash(service, monkeypatch):
    """The hash of a large copy takes seconds. If every save cost another one, saves could keep the thread from
    deleting anything."""
    _backlog(service, 12)
    hashes, trusted = [], history_prune.HistoryPruner._trusted
    monkeypatch.setattr(history_prune.HistoryPruner, '_trusted',
                        lambda self, project_id: hashes.append(1) or trusted(self, project_id))
    deleting = _slow_deletes(monkeypatch, 0.01)
    _save(service, 'starts the thread')
    assert deleting.wait(WAIT)
    owner = service.store.connection
    for _ in range(2):
        owner.execute('BEGIN IMMEDIATE')
        time.sleep(0.4)  # a commit on a slow disk
        owner.rollback()
        time.sleep(0.2)
    _settled(service)
    assert len(_live(service)) == 3 and len(hashes) == 2  # none was there, then the new one


CRASH = '''
    import os, sys, threading
    from pathlib import Path
    from patchtrace import history_prune, persistence, verified_backup
    from patchtrace.service import ProjectService
    persistence.HISTORY_KEEP = 3
    where = sys.argv[2]
    if where == 'copied':
        verified_backup._after_copy = lambda _path: os._exit(9)
    elif where == 'linked':
        link = os.link
        os.link = lambda *a, **k: (link(*a, **k), os._exit(9))
    elif where == 'deleting':
        step, calls = history_prune.HistoryPruner._step, []
        trusted = history_prune.HistoryPruner._trusted
        def _trusted(self, project_id):
            result = trusted(self, project_id)
            calls.append(result)
            return result
        def _step(self):
            if calls and calls[-1]:
                calls.append(True)
                if len(calls) > 4:
                    os._exit(9)  # after some rows, before the others
            step(self)
        history_prune.HistoryPruner._trusted, history_prune.HistoryPruner._step = _trusted, _step
    service = ProjectService.open(Path(sys.argv[1]))
    service.store.prune_in_background()
    service.annotate(service.project.artifacts[0].id, 'last note before the crash')
    service.store._pruner._thread.join(30)
    os._exit(3)
'''


@pytest.mark.parametrize('where', ['copied', 'linked', 'deleting'])
def test_a_crash_leaves_every_row_in_the_project_or_in_a_verified_copy(tmp_path, monkeypatch, where):
    older, newer = tmp_path / 'o.dll', tmp_path / 'n.dll'
    older.write_bytes(synthetic_pe(0))
    newer.write_bytes(synthetic_pe(1))
    with ProjectService.create(older, newer, 'Comparison', tmp_path / 'project') as service:
        seen = Seen(service)
        for number in range(8):
            seen.save(f'n{number}')
        root = service.root
    ended = subprocess.run([sys.executable, '-c', textwrap.dedent(CRASH), str(root), where], timeout=120,
                           capture_output=True, text=True)
    assert ended.returncode == 9, ended.stderr
    monkeypatch.setattr(persistence, 'HISTORY_KEEP', 3)
    with ProjectService.open(root) as reopened:
        assert [note.text for note in reopened.project.annotations] == ['last note before the crash']
        live = _live(reopened)
        seen.rows |= {max(live): live[max(live)]}
        if where == 'deleting':
            assert 3 < len(live) < len(seen.rows)
            seen.assert_nothing_lost(root, live)
        else:
            assert live == seen.rows
            assert verified_backup.find_verified_backup(root, history_prune.LABEL) is None  # an unfinished copy
        reopened.store.prune_in_background()
        reopened.annotate(reopened.project.artifacts[0].id, 'after the crash')
        _settled(reopened)
        seen.rows |= _live(reopened)
        assert len(_live(reopened)) == 3
        trusted = verified_backup.find_verified_backup(root, history_prune.LABEL)
        assert trusted is not None
        assert set(seen.rows) - set(_live(reopened)) <= set(_rows(trusted))


def test_every_long_part_of_a_backup_can_be_stopped_and_a_stop_is_no_verdict_on_the_file(tmp_path):
    class Stop(Exception):
        pass

    def stop():
        raise Stop
    with ProjectService.sample(tmp_path / 'case') as service:
        path = verified_backup.write_verified_backup(service.root, service.store.connection, history_prune.LABEL)
        problem, facts = verified_backup._verify(path, 'integrity_check')
        assert problem is None
        with verified_backup.beside_the_owner(stop):
            with pytest.raises(Stop):
                verified_backup._fingerprint(path)
            with pytest.raises(Stop):
                verified_backup._copy(service.store.connection, tmp_path / 'part')
            with pytest.raises(Stop):
                verified_backup._verify(path, 'integrity_check')
        steps = []

        def stop_the_check():  # the first call comes from SQLite, the second one asks again after it gave up
            steps.append(1)
            raise Stop
        with pytest.MonkeyPatch.context() as patch, verified_backup.beside_the_owner(stop_the_check):
            patch.setattr(verified_backup, '_CHECK_EVERY', 1)
            with pytest.raises(Stop):
                verified_backup._verify(path, 'integrity_check')
        assert len(steps) >= 2
        assert verified_backup._verify(path, 'integrity_check') == (None, facts)


def test_without_the_opt_in_a_save_bounds_the_history_itself(service, monkeypatch):
    """The command line ends with its save: there is no later moment to do it."""
    root = service.root
    service.close()
    with ProjectService.open(root) as other:
        for number in range(6):
            _save(other, f'n{number}')
            assert other.store._pruner is None and len(_live(other)) <= 3


def test_a_thread_that_cannot_start_does_not_fail_the_save(service, monkeypatch, caplog):
    seen = Seen(service)

    def refused(_self):
        raise RuntimeError("can't start new thread")
    with monkeypatch.context() as patch, caplog.at_level('WARNING'):
        patch.setattr(threading.Thread, 'start', refused)
        for number in range(4):
            seen.save(f'n{number}')
        assert _live(service) == seen.rows
    seen.save('threads are back')
    _settled(service)
    assert len(_live(service)) == 3
    seen.assert_nothing_lost()


def test_a_closed_store_cannot_be_asked_to_prune(tmp_path):
    with ProjectService.sample(tmp_path / 'case') as service:
        store: ProjectStore = service.store
    with pytest.raises(ValueError, match='closed'):
        store.prune_in_background()


def test_a_click_in_the_window_does_not_make_the_copy(qtbot, tmp_path, monkeypatch):
    monkeypatch.setattr(persistence, 'HISTORY_KEEP', 2)
    opened = ProjectService.sample(tmp_path / 'sample')
    root = opened.root
    for backup in _backups(root):  # one was made for the sample itself, before there was a window
        backup.unlink()
    verified_backup.forget_all()
    threads = []
    for name in ('_after_copy', '_fingerprint'):  # the copy, and the hash of it that every deletion needs
        original = getattr(verified_backup, name)
        monkeypatch.setattr(verified_backup, name, lambda path, original=original: (
            threads.append(threading.current_thread()), original(path))[1])
    window = MainWindow(None, QSettings(str(tmp_path / 'ui.ini'), QSettings.Format.IniFormat), tmp_path / 'profiles')
    qtbot.addWidget(window)
    window.set_service(opened)
    try:
        for status in ('accepted', 'rejected', 'needs-review', 'accepted'):
            window.review_match(status)
            assert threading.current_thread() not in threads
            _settled(opened)
        assert threads and _backups(root)
        window.review_match('rejected')
    finally:
        window.close()  # with or without a copy under way
    assert threading.current_thread() not in threads
    assert not any(thread.name == 'patchtrace-history-prune' for thread in threading.enumerate())
    with ProjectService.open(root) as reopened:
        assert 'rejected' in {match.review for match in reopened.project.matches}


def test_the_window_says_why_a_save_waits_for_the_copy(qtbot, tmp_path, monkeypatch):
    """The wait can be long on a slow disk, and the window cannot answer before it is over."""
    monkeypatch.setattr(persistence, 'HISTORY_KEEP', 2)
    opened = ProjectService.sample(tmp_path / 'sample')
    for backup in _backups(opened.root):
        backup.unlink()
    verified_backup.forget_all()
    entered, release, _threads = _hold(monkeypatch, '_copy')
    window = MainWindow(None, QSettings(str(tmp_path / 'ui.ini'), QSettings.Format.IniFormat), tmp_path / 'profiles')
    qtbot.addWidget(window)
    painted = []

    class Painted(QObject):
        def eventFilter(self, bar, event):
            if event.type() == QEvent.Type.Paint:
                painted.append(bar.currentMessage())
            return False
    seen = Painted()
    window.statusBar().installEventFilter(seen)
    window.set_service(opened)
    window.show()
    try:
        window.review_match('accepted')
        assert entered.wait(WAIT)
        for _number in range(history_prune.OVERTAKEN):
            window.review_match('rejected')
        window.statusBar().showMessage('what was there')
        qtbot.wait(20)
        assert painted and SAVE_WAITS not in painted
        timer = threading.Timer(0.3, release.set)
        timer.start()
        window.review_match('needs-review')
        assert release.is_set() and painted[-1] == SAVE_WAITS
        assert window.statusBar().currentMessage() == 'what was there'
        assert window.current_match().review == 'needs-review'
    finally:
        release.set()
        window.close()
