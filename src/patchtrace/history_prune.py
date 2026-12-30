"""Which history rows a project may drop (SPEC-07h H2), and dropping them beside the thread that saves. No Qt.

`ProjectStore.save` applies the bound itself, inside its own transaction or right after it. That is right for a command
that ends with its save, but once a history is full it means a verified copy of the whole database, or at least a fresh
hash of that copy, on every save. The desktop saves on its window thread, so it hands the bound to a `HistoryPruner`.

The rule is the same in both places: no backup, no deletion. The thread reads and copies through its own read-only
connection. It hashes the complete bytes of the trusted copy again, then deletes rows it had listed before, oldest
first. What the first prune with a new copy deletes is in that copy, also after a crash, an exception or a close in
between. Later prunes keep using the copy ("taken once", H2): the rows they delete can be newer than it, and those are
then gone.

The owner comes first. A deletion is a transaction of its own with a pause after it, long enough for a connection that
waits for the lock to look again. A save waits for the one under way as long as that takes. A commit starts a
copy again, so after `OVERTAKEN` saves the next one waits for it, unless another program keeps the copy from ending.
"""
from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import AbstractContextManager, closing, contextmanager, nullcontext, suppress
from pathlib import Path

from . import verified_backup
from .ingestion import file_fingerprint, safe_path
from .sqlite_paths import project_database_uri

LABEL = 'history-prune'
STATS = 'SELECT COUNT(*), MAX(sequence) FROM history'
READ_WAIT = 5     # seconds the thread waits for a lock before it looks whether the project is closing
WRITE_WAIT = 5    # seconds the thread tries to begin a deletion while somebody else writes
COMMIT_WAIT = 0.1  # seconds a deletion waits for a lock; at its commit nobody else can read or write then
OWNER_TURN = 0.15  # seconds without a lock after a deletion; SQLite looks every 0.1 s at most whether one is free
OVERTAKEN = 3     # saves that may start one copy again
LOOK_EVERY = 0.25  # seconds between two looks of a waiting save at what other programs do
RETRY_AFTER = 0.5
RETRIES = 5       # then the next save asks again

Row = tuple[int, int, str, int]  # sequence, revision, snapshot hash, payload bytes
_log = logging.getLogger(__name__)


def excess(rows: Iterable[Row], current_sha: str | None, keep: int, max_bytes: int) -> list[int]:
    """The rows beyond the newest `keep` and beyond `max_bytes` (oldest first), without the current snapshot and the
    newest one of every revision. A later save only adds rows, so what is excess once stays excess."""
    rows = sorted(rows, reverse=True)  # newest first
    total = sum(row[3] for row in rows)
    if len(rows) <= keep and total <= max_bytes:
        return []
    hard: set[int] = set()
    seen_revisions: set[int] = set()
    current_seen = False
    for sequence, revision, sha, _size in rows:
        if revision not in seen_revisions:
            seen_revisions.add(revision)
            hard.add(sequence)
        if sha == current_sha and not current_seen:
            current_seen = True
            hard.add(sequence)
    delete: list[int] = []
    for index, (sequence, _revision, _sha, size) in enumerate(rows):
        if index >= keep and sequence not in hard:
            delete.append(sequence)
            total -= size
    if total > max_bytes:
        gone = set(delete)
        for sequence, _revision, _sha, size in reversed(rows):  # oldest first
            if total <= max_bytes:
                break
            if sequence not in hard and sequence not in gone:
                delete.append(sequence)
                total -= size
    return sorted(delete)


def _observed(backup: Path) -> tuple | None:
    """Identity, size and times of the file; the pauses between the deletions leave time to change or remove it."""
    try:
        return file_fingerprint(backup)
    except OSError:
        return None


class _Stopped(Exception):
    """The project is closing: nothing more is copied or deleted."""


class HistoryPruner:
    """At most one thread, alive only while a save has something to check. `request` and `stop` belong to the thread
    that owns the project store and never wait for a copy."""

    def __init__(self, root: Path, waiting: Callable[[], AbstractContextManager] = nullcontext):
        self._root = Path(root)
        self._waiting = waiting
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None
        self._wanted: tuple[str, int, int] | None = None
        self._known: dict[int, Row] = {}  # rows never change, so the size of one is read once
        self._copied = threading.Event()  # cleared while a commit would start a copy again
        self._copied.set()
        self._overtaken = 0  # saves since a copy began that is not finished yet
        self._deletion = threading.RLock()  # held for one deletion at a time, never in a pause or a callback
        self.blocked = False  # a pre-prune backup failed in this session: keep every row

    def before_save(self) -> None:
        """Before the owner begins the transaction of a save, with none open: let a copy end that was overtaken too
        often, or it never does and the history grows with every save. `waiting` is entered for that time.

        The owner writes nothing meanwhile. So a commit, or a lock that shuts out a reader, is of another program:
        the copy starts again or stands still, for as long as that program likes. The save then goes on, and
        reports a locked database itself."""
        if self._overtaken < OVERTAKEN or self._copied.is_set():
            return
        with self._waiting(), suppress(sqlite3.Error, OSError, ValueError), closing(self._reader(0)) as others:
            commits = others.execute('PRAGMA data_version').fetchone()
            while not self._copied.wait(LOOK_EVERY):
                if others.execute('PRAGMA data_version').fetchone() != commits:
                    return

    def between_deletions(self) -> AbstractContextManager:
        """A save begins its transaction inside this. A deletion under way ends first, however long the disk takes
        for it: SQLite would refuse the save after the timeout of its connection. No other one begins until the
        save has the lock on the database. A deletion waits only `COMMIT_WAIT` for a lock of somebody else."""
        return self._deletion

    def _reader(self, wait: float) -> sqlite3.Connection:
        database = project_database_uri(safe_path(self._root, 'project.sqlite3'))
        return sqlite3.connect(f'{database}?mode=ro', uri=True, timeout=wait)

    @contextmanager
    def _copying(self) -> Iterator[None]:
        self._copied.clear()
        try:
            yield
            self._overtaken = 0
        finally:
            self._copied.set()

    def request(self, project_id: str, keep: int, max_bytes: int) -> None:
        """After a committed save."""
        if not self._copied.is_set():
            self._overtaken += 1
        with self._lock:
            if self.blocked or self._stopping.is_set():
                return
            self._wanted = (project_id, keep, max_bytes)
            if self._thread is not None:
                return  # it looks for a newer request before it ends
            # Not a daemon: the interpreter must not end while the thread is inside SQLite.
            self._thread = threading.Thread(target=self._run, name='patchtrace-history-prune', daemon=False)
            try:
                self._thread.start()
            except RuntimeError:  # no thread to be had; the save is committed all the same
                self._thread = None
                _log.warning('History not pruned; every row kept (no background thread)')

    def stop(self) -> None:
        """End the thread before its project is closed; an unfinished copy is removed and deletes nothing."""
        with self._lock:
            self._stopping.set()
            thread = self._thread
        if thread is not None:
            thread.join()

    def _step(self) -> None:
        if self._stopping.is_set():
            raise _Stopped

    def _next(self) -> tuple[str, int, int] | None:
        with self._lock:
            wanted, self._wanted = self._wanted, None
            if wanted is None or self.blocked or self._stopping.is_set():
                self._thread = None
                return None
            return wanted

    def _run(self) -> None:
        while (wanted := self._next()) is not None:
            try:
                with verified_backup.beside_the_owner(self._step):
                    self._bound(*wanted)
            except _Stopped:
                pass
            except verified_backup.BackupError as exc:
                self.blocked = True
                _log.warning('History not pruned; every row kept (pre-prune backup: %s)', exc)
            except sqlite3.Error as exc:
                _log.warning('History prune stopped; the remaining rows are kept (%s)', type(exc).__name__)
            except Exception as exc:  # noqa: BLE001 - maintenance must not take the desktop down
                self.blocked = True
                _log.warning('History prune stopped; the remaining rows are kept (%s)', type(exc).__name__)

    def _bound(self, project_id: str, keep: int, max_bytes: int) -> None:
        for _attempt in range(RETRIES):
            try:
                self._prune(project_id, keep, max_bytes)
                return
            except sqlite3.OperationalError as exc:
                if not verified_backup.is_busy(exc):
                    raise
            # A long reader, such as a project backup. The next attempt starts with the hash of the copy again.
            self._stopping.wait(RETRY_AFTER)
            self._step()
        _log.info('History prune postponed to the next save: the project database is busy')

    def _prune(self, project_id: str, keep: int, max_bytes: int) -> None:
        with closing(self._reader(READ_WAIT)) as reader:
            rows, current_sha = self._rows(reader)
            delete = excess(rows, current_sha, keep, max_bytes)
            if not delete:
                return
            backup = self._trusted(project_id)
            if backup is None:
                verified_backup.ensure_verified_backup(self._root, reader, LABEL, project_id=project_id,
                                                       compare=(STATS,), require_tables=('history',),
                                                       copying=self._copying)
                backup = self._trusted(project_id)
                if backup is None:
                    return
        hashed = _observed(backup)
        database = project_database_uri(safe_path(self._root, 'project.sqlite3'))
        with closing(sqlite3.connect(f'{database}?mode=rw', uri=True, timeout=COMMIT_WAIT)) as writer:
            # The pages of a large row stay in memory until the commit. SQLite would write some of them in the
            # middle of the DELETE, and from then on nobody could read.
            writer.execute('PRAGMA cache_spill=OFF')
            for sequence in delete:
                self._step()
                if hashed is None or _observed(backup) != hashed:
                    _log.info('History prune postponed to the next save: the backup changed')
                    return
                self._delete(writer, sequence)
                self._known.pop(sequence, None)
                self._stopping.wait(OWNER_TURN)

    def _delete(self, writer: sqlite3.Connection, sequence: int) -> None:
        """One row, in a transaction of its own. While somebody else writes it cannot begin. Between two tries a
        save that waits for this thread goes on, and closing ends them."""
        until = time.monotonic() + WRITE_WAIT
        while True:
            with self._deletion:
                try:
                    writer.execute('BEGIN IMMEDIATE')
                except sqlite3.OperationalError as exc:
                    if not verified_backup.is_busy(exc) or time.monotonic() >= until:
                        raise
                else:
                    with writer:
                        writer.execute('DELETE FROM history WHERE sequence=?', (sequence,))
                    return
            self._stopping.wait(OWNER_TURN)
            self._step()

    def _trusted(self, project_id: str) -> Path | None:
        return verified_backup.trusted_backup(self._root, LABEL, project_id=project_id, require_tables=('history',))

    def _rows(self, reader: sqlite3.Connection) -> tuple[list[Row], str | None]:
        """Every row, and the hash of the current snapshot, of one state of the database."""
        reader.execute('BEGIN')
        listed = [row[0] for row in reader.execute('SELECT sequence FROM history')]
        current = reader.execute(verified_backup.SNAPSHOT_SHA).fetchall()
        reader.commit()
        for sequence in listed:
            if sequence not in self._known:  # reads the whole payload: one row at a time, so that a save can commit
                self._step()
                self._known.update({row[0]: row for row in reader.execute(
                    'SELECT sequence,revision,sha256,length(CAST(payload AS BLOB)) FROM history WHERE sequence=?',
                    (sequence,)).fetchall()})
        return [self._known[sequence] for sequence in listed if sequence in self._known], current[0][0] if current else None
