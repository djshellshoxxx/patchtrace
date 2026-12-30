"""Verified SQLite backups taken before any prune deletes rows (SPEC-07h H1/H2, Phase D amendment).

Rule: no backup, no deletion. A new backup is written with the SQLite backup API into
an exclusively created `backups/project-pre-<label>-<UTC stamp>-*.sqlite3.part`; the writing connection is closed, the file is
re-opened read-only and must pass `PRAGMA integrity_check` and answer the caller's identity queries
(snapshot hash, row counts) exactly like the live database. Only then is it hard-linked to an unused final name,
and revalidated before its unique staging name is removed. Successful return requires that owned
name's removal and observed absence. A matching staging name makes the
final name ineligible for discovery, including after restart; failed publication retains its evidence.

An existing backup is trusted only after the same read-only re-open with `PRAGMA quick_check`, a
matching project id and the label's table. The verdict (good or bad) is cached per process by
path, file identity, size, mtime_ns and SHA-256. Every reuse freshly hashes the bytes: restoring
metadata after an edit cannot retain trust. SQLite checks run once per verified byte version.
The cache is shared between threads (a worker may verify; the owner re-hashes before deletion).

A thread that works beside the owner of the project (`history_prune.py`) does so inside `beside_the_owner`: it can be
stopped, and the owner can commit while it copies. What makes a backup trusted is the same. SQLite ends a copy
with the flush of the whole file, and lets go of the source only after that. So beside the owner this module
flushes the file itself, when no lock is held any more and before the first check.

Pure stdlib plus `ingestion.safe_path`; no Qt. Errors are `BackupError` (a `ValueError` whose message
starts with `PT-STORAGE:`); callers keep every row when they see one.
"""
from __future__ import annotations

import contextlib
import hashlib
import os
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from bisect import bisect_left
from collections.abc import Callable, Iterator, Sequence
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .ingestion import file_fingerprint, safe_path
from .sqlite_paths import project_database_uri

BACKUP_DIR = 'backups'
SNAPSHOT_SHA = 'SELECT sha256 FROM current_snapshot WHERE singleton=1'
_PROJECT_ID = "SELECT json_extract(payload, '$.id') FROM current_snapshot WHERE singleton=1"
_TABLES = "SELECT name FROM sqlite_master WHERE type='table'"


class BackupError(ValueError):
    """A backup could not be written or did not verify; the caller must not delete anything."""


@dataclass(frozen=True)
class _Facts:
    project_id: str | None
    snapshot_sha: str | None
    tables: frozenset[str]


_STEP: ContextVar[Callable[[], None] | None] = ContextVar('patchtrace_backup_step', default=None)
_COPY_PAGES = 1024  # 4 MiB with SQLite's default page; a commit of the owner waits while they are copied
_FLUSH_BYTES = 4 * 1024 * 1024
_CHECK_EVERY = 100_000  # SQLite virtual machine steps


@contextlib.contextmanager
def beside_the_owner(step: Callable[[], None] | None) -> Iterator[None]:
    """For the calling thread: `step` runs between the parts of every hash, copy and check, and an exception from it
    ends the work. A copy then lets go of the source between its parts. SQLite starts it again when the owner has
    committed meanwhile, so the copy is always one state of the database."""
    token = _STEP.set(step)
    try:
        yield
    finally:
        _STEP.reset(token)


def is_busy(exc: BaseException) -> bool:
    """Somebody else had the database locked for as long as the connection waits."""
    code = getattr(exc, 'sqlite_errorcode', 0)
    return isinstance(exc, sqlite3.Error) and code & 0xFF == sqlite3.SQLITE_BUSY


_LOCK = threading.Lock()
_Version = tuple[int, int, int, int, str]
# str(path) -> ((device, inode, size, mtime_ns, fresh SHA-256), facts or failed-check None)
_VERIFIED: dict[str, tuple[_Version, _Facts | None]] = {}


def forget_all() -> None:
    """Drop every cached verdict (tests; a new process starts empty anyway)."""
    with _LOCK:
        _VERIFIED.clear()


def _stat_key(info) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _fingerprint(path: Path) -> _Version | None:
    """Require matching complete byte observations, not just unchanged timestamps.

    A write behind the first read cursor can leave its digest describing old bytes
    even when no timestamp advances. Reopen and hash again before accepting that
    version. Both reads retain their identity and change checks; this is bounded
    revalidation, not a lock against arbitrary subsequent writers.
    """
    first = _fingerprint_once(path)
    return first if first is not None and _fingerprint_once(path) == first else None


def _fingerprint_once(path: Path) -> _Version | None:
    """Hash one regular file in bounded chunks and reject observed changes."""
    try:
        flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0)
        fd = os.open(path, flags | getattr(os, 'O_NONBLOCK', 0))
        try:
            before = os.fstat(fd)
            if not stat.S_ISREG(before.st_mode):
                return None
            # Windows path stat can expose creation time while fstat exposes
            # change time. Compare ctime only within each observation API.
            # The shared helper also observes FILE_BASIC_INFO.ChangeTime as an
            # independent indication of changes, not proof of unchanged bytes.
            named_before = file_fingerprint(path)
            path_before = path.lstat()
            if (not stat.S_ISREG(path_before.st_mode)
                    or named_before[:4] != _stat_key(before)[:4]
                    or _stat_key(path_before)[:4] != _stat_key(before)[:4]):
                return None
            digest = hashlib.sha256()
            remaining = before.st_size
            step = _STEP.get()
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                while remaining:
                    if step is not None:
                        step()
                    block = stream.read(min(1024 * 1024, remaining))
                    if not block:
                        return None
                    digest.update(block)
                    remaining -= len(block)
            after = os.fstat(fd)
            named = path.lstat()
            if (not stat.S_ISREG(named.st_mode) or _stat_key(before) != _stat_key(after)
                    or _stat_key(path_before) != _stat_key(named)
                    or _stat_key(after)[:4] != _stat_key(named)[:4]
                    or file_fingerprint(path) != named_before):
                return None
            return before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, digest.hexdigest()
        finally:
            os.close(fd)
    except OSError:
        return None


def _open_read_only(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(f'{project_database_uri(Path(path))}?mode=ro', uri=True, timeout=5)


def _answers(db: sqlite3.Connection, queries: Sequence[str]) -> list[list[tuple]]:
    return [db.execute(query).fetchall() for query in queries]


def _facts(db: sqlite3.Connection) -> _Facts:
    tables = frozenset(row[0] for row in db.execute(_TABLES))
    project = sha = None
    if 'current_snapshot' in tables:
        row = db.execute(_PROJECT_ID).fetchone()
        project = row[0] if row and isinstance(row[0], str) else None
        row = db.execute(SNAPSHOT_SHA).fetchone()
        sha = row[0] if row else None
    return _Facts(project, sha, tables)


def _after_copy(path: Path) -> None:
    """Test seam: runs after the copy is written and its connection closed, before verification."""


def _verify(path: Path, check: str, queries: Sequence[str] = (),
            expected: list[list[tuple]] | None = None) -> tuple[str | None, _Facts | None]:
    """Re-open `path` read-only and check it. Returns (problem or None, facts)."""
    step = _STEP.get()
    try:
        db = _open_read_only(path)
        try:
            if step is not None:
                db.set_progress_handler(step, _CHECK_EVERY)
            answer = db.execute(f'PRAGMA {check}').fetchall()
            if step is not None:
                step()  # a check that was stopped is no verdict on the file, however SQLite reports it
            if answer != [('ok',)]:
                return f'{check} failed', None
            if queries and _answers(db, queries) != expected:
                return 'content differs from the live database', None
            return None, _facts(db)
        finally:
            db.close()
    except (sqlite3.Error, OSError, ValueError) as exc:
        if step is not None:
            step()
        return f'{type(exc).__name__} while reading the copy', None


def _remember(path: Path, facts: _Facts | None, checked: _Version | None) -> bool:
    """Cache a verdict for `checked`, the fingerprint taken before the check. False (nothing cached) if
    the file changed while it was being checked, because the verdict then describes another file."""
    if checked is None or _fingerprint(path) != checked:
        return False
    with _LOCK:
        _VERIFIED[str(path)] = (checked, facts)
    return True


def _cached(path: Path) -> tuple[bool, _Facts | None]:
    """(known, facts): known=False when no verdict is cached for this exact file version."""
    with _LOCK:
        entry = _VERIFIED.get(str(path))
    if entry is None:
        return False, None
    if _fingerprint(path) != entry[0]:
        with _LOCK:
            _VERIFIED.pop(str(path), None)
        return False, None
    return True, entry[1]


def _acceptable(facts: _Facts | None, project_id: str | None, snapshot_sha: str | None,
                require_tables: Sequence[str]) -> bool:
    return (facts is not None
            and (project_id is None or facts.project_id == project_id)
            and (snapshot_sha is None or facts.snapshot_sha == snapshot_sha)
            and set(require_tables) <= facts.tables)


def _candidates(root: Path, label: str) -> list[Path]:
    try:
        directory = safe_path(root, BACKUP_DIR)
        if not directory.is_dir():
            return []
        prefix = f'project-pre-{label}-'
        with os.scandir(directory) as entries:
            found = [Path(entry.path) for entry in entries
                     if entry.name.startswith(prefix) and entry.name.endswith('.sqlite3')
                     and not entry.is_symlink() and entry.is_file(follow_symlinks=False)]
        # List finals first: each new final is linked only after its unique stage exists.
        # Stage presence is refusal only, never evidence that bytes may be trusted.
        # Unlike Path.glob, scandir propagates failures during opening or iteration.
        # An unreadable pending-stage scan must never look like an empty one.
        with os.scandir(directory) as entries:
            pending = sorted(entry.name for entry in entries if entry.name.endswith('.sqlite3.part'))
    except (OSError, ValueError):
        return []
    admitted = []
    for candidate in found:
        prefix = candidate.stem + '-'
        position = bisect_left(pending, prefix)
        if position == len(pending) or not pending[position].startswith(prefix):
            admitted.append(candidate)
    return sorted(admitted, reverse=True)  # the UTC stamp sorts newest first


def trusted_backup(root: Path, label: str, *, project_id: str | None = None, snapshot_sha: str | None = None,
                   require_tables: Sequence[str] = ()) -> Path | None:
    """A cached good SQLite verdict whose complete bytes still hash to the verified version.

    This reads the backup even inside a write transaction; mutable timestamps
    cannot authorize irreversible pruning. It does not repeat SQLite queries.
    """
    for candidate in _candidates(Path(root), label):
        # Refusal needs no byte read. Rehash only verdicts that could authorize deletion;
        # the preparatory find_verified_backup path can still verify changed candidates.
        with _LOCK:
            entry = _VERIFIED.get(str(candidate))
        if entry is None or not _acceptable(entry[1], project_id, snapshot_sha, require_tables):
            continue
        known, facts = _cached(candidate)
        if known and _acceptable(facts, project_id, snapshot_sha, require_tables):
            return candidate
    return None


def find_verified_backup(root: Path, label: str, *, project_id: str | None = None,
                         snapshot_sha: str | None = None, require_tables: Sequence[str] = ()) -> Path | None:
    """Newest trusted `project-pre-<label>-*` backup, re-opening and `quick_check`ing any whose verdict is
    not cached for its current file version. Never raises for unreadable candidates (they are skipped)."""
    for candidate in _candidates(Path(root), label):
        known, facts = _cached(candidate)
        if not known:
            checked = _fingerprint(candidate)
            if checked is None:
                continue
            problem, facts = _verify(candidate, 'quick_check')
            if not _remember(candidate, facts if problem is None else None, checked):
                continue
        if _acceptable(facts, project_id, snapshot_sha, require_tables):
            return candidate
    return None


def _copy(source: sqlite3.Connection, part: Path) -> None:
    step = _STEP.get()
    copy = sqlite3.connect(part)
    try:
        if step is None:
            source.backup(copy)
        else:
            copy.execute('PRAGMA synchronous=OFF')  # `_flush` does it, without a lock on the source
            source.backup(copy, pages=_COPY_PAGES, progress=lambda *_: step(), sleep=0.05)
    finally:
        copy.close()


def _range_writer() -> Callable[[int, int, int], int] | None:
    """Linux can bring a part of a file to the disk: (descriptor, start, bytes) -> 0, or another number if not."""
    if sys.platform != 'linux':
        return None
    import ctypes

    try:
        write = ctypes.CDLL(None).sync_file_range
    except AttributeError:
        return None
    write.argtypes = (ctypes.c_int, ctypes.c_int64, ctypes.c_int64, ctypes.c_uint)
    write.restype = ctypes.c_int
    return lambda descriptor, start, size: write(descriptor, start, size, 7)  # wait before, write, wait after


def _flush(part: Path, step: Callable[[], None]) -> None:
    """Bring the copy to the disk, which SQLite was told to leave out: a deletion may follow.

    Only the answer of `fsync` counts. Before it Linux writes the file in pieces, with a pause as long as each one
    took: a slow disk that has the whole copy to write keeps a save waiting, although nothing is locked. The pieces
    have a descriptor of their own, because a failed write is reported once to each."""
    with open(part, 'rb+') as copied, open(part, 'rb') as pieces:
        write = _range_writer()
        for start in range(0, os.fstat(copied.fileno()).st_size, _FLUSH_BYTES):
            step()
            began = time.monotonic()
            if write is None or write(pieces.fileno(), start, _FLUSH_BYTES) != 0:
                break
            time.sleep(min(time.monotonic() - began, 0.5))  # no longer, because a stop waits for it
        step()
        os.fsync(copied.fileno())
    if os.name == 'posix':
        with contextlib.suppress(OSError):  # its name, too; SQLite also goes on where that is impossible
            folder = os.open(part.parent, os.O_RDONLY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)


def _copy_of_one_state(source: sqlite3.Connection, part: Path, queries: Sequence[str],
                       expected: list[list[tuple]]) -> list[list[tuple]]:
    """Copy `source`, and return the answers of the state the copy was made of. Only beside the owner can that be a
    later state than the one that gave `expected`: a commit during the copy is in it, one after the copy is not."""
    _copy(source, part)
    while _STEP.get() is not None:
        expected = _answers(source, queries)
        with contextlib.closing(_open_read_only(part)) as copied:
            if _answers(copied, queries) == expected:
                break
        _copy(source, part)
    return expected


def write_verified_backup(root: Path, connection: sqlite3.Connection, label: str, *, compare: Sequence[str] = (),
                          copying: Callable[[], contextlib.AbstractContextManager] = contextlib.nullcontext) -> Path:
    """Copy `connection` into a new backup and verify it on a re-opened read-only connection. `copying` is entered for
    as long as a commit of somebody else makes the copy start again; the flush and the checks after it need only
    the copy. Beside the owner a locked database raises SQLite's error, not `BackupError`: no backup has failed."""
    root = Path(root)
    queries = (SNAPSHOT_SHA, *compare)
    step = _STEP.get()
    try:
        directory = safe_path(root, BACKUP_DIR)
        directory.mkdir(exist_ok=True)
        stamp = datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')
        target = safe_path(root, f'{BACKUP_DIR}/project-pre-{label}-{stamp}.sqlite3')
        expected = _answers(connection, queries)
    except (sqlite3.Error, OSError, ValueError) as exc:
        if step is not None and is_busy(exc):
            raise
        raise BackupError(f'PT-STORAGE: pre-{label} database backup could not be prepared '
                          f'({type(exc).__name__})') from exc
    part: Path | None = None
    owned: tuple[int, int] | None = None
    retain_stage = False
    try:
        descriptor, name = tempfile.mkstemp(prefix=f'project-pre-{label}-{stamp}-', suffix='.sqlite3.part', dir=directory)
        part = Path(name)
        try:
            info = os.fstat(descriptor)
            owned = info.st_dev, info.st_ino
        finally:
            os.close(descriptor)
        with copying():
            expected = _copy_of_one_state(connection, part, queries, expected)
        if step is not None:
            _flush(part, step)
        _after_copy(part)
        checked = _fingerprint(part)
        if checked is None:
            raise BackupError(f'PT-STORAGE: pre-{label} database backup changed during verification')
        problem, facts = _verify(part, 'integrity_check', queries, expected)
        if problem is not None or facts is None:
            raise BackupError(f'PT-STORAGE: pre-{label} database backup failed verification ({problem})')
        if _fingerprint(part) != checked:
            raise BackupError(f'PT-STORAGE: pre-{label} database backup changed during verification')
        os.link(part, target, follow_symlinks=False)
        # Retain the pending name on any post-link failure: a later process must not
        # adopt changed-but-valid SQLite bytes as a newly verified existing backup.
        retain_stage = True
        with beside_the_owner(None):  # stopped here, a good copy would stay behind under both names, never trusted
            unchanged = _remember(target, facts, checked)
        if not unchanged:
            raise BackupError(f'PT-STORAGE: pre-{label} database backup changed during publication')
        # Completion authorizes the caller's first prune, so cleanup is not best effort.
        # Leave the final and any replacement staging inode untouched on failure.
        info = part.lstat()
        if (info.st_dev, info.st_ino) != owned:
            raise BackupError(f'PT-STORAGE: pre-{label} database backup staging ownership changed')
        part.unlink()
        try:
            part.lstat()
        except FileNotFoundError:
            pass
        else:
            raise BackupError(f'PT-STORAGE: pre-{label} database backup staging name remains')
    except BackupError:
        raise
    except (sqlite3.Error, OSError, ValueError, NotImplementedError) as exc:
        if step is not None and is_busy(exc):
            raise
        raise BackupError(f'PT-STORAGE: pre-{label} database backup failed ({type(exc).__name__})') from exc
    finally:
        if part is not None and owned is not None and not retain_stage:
            try:
                info = part.lstat()
                if (info.st_dev, info.st_ino) == owned:
                    part.unlink()
            except OSError:
                # Before publication, retain the original failure even when cleanup
                # fails. Never remove a replacement temporary owned elsewhere.
                pass
    return target


def live_project_id(connection: sqlite3.Connection) -> str | None:
    """Project id of the live database (parses the snapshot JSON: callers that know it should pass it)."""
    try:
        row = connection.execute(_PROJECT_ID).fetchone()
    except sqlite3.Error as exc:
        raise BackupError(f'PT-STORAGE: live database cannot be read ({type(exc).__name__})') from exc
    return row[0] if row and isinstance(row[0], str) else None


def ensure_verified_backup(root: Path, connection: sqlite3.Connection, label: str, *,
                           project_id: str | None = None, compare: Sequence[str] = (),
                           require_tables: Sequence[str] = (), current: bool = False,
                           copying: Callable[[], contextlib.AbstractContextManager] = contextlib.nullcontext) -> Path:
    """A trusted backup for `label`: a verified existing one of this project, or a new verified copy.
    `current=True` also requires the backup to hold exactly the live snapshot (pre-creation backups).
    `copying`: see `write_verified_backup`.
    Raises BackupError; the caller then deletes nothing."""
    if project_id is None:
        project_id = live_project_id(connection)
    snapshot_sha = None
    if current:
        try:
            row = connection.execute(SNAPSHOT_SHA).fetchone()
        except sqlite3.Error as exc:
            raise BackupError(f'PT-STORAGE: live database cannot be read ({type(exc).__name__})') from exc
        snapshot_sha = row[0] if row else None
    found = find_verified_backup(root, label, project_id=project_id, snapshot_sha=snapshot_sha,
                                 require_tables=require_tables)
    if found is not None:
        return found
    return write_verified_backup(root, connection, label, compare=compare, copying=copying)


__all__ = ['BACKUP_DIR', 'BackupError', 'SNAPSHOT_SHA', 'beside_the_owner', 'ensure_verified_backup',
           'find_verified_backup', 'forget_all', 'is_busy', 'live_project_id', 'trusted_backup',
           'write_verified_backup']
