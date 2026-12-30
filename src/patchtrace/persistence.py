"""Validated SQLite snapshots, bounded history, writer ownership and backups.

History is append-only per save but pruned in the same transaction (SPEC-07h H2): the newest
HISTORY_KEEP rows and at most HISTORY_MAX_BYTES of payload are kept; the current snapshot and the
newest snapshot of every revision (revision-bump snapshots) are never pruned. No history row is
deleted before a re-opened, integrity-checked `backups/project-pre-history-prune-*` backup exists
(`verified_backup.py`); when it cannot be made, the save still commits and every row is kept.
After `prune_in_background` a save leaves all of that to a thread of its own (`history_prune.py`).
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import shutil
import socket
import sqlite3
import stat
import tempfile
import unicodedata
import weakref
from collections.abc import Callable
from contextlib import AbstractContextManager, closing, contextmanager, nullcontext
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import ValidationError

from . import verified_backup
from .directory_publication import publish_directory_no_replace as _publish_no_replace
from .gc_pause import gc_paused
from .history_prune import LABEL as HISTORY_BACKUP_LABEL
from .history_prune import STATS as _HISTORY_STATS
from .history_prune import HistoryPruner, excess
from .ingestion import file_fingerprint, safe_path, sha256_file, verify_artifact
from .input_readers import ReadCheckpoint, add_cleanup_note, preserve_primary
from .models import ComparisonProject, now
from .reload_check import reloads
from .sqlite_paths import project_database_uri

SCHEMA_VERSION = 1
UNFINISHED = frozenset({'queued', 'running'})  # a run that a load finds so was interrupted
MAX_RETRY_DATABASE_BYTES = 1024 * 1024
_CURRENT_SNAPSHOT_SQL = ('CREATE TABLE current_snapshot (singleton INTEGER PRIMARY KEY CHECK(singleton=1), '
                         'payload TEXT NOT NULL, sha256 TEXT NOT NULL)')
_HISTORY_SQL = ('CREATE TABLE history (sequence INTEGER PRIMARY KEY AUTOINCREMENT, revision INTEGER NOT NULL, '
                'created TEXT NOT NULL, payload TEXT NOT NULL, sha256 TEXT NOT NULL)')
MAX_SNAPSHOT_BYTES = 256 * 1024 * 1024
HISTORY_KEEP = 100
HISTORY_MAX_BYTES = 512 * 1024 * 1024
# `size` is the stored size, so twice the bound in a UTF-16 database: no text within the UTF-8 bound is larger.
# `length` counts characters, never more than the UTF-8 bytes, and spares fetching most larger values.
_BOUNDED_SNAPSHOT = ("SELECT kind, CASE WHEN kind='text' AND size<=? AND length(payload)<=? THEN payload END, sha256 "
                     'FROM (SELECT typeof(payload) AS kind, length(CAST(payload AS BLOB)) AS size, payload, sha256 '
                     'FROM current_snapshot WHERE singleton=1)')


# Deepest accepted JSON nesting. Real inputs (Ghidriff results, series, reports) stay far below it; deeper documents
# used to pass parsing and then fail inside pydantic (dump at ~250 levels, deepcopy at ~500) after the raw bytes were
# staged into the project. The decoder's own recursion limit is interpreter-dependent, so the bound is explicit.
MAX_JSON_DEPTH = 128


def _within_depth(value, limit: int = MAX_JSON_DEPTH) -> bool:
    """Iterative so the check itself cannot recurse; counts arrays and objects, `[[]]` has depth 2."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        children = item.values() if isinstance(item, dict) else item if isinstance(item, list) else None
        if children is None:
            continue
        if depth > limit:
            return False
        stack.extend((child, depth + 1) for child in children if isinstance(child, (dict, list)))
    return True


def strict_json(text: str) -> dict:
    def pairs(items):
        value, seen = {}, set()
        for key, item in items:
            folded = unicodedata.normalize('NFC', key)  # NFC and NFD spellings are one key, as for archive member names
            if folded in seen:
                raise ValueError(f'PT-SCHEMA: duplicate JSON key {key}')
            seen.add(folded)
            value[key] = item
        return value
    def invalid_constant(value):
        raise ValueError(f'PT-SCHEMA: invalid JSON number {value}')
    def finite_float(value):
        # Overflowing literals such as 1e999 parse to inf without reaching parse_constant.
        number = float(value)
        if not math.isfinite(number):
            invalid_constant(value[:40])
        return number
    def bounded_int(value):
        try:
            return int(value)
        except ValueError as exc:
            raise ValueError('PT-SCHEMA: JSON integer exceeds the supported digit limit') from exc
    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_constant=invalid_constant,
                           parse_float=finite_float, parse_int=bounded_int)
        if not _within_depth(value):
            raise ValueError(f'PT-SCHEMA: JSON nesting exceeds {MAX_JSON_DEPTH} levels')
        # A lone surrogate escape (\\ud800) parses but cannot be stored or hashed as UTF-8.
        json.dumps(value, ensure_ascii=False).encode('utf-8')
        return value
    except UnicodeEncodeError as exc:
        raise ValueError('PT-SCHEMA: JSON contains an unpaired surrogate escape') from exc
    except RecursionError as exc:
        raise ValueError('PT-SCHEMA: JSON nesting limit exceeded') from exc


_TOO_DEEP_TO_WRITE = 'JSON nesting exceeds what this system can write; prior snapshot retained'


@contextmanager
def _nesting(problem: str):
    """pydantic writes 255 levels, on Windows 99, and calls anything deeper a circular reference. Say what it is."""
    try:
        yield
    except ValueError as exc:
        if isinstance(exc, ValidationError) or 'Circular reference' not in str(exc):
            raise
        raise ValueError(f'PT-SCHEMA: {problem}') from None


def validate_project(project: ComparisonProject) -> ComparisonProject:
    """Validate the complete aggregate, including references beyond model ownership."""
    project = ComparisonProject.model_validate(project.model_dump(mode='json'))
    seen = {}
    def register(record, reusable=False):
        if record.id in seen:
            if reusable and seen[record.id] == record:
                return
            raise ValueError('PT-SCHEMA: duplicate or conflicting entity identifier')
        seen[record.id] = record
    register(project)
    artifacts = {item.id: item for item in project.artifacts}
    runs = {item.id: item for item in project.runs}
    matches = {item.id: item for item in project.matches}
    functions = {}
    for item in [*project.artifacts, *project.runs, *project.matches, *project.annotations]:
        register(item)
    for match in project.matches:
        for func in match.older + match.newer:
            if func.id in functions:
                raise ValueError('PT-SCHEMA: one function cannot belong to multiple active matches')
            register(func)
            functions[func.id] = func
        if match.category in {'modified', 'unchanged', 'split', 'merged'} and not (match.older and match.newer):
            raise ValueError('PT-SCHEMA: paired match category requires both sides')
        if match.category == 'split' and (len(match.older) != 1 or len(match.newer) < 2):
            raise ValueError('PT-SCHEMA: split requires one older and multiple newer functions')
        if match.category == 'merged' and (len(match.older) < 2 or len(match.newer) != 1):
            raise ValueError('PT-SCHEMA: merged requires multiple older and one newer function')
    for interpretation in project.interpretations:
        register(interpretation)
        context = interpretation.context
        register(context, reusable=True)
        from .interpretation import validate_context
        data = validate_context(context.model_copy(update={'stale': False}))
        if context.project_id != project.id or context.revision > project.revision:
            raise ValueError('PT-SCHEMA: interpretation context belongs to a different project/revision')
        if not context.stale and context.revision != project.revision:
            raise ValueError('PT-SCHEMA: outdated interpretation context must be marked stale')
        if len(context.match_ids) != len(set(context.match_ids)):
            raise ValueError('PT-SCHEMA: duplicate selected match identifiers')
        if not context.stale and not set(context.match_ids) <= matches.keys():
            raise ValueError('PT-SCHEMA: context refers to an absent active match')
        from .evidence import _related
        declared = {item['id']: item for item in data['matches']}
        declared_artifacts = {item['id']: item for item in data['artifacts']}
        if set(declared_artifacts) != set(artifacts) or any(
                declared_artifacts[aid]['sha256'] != artifact.sha256 for aid, artifact in artifacts.items()):
            raise ValueError('PT-SCHEMA: context payload input hashes do not match project')
        if any(item['run_id'] not in runs for item in declared.values()):
            raise ValueError('PT-SCHEMA: context declares an unknown analysis run')
        allowed = set()
        if not context.stale:
            for mid in context.match_ids:
                match = matches[mid]
                roots = match.older + match.newer
                scope = {func.id for func in roots}
                for func in roots:
                    for reference in func.callers + func.callees:
                        neighbor = _related(functions, func, reference)
                        if neighbor is not None:
                            scope.add(neighbor.id)
                declaration = declared[mid]
                if (declaration['run_id'] != match.run_id or declaration['category'] != match.category
                        or set(declaration['function_ids']) != {func.id for func in roots}
                        or set(declaration['context_function_ids']) != scope):
                    raise ValueError('PT-SCHEMA: context payload function scope differs from project')
                allowed.update(scope)
        evidence_ids = set()
        for evidence in context.evidence:
            register(evidence, reusable=True)
            evidence_ids.add(evidence.id)
            if evidence.artifact_id not in artifacts or evidence.run_id not in runs:
                raise ValueError('PT-SCHEMA: evidence has unknown artifact or analysis run')
            # Historical orientation is retained in stale contexts.
            if not context.stale:
                func = functions.get(evidence.function_id)
                if (func is None or func.artifact_id != evidence.artifact_id or func.run_id != evidence.run_id
                        or artifacts[evidence.artifact_id].side != evidence.side):
                    raise ValueError('PT-SCHEMA: evidence function ownership mismatch')
                if evidence.function_id not in allowed:
                    raise ValueError('PT-SCHEMA: evidence is unrelated to selected functions')
                lines = (func.code or '').splitlines()
                if evidence.end_line > len(lines) or evidence.text != '\n'.join(
                        lines[evidence.start_line - 1:evidence.end_line]):
                    raise ValueError('PT-SCHEMA: evidence does not match exact decompilation lines')
        for finding in interpretation.findings:
            register(finding)
            if finding.context_id != context.id or not set(finding.match_ids) <= set(context.match_ids):
                raise ValueError('PT-SCHEMA: finding context/match ownership mismatch')
            finding_scope = {(declared[mid]['run_id'], fid) for mid in finding.match_ids
                             for fid in declared[mid]['context_function_ids']}
            finding_evidence = {ref.id for ref in context.evidence
                                if (ref.run_id, ref.function_id) in finding_scope}
            for hypothesis in [finding.hypothesis, *finding.alternatives]:
                register(hypothesis)
                if not set(hypothesis.supporting + hypothesis.contradicting) <= evidence_ids.intersection(finding_evidence):
                    raise ValueError('PT-SCHEMA: finding cites unknown evidence')
            if context.stale and not finding.stale:
                raise ValueError('PT-SCHEMA: stale context requires stale findings')
    # An annotation may target historical IDs after invalidation, but never a foreign active object.
    for annotation in project.annotations:
        if not annotation.stale and annotation.target_id not in seen:
            raise ValueError('PT-SCHEMA: annotation target is not owned by project')
    return project


def backup_destination(root: Path, path: Path) -> Path:
    """Resolve parent aliases while checking the requested destination entry itself."""
    path = Path(path)
    destination = path.parent.resolve() / path.name
    if path.name not in ('', '..') and not destination.is_relative_to(root):
        try:
            destination.lstat()
        except (FileNotFoundError, NotADirectoryError):
            return destination
    raise ValueError('PT-STORAGE: backup destination must be new and outside project')


def _clear_readonly_and_retry(function, path, _exc):
    # Copied artifacts/raw outputs are read-only; Windows refuses to delete them otherwise.
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    function(path)


def _error_location(exc: ValidationError) -> str:
    """Field path of the first contract violation; never the offending value."""
    return '.'.join(str(part) for part in exc.errors()[0]['loc']) or 'root'


def _creation_file(path: Path) -> os.stat_result | None:
    """A bounded regular candidate without companions, before any SQLite page access."""
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not info.st_ino
                or info.st_size > MAX_RETRY_DATABASE_BYTES):
            return None
        # Immutable reads ignore companions; never erase possibly retained data or
        # let SQLite recovery modify it during this admission check.
        for suffix in ('-journal', '-wal', '-shm'):
            try:
                Path(f'{path}{suffix}').lstat()
            except FileNotFoundError:
                continue
            return None
        return info
    except (OSError, ValueError):
        return None


def _same_creation_file(path: Path, expected: os.stat_result) -> bool:
    current = _creation_file(path)
    return current is not None and all(getattr(current, field) == getattr(expected, field)
                                       for field in ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def _empty_creation_database(probe: sqlite3.Connection, *, zero_byte: bool = False) -> bool:
    """Validate the actual connection; temporary limits must not constrain later project snapshots."""
    steps = 0

    def progress():
        nonlocal steps
        steps += 1000
        return int(steps >= 100_000)

    length = probe.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_RETRY_DATABASE_BYTES)
    sql_length = probe.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 4096)
    probe.set_progress_handler(progress, 1000)
    trusted = None
    try:
        trusted = probe.execute('PRAGMA trusted_schema').fetchone()[0]
        probe.execute('PRAGMA trusted_schema=OFF')
        if probe.execute('PRAGMA application_id').fetchone()[0] != 0:
            return False
        version = probe.execute('PRAGMA user_version').fetchone()[0]
        schema = probe.execute('SELECT type,name,tbl_name,sql FROM sqlite_schema LIMIT 4').fetchall()
        if zero_byte and version == 0 and not schema:
            return True
        expected = {('table', 'current_snapshot', 'current_snapshot', _CURRENT_SNAPSHOT_SQL),
                    ('table', 'history', 'history', _HISTORY_SQL),
                    ('table', 'sqlite_sequence', 'sqlite_sequence', 'CREATE TABLE sqlite_sequence(name,seq)')}
        if version != SCHEMA_VERSION or len(schema) != len(expected) or set(schema) != expected:
            return False
        if probe.execute('PRAGMA quick_check(1)').fetchall() != [('ok',)]:
            return False
        return not probe.execute('SELECT EXISTS(SELECT 1 FROM current_snapshot) '
                                 'OR EXISTS(SELECT 1 FROM history) '
                                 'OR EXISTS(SELECT 1 FROM sqlite_sequence)').fetchone()[0]
    finally:
        probe.set_progress_handler(None, 0)
        probe.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, length)
        probe.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, sql_length)
        if trusted is not None:
            probe.execute('PRAGMA trusted_schema=ON' if trusted else 'PRAGMA trusted_schema=OFF')


def _abandoned_creation(path: Path) -> bool:
    """Read-only eligibility; it does not grant ownership of this pathname for deletion."""
    try:
        info = _creation_file(path)
        if info is None:
            return False
        if info.st_size == 0:
            return True
        probe = sqlite3.connect(project_database_uri(path.resolve()) + '?mode=ro&immutable=1', uri=True, timeout=0)
        try:
            return _empty_creation_database(probe)
        finally:
            probe.close()
    except (sqlite3.Error, OSError, ValueError):
        return False


def _discard_created_database(path: Path, owned: os.stat_result | None) -> None:
    """Best effort cleanup only for an exclusively created file, never an admitted retry."""
    if owned is None or not owned.st_ino:
        return
    try:
        current = path.lstat()
        if (stat.S_ISREG(current.st_mode) and current.st_nlink == 1
                and (current.st_dev, current.st_ino) == (owned.st_dev, owned.st_ino)):
            path.unlink()
    except OSError:
        pass


def creation_directory_available(root: Path) -> bool:
    """Read-only preflight; actual create still owns kernel locking and database refusal.

    Failed creation intentionally leaves the persistent lock inode. Only that one
    regular entry is allowed alongside otherwise unused destination space.
    """
    root = Path(root)
    try:
        try:
            metadata = root.lstat()
        except FileNotFoundError:
            # Windows can report a missing path even when an ancestor is a regular file.
            # Check the nearest existing ancestor before advertising a creatable destination.
            for parent in root.parents:
                try:
                    metadata = parent.lstat()
                except FileNotFoundError:
                    continue
                return stat.S_ISDIR(metadata.st_mode)
            return False
        if not stat.S_ISDIR(metadata.st_mode):
            return False
        with os.scandir(root) as entries:
            first = next(entries, None)
            return first is None or (first.name == '.patchtrace.lock'
                                     and first.is_file(follow_symlinks=False) and next(entries, None) is None)
    except (OSError, ValueError):
        return False


class ProjectLock:
    """Kernel-owned advisory lock; crashes release it without stealing a live lock file."""
    def _check_identity(self, descriptor: int) -> None:
        opened = os.fstat(descriptor)
        current = self.path.lstat()
        if (not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(current.st_mode)
                or opened.st_nlink != 1 or current.st_nlink != 1
                or not os.path.samestat(opened, current)):
            raise OSError('Project lock is not one unchanged regular file')

    def __init__(self, root: Path):
        self.path = safe_path(root, '.patchtrace.lock')
        self.stream = None
        descriptor = None
        try:
            flags = (os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0)
                     | getattr(os, 'O_NONBLOCK', 0))
            descriptor = os.open(self.path, flags, 0o600)
            self._check_identity(descriptor)
            self.stream = os.fdopen(descriptor, 'r+b')
            descriptor = None  # the buffered stream now owns this handle
            fd = self.stream.fileno()
            if os.name == 'nt':
                import msvcrt
                if os.fstat(fd).st_size == 0:
                    self.stream.write(b' ')
                    self.stream.flush()
                self.stream.seek(0)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._check_identity(fd)
            payload = json.dumps({'pid': os.getpid(), 'host': socket.gethostname(),
                                  'token': str(uuid4()), 'opened': now()}).encode()
            self.stream.seek(0)
            self.stream.write(payload.ljust(4096, b' '))
            self.stream.flush()
        except OSError as exc:
            if descriptor is not None:
                os.close(descriptor)
            if self.stream:
                self.stream.close()
                self.stream = None
            raise ValueError('PT-STORAGE: project is locked by another writer or lock is inaccessible') from exc

    def close(self):
        if self.stream is not None:
            if os.name == 'nt':
                import msvcrt
                self.stream.seek(0)
                msvcrt.locking(self.stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.stream.fileno(), fcntl.LOCK_UN)
            self.stream.close()
            self.stream = None


def _copy_with(checkpoint: Callable[[str], None] | None, stage: str) -> dict:
    """`copytree` arguments that run the checkpoint before each file."""
    if checkpoint is None:
        return {}

    def copy(source, destination):
        checkpoint(stage)
        return shutil.copy2(source, destination)

    return {'copy_function': copy}


def _write_backup(root: Path, source_connection: sqlite3.Connection, source_sha256: str, destination: Path,
                  checkpoint: Callable[[str], None] | None = None) -> Path:
    step = checkpoint or (lambda _stage: None)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix='.patchtrace-backup-', dir=destination.parent))
    except OSError as exc:
        raise ValueError(f'PT-STORAGE: backup destination is not writable: {exc.strerror or exc}') from exc
    try:
        step('Copying the project database')
        backup_connection = sqlite3.connect(stage / 'project.sqlite3')
        try:
            source_connection.backup(backup_connection)
        except BaseException as failure:
            try:
                backup_connection.close()
            except BaseException:
                add_cleanup_note(failure, 'PT-STORAGE: temporary backup database close failed')
            raise
        else:
            backup_connection.close()
        # Unified, secondary and raw sidecars live under runs/ and enrichment rows in the database;
        # `kb/` and `intelligence/` (CSAF advisories) are top-level sidecars (KB plan A-6).
        for name in ('artifacts', 'runs', 'exports', 'kb', 'intelligence'):
            source = safe_path(root, name)
            if source.exists():
                # Refuse arbitrary worker-created symlinks; backup cannot escape the case.
                for candidate in source.rglob('*'):
                    if candidate.is_symlink():
                        raise ValueError('PT-STORAGE: backup contains a symlink')
                step(f'Copying {name}')
                shutil.copytree(source, stage / name, **_copy_with(checkpoint, f'Copying {name}'))
        step('Verifying the copy')
        verify_backup_copy(stage, source_sha256, private_stage=True)
        step('Publishing the backup')
        # An edit committed after the database copy must not end up beside newer files.
        if source_connection.execute(verified_backup.SNAPSHOT_SHA).fetchone() != (source_sha256,):
            raise ValueError('PT-STORAGE: the project changed during the backup; nothing was published')
        step('Publishing the backup')  # last chance to cancel
        _publish_no_replace(stage, destination)
    except BaseException as failure:
        try:
            if stage.exists():
                shutil.rmtree(stage, onexc=_clear_readonly_and_retry)
        except BaseException:
            add_cleanup_note(failure, 'PT-STORAGE: temporary backup cleanup failed; '
                             'an incomplete staging directory may remain beside the destination')
        raise
    return destination


def _read_snapshot(connection: sqlite3.Connection) -> tuple[ComparisonProject, str]:
    """The committed project and the hash of its text, checked against that hash, the parser limits and the contract.
    The files that it names are not looked at."""
    # One statement, so the type and size that were checked are those of the value that is returned.
    encoding = connection.execute('PRAGMA encoding').fetchone()[0]
    stored_bound = MAX_SNAPSHOT_BYTES * (1 if encoding == 'UTF-8' else 2)
    row = connection.execute(_BOUNDED_SNAPSHOT, (stored_bound, MAX_SNAPSHOT_BYTES)).fetchone()
    if row is None:
        raise ValueError('PT-STORAGE: project snapshot is missing')
    kind, payload, sha = row
    if kind != 'text':
        raise ValueError('PT-STORAGE: project snapshot is not stored as text')
    data = None if payload is None else payload.encode()
    if data is None or len(data) > MAX_SNAPSHOT_BYTES:
        raise ValueError('PT-STORAGE: project snapshot exceeds 256 MiB')
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError('PT-STORAGE: project snapshot hash failed')
    try:
        # Paused: it builds every record; a full collection meanwhile stops every thread.
        with gc_paused(), _nesting('stored project snapshot nests deeper than this system can check'):
            return validate_project(ComparisonProject.model_validate(strict_json(payload))), sha
    except ValidationError as exc:
        raise ValueError('PT-SCHEMA: stored project snapshot violates the v1 contract '
                         f'(at {_error_location(exc)})') from None


class ProjectStore:
    def __init__(self, root: Path, create: bool = False, *,
                 _backup_verification: Literal['staged', 'published'] | None = None):
        if create and _backup_verification:
            raise ValueError('PT-STORAGE: cannot create a project read-only')
        self.root = Path(root).resolve()
        self.closed = False
        self.connection = None
        self.lock = None
        self.created_database: os.stat_result | None = None
        self._creation_transaction = False
        self._verified = {}
        self.kept: dict[str, object] = {}  # derived values of the open project; owner thread only, never written
        self._committed: tuple[Callable[[], ComparisonProject | None], str] = lambda: None, ''  # see `is_committed`
        self.project_id: str | None = None  # known after the first load/save; never changes for a database
        self._prune_deferred = False
        self._prune_blocked = False  # a pre-prune backup failed in this session: keep every row
        self._pruner: HistoryPruner | None = None
        if create:
            try:
                self.root.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise ValueError(f'PT-STORAGE: project directory cannot be created: {exc.strerror or exc}') from exc
        if not self.root.is_dir():
            raise ValueError('PT-STORAGE: project path is not a directory' if self.root.exists()
                             else 'PT-STORAGE: project directory does not exist')
        if _backup_verification != 'staged':
            self.lock = ProjectLock(self.root)
        try:
            path = safe_path(self.root, 'project.sqlite3')
            retry = create and path.exists()
            admitted = None
            if create:
                if retry:
                    admitted = _creation_file(path)
                    if admitted is None or not _abandoned_creation(path):
                        raise ValueError('PT-STORAGE: project database already exists')
                else:
                    try:
                        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, 'O_BINARY', 0), 0o600)
                    except FileExistsError:
                        raise ValueError('PT-STORAGE: project database already exists') from None
                    try:
                        owned = self.created_database = os.fstat(fd)
                        admitted = _creation_file(path)
                        after = os.fstat(fd)
                        physical = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns')
                        observed = (*physical, 'st_ctime_ns', 'st_mode', 'st_nlink')
                        # Windows pathname/descriptor ctime can represent different clocks.
                        # Bind the held inode, then compare each API to its own snapshot.
                        if (admitted is None or not stat.S_ISREG(owned.st_mode) or owned.st_nlink != 1
                                or any(getattr(owned, field) != getattr(admitted, field) for field in physical)
                                or any(getattr(owned, field) != getattr(after, field) for field in observed)):
                            raise ValueError('PT-STORAGE: project database changed during creation admission')
                    except BaseException as primary:
                        try:
                            os.close(fd)
                        except BaseException:
                            # An uncertain close cannot authorize pathname cleanup.
                            self.created_database = None
                            add_cleanup_note(primary, 'PT-STORAGE: creation descriptor close failed; file may remain')
                        raise
                    else:
                        try:
                            os.close(fd)
                        except BaseException:
                            self.created_database = None
                            raise
                if not _same_creation_file(path, admitted):
                    raise ValueError('PT-STORAGE: project database changed during creation admission')
            if not create and not path.is_file():
                raise ValueError('PT-STORAGE: project database is missing')
            mode = 'ro' if _backup_verification else 'rw'
            self.connection = sqlite3.connect(f'{project_database_uri(path)}?mode={mode}', uri=True, timeout=5)
            if create and not _same_creation_file(path, admitted):
                raise ValueError('PT-STORAGE: project database changed while opening creation')
            self.connection.execute('PRAGMA foreign_keys=ON')
            if create:
                self.connection.execute('BEGIN IMMEDIATE')
                if not _empty_creation_database(self.connection, zero_byte=admitted.st_size == 0):
                    raise ValueError('PT-STORAGE: project database already exists')
                if admitted.st_size == 0:
                    self.connection.execute(f'PRAGMA user_version={SCHEMA_VERSION}')
                    self.connection.execute(_CURRENT_SNAPSHOT_SQL)
                    self.connection.execute(_HISTORY_SQL)
                if retry:
                    # First-save failure/close must restore a preexisting zero-byte file too.
                    self._creation_transaction = True
                else:
                    self.connection.commit()
            else:
                version = self.connection.execute('PRAGMA user_version').fetchone()[0]
                if version != SCHEMA_VERSION:
                    raise ValueError(f'PT-SCHEMA: unsupported database version {version}')
                # PatchTrace writes two plain tables. A view or trigger can only come from someone else's file, and a
                # view named current_snapshot could run an unbounded query inside load().
                if self.connection.execute("SELECT 1 FROM sqlite_master WHERE type IN ('view','trigger') LIMIT 1").fetchone():
                    raise ValueError('PT-STORAGE: project database contains views or triggers; refusing to open')
                if self.connection.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
                    raise ValueError('PT-STORAGE: database integrity check failed')
        except BaseException as exc:
            failure = ValueError('PT-STORAGE: project database cannot be opened') if isinstance(exc, sqlite3.Error) else exc
            try:
                try:
                    if self.connection is not None:
                        self.connection.close()
                        self.connection = None
                    if self.created_database is not None:
                        _discard_created_database(path, self.created_database)
                finally:
                    self.close()
            except BaseException:
                add_cleanup_note(failure, 'PT-STORAGE: project initialization cleanup failed; resources or files may remain')
            if failure is not exc:
                raise failure from exc
            raise

    def prune_in_background(self, waiting: Callable[[], AbstractContextManager] = nullcontext) -> None:
        """For an owner whose thread must not wait, such as the desktop window: from now on a save does not bound the
        history itself. `close` ends the thread that does. A save that has to wait for that thread's copy enters
        `waiting` for the time, on the thread of the owner."""
        self._check_open()
        if self._pruner is None:
            self._pruner = HistoryPruner(self.root, waiting)

    def _check_open(self):
        if self.closed:
            raise ValueError('PT-STORAGE: project is closed')

    @staticmethod
    def file_fingerprint(path: Path) -> tuple:
        return file_fingerprint(path)

    def remember_verified(self, path: Path, sha256: str, fingerprint: tuple) -> None:
        if self.file_fingerprint(path) != fingerprint:
            raise ValueError('PT-STORAGE: immutable file changed during verification')
        self._verified[str(path)] = (fingerprint, sha256)

    def _verify_files(self, project: ComparisonProject, *, checkpoint: ReadCheckpoint | None = None) -> None:
        options = {} if checkpoint is None else {'checkpoint': checkpoint}
        if checkpoint is not None:
            checkpoint(0)
        for artifact in project.artifacts:
            if checkpoint is not None:
                checkpoint(0)
            path = safe_path(self.root, artifact.relative_path)
            try:
                fingerprint = self.file_fingerprint(path)
            except OSError as exc:
                raise ValueError('PT-STORAGE: immutable input is missing') from exc
            if checkpoint is not None:
                checkpoint(0)
            if self._verified.get(str(path)) != (fingerprint, artifact.sha256):
                verify_artifact(artifact, self.root, **options)
                self.remember_verified(path, artifact.sha256, fingerprint)
            elif artifact.relative_path != f'artifacts/{artifact.sha256}.bin' or fingerprint[2] != artifact.size:
                raise ValueError('PT-STORAGE: artifact path/size does not match its hash')
        for run in project.runs:
            if checkpoint is not None:
                checkpoint(0)
            if (run.raw_path is None) != (run.raw_sha256 is None):
                raise ValueError('PT-SCHEMA: raw path and hash must be present together')
            if run.raw_path:
                raw = safe_path(self.root, run.raw_path)
                try:
                    fingerprint = self.file_fingerprint(raw)
                    if checkpoint is not None:
                        checkpoint(0)
                    if self._verified.get(str(raw)) != (fingerprint, run.raw_sha256):
                        if not raw.is_file() or sha256_file(raw, **options) != run.raw_sha256:
                            raise ValueError('PT-STORAGE: preserved raw output changed or is missing')
                        self.remember_verified(raw, run.raw_sha256, fingerprint)
                except OSError as exc:
                    raise ValueError('PT-STORAGE: preserved raw output is unreadable') from exc

    def save(self, project: ComparisonProject, *, checkpoint: ReadCheckpoint | None = None) -> ComparisonProject:
        self._check_open()
        with gc_paused(), _nesting(_TOO_DEEP_TO_WRITE):  # it builds every record anew; half of the time went into full collections
            validated = validate_project(project)
        options = {} if checkpoint is None else {'checkpoint': checkpoint}
        if checkpoint is not None:
            checkpoint(0)
        self._verify_files(validated, **options)
        with _nesting(_TOO_DEEP_TO_WRITE):
            payload = validated.model_dump_json()
        if len(payload.encode()) > MAX_SNAPSHOT_BYTES:
            raise ValueError('PT-STORAGE: project snapshot exceeds 256 MiB')
        self._assert_reloadable(payload, validated)
        sha = hashlib.sha256(payload.encode()).hexdigest()
        if checkpoint is not None:
            checkpoint(0)
        self._prune_deferred = False
        if self._pruner is not None and not self.connection.in_transaction:
            self._pruner.before_save()
        try:
            with preserve_primary(self.connection, 'PT-STORAGE: snapshot rollback failed; database state is uncertain'):
                if not (self._creation_transaction and self.connection.in_transaction):
                    with nullcontext() if self._pruner is None else self._pruner.between_deletions():
                        self.connection.execute('BEGIN IMMEDIATE')
                self._creation_transaction = False
                current = self.connection.execute(
                    "SELECT json_extract(payload,'$.id'), json_extract(payload,'$.revision') "
                    'FROM current_snapshot WHERE singleton=1').fetchone()
                if current is not None and (current[0] != validated.id or current[1] > validated.revision):
                    raise ValueError('PT-STORAGE: snapshot belongs to another project or is older than the '
                                     'stored revision; reopen the project')
                newest = self.connection.execute(
                    'SELECT sha256 FROM history ORDER BY sequence DESC LIMIT 1').fetchone()
                if newest is None or newest[0] != sha:
                    self.connection.execute('INSERT INTO history(revision,created,payload,sha256) VALUES(?,?,?,?)',
                                            (validated.revision, now(), payload, sha))
                self.connection.execute('INSERT INTO current_snapshot(singleton,payload,sha256) VALUES(1,?,?) '
                                        'ON CONFLICT(singleton) DO UPDATE SET payload=excluded.payload, '
                                        'sha256=excluded.sha256', (payload, sha))
                if self._pruner is None:
                    self._prune_history(sha, validated.id)
                if checkpoint is not None:
                    checkpoint(0)
        except sqlite3.Error as exc:
            raise ValueError('PT-STORAGE: project save failed; prior snapshot retained') from exc
        self.project_id = validated.id
        self._committed = weakref.ref(validated), sha
        if self._pruner is not None:
            self._pruner.request(validated.id, HISTORY_KEEP, HISTORY_MAX_BYTES)
        elif self._prune_deferred:
            self._deferred_prune(sha, validated.id)
        return validated

    @staticmethod
    def _assert_reloadable(payload: str, validated: ComparisonProject) -> None:
        """Commit only what load() accepts. Non-finite floats serialise as null and oversized integers exceed
        the parse limit; without this check such a save succeeds and the project can no longer be opened.
        `validated` is the project that `payload` was written from. The parse is skipped only where its outcome is
        known from the values (`reload_check`)."""
        if reloads(validated, MAX_JSON_DEPTH):
            return
        try:
            ComparisonProject.model_validate(strict_json(payload))
        except ValidationError as exc:
            raise ValueError(f'PT-SCHEMA: project snapshot would not reload (at {_error_location(exc)}); '
                             'prior snapshot retained') from None
        except ValueError as exc:
            raise ValueError(f'{exc}; prior snapshot retained') from None

    def copy_verified(self, label: str, *, compare: tuple[str, ...] = ()) -> Path:
        """A new ``verified_backup`` copy of the live database, never an older one; raises ``BackupError``."""
        return verified_backup.write_verified_backup(self.root, self.connection, label, compare=compare)

    def _deferred_prune(self, current_sha: str, project_id: str) -> None:
        """First prune of a session without a trusted backup (SPEC-07h H2): the save is committed; take and
        verify the backup outside any transaction, then prune in a second transaction. Any failure keeps
        every history row; a failed backup is not retried in this session (it copies the whole database)."""
        try:
            verified_backup.ensure_verified_backup(
                self.root, self.connection, HISTORY_BACKUP_LABEL, project_id=project_id,
                compare=(_HISTORY_STATS,), require_tables=('history',))
        except verified_backup.BackupError as exc:
            self._prune_blocked = True
            logging.getLogger(__name__).warning('History not pruned; every row kept (pre-prune backup: %s)', exc)
            return
        try:
            with self.connection:
                self.connection.execute('BEGIN IMMEDIATE')
                self._prune_history(current_sha, project_id)
        except sqlite3.Error as exc:
            logging.getLogger(__name__).warning('History prune failed; every row kept (%s)', type(exc).__name__)

    def _prune_history(self, current_sha: str, project_id: str | None = None) -> None:
        """Bound the history table inside the caller's transaction (oldest rows first). Deletes only while
        a verified pre-prune backup is trusted; otherwise flags the prune as deferred and deletes nothing."""
        rows = self.connection.execute(
            'SELECT sequence,revision,sha256,length(CAST(payload AS BLOB)) FROM history '
            'ORDER BY sequence DESC').fetchall()
        delete = excess(rows, current_sha, HISTORY_KEEP, HISTORY_MAX_BYTES)
        if not delete or self._prune_blocked:
            return
        if verified_backup.trusted_backup(self.root, HISTORY_BACKUP_LABEL, project_id=project_id,
                                          require_tables=('history',)) is None:
            self._prune_deferred = True
            return
        for start in range(0, len(delete), 500):
            chunk = delete[start:start + 500]
            self.connection.execute(f'DELETE FROM history WHERE sequence IN ({",".join("?" * len(chunk))})', chunk)

    def load(self, *, recover_interrupted: bool = True) -> ComparisonProject:
        self._check_open()
        try:
            project, sha256 = _read_snapshot(self.connection)
            self._verify_files(project)
            self.project_id = project.id
            self._committed = weakref.ref(project), sha256
            interrupted = [run for run in project.runs if recover_interrupted and run.status in UNFINISHED]
            for run in interrupted:
                run.status = 'failed'
                run.error = 'Analysis was interrupted before a terminal result was saved'
            if interrupted:
                project = self.save(project)
            return project
        except sqlite3.Error as exc:
            raise ValueError('PT-STORAGE: project snapshot cannot be read') from exc

    def is_committed(self, project: ComparisonProject) -> bool:
        """Whether a `load` by the owner would only read `project` again: it is the object that the last `load` or
        `save` returned, the database still holds that text, by its hash, and no interrupted run is to be recovered.
        False only means that the project has to be loaded."""
        last, sha256 = self._committed
        return (last() is project and sha256 == self.snapshot_sha256()
                and not any(run.status in UNFINISHED for run in project.runs))

    def committed_reader(self) -> Callable[[], tuple[ComparisonProject, str]]:
        """The read of `load` for a worker, 2 to 3 s at 10,000 function pairs. `read()` may run on another thread: it
        has a read-only connection of its own, makes every check of `load`, recovers no interrupted run and returns
        the project with the hash of its text, for the caller to compare with the one that it expects."""
        self._check_open()

        def read() -> tuple[ComparisonProject, str]:
            path = safe_path(self.root, 'project.sqlite3')
            try:
                with closing(sqlite3.connect(f'{project_database_uri(path)}?mode=ro', uri=True, timeout=5)) as source:
                    project, sha256 = _read_snapshot(source)
            except sqlite3.Error as exc:
                raise ValueError('PT-STORAGE: project snapshot cannot be read') from exc
            self._verify_files(project)
            return project, sha256

        return read

    def snapshot_sha256(self) -> str:
        """Identity of the persisted payload, including its original JSON representation."""
        self._check_open()
        try:
            row = self.connection.execute(verified_backup.SNAPSHOT_SHA).fetchone()
        except sqlite3.Error as exc:
            raise ValueError('PT-STORAGE: project snapshot digest cannot be read') from exc
        if row is None:
            raise ValueError('PT-STORAGE: project snapshot is missing')
        return row[0]

    def history(self) -> list[dict]:
        self._check_open()
        return [dict(sequence=row[0], revision=row[1], created=row[2], sha256=row[3]) for row in
                self.connection.execute('SELECT sequence,revision,created,sha256 FROM history ORDER BY sequence')]

    def backup(self, destination: Path) -> Path:
        """Publish a complete new project copy only after SQLite backup and immutable files succeed."""
        _, source_sha256, destination = self._admit_backup(destination)
        return _write_backup(self.root, self.connection, source_sha256, destination)

    def prepare_backup(self, destination: Path, opened: ComparisonProject | None = None,
                       ) -> tuple[ComparisonProject, Callable[..., Path]]:
        """Split `backup` for a worker: admit on the owner thread, then return the loaded project and
        `write(checkpoint)`, which reads through its own read-only connection and may run on another thread.
        `checkpoint(stage text)` runs between files; raising from it cancels and removes the staging folder.
        `opened`, a project that `is_committed`, is not loaded again: the caller runs `committed_reader` first."""
        project, source_sha256, destination = self._admit_backup(destination, opened)
        root = self.root

        def write(checkpoint: Callable[[str], None] | None = None) -> Path:
            path = safe_path(root, 'project.sqlite3')
            try:
                source = sqlite3.connect(f'{project_database_uri(path)}?mode=ro', uri=True, timeout=5)
            except sqlite3.Error as exc:
                raise ValueError('PT-STORAGE: project database cannot be opened') from exc
            try:
                return _write_backup(root, source, source_sha256, destination, checkpoint)
            finally:
                source.close()

        return project, write

    def _admit_backup(self, destination: Path, opened: ComparisonProject | None = None,
                      ) -> tuple[ComparisonProject, str, Path]:
        self._check_open()
        project = self.load() if opened is None else opened
        return project, self.snapshot_sha256(), backup_destination(self.root, destination)

    def close(self):
        if self._pruner is not None:
            self._pruner.stop()  # before the lock goes: nothing of this project may write after that
        if self.connection is not None:
            self.connection.close()
            self.connection = None
        if self.lock is not None:
            self.lock.close()
            self.lock = None
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def verify_backup_copy(path: Path, expected_sha256: str, *, private_stage: bool = False) -> None:
    """Read-only restoration check. A published project still requires exclusive project ownership."""
    with ProjectStore(path, _backup_verification='staged' if private_stage else 'published') as store:
        # Validate and compare one SQLite read snapshot, even across separate SELECTs.
        try:
            store.connection.execute('BEGIN')
        except sqlite3.Error as exc:
            raise ValueError('PT-STORAGE: backup verification transaction could not start') from exc
        store.load(recover_interrupted=False)
        if store.snapshot_sha256() != expected_sha256:
            raise ValueError('PT-STORAGE: the copied snapshot differs from the source project')
