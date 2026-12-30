"""Additive enrichment tables in project.sqlite3 (SPEC-07 §10).

`user_version` stays 1: v1 code only reads `current_snapshot`/`history`, so extra
tables are invisible to it (covered by tests that open/save/backup with them present).
Before the tables are first created, a SQLite backup of the database is written
inside the case and verified, so the pre-extension state is recoverable. No retention
deletion runs before a re-opened, integrity-checked pre-retention backup is trusted
(`verified_backup.py`, SPEC-07h H1/H2 Phase D amendment); without one nothing is deleted.

Thread ownership: every method uses the ProjectStore connection and must run on
the thread that created it (the service/GUI owner thread). Workers compute results
and hand immutable bodies to `publish`, which rechecks currency immediately before
the commit; a result whose guard no longer matches is stored as stale, never current.
"""
from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .. import verified_backup
from ..persistence import ProjectStore, safe_path, strict_json
from .contracts import EnrichmentError

# Highest extension version this client understands. New stores are stamped BASE_EXTENSION_VERSION and
# are raised to 2 only when a v2-only row (`engine-run`, `secondary/2` sets) is first written, so a v1
# client keeps full access to every project that never used SPEC-28 and reads older stores unchanged.
EXTENSION_VERSION = 2
BASE_EXTENSION_VERSION = 1
RUN_KIND = 'engine-run'
RUN_KEEP = 8  # newest engine-run rows kept per (engine, older, newer) group
MAX_ROW = 32 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
KINDS = frozenset({'signals', 'ranking', 'wil', 'cve-snapshot', 'contextual', 'pipeline', 'secondary-matches',
                   'engine-run',
                   # Reserved for Phase D (docs/plans/phase-d-build-coordination.md); none is in DERIVED_KINDS,
                   # so retention never deletes them: SPEC-31 unified-*, CSAF advisory-*, SPEC-29 tool-*, SPEC-30.
                   'unified-run', 'unified-result', 'advisory-source', 'advisory-facts', 'tool-run', 'tool-evidence',
                   'patch-intent',
                   # Program E (KB integration plan A-5, KEV plan A4): append-only KB investigation revisions
                   # and the Guard-stale KB / KEV context pointers. Again none is in DERIVED_KINDS.
                   'kb-investigation', 'kb-context', 'kb-acquisition', 'kev-context',
                   # Program E (integration owner, AM1): saved searches and the rule-authoring rows. Same rule:
                   # none is in DERIVED_KINDS, so retention never deletes them.
                   'search-saved', 'rule-candidate', 'rule-decision', 'rule-version', 'rule-test',
                   'rule-export',
                   # Program E (DIE D4): build-environment fingerprints and deltas; never in DERIVED_KINDS.
                   'build-env',
                   # Program E (FAB-1): one row per (producer, batch) of the anchor fabric. Again not in
                   # DERIVED_KINDS, so retention never deletes it; no extension_version bump, as `patch-intent`.
                   'anchor-batch',
                   # Program E (FAB-4): the analyst's pins on anchors, append-only events. Same rule: never derived,
                   # so retention never deletes them and no producer retraction can reach them.
                   'anchor-pin',
                   # SPEC-DA-01 Mode A: an imported Diaphora result (diaphora/1). Imported evidence, never derived,
                   # so retention never deletes it; no extension_version bump, as `anchor-batch`.
                   'diaphora-matches',
                   # SPEC-51: bounded artifact metadata cache, separate from pipeline retention.
                   'pe-metadata'})

# Retention (SPEC-07h H1). Only recomputable derived kinds are ever deleted; imported evidence
# (`secondary-matches`), `cve-snapshot` and unknown kinds are never evicted.
DERIVED_KINDS = ('signals', 'ranking', 'wil', 'contextual', 'pipeline')
KEEP_CURRENT = 8
KEEP_STALE = 2
ORPHAN_GRACE = timedelta(minutes=5)
_RETENTION_META_SQL = "INSERT OR IGNORE INTO enrichment_meta(key, value) VALUES('retention_version', '1')"
RETENTION_LABEL = 'retention'
_ENTRY_COUNT = 'SELECT COUNT(*) FROM enrichment_entries'
_BACKUP_COMPARE = {RETENTION_LABEL: (_ENTRY_COUNT,)}


@dataclass(frozen=True)
class Guard:
    """What a derived result was computed from; all must still hold at publication."""
    project_id: str
    run_id: str
    raw_sha256: str
    input_digest: str


@dataclass(frozen=True)
class Entry:
    id: str
    kind: str
    guard: Guard
    project_revision: int
    status: str
    stale: bool
    created: str
    body: dict
    # Immutable bytes already checked by entries(); body remains mutable for legacy consumers.
    body_json: str | None = field(default=None, compare=False, repr=False)
    body_sha256: str | None = field(default=None, compare=False, repr=False)


# One row for `_read_row`. Text comes as bytes, and a value of another storage class as NULL: SQLite fails the whole
# query for one text that is no UTF-8.
_ROW = ','.join(
    f"CASE WHEN typeof({name})='integer' THEN {name} END" if name in ('project_revision', 'stale')
    else f"CASE WHEN typeof({name})='text' THEN CAST({name} AS BLOB) END"
    for name in ('id', 'kind', 'project_id', 'project_revision', 'run_id', 'raw_sha256', 'input_digest', 'status',
                 'stale', 'created', 'body', 'body_sha256'))


def _read_row(row: Sequence[bytes | int | None], *, strict: bool) -> Entry:
    """The entry of one `_ROW`; a row that does not hold one raises. `strict` refuses JSON that `json.loads` accepts."""
    *columns, data, digest = row
    if data is None or hashlib.sha256(data).hexdigest().encode() != digest:
        raise EnrichmentError('PT-ENRICH-INPUT', 'stored enrichment row failed its integrity hash')
    try:
        entry_id, kind, project_id, revision, run_id, raw_sha256, input_digest, status, stale, created = (
            value.decode() if isinstance(value, bytes) else value for value in columns)
    except ValueError as exc:
        raise EnrichmentError('PT-ENRICH-INPUT', 'stored enrichment row has a damaged column') from exc
    if None in columns or not entry_id:         # an empty id names no row
        raise EnrichmentError('PT-ENRICH-INPUT', 'stored enrichment row has a damaged column')
    try:
        text = data.decode()
        body = strict_json(text) if strict else json.loads(text)
    except (ValueError, RecursionError) as exc:  # no UTF-8, no JSON, a number or a nesting past the parser's limits
        raise EnrichmentError('PT-ENRICH-INPUT', 'stored enrichment row is not '
                              f'{"strict" if strict else "readable"} JSON') from exc
    return Entry(entry_id, kind, Guard(project_id, run_id, raw_sha256, input_digest), revision, status, bool(stale),
                 created, body, text, digest.decode())


def _snapshot_sha(db: sqlite3.Connection):
    return db.execute('SELECT sha256 FROM current_snapshot WHERE singleton=1').fetchone()


def _over_total() -> EnrichmentError:
    return EnrichmentError('PT-ENRICH-LIMIT', 'project enrichment data would exceed 128 MiB',
                           recoverable=True)


def _newer() -> EnrichmentError:
    return EnrichmentError('PT-ENRICH-STALE', 'project enrichment data was written by a newer PatchTrace')


def _write_backup(root, db: sqlite3.Connection, label: str) -> None:
    """Verified SQLite backup of `db` into `<root>/backups` (`verified_backup.write_verified_backup`): written
    under a `.part` name, closed, re-opened read-only, integrity-checked and compared with the live database
    before it is renamed, so a crash or a bad copy never leaves a half-trusted file."""
    try:
        verified_backup.write_verified_backup(Path(root), db, label, compare=_BACKUP_COMPARE.get(label, ()))
    except verified_backup.BackupError as exc:
        raise EnrichmentError('PT-ENRICH-INPUT', f'pre-{label} database backup failed verification') from exc


def prepare_backups(root) -> None:
    """Make the verified pre-extension / pre-retention backups a publish would otherwise take synchronously.

    Thread-safe and best-effort: call it from a worker thread before the owner thread publishes. It opens its
    own read-only connection (never the owner's), so a failure here only means the owner thread falls back to
    taking the same backup itself; nothing about the safety checks is skipped."""
    try:
        root = Path(root).resolve()
        database = safe_path(root, 'project.sqlite3')
        if not database.is_file():
            return
        db = sqlite3.connect(f'{database.as_uri()}?mode=ro', uri=True, timeout=5)
        try:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if 'enrichment_meta' not in tables:
                label = 'enrichment'
            elif _retention_likely(db, root, tables):
                label = 'retention'
            else:
                return
            _write_backup(root, db, label)
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - best effort: the owner thread repeats the work if this fails
        logging.getLogger(__name__).debug('Background pre-publish backup skipped', exc_info=True)


def _retention_likely(db: sqlite3.Connection, root: Path, tables: set[str]) -> bool:
    if 'enrichment_entries' not in tables:
        return False
    # Re-verifying an existing backup here (worker thread) caches the verdict for the owner thread.
    if verified_backup.find_verified_backup(root, RETENTION_LABEL, project_id=verified_backup.live_project_id(db),
                                            require_tables=('enrichment_entries',)) is not None:
        return False
    count = db.execute("SELECT COUNT(*) FROM enrichment_entries WHERE kind='pipeline'").fetchone()[0]
    return count >= KEEP_CURRENT


class EnrichmentStore:
    def __init__(self, store: ProjectStore):
        self.store = store
        self.read_only = False
        self._ready = False

    @property
    def kept(self) -> dict:
        return self.store.kept

    @property
    def _db(self) -> sqlite3.Connection:
        self.store._check_open()
        return self.store.connection

    def _ddl_transaction(self, statements: list[tuple[str, tuple]]) -> None:
        """Run schema changes atomically. The legacy sqlite3 isolation mode does not
        begin a transaction before DDL, so `with connection:` alone would autocommit
        each CREATE and a mid-way failure would leave a partial schema."""
        db = self._db
        db.execute('BEGIN IMMEDIATE')
        try:
            for sql, args in statements:
                db.execute(sql, args)
        except BaseException:
            db.execute('ROLLBACK')
            raise
        db.execute('COMMIT')

    def _tables(self) -> set[str]:
        return {row[0] for row in self._db.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def _backup_before_create(self, label: str = 'enrichment') -> None:
        _write_backup(self.store.root, self._db, label)

    def _project_id(self) -> str | None:
        """The live project id: known by the ProjectStore after load/save (parsing the snapshot otherwise)."""
        known = getattr(self.store, 'project_id', None)
        return known if isinstance(known, str) else verified_backup.live_project_id(self._db)

    def _has_current_backup(self, label: str) -> bool:
        """True when a trusted `project-pre-<label>-*` backup (e.g. made by `prepare_backups` on a worker
        thread) holds exactly the snapshot the live database holds now: re-opened read-only and
        `quick_check`ed once per file version (`verified_backup.find_verified_backup`)."""
        live = _snapshot_sha(self._db)
        try:
            return verified_backup.find_verified_backup(
                self.store.root, label, project_id=self._project_id(),
                snapshot_sha=live[0] if live else None) is not None
        except verified_backup.BackupError:
            return False

    def ensure(self) -> None:
        """Create tables on first use; detect newer extension versions (read-only)."""
        if self._ready:
            return
        tables = self._tables()
        if 'enrichment_meta' not in tables:
            if not self._has_current_backup('enrichment'):
                self._backup_before_create()
            self._ddl_transaction([
                ('CREATE TABLE enrichment_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)', ()),
                ('CREATE TABLE enrichment_entries (id TEXT PRIMARY KEY, kind TEXT NOT NULL, '
                 'project_id TEXT NOT NULL, project_revision INTEGER NOT NULL, run_id TEXT NOT NULL, '
                 'raw_sha256 TEXT NOT NULL, input_digest TEXT NOT NULL, status TEXT NOT NULL, '
                 'stale INTEGER NOT NULL CHECK(stale IN (0,1)), created TEXT NOT NULL, body TEXT NOT NULL, '
                 'body_sha256 TEXT NOT NULL)', ()),
                ('CREATE INDEX enrichment_entries_lookup ON enrichment_entries(kind, run_id)', ()),
                ("INSERT INTO enrichment_meta(key, value) VALUES('extension_version', ?)",
                 (str(BASE_EXTENSION_VERSION),)),
            ])
        # A newer client's rows are kept verbatim; this client only reads its own kinds.
        self.read_only = self._stored_version() > EXTENSION_VERSION
        self._ready = True

    def _stored_version(self) -> int:
        row = self._db.execute("SELECT value FROM enrichment_meta WHERE key='extension_version'").fetchone()
        version = int(row[0]) if row and row[0].isdigit() else 0
        if version < 1:
            raise EnrichmentError('PT-ENRICH-INPUT', 'enrichment metadata is malformed')
        return version

    @staticmethod
    def _row_text(body: dict) -> tuple[str, int]:
        """A body as it is stored and its size in bytes; raises for one that no row may hold."""
        try:
            text = json.dumps(body, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
        except ValueError as exc:  # NaN or infinity in the body
            raise EnrichmentError('PT-ENRICH-INPUT', 'enrichment result contains a non-finite number') from exc
        size = len(text.encode('utf-8'))
        if size > MAX_ROW:
            raise EnrichmentError('PT-ENRICH-LIMIT', 'enrichment result exceeds 32 MiB row limit')
        return text, size

    def check_room(self, rows: Iterable[tuple[str, dict]]) -> None:
        """Raise the error that `publish(..., evict=False)` of these (row id, body) pairs, each id once, would
        raise: the project is too full, or a newer PatchTrace wrote its rows. Reads only."""
        tables = self._tables()
        if 'enrichment_meta' in tables and self._stored_version() > EXTENSION_VERSION:
            raise _newer()
        stored = 'enrichment_entries' in tables
        used = self._db.execute('SELECT COALESCE(SUM(LENGTH(CAST(body AS BLOB))),0) FROM enrichment_entries'
                                ).fetchone()[0] if stored else 0
        for entry_id, body in rows:
            used += self._row_text(body)[1]
            replaced = self._db.execute(
                'SELECT LENGTH(CAST(body AS BLOB)) FROM enrichment_entries WHERE id=?',
                (entry_id,)).fetchone() if stored else None
            used -= replaced[0] if replaced else 0
            if used > MAX_TOTAL:
                raise _over_total()

    def publish(self, kind: str, guard: Guard, current: Guard, revision: int, status: str,
                body: dict, entry_id: str, protect: Collection[str] = (), *, evict: bool = True) -> Entry:
        """Store a result; `current` is the guard recomputed from the live project right now.
        `protect` lists the row ids of the generation being written; the cap fallback never evicts them.
        With `evict=False` it evicts nothing: at the cap the write is refused with PT-ENRICH-LIMIT."""
        if kind not in KINDS:
            raise EnrichmentError('PT-ENRICH-INPUT', f'unknown enrichment kind {kind!r}')
        self.ensure()
        if self.read_only:
            raise _newer()
        text, size = self._row_text(body)
        used = self._db.execute('SELECT COALESCE(SUM(LENGTH(CAST(body AS BLOB))),0) FROM enrichment_entries '
                                'WHERE id IS NOT ?', (entry_id,)).fetchone()[0]
        if used + size > MAX_TOTAL:
            if not evict:
                raise _over_total()
            self.make_room(used + size - MAX_TOTAL, current, {entry_id, *protect})
            used = self._db.execute('SELECT COALESCE(SUM(LENGTH(CAST(body AS BLOB))),0) FROM enrichment_entries '
                                    'WHERE id IS NOT ?', (entry_id,)).fetchone()[0]
            if used + size > MAX_TOTAL:
                raise _over_total()
        stale = guard != current
        created = datetime.now(UTC).isoformat()
        v2_only = kind == RUN_KIND or (isinstance(body, dict) and body.get('contract') == 'secondary/2')
        with self._db:
            if v2_only:  # additive stamp in the same transaction as the first v2-only row
                self._db.execute("UPDATE enrichment_meta SET value='2' WHERE key='extension_version' "
                                 "AND CAST(value AS INTEGER) < 2")
            self._db.execute(
                'INSERT INTO enrichment_entries(id,kind,project_id,project_revision,run_id,raw_sha256,input_digest,'
                'status,stale,created,body,body_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET '
                # the guard names the run and inputs of this body, not of the one it replaces
                'project_id=excluded.project_id,run_id=excluded.run_id,raw_sha256=excluded.raw_sha256,'
                'input_digest=excluded.input_digest,'
                'project_revision=excluded.project_revision,status=excluded.status,stale=excluded.stale,'
                'created=excluded.created,body=excluded.body,body_sha256=excluded.body_sha256,kind=excluded.kind',
                (entry_id, kind, guard.project_id, revision, guard.run_id, guard.raw_sha256, guard.input_digest,
                 status, int(stale), created, text, hashlib.sha256(text.encode()).hexdigest()))
        return Entry(entry_id, kind, guard, revision, status, stale, created, body)

    def entries(self, kind: str, current: Guard | None = None,
                on_corrupt: Callable[[str], None] | None = None) -> list[Entry]:
        """All rows of a kind, newest first; staleness is evaluated against `current` when given.
        A row failing its integrity hash, whose body is no JSON text or with a damaged column raises, unless
        `on_corrupt` is given: it is then skipped and reported by id so one bad row cannot hide the others."""
        if 'enrichment_entries' not in self._tables():
            return []
        rows = self._db.execute(f'SELECT CAST(id AS BLOB),{_ROW} FROM enrichment_entries WHERE kind=? '
                                'ORDER BY created DESC, id', (kind,)).fetchall()
        out = []
        for row_id, *row in rows:
            try:
                entry = _read_row(row, strict=False)
            except EnrichmentError:
                if on_corrupt is None:
                    raise
                on_corrupt(row_id.decode('utf-8', 'backslashreplace') if row_id else '(no id)')
                continue
            out.append(replace(entry, stale=entry.stale or (current is not None and entry.guard != current)))
        return out

    def entry(self, kind: str, entry_id: str, *, max_bytes: int = MAX_ROW) -> Entry | None:
        """Read one exact row with size, integrity and strict-JSON checks.

        Unlike entries(), this never materializes unrelated rows in Python. The
        predicate bounds returned bodies, not SQLite's internal read/cast costs.
        An existing id owned by another kind is an error, not an absent row safe
        to overwrite.
        """
        if type(max_bytes) is not int or not 0 < max_bytes <= MAX_ROW:
            raise ValueError('invalid enrichment row read limit')
        if 'enrichment_entries' not in self._tables():
            return None
        size = self._db.execute('SELECT LENGTH(CAST(body AS BLOB)) FROM enrichment_entries WHERE id=?',
                                (entry_id,)).fetchone()
        if size is None:
            return None
        if type(size[0]) is not int or not 0 <= size[0] <= max_bytes:
            raise EnrichmentError('PT-ENRICH-LIMIT', 'stored enrichment row exceeds its byte limit')
        row = self._db.execute(f'SELECT {_ROW} FROM enrichment_entries WHERE id=? AND LENGTH(CAST(body AS BLOB)) <= ?',
                               (entry_id, max_bytes)).fetchone()
        if row is None:
            raise EnrichmentError('PT-ENRICH-INPUT', 'stored enrichment row changed during bounded read')
        entry = _read_row(row, strict=True)
        if entry.kind != kind:
            raise EnrichmentError('PT-ENRICH-INPUT', 'stored enrichment row belongs to another kind')
        return entry

    def current(self, kind: str, guard: Guard) -> Entry | None:
        return next((e for e in self.entries(kind, guard) if not e.stale), None)

    # --- retention (SPEC-07h H1) -------------------------------------------------

    @staticmethod
    def _refs(entry: Entry) -> set[str]:
        """Row ids of one generation: the pipeline row plus the rows its body references."""
        stage_ids = entry.body.get('stage_ids') if isinstance(entry.body, dict) else None
        refs = {entry.id}
        if isinstance(stage_ids, dict):
            rid = stage_ids.get('ranking')
            for kind, key in (('signals', rid), ('ranking', rid), ('wil', stage_ids.get('wil')),
                              ('contextual', stage_ids.get('contextual'))):
                if isinstance(key, str) and key:
                    refs.add(f'{kind}:{key}')
        return refs

    def _derived_rows(self) -> dict[str, tuple[str, int]]:
        marks = ','.join('?' * len(DERIVED_KINDS))
        rows = self._db.execute(
            f'SELECT id, created, LENGTH(CAST(body AS BLOB)) FROM enrichment_entries WHERE kind IN ({marks})',
            DERIVED_KINDS).fetchall()
        return {r[0]: (r[1], r[2]) for r in rows}

    def _generations(self, current: Guard) -> tuple[list[Entry], list[Entry]]:
        """(current generations, stale generations), each newest first."""
        pipes = self.entries('pipeline')
        live = [p for p in pipes if not p.stale and p.guard == current]
        return live, [p for p in pipes if p not in live]

    def _retained(self, live: list[Entry], stale: list[Entry]) -> list[Entry]:
        kept_stale: list[Entry] = []
        per_config: dict[object, int] = {}
        for p in stale:
            digest = p.body.get('config_digest') if isinstance(p.body, dict) else None
            if per_config.get(digest, 0) < KEEP_STALE:
                per_config[digest] = per_config.get(digest, 0) + 1
                kept_stale.append(p)
        keep = live[:KEEP_CURRENT]
        # The newest live default-profile generation is what `load_default` serves: never evicted.
        default = next((p for p in live if p.body.get('default_profile') is True), None)
        if default is not None and default not in keep:
            keep.append(default)
        return keep + kept_stale

    def _orphans(self, rows: dict[str, tuple[str, int]], pipes: Iterable[Entry], older_than: str) -> set[str]:
        referenced = {i for p in pipes for i in self._refs(p)}
        return {i for i, (created, _) in rows.items() if i not in referenced and created < older_than}

    def _ensure_retention_backup(self) -> None:
        """No trusted pre-retention backup, no deletion (SPEC-07h H2 amendment): reuse a verified one of this
        project or write and verify a new one; raises PT-ENRICH-INPUT when neither is possible."""
        try:
            verified_backup.ensure_verified_backup(
                self.store.root, self._db, RETENTION_LABEL, project_id=self._project_id(),
                compare=_BACKUP_COMPARE[RETENTION_LABEL], require_tables=('enrichment_entries',))
        except verified_backup.BackupError as exc:
            raise EnrichmentError('PT-ENRICH-INPUT', 'pre-retention database backup failed verification') from exc

    def _delete(self, ids: Collection[str], kinds: tuple[str, ...] = DERIVED_KINDS) -> int:
        """Delete rows and record `retention_version` in one transaction, after a verified backup."""
        ids = sorted(ids)
        if not ids:
            return 0
        self._ensure_retention_backup()
        db = self._db
        marks = ','.join('?' * len(kinds))
        db.execute('BEGIN IMMEDIATE')
        try:
            for start in range(0, len(ids), 400):
                chunk = ids[start:start + 400]
                db.execute(f'DELETE FROM enrichment_entries WHERE id IN ({",".join("?" * len(chunk))}) '
                           f'AND kind IN ({marks})', (*chunk, *kinds))
            db.execute(_RETENTION_META_SQL)
        except BaseException:
            db.execute('ROLLBACK')
            raise
        db.execute('COMMIT')
        return len(ids)

    def _run_rows(self) -> list[tuple[str, str, int, tuple, bool]]:
        """(id, created, size, group, referenced) for every engine-run row, newest first. A run is
        referenced when a stored secondary set names it (`run_id`) or it names a stored set.

        This scan authorizes deletion only. Unreadable evidence makes reference ownership
        indeterminate, so offer no runs rather than treating a malformed row as unreferenced.
        """
        from ..secondary.contracts import SecondaryMatchSet
        from ..secondary.runs import EngineRun

        rows = self._db.execute(
            'SELECT id, created, LENGTH(CAST(body AS BLOB)) FROM enrichment_entries WHERE kind=? '
            'ORDER BY created DESC, id DESC', (RUN_KIND,)).fetchall()
        if not rows or any(type(row[0]) is not str for row in rows):
            return []
        sets = {r[0] for r in self._db.execute('SELECT id FROM enrichment_entries WHERE kind=?',
                                               ('secondary-matches',))}
        if any(type(row_id) is not str for row_id in sets):
            return []
        project_id = self._project_id()
        if project_id is None:
            return []
        named = set()
        out = []
        try:
            for row_id in sorted(sets):
                entry = self.entry('secondary-matches', row_id, max_bytes=MAX_ROW)
                if entry is None or entry.guard.project_id != project_id or entry.body_json is None:
                    return []
                match_set = SecondaryMatchSet.model_validate_json(entry.body_json)
                if match_set.entry_id != row_id:
                    return []
                if match_set.run_id is not None:
                    named.add(match_set.run_id)
            for row_id, created, size in rows:
                entry = self.entry(RUN_KIND, row_id, max_bytes=MAX_ROW)
                if entry is None or entry.guard.project_id != project_id or entry.body_json is None:
                    return []
                run = EngineRun.model_validate_json(entry.body_json)
                if run.run_id != row_id:
                    return []
                group = (run.engine, run.older_sha256, run.newer_sha256)
                referenced = row_id in named or run.match_set_id in sets
                out.append((row_id, created, size, group, referenced))
        except (EnrichmentError, ValueError):
            return []
        return out

    def _evictable_runs(self, keep: int) -> list[tuple[str, int]]:
        """(id, size) of engine-run rows beyond the newest `keep` per group, oldest first; rows tied to a
        stored secondary set are never offered."""
        seen: dict[tuple, int] = {}
        doomed = []
        for row_id, _created, size, group, referenced in self._run_rows():
            seen[group] = seen.get(group, 0) + 1
            if seen[group] > keep and not referenced:
                doomed.append((row_id, size))
        return doomed[::-1]

    def prune_runs(self, keep: int | None = None) -> int:
        """Best-effort: delete engine-run history beyond the newest RUN_KEEP per (engine, pair). Imported
        `secondary-matches` rows are never touched. Returns the number of rows deleted."""
        try:
            self.ensure()
            if self.read_only:
                return 0
            return self._delete([i for i, _ in self._evictable_runs(RUN_KEEP if keep is None else keep)],
                                (RUN_KIND,))
        except (EnrichmentError, sqlite3.Error):
            return 0

    def apply_retention(self, current: Guard, protect: Collection[str] = (), started: str | None = None) -> int:
        """Best-effort garbage collection after a publish; returns the number of rows deleted.

        Keeps the newest KEEP_CURRENT current generations and KEEP_STALE stale generations per
        `config_digest`; shared `wil`/`contextual` rows are reference counted through the retained
        pipeline rows. Orphans (no pipeline row references them) are deleted only when created
        before `started`. Never touches a read-only (newer extension) store, `secondary-matches`,
        `cve-snapshot` or unknown kinds. Any failure rolls back and leaves every row in place."""
        try:
            self.ensure()
            if self.read_only:
                return 0
            rows = self._derived_rows()
            live, stale = self._generations(current)
            keep_ids = {i for p in self._retained(live, stale) for i in self._refs(p)} | set(protect)
            pipes = live + stale
            referenced = {i for p in pipes for i in self._refs(p)}
            orphans = self._orphans(rows, pipes, started) if started else set()
            doomed = {i for i in rows if i not in keep_ids and (i in referenced or i in orphans)}
            return self._delete(doomed)
        except (EnrichmentError, sqlite3.Error):
            return 0

    def make_room(self, need_bytes: int, current: Guard, protect: Collection[str] = ()) -> int:
        """Cap fallback: free at least `need_bytes` by deleting stale generations (oldest first), then
        current generations beyond the newest one per `config_digest`. Never touches `protect` or the
        newest live default-profile generation. Nothing is deleted unless the need can be met;
        otherwise raises the recoverable PT-ENRICH-LIMIT."""
        mib = 1024 * 1024

        def limit(freed: int) -> EnrichmentError:
            return EnrichmentError(
                'PT-ENRICH-LIMIT', f'project enrichment data would exceed 128 MiB '
                f'({freed // mib} MiB freed, {max(need_bytes - freed, 0) // mib + 1} MiB still needed)',
                recoverable=True)
        if self.read_only:
            raise limit(0)
        try:
            rows = self._derived_rows()
            live, stale = self._generations(current)
            pipes = live + stale
            newest_default = next((p for p in live if p.body.get('default_profile') is True), None)
            protected = set(protect) | (self._refs(newest_default) if newest_default else set())
            seen: set[object] = set()
            newest_per_config: set[str] = set()
            for p in live:  # newest first: the first live generation of each config stays
                if p.body.get('config_digest') not in seen:
                    seen.add(p.body.get('config_digest'))
                    newest_per_config.add(p.id)
            order = list(reversed(stale)) + [p for p in reversed(live) if p.id not in newest_per_config]
            cutoff = (datetime.now(UTC) - ORPHAN_GRACE).isoformat()
            doomed = self._orphans(rows, pipes, cutoff) - protected
            freed = sum(rows[i][1] for i in doomed)
            runs: set[str] = set()
            for row_id, size in self._evictable_runs(1):  # run history is cheap to lose; sets are never offered
                if freed >= need_bytes:
                    break
                if row_id in protected:
                    continue
                runs.add(row_id)
                freed += size
            remaining = list(pipes)
            for gen in order:
                if freed >= need_bytes:
                    break
                if gen.id in protected:
                    continue
                remaining = [p for p in remaining if p.id != gen.id]
                still = {i for p in remaining for i in self._refs(p)} | protected
                for row_id in self._refs(gen):
                    if row_id not in still and row_id in rows and row_id not in doomed:
                        doomed.add(row_id)
                        freed += rows[row_id][1]
            if freed < need_bytes:
                raise limit(0)
            try:
                self._delete(doomed | runs, (*DERIVED_KINDS, RUN_KIND))
            except EnrichmentError:  # no trusted pre-retention backup: nothing was deleted
                raise EnrichmentError('PT-ENRICH-LIMIT', 'project enrichment data would exceed 128 MiB '
                                      '(retention backup failed; nothing was deleted)', recoverable=True) from None
            return freed
        except sqlite3.Error as exc:
            raise EnrichmentError('PT-ENRICH-LIMIT', 'project enrichment data would exceed 128 MiB '
                                  f'(retention failed: {exc.__class__.__name__})', recoverable=True) from None
