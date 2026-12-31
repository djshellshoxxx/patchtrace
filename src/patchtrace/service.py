"""Single-writer project operations; candidate snapshots commit before publication."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path

from .ingestion import display_text, inspect_artifact, safe_path
from .input_readers import InputReadError, ReadCheckpoint, add_cleanup_note
from .models import (
    AnalysisRun,
    AnalystAnnotation,
    ComparisonProject,
    FunctionMatch,
    InterpretationRun,
    shared_copy,
)
from .normalization import normalize_ghidriff, verify_diff_identity
from .note_functions import (
    NoteOutcome,
    NotePlaces,
    RecordedPair,
    adopt_records,
    finding_pairs,
    note_places,
    outcome,
    record_before_late,
    record_evidence,
    record_functions,
    recover_functions,
)
from .persistence import ProjectStore, strict_json

MAX_RAW_BYTES = 100 * 1024 * 1024
SUPERSEDED_CORRECTIONS = 'superseded-corrections.json'


@dataclass(frozen=True)
class PreparedImport:
    project_id: str
    revision: int
    run: AnalysisRun
    matches: tuple[FunctionMatch, ...]
    fingerprint: tuple


@dataclass(frozen=True)
class SupersededCorrections:
    """Analyst state on the current relations that a new result replaces; `path` and `sha256` name the
    project-relative `corrections-exchange/1` document once it is saved (docs/specs/manual-corrections-exchange.md s.9).
    A relation that is manual and reviewed counts in both numbers."""
    corrections: int
    reviewed_matches: int
    path: str | None = None
    sha256: str | None = None


def _publish_new(destination: Path, data: bytes, created: list[tuple[Path, os.stat_result]], *, prefix: str) -> None:
    """Synced bytes, then an exclusive hard link: atomic, and never over a foreign file published concurrently."""
    fd, temporary = tempfile.mkstemp(prefix=prefix, dir=destination.parent)
    stage = Path(temporary)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # Record before exclusive publication: an interrupt can land after linking succeeds.
        created.append((destination, stage.stat()))
        os.link(stage, destination)
    finally:
        stage.unlink(missing_ok=True)
    # Hard links share the Windows read-only attribute. Remove the
    # staging name before protecting the published inode.
    destination.chmod(0o444)


def _remove_owned(path: Path, recorded: os.stat_result, *, database: bool = False,
                  primary: BaseException | None = None) -> None:
    """Best effort, bounded cleanup of one positively recorded publication; never recurse."""
    try:
        current = path.lstat()
        if (stat.S_ISLNK(current.st_mode) or (current.st_dev, current.st_ino) !=
                (recorded.st_dev, recorded.st_ino)):
            return
        if stat.S_ISDIR(recorded.st_mode):
            path.rmdir()  # foreign contents make this fail safely
        elif stat.S_ISREG(current.st_mode) and (database or
                (current.st_size, current.st_mtime_ns) == (recorded.st_size, recorded.st_mtime_ns)):
            try:
                path.unlink()
            except PermissionError:
                if path.lstat() != current:
                    return
                options = {'follow_symlinks': False} if os.chmod in os.supports_follow_symlinks else {}
                path.chmod(current.st_mode | stat.S_IWRITE, **options)
                path.unlink()
    except OSError:
        if primary is not None:
            add_cleanup_note(primary, 'PT-STORAGE: owned creation cleanup failed; files may remain')


def _rollback_creation(store: ProjectStore, database: os.stat_result | None,
                       created: list[tuple[Path, os.stat_result]], primary: BaseException) -> None:
    try:
        # A reused zero-byte database keeps schema initialization in the first-save
        # transaction. Roll it back before deciding whether a snapshot committed.
        store.connection.rollback()
        # save() can raise after its transaction committed. Preserve a usable first snapshot.
        has_snapshot = store.connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                                "AND name='current_snapshot'").fetchone()
        if has_snapshot and store.connection.execute('SELECT COUNT(*) FROM current_snapshot').fetchone()[0]:
            return
        store.connection.close()
        store.connection = None
        for path, recorded in reversed(created):
            try:
                _remove_owned(path, recorded, primary=primary)
            except BaseException:
                add_cleanup_note(primary, 'PT-STORAGE: owned creation cleanup failed; files may remain')
        if database is not None:
            _remove_owned(store.root / 'project.sqlite3', database, database=True, primary=primary)
    except BaseException:
        add_cleanup_note(primary, 'PT-STORAGE: creation rollback or cleanup failed; uncertain files retained')
    finally:
        try:
            store.close()
        except BaseException:
            add_cleanup_note(primary, 'PT-STORAGE: creation store cleanup failed; resources may remain')


def _stale(run: InterpretationRun) -> InterpretationRun:
    return run.model_copy(update={'context': run.context.model_copy(update={'stale': True}),
                                  'findings': [item.model_copy(update={'stale': True}) for item in run.findings]})


class ProjectService:
    def __init__(self, root: Path, project: ComparisonProject, store: ProjectStore):
        self.root = Path(root).resolve()
        self.project = project
        self.store = store
        self._commit_uncertain = False
        self._derived: tuple[ComparisonProject, tuple[int, int], dict] | None = None  # `note_places`, `finding_pairs`
        recover_functions(project, store)  # notes of older releases; in memory, stored by the next commit
        self._prepared: dict[str, tuple[PreparedImport, AnalysisRun, tuple[FunctionMatch, ...],
                                        tuple[tuple[Path, os.stat_result], ...]]] = {}

    @classmethod
    def create(cls, older: Path, newer: Path, name: str, root: Path, *,
               checkpoint: ReadCheckpoint | None = None) -> ProjectService:
        if checkpoint is not None:
            if not callable(checkpoint):
                raise InputReadError('invalid')
            checkpoint(0)
        options = {} if checkpoint is None else {'checkpoint': checkpoint}
        root = Path(root).resolve()
        store = ProjectStore(root, create=True)
        database = None
        created: list[tuple[Path, os.stat_result]] = []
        try:
            database = store.created_database
            artifacts = [inspect_artifact(older, 'older', root, created=created, **options),
                         inspect_artifact(newer, 'newer', root, created=created, **options)]
            project = ComparisonProject(name=display_text(name.strip()) or 'Untitled comparison',
                                        artifacts=artifacts)
            if artifacts[0].sha256 == artifacts[1].sha256:
                project.runs.append(AnalysisRun(status='identical', backend='none', backend_version='none',
                                                settings={'reason': 'Input SHA-256 hashes are identical'}))
            project = store.save(project, **options)
            return cls(root, project, store)
        except BaseException as primary:  # Ctrl+C and SystemExit must not leave a snapshot-less database behind either
            _rollback_creation(store, database, created, primary)
            raise

    @classmethod
    def open(cls, root: Path, *, maintenance: bool = True, recover_interrupted: bool = True) -> ProjectService:
        """`maintenance=False` for read-only readers (series): skips the H8 legacy raw cleanup.
        `recover_interrupted=False` also leaves a saved unfinished run as it is, so opening saves nothing."""
        store = ProjectStore(root)
        try:
            service = cls(store.root, store.load(recover_interrupted=recover_interrupted), store)
            if maintenance:  # SPEC-07h H8: journalled, verified, best effort; an interrupt still ends the open
                from .raw_cleanup import cleanup_legacy_raw_duplicates
                cleanup_legacy_raw_duplicates(service.root, service.project)
            return service
        except BaseException as primary:
            try:
                store.close()
            except BaseException:
                add_cleanup_note(primary, 'PT-STORAGE: project open cleanup failed; resources may remain')
            raise

    @classmethod
    def sample(cls, root: Path) -> ProjectService:
        from .sample import create_sample
        return create_sample(root)

    def _check_reconciled(self) -> None:
        if self._commit_uncertain:
            raise ValueError('PT-STORAGE: project save outcome is uncertain; reopen the project before editing')

    def _reloaded(self, **options) -> ComparisonProject:
        return self._with_records(self.store.load(**options))

    def _with_records(self, committed: ComparisonProject) -> ComparisonProject:
        """A freshly loaded snapshot, with the note records that were recovered when the project was opened."""
        adopt_records(committed, self.project)
        return committed

    def _once(self, build):
        """`build(project)`, computed once per state of the project: the desktop asks on every selection."""
        project = self.project
        size = len(project.annotations), len(project.matches)
        if self._derived is None or self._derived[0] is not project or self._derived[1] != size:
            self._derived = project, size, {}
        results = self._derived[2]
        if build not in results:
            results[build] = build(project)
        return results[build]

    def note_places(self) -> NotePlaces:
        """Where every saved note and bookmark is in the current result (manual-corrections-exchange.md s.10)."""
        return self._once(note_places)

    def finding_pairs(self, finding_id: str) -> list[tuple[RecordedPair, str | None]]:
        """The function pairs a stale finding was written about, each with the current match that holds it, if any."""
        return self._once(finding_pairs).get(finding_id, [])

    def note_outcome(self, before: NotePlaces) -> NoteOutcome:
        """Where the notes that a match showed in `before` are now."""
        return outcome(before, self.note_places())

    def _reconcile_save_failure(self, failure: BaseException) -> None:
        # Deferred history maintenance may fail after the snapshot committed.
        # Read the actual outcome without recovering jobs or writing another snapshot.
        try:
            self.project = self._reloaded(recover_interrupted=False)
        except BaseException:
            self._uncertain(failure)

    def _uncertain(self, failure: BaseException) -> None:
        self._commit_uncertain = True
        add_cleanup_note(failure, 'PT-STORAGE: committed snapshot could not be reloaded; '
                         'reopen the project before editing')

    def _commit(self, candidate: ComparisonProject) -> None:
        self._check_reconciled()
        try:
            self.project = self.store.save(candidate)
        except BaseException as failure:
            self._reconcile_save_failure(failure)
            raise

    def save(self) -> None:
        self._commit(self.project)

    def export_report(self, format: str, destination: Path, **options):
        """Export the current persisted snapshot while protecting this project's owned files."""
        from .reports import export_project

        self.store._check_open()
        committed = self._reloaded(recover_interrupted=False)
        return export_project(committed, format, destination, project_root=self.root, **options)

    def close(self) -> None:
        for owned in tuple(self._prepared.values()):
            self.discard_import(owned[0])
        self.store.close()

    def backup(self, destination: Path) -> Path:
        self._check_reconciled()
        # load() may persist interrupted-run recovery; keep the service on the committed snapshot.
        try:
            self.project = self._reloaded()
            return self.store.backup(destination)
        except BaseException as failure:
            self._reconcile_save_failure(failure)
            raise

    def prepare_backup(self, destination: Path):
        """`backup` for a worker: the owner-thread half. Returns `write(checkpoint)`; see `ProjectStore`. The worker
        loads the project first, unless the open one is not provably the committed one: then the owner does it here."""
        self._check_reconciled()
        try:
            opened = self.project if self.store.is_committed(self.project) else None
            read, expected = self.store.committed_reader(), self.store.snapshot_sha256()
            committed, write = self.store.prepare_backup(destination, opened)
            self.project = self._with_records(committed)
        except BaseException as failure:
            self._reconcile_save_failure(failure)
            raise
        if opened is None:
            return write

        def checked(checkpoint=None) -> Path:
            try:
                _, sha256 = read()
            except BaseException as failure:
                try:  # as `_reconcile_save_failure`; the job ends, and with it the lock on edits, after this
                    read()
                except BaseException:
                    self._uncertain(failure)
                raise
            if sha256 != expected:
                raise ValueError('PT-STORAGE: the project changed during the backup; nothing was published')
            return write(checkpoint)

        return checked

    def _candidate(self) -> ComparisonProject:
        """The open project for one edit: its own lists of the same records. An edit puts a changed copy in the place
        of a record and never assigns to one, because the open project and everybody who reads it hold the same
        records. `store.save` returns a project of new records, so nothing is shared once the edit is committed."""
        return shared_copy(self.project)

    @staticmethod
    def _invalidate(candidate: ComparisonProject) -> None:
        """Call it before the matches change: what is current now gets its functions recorded first."""
        record_functions(candidate)
        candidate.revision += 1
        candidate.interpretations[:] = [_stale(run) for run in candidate.interpretations]
        candidate.annotations[:] = [note.model_copy(update={'stale': True}) for note in candidate.annotations]

    def prepare_import(self, path: Path) -> PreparedImport:
        run = AnalysisRun(status='completed', backend='ghidriff-import', backend_version='unknown',
                          settings={'source': 'analyst import; input identity verified'})
        return self._prepare_analysis(path, run)

    def import_diff(self, path: Path) -> SupersededCorrections | None:
        return self.apply_import(self.prepare_import(path))

    def apply_analysis(self, raw_path: Path, run: AnalysisRun) -> SupersededCorrections | None:
        if run.status == 'identical':
            self.record_terminal_run(run)
            return None
        return self.apply_import(self._prepare_analysis(raw_path, run))

    def prepare_analysis(self, raw_path: Path, run: AnalysisRun) -> PreparedImport:
        return self._prepare_analysis(raw_path, run)

    def _prepare_analysis(self, raw_path: Path, run: AnalysisRun) -> PreparedImport:
        self.store._check_open()
        if run.id in self._prepared:
            raise ValueError('PT-SCHEMA: analysis run already has a prepared import; apply or discard it first')
        snapshot = self.project.model_copy(deep=True)
        source = Path(raw_path)
        if run.status != 'completed':
            raise ValueError('PT-SCHEMA: applying a diff requires a completed analysis run')
        existing = next((item for item in self.project.runs if item.id == run.id), None)
        if existing is not None and existing.status not in {'queued', 'running'}:
            raise ValueError('PT-SCHEMA: terminal analysis runs cannot be overwritten')
        try:
            before = source.stat()
            if not source.is_file() or before.st_size > MAX_RAW_BYTES or before.st_size < 2:
                raise ValueError('PT-SCHEMA: raw diff must be a regular JSON file up to 100 MiB')
            with source.open('rb') as stream:
                raw_bytes = stream.read(MAX_RAW_BYTES + 1)
            after = source.stat()
            if len(raw_bytes) > MAX_RAW_BYTES or (before.st_size, before.st_mtime_ns, before.st_ino) != (
                    after.st_size, after.st_mtime_ns, after.st_ino):
                raise ValueError('PT-SCHEMA: raw analysis output changed while reading')
            raw = strict_json(raw_bytes.decode('utf-8'))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError('PT-SCHEMA: analysis output is unreadable or malformed UTF-8 JSON') from exc
        if not isinstance(raw, dict):
            raise ValueError('PT-SCHEMA: analysis output root must be an object')
        verify_diff_identity(raw, snapshot)
        candidate = snapshot
        owned_run = run.model_copy(deep=True)
        candidate.runs = [item for item in candidate.runs if item.id != run.id] + [owned_run]
        normalized = normalize_ghidriff(raw, candidate, run.id)
        # Preserve exact bytes, including unrecognized metadata; normalized views never replace raw evidence.
        # A fresh owned path also protects against malicious caller-supplied run IDs/path traversal.
        from uuid import UUID
        try:
            if str(UUID(run.id)) != run.id:
                raise ValueError(run.id)
        except ValueError as exc:
            raise ValueError('PT-SCHEMA: analysis run ID must be a UUID') from exc
        digest = hashlib.sha256(raw_bytes).hexdigest()
        run_dir = (self.root / 'runs' / run.id).resolve()
        in_place = (not source.is_symlink() and source.resolve().is_relative_to(run_dir)
                    and run.raw_path is not None and safe_path(self.root, run.raw_path) == source.resolve())
        created: list[tuple[Path, os.stat_result]] = []
        try:
            if in_place:
                # H8: the backend already published the bytes inside this run's directory; keep one copy.
                relative = run.raw_path
                destination = source.resolve()
                try:
                    destination.chmod(0o444)
                except OSError:
                    pass
            else:
                relative = f'runs/{run.id}/raw/result.ghidriff.json'
                destination = safe_path(self.root, relative)
                for directory in (self.root / 'runs', destination.parent.parent, destination.parent):
                    try:
                        directory.mkdir()
                    except FileExistsError:
                        if not directory.is_dir():
                            raise
                    else:
                        created.append((directory, directory.stat()))
            if in_place:
                pass
            elif destination.exists():
                if destination.read_bytes() != raw_bytes:
                    raise ValueError('PT-STORAGE: preserved raw output cannot be replaced')
            else:
                _publish_new(destination, raw_bytes, created, prefix='.raw-')
            owned_run.raw_path, owned_run.raw_sha256 = relative, digest
            prepared = PreparedImport(candidate.id, candidate.revision, owned_run, tuple(normalized),
                                      self.store.file_fingerprint(destination))
            self._prepared[run.id] = (prepared, owned_run.model_copy(deep=True),
                                      tuple(match.model_copy(deep=True) for match in normalized), tuple(created))
            return prepared
        except BaseException:
            # No snapshot is committed during preparation. Remove only this attempt's unchanged publications;
            # backend-owned in-place output and pre-existing directories have no ledger entry and are retained.
            self._prepared.pop(run.id, None)
            for path, recorded in reversed(created):
                _remove_owned(path, recorded)
            raise

    def superseded_by_import(self) -> SupersededCorrections | None:
        """What applying a new result now would take off the current relations, or None; reads memory only.
        Finding reviews, notes and correction records are not in it: they stay in the project, marked stale, and
        `note_places` says which match, if any, has each note afterwards."""
        from .corrections_exchange import analyst_reviewed
        corrections = sum(match.manual for match in self.project.matches)
        reviewed = sum(map(analyst_reviewed, self.project.matches))
        return SupersededCorrections(corrections, reviewed) if corrections or reviewed else None

    def _save_superseded(self, run_id: str,
                         created: list[tuple[Path, os.stat_result]]) -> SupersededCorrections | None:
        """Publish the state `superseded_by_import` names under the new run, before the commit that replaces it."""
        superseded = self.superseded_by_import()
        if superseded is None:
            return None
        from .corrections_exchange import ExchangeError, build_superseded, render
        relative = f'runs/{run_id}/{SUPERSEDED_CORRECTIONS}'
        refused = 'the current corrections and reviews could not be saved, so the new result was not applied'
        try:
            data = render(build_superseded(self.project))
            _publish_new(safe_path(self.root, relative), data, created, prefix='.corrections-')
        except ExchangeError as exc:
            raise ValueError(f'{exc}; {refused}. To continue, set the review back to unreviewed, undo the correction '
                             'if it is the latest and replaced no earlier one, or correct the relation again with '
                             'other functions than the one that does not fit') from exc
        except OSError as exc:
            raise ValueError(f'PT-STORAGE: {refused} ({exc.strerror or type(exc).__name__})') from exc
        return replace(superseded, path=relative, sha256=hashlib.sha256(data).hexdigest())

    def apply_import(self, prepared: PreparedImport) -> SupersededCorrections | None:
        """Commit a prepared result. Manual corrections and relation reviews are never carried over silently: they
        are saved first and the return value names their number and document; None when there were none."""
        self.store._check_open()
        self._check_reconciled()
        owned = self._prepared.get(prepared.run.id)
        if owned is None or owned[0] is not prepared:
            raise ValueError('PT-SCHEMA: import was not prepared by this project service')
        owned_run, owned_matches = owned[1], owned[2]
        if prepared.project_id != self.project.id or prepared.revision != self.project.revision:
            self.discard_import(prepared)  # also removes the staged raw copy, which nothing else would
            raise ValueError('PT-SCHEMA: project changed during import; prepare the import again')
        path = safe_path(self.root, owned_run.raw_path)
        if self.store.file_fingerprint(path) != prepared.fingerprint:
            raise ValueError('PT-STORAGE: prepared raw output changed before commit')
        candidate = self._candidate()
        candidate.runs = [item for item in candidate.runs if item.id != owned_run.id] + [owned_run]
        self._invalidate(candidate)
        candidate.matches = list(owned_matches)
        self.store.remember_verified(path, owned_run.raw_sha256, prepared.fingerprint)
        created: list[tuple[Path, os.stat_result]] = []
        try:
            superseded = self._save_superseded(owned_run.id, created)
            self._commit(candidate)
        except BaseException as failure:
            # self.project is the committed snapshot again, unless its state is uncertain: then nothing is removed.
            committed = any(item.id == owned_run.id and item.status == 'completed' for item in self.project.runs)
            if not committed and not self._commit_uncertain:
                for document, recorded in created:
                    _remove_owned(document, recorded, primary=failure)
            raise
        self._prepared.pop(prepared.run.id, None)
        return superseded

    def discard_import(self, prepared: PreparedImport) -> None:
        owned = self._prepared.get(prepared.run.id)
        if owned is not None and owned[0] is prepared:
            self._prepared.pop(prepared.run.id, None)
            committed = any(item.id == prepared.run.id for item in self.project.runs)
            if not committed:
                # save() can commit and then be interrupted before _commit assigns self.project. The database
                # is authoritative; uncertain state must retain evidence rather than guess it is abandoned.
                try:
                    persisted = self.store.load(recover_interrupted=False)
                except Exception:
                    return
                committed = any(item.id == prepared.run.id for item in persisted.runs)
            if not committed:
                for path, recorded in reversed(owned[3]):
                    _remove_owned(path, recorded)

    def record_terminal_run(self, run: AnalysisRun) -> None:
        if run.status not in {'failed', 'cancelled', 'identical'}:
            raise ValueError('PT-SCHEMA: terminal-run record must be failed, cancelled or identical')
        if run.status == 'identical' and len({a.sha256 for a in self.project.artifacts}) != 1:
            raise ValueError('PT-SCHEMA: identical status requires identical input hashes')
        candidate = self._candidate()
        existing = next((item for item in candidate.runs if item.id == run.id), None)
        if existing is not None and existing.status not in {'queued', 'running'}:
            raise ValueError('PT-SCHEMA: terminal run cannot be overwritten')
        candidate.runs = [item for item in candidate.runs if item.id != run.id] + [run.model_copy(deep=True)]
        self._commit(candidate)

    def try_record_terminal_run(self, run: AnalysisRun) -> str:
        """Record `run`; when the project cannot be saved, return what to show instead: the run's own reason first,
        then that it was not recorded and where its output is. '' when it was recorded."""
        try:
            self.record_terminal_run(run)
            return ''
        except (OSError, ValueError) as exc:
            if not isinstance(exc, OSError) and not str(exc).startswith('PT-STORAGE'):
                raise
            reason = run.error or ('The two inputs are identical (same SHA-256); analysis was skipped.'
                                   if run.status == 'identical' else f'Comparison {run.status}.')
            cause = str(exc) if isinstance(exc, ValueError) else f'PT-STORAGE: {exc.strerror or type(exc).__name__}'
            kept = f'runs/quarantine-{run.id}'
            where = f' Its output is in {kept}.' if (self.root / kept).is_dir() else ''
            if not where and run.status in {'failed', 'cancelled'} and (self.root / 'runs' / run.id).is_dir():
                where = f' Its output could not be moved to quarantine and is in runs/{run.id}.'
            return f'{reason}\nThe run could not be recorded in the project history ({cause}).{where}'

    def add_interpretation(self, run: InterpretationRun) -> None:
        candidate = self._candidate()
        if run.id in {item.id for item in candidate.interpretations}:
            raise ValueError('PT-SCHEMA: interpretation already belongs to project')
        owned = run.model_copy(deep=True)
        if owned.context.project_id != candidate.id:
            raise ValueError('PT-SCHEMA: interpretation belongs to another project')
        if owned.context.revision != candidate.revision:
            owned.context.stale = True
            for finding in owned.findings:
                finding.stale = True
            record_before_late(candidate, owned.context)
        candidate.interpretations.append(owned)
        if owned.context.stale:  # it came late: its functions are those of an earlier revision
            recover_functions(candidate, self.store)
        self._commit(candidate)

    def review_match(self, match_id: str, status: str) -> None:
        candidate = self._candidate()
        index = next((index for index, item in enumerate(candidate.matches) if item.id == match_id), None)
        if index is None:
            raise ValueError('PT-SCHEMA: match does not belong to project')
        candidate.matches[index] = match = candidate.matches[index].model_copy()
        match.review = status
        self._commit(candidate)

    def review_finding(self, finding_id: str, status: str, conclusion: str = '') -> None:
        candidate = self._candidate()
        found = next(((number, index) for number, run in enumerate(candidate.interpretations)
                      for index, item in enumerate(run.findings) if item.id == finding_id), None)
        if found is None:
            raise ValueError('PT-SCHEMA: finding does not belong to project')
        number, index = found
        findings = list(candidate.interpretations[number].findings)
        findings[index] = finding = findings[index].model_copy()
        finding.review, finding.analyst_conclusion = status, conclusion
        candidate.interpretations[number] = candidate.interpretations[number].model_copy(update={'findings': findings})
        self._commit(candidate)

    def annotate(self, target_id: str, text: str, kind: str = 'note', context_id: str | None = None) -> None:
        """`context_id`: for a bookmark on evidence, the interpretation it was selected in; others may
        hold the same evidence for another function pair."""
        if kind == 'match-override':
            raise ValueError('PT-SCHEMA: match-override records are created only by manual correction')
        candidate = self._candidate()
        note = AnalystAnnotation(target_id=target_id, kind=kind, text=text)
        record_evidence(candidate, note, context_id)
        candidate.annotations.append(note)
        self._commit(candidate)

    def correct_match(self, match_id: str, older_ids: list[str], newer_ids: list[str],
                      category: str, reason: str) -> None:
        if not reason.strip():
            raise ValueError('PT-SCHEMA: manual correction requires an analyst reason')
        if not older_ids and not newer_ids:
            raise ValueError('PT-SCHEMA: correction must select at least one function')
        if len(older_ids + newer_ids) != len(set(older_ids + newer_ids)):
            raise ValueError('PT-SCHEMA: correction has duplicate selected function IDs')
        candidate = self._candidate()
        target = next((item for item in candidate.matches if item.id == match_id), None)
        if target is None:
            raise ValueError('PT-SCHEMA: match does not belong to project')
        old = {func.id: func for match in candidate.matches if match.run_id == target.run_id for func in match.older}
        new = {func.id: func for match in candidate.matches if match.run_id == target.run_id for func in match.newer}
        if not set(older_ids) <= old.keys() or not set(newer_ids) <= new.keys():
            raise ValueError('PT-SCHEMA: selected functions belong to another side or analysis run')
        corrected = FunctionMatch(id=target.id, run_id=target.run_id,
                                  older=[old[item] for item in older_ids], newer=[new[item] for item in newer_ids],
                                  category=category, manual=True, reason=reason, quality='analyst override',
                                  match_types=['manual'])
        consumed = set(older_ids + newer_ids)
        matches = []
        previous = []
        for match in candidate.matches:
            funcs = match.older + match.newer
            if match.id == match_id or consumed.intersection(func.id for func in funcs):
                previous.append(match.model_dump(mode='json'))
                for side in ('older', 'newer'):
                    remaining = [func for func in getattr(match, side) if func.id not in consumed]
                    if remaining:
                        matches.append(FunctionMatch(run_id=match.run_id, category='unmatched',
                                                     **{side: remaining}, quality='manual correction remainder'))
            else:
                matches.append(match)
        self._invalidate(candidate)
        candidate.matches = matches + [corrected]
        record = {'previous_matches': previous, 'older_ids': older_ids, 'newer_ids': newer_ids,
                  'category': category, 'reason': reason}
        candidate.annotations.append(AnalystAnnotation(target_id=match_id, kind='match-override',
                                                       text=json.dumps(record, ensure_ascii=False, sort_keys=True)))
        self._commit(candidate)

    def restore_match_override(self, annotation_id: str) -> None:
        candidate = self._candidate()
        annotation = next((item for item in candidate.annotations if item.id == annotation_id), None)
        if annotation is None or annotation.kind != 'match-override' or annotation.stale:
            raise ValueError('PT-SCHEMA: correction is absent or superseded; only an active override can be restored')
        record = strict_json(annotation.text)
        if not isinstance(record, dict) or set(record) != {
                'previous_matches', 'older_ids', 'newer_ids', 'category', 'reason'}:
            raise ValueError('PT-SCHEMA: correction provenance is malformed')
        original = [FunctionMatch.model_validate(item) for item in record['previous_matches']]
        current = next((match for match in candidate.matches if match.id == annotation.target_id), None)
        if (current is None or not current.manual or current.category != record['category']
                or current.reason != record['reason'] or {f.id for f in current.older} != set(record['older_ids'])
                or {f.id for f in current.newer} != set(record['newer_ids'])):
            raise ValueError('PT-SCHEMA: correction no longer describes the active match')
        if not original or annotation.target_id not in {match.id for match in original}:
            raise ValueError('PT-SCHEMA: correction provenance lacks its original relation')
        functions = {func.id: func for match in candidate.matches for func in match.older + match.newer}
        original_ids = set()
        for match in original:
            if match.run_id != current.run_id:
                raise ValueError('PT-SCHEMA: correction provenance crosses analysis runs')
            for side in ('older', 'newer'):
                for func in getattr(match, side):
                    if func.id in original_ids or functions.get(func.id) != func:
                        raise ValueError('PT-SCHEMA: original function ownership/content is no longer current')
                    artifact = next(a for a in candidate.artifacts if a.id == func.artifact_id)
                    if artifact.side != side:
                        raise ValueError('PT-SCHEMA: original function orientation is no longer current')
                    original_ids.add(func.id)
        affected = [match for match in candidate.matches
                    if original_ids.intersection(func.id for func in match.older + match.newer)]
        if {func.id for match in affected for func in match.older + match.newer} != original_ids:
            raise ValueError('PT-SCHEMA: correction intersects another active relation')
        affected_ids = {match.id for match in affected}
        retained = [match for match in candidate.matches if match.id not in affected_ids]
        if {match.id for match in retained}.intersection(match.id for match in original):
            raise ValueError('PT-SCHEMA: restored match identities conflict with current relations')
        self._invalidate(candidate)
        candidate.matches = retained + original
        candidate.annotations.append(AnalystAnnotation(
            target_id=annotation.target_id, kind='validation',
            text=json.dumps({'action': 'restore-match-override', 'annotation_id': annotation_id,
                             'reason': 'Analyst restored the recorded relations before the manual correction'},
                            ensure_ascii=False, sort_keys=True)))
        self._commit(candidate)

    def swap_orientation(self) -> None:
        candidate = self._candidate()
        self._invalidate(candidate)
        candidate.artifacts[:] = [artifact.model_copy(update={
            'side': 'newer' if artifact.side == 'older' else 'older'}) for artifact in candidate.artifacts]
        categories = {'added': 'removed', 'removed': 'added', 'split': 'merged', 'merged': 'split'}
        # Replace each validated relation as a whole: assignment-validation cannot observe a half-swapped match.
        candidate.matches = [match.model_copy(update={'older': match.newer, 'newer': match.older,
                                                     'category': categories.get(match.category, match.category)})
                             for match in candidate.matches]
        self._commit(candidate)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
