"""Composition root of the KB-CVE correlator (KB-integration-plan section 9; slice K3).

The only ``kbcorrelation`` module that imports sibling packages (``intelligence``, ``service``, ``enrichment``). It binds
the Protocol ports of ``ports.py`` and ``context.py`` and builds the :class:`~.service.KbService`. No Qt.

``RealProjectPort`` is the production ``ProjectPort``. Resume depends on two of its properties: ``create_project``
returns the *existing* project when the directory already holds one (the attachment then compares the bytes), and a
project id resolves to its directory through a registry (in memory, backed by the workspace journal) so a repair in a
new process can still write rows.

``RealProjectPort`` opens the project for every call, so it only works while nothing else holds the project. Rows of
a project that its owner keeps open (the desktop) are read by that owner on its own thread and served from there on
by ``SnapshotProjectPort`` (store-threading-spec section 4a).
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
import struct
from collections.abc import Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from .card_provenance import FIELDS, CardFactRef
from .components import normalise_name
from .contracts import Arch, CveCard
from .index_replay import CapturedIndex, IndexSource, ReplayLimitError
from .lineage import IndexRow, index_rows
from .pairs import LocalFile
from .service import Env, KbService
from .store import (
    DATABASE_ERRORS,
    Fault,
    KbcStoreError,
    ProjectUnavailable,
    SystemClock,
    WorkspaceStore,
    atomic_write,
)

INDEX_DIR = 'winbindex'
INDEX_RECORD = re.compile(r'(?P<name>[a-z0-9._-]+)@(?P<date>\d{4}-\d{2}-\d{2})\.json(?P<gz>\.gz)?')
MACHINES: dict[int, Arch] = {0x8664: 'amd64', 0xAA64: 'arm64', 0x14C: 'x86'}
HEADER_BYTES = 4096


KB_KINDS = ('kb-investigation', 'kb-acquisition', 'kb-context')
# Checked on the re-opened backup against the live database, beside the snapshot hash (verified_backup).
KB_ROWS = ('SELECT CAST(id AS BLOB), CAST(body_sha256 AS BLOB) FROM enrichment_entries '
           f'WHERE kind IN {KB_KINDS} ORDER BY id')


class WorkspaceFileIndex:
    """``IndexPort`` over Winbindex records saved in the offline workspace as ``winbindex/<name>@YYYY-MM-DD.json[.gz]``
    (the date is the record's data date; the newest record of a name wins). Never fetches."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.directory = self.root / INDEX_DIR

    def _check_directory(self) -> None:
        if self.directory.is_symlink() or self.directory.is_junction():
            raise KbcStoreError('PT-KBC-SOURCE', 'the workspace Winbindex directory is an alias')

    def _record(self, file_name: str) -> tuple[Path, str, bool] | None:
        self._check_directory()
        found = []
        if self.directory.is_dir():
            for path in self.directory.iterdir():
                match = INDEX_RECORD.fullmatch(path.name)
                if match and match['name'] == file_name:
                    if path.is_symlink() or path.is_junction():
                        raise KbcStoreError('PT-KBC-SOURCE', 'the workspace Winbindex record is an alias')
                    if not path.is_file():
                        raise KbcStoreError('PT-KBC-SOURCE', 'the workspace Winbindex record is not regular')
                    found.append((match['date'], path, bool(match['gz'])))
        if not found:
            return None
        newest = max(item[0] for item in found)
        selected = [item for item in found if item[0] == newest]
        if len(selected) != 1:
            raise KbcStoreError('PT-KBC-SOURCE', 'ambiguous same-date Winbindex records; remove the conflict')
        date, path, gz = selected[0]
        return path, date, gz

    def available(self) -> bool:
        self._check_directory()
        return self.directory.is_dir() and any(INDEX_RECORD.fullmatch(p.name) for p in self.directory.iterdir())

    def _read_record(self, file_name: str) -> tuple[bytes, str, bool] | None:
        """Admit and hold one bounded original record, without changing source-selection semantics."""
        from ..acquisition.winbindex import MAX_COMPRESSED
        found = self._record(file_name)
        if found is None:
            return None
        path, date, compressed = found
        try:
            # A path-size probe can become stale between stat and read. Read no more
            # than the accepted budget plus one sentinel byte from the opened file.
            def no_follow_open(name, flags):
                # The post-scan path may now be an alias or a FIFO. Use the host's
                # no-follow admission when available and never wait on a FIFO open.
                return os.open(name, flags | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))

            with open(path, 'rb', opener=no_follow_open) as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    raise KbcStoreError('PT-KBC-SOURCE', 'the opened Winbindex record is not regular')
                raw = handle.read(MAX_COMPRESSED + 1)
            if len(raw) > MAX_COMPRESSED:
                raise KbcStoreError('PT-KBC-LIMIT', 'a Winbindex record in the workspace exceeds its size limit')
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise KbcStoreError('PT-KBC-SOURCE', 'the Winbindex record changed into an alias') from None
            if exc.errno == errno.EISDIR:
                raise KbcStoreError('PT-KBC-SOURCE', 'the opened Winbindex record is not regular') from None
            raise KbcStoreError('PT-KBC-INPUT', 'a Winbindex record in the workspace cannot be read') from None
        return raw, date, compressed

    def _read_rows(self, file_name: str) -> tuple[list[dict], int]:
        """Return mappings and all rejected source units from the same held record read."""
        from ..acquisition.contracts import AcquisitionError
        from ..acquisition.winbindex import parse_rows
        found = self._read_record(file_name)
        if found is None:
            return [], 0
        raw, date, compressed = found
        try:
            parsed = parse_rows(raw, file_name, date, compressed=compressed)
        except AcquisitionError as exc:
            raise KbcStoreError('PT-KBC-SOURCE', f'a Winbindex record in the workspace is unusable: {exc.message}'
                                ) from None
        # Count malformed SHA entries and unreadable version/KB bodies only
        # for this same held record. Lineage conversion may add later rejects.
        return [row.as_mapping() for row in parsed.rows], parsed.skipped + parsed.skipped_bodies

    def capture(self, file_name: str) -> CapturedIndex | None:
        """One immutable raw snapshot supplies resolution and both acquisition endpoint selections."""
        found = self._read_record(file_name)
        if found is None:
            return None
        raw, date, compressed = found
        return capture_winbindex(raw, file_name=file_name, data_date=date, compressed=compressed)

    def retain(self, snapshot: CapturedIndex) -> None:
        """Publish only an already captured and consented source; never reread the mutable index."""
        from ..owned_publication import OwnedPublicationError, directory_anchor, publish_bytes
        from .index_replay import MAX_RAW_BYTES
        try:
            snapshot.source.check_bytes(snapshot.raw)

            def identical(prior):
                if prior != snapshot.raw:
                    raise KbcStoreError('PT-KBC-VERIFY', 'the retained Winbindex object holds different bytes')

            publish_bytes(self.root / snapshot.source.workspace_path, snapshot.raw, validate_existing=identical,
                          maximum=MAX_RAW_BYTES, anchor=directory_anchor(self.root))
        except ValueError:
            raise KbcStoreError('PT-KBC-VERIFY', 'the captured Winbindex bytes no longer match their identity') from None
        except (OSError, OwnedPublicationError, NotImplementedError):
            raise KbcStoreError('PT-KBC-STORAGE', 'the original Winbindex source cannot be retained') from None

    def rows_for(self, file_name: str, winbindex_key: str) -> list[dict]:
        """Every row of the file's record; downstream timeline chooses the version key."""
        mappings, _skipped = self._read_rows(file_name)
        return mappings

    def has_record(self, file_name: str) -> bool:
        return self._record(file_name) is not None

    def rows(self, file_name: str, winbindex_key: str) -> tuple[tuple[IndexRow, ...], int]:
        """Index rows and the number of index entries that could not become rows (a gap in coverage)."""
        mappings, skipped = self._read_rows(file_name)
        rows, rejected = index_rows(mappings, file_name=file_name)
        return rows, skipped + rejected


def capture_winbindex(raw: bytes, *, file_name: str, data_date: str, compressed: bool) -> CapturedIndex:
    """Production parser boundary used identically for initial capture and offline replay."""
    from ..acquisition.contracts import AcquisitionError
    from ..acquisition.winbindex import MAX_COMPRESSED, parse_rows
    try:
        if len(raw) > MAX_COMPRESSED:
            raise ReplayLimitError('the Winbindex source exceeds its 64 MiB byte limit')
        parsed = parse_rows(raw, file_name, data_date, compressed=compressed)
        return CapturedIndex.from_rows(raw, file_name=file_name, data_date=data_date, compressed=compressed,
                                       mappings=[row.as_mapping() for row in parsed.rows], skipped=parsed.skipped,
                                       skipped_bodies=parsed.skipped_bodies)
    except ReplayLimitError as exc:
        raise KbcStoreError('PT-KBC-LIMIT', str(exc)) from None
    except AcquisitionError as exc:
        raise KbcStoreError('PT-KBC-LIMIT' if exc.code == 'PT-ACQ-LIMIT' else 'PT-KBC-SOURCE',
                            'the retained Winbindex source is not usable') from None
    except ValueError:
        raise KbcStoreError('PT-KBC-SOURCE', 'the retained Winbindex rows cannot be captured completely') from None


def _read_index_source(root: Path, source: IndexSource, *, project: bool, missing_ok: bool = False) -> bytes | None:
    from ..owned_publication import OwnedPublicationError, directory_anchor, read_bytes
    from .index_replay import MAX_RAW_BYTES
    try:
        return read_bytes(root / (source.relative_path if project else source.workspace_path),
                          maximum=MAX_RAW_BYTES, validate=source.check_bytes, anchor=directory_anchor(root))
    except FileNotFoundError:
        if missing_ok:
            return None
        raise KbcStoreError('PT-KBC-STORAGE', 'the retained original Winbindex source is unavailable') from None
    except ValueError:
        raise KbcStoreError('PT-KBC-VERIFY', 'the retained original Winbindex bytes do not match their identity'
                            ) from None
    except (OSError, OwnedPublicationError, NotImplementedError):
        raise KbcStoreError('PT-KBC-STORAGE', 'the retained original Winbindex source cannot be read with ownership'
                            ) from None


def save_winbindex_record(root: Path, source: Path, file_name: str, data_date: str) -> dict:
    """Validate one Winbindex record file and store it as ``winbindex/<name>@<date>.json[.gz]`` for the file index.

    Nothing is written unless ``parse_rows`` accepts it within its size bounds; a record of the same name and date is
    replaced (the same record or a corrected one). The file is data and is never executed.
    """
    from ..acquisition.contracts import AcquisitionError
    from ..acquisition.winbindex import MAX_COMPRESSED, parse_rows
    name = normalise_file(file_name)
    try:
        def source_open(path, flags):
            # A user-selected local file must not block on a substituted FIFO.
            # Keep existing symlink-to-regular-file import compatibility.
            return os.open(path, flags | getattr(os, 'O_NONBLOCK', 0))

        with open(source, 'rb', opener=source_open) as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise KbcStoreError('PT-KBC-INPUT', 'the Winbindex source is not a regular file')
            raw = handle.read(MAX_COMPRESSED + 1)
    except OSError:
        raise KbcStoreError('PT-KBC-INPUT', 'the Winbindex record cannot be read') from None
    if len(raw) > MAX_COMPRESSED:
        raise KbcStoreError('PT-KBC-LIMIT', 'the Winbindex record exceeds its size limit')
    gz = raw[:2] == b'\x1f\x8b'
    try:
        parsed = parse_rows(raw, name, data_date, compressed=gz)
    except AcquisitionError as exc:
        code = 'PT-KBC-LIMIT' if exc.code == 'PT-ACQ-LIMIT' else 'PT-KBC-INPUT'
        raise KbcStoreError(code, f'the file is not a usable Winbindex record: {exc.message}') from None
    if not parsed.rows:
        raise KbcStoreError('PT-KBC-INPUT', 'the Winbindex record has no usable build rows')
    target = Path(root) / INDEX_DIR / f'{name}@{data_date}.json{".gz" if gz else ""}'
    other = target.with_name(target.name[:-3] if gz else target.name + '.gz')
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.parent.is_symlink() or target.parent.is_junction():
            raise KbcStoreError('PT-KBC-STORAGE', 'the workspace index directory cannot be a link or junction')
        replaced = target.is_file() or other.is_file()
        atomic_write(target, raw)
        other.unlink(missing_ok=True)  # one record per name and date, in either form
    except OSError:
        raise KbcStoreError('PT-KBC-STORAGE', 'the workspace cannot be written') from None
    return {'file_name': name, 'data_date': data_date, 'stored_as': f'{INDEX_DIR}/{target.name}',
            'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw), 'rows': len(parsed.rows),
            'skipped': parsed.skipped, 'skipped_bodies': parsed.skipped_bodies,
            'warnings': list(parsed.warnings), 'replaced': replaced}


class IntelligenceAdvisory:
    """``AdvisoryPort`` over the offline CSAF validator and normaliser of ``intelligence``."""

    def parse_csaf(self, raw: bytes, *, source_sha256: str) -> Mapping[str, Any]:
        from ..intelligence.csaf.normalize import normalize
        from ..intelligence.csaf.validate import load_document
        document, report = load_document(raw)
        return normalize(document, report, source_sha256).model_dump(mode='json')

    def report_for(self, cve, facts, older_sha256, newer_sha256, *, superseded=None) -> Mapping[str, Any]:
        from ..intelligence.contracts import AdvisoryFacts, ArtifactIdentity
        from ..intelligence.csaf.applicability import LIMITATIONS, resolve, supersession
        try:
            # Only this CVE's rows matter here, and one document can list thousands for as many calls.
            found = (AdvisoryFacts.model_validate_json(json.dumps({**item, 'vulnerabilities': [
                v for v in item['vulnerabilities'] if v['cve'] == cve]})) for item in facts)
            documents = sorted({d.source_id: d for d in found}.values(), key=lambda d: d.source_id)
            if None in (older_sha256, newer_sha256) or not any(d.vulnerabilities for d in documents):
                return {'applicability': None, 'withdrawn': []}
            pair = [ArtifactIdentity(side=side, sha256=sha, facts_state='record-only')
                    for side, sha in (('older', older_sha256), ('newer', newer_sha256))]
        except (ValueError, TypeError, KeyError):
            raise KbcStoreError('PT-KBC-SOURCE', 'a CSAF applicability report needs valid advisory facts and two '
                                'SHA-256 values') from None
        state = supersession(documents) if superseded is None else {
            d.facts_id: d.source_id in superseded for d in documents}
        report = resolve(cve, documents, *pair, superseded=state)
        return {'applicability': report.model_dump(mode='json'),
                'withdrawn': [text for text in report.limitations if text not in LIMITATIONS]}


class IntelligenceRules:
    """Vendor-stated CWE -> curated hypothesis, through the reused ``intelligence`` lexicon and rules."""

    def __init__(self) -> None:
        from ..intelligence import hypotheses, lexicon
        self.rules_digest = hypotheses.rules_digest()
        self.lexicon_digest = lexicon.lexicon_digest()

    def interpret(self, card: CveCard, facts: tuple[CardFactRef, ...]):
        """Classify each agreeing source on its own; the bundle maps every output pointer to its raw source."""
        from ..intelligence.contracts import CVEFact, CweRef, Note
        from ..intelligence.hypotheses import hypotheses_for
        from ..intelligence.lexicon import classify
        grouped: dict[str, list[CardFactRef]] = {}
        for ref in facts:
            if ref.cve != card.cve or ref.source_kind != card.source_kind or ref.value != getattr(card, ref.field):
                raise ValueError('interpretation field does not match its card')
            grouped.setdefault(ref.doc_id, []).append(ref)
        profiles = []
        for _, refs in sorted(grouped.items()):
            by_field = {field: sorted((r for r in refs if r.field == field), key=lambda r: r.pointer)
                        for field in FIELDS}
            if len({r.source_sha256 for r in refs}) != 1 or any(
                    getattr(card, field) is not None and not by_field[field] for field in FIELDS):
                raise ValueError('each interpreted source needs every displayed field')
            cve_ref = by_field['cve'][0]
            cwe_refs = by_field['stated_cwe']
            cwe = CweRef(id=card.stated_cwe, name=card.stated_cwe, pointer=cwe_refs[0].pointer) if cwe_refs else None
            # The classifier's title convenience field invents a lowercase /title suffix. An explicitly
            # located description carries identical text semantics while preserving native JSON casing.
            notes = tuple(Note(category='description', text=r.value, pointer=r.pointer) for r in by_field['title'])
            fact = CVEFact(source_id=cve_ref.source_sha256, cve=card.cve,
                           pointer=cve_ref.pointer.rsplit('/', 1)[0], notes=notes, cwe=cwe)
            profile = classify(fact, explicit_basis=('explicit-csaf-cwe' if card.source_kind == 'csaf'
                                                    else 'explicit-advisory-cwe'))
            if cwe_refs:
                profile = profile.model_copy(update={'classifications': tuple(
                    item.model_copy(update={'pointers': tuple(sorted(set(item.pointers) |
                                                                 {r.pointer for r in cwe_refs}))})
                    if item.basis.startswith('explicit-') else item for item in profile.classifications)})
            profiles.append(profile)
        if not profiles:
            raise ValueError('interpretation requires source-bound card fields')
        profile = _merge_profiles(profiles)
        return profile, hypotheses_for(profile)


def _merge_profiles(profiles):
    """All values agreed before classification; combine references without counting sources as votes."""
    groups = {}
    for profile in profiles:
        for item in profile.classifications:
            key = item.cwe_id, item.family, item.basis, item.confidence, item.assessment
            groups.setdefault(key, []).append(item)
    def hits(items):
        return tuple(sorted(set(items), key=lambda h: (h.pointer, h.term_id, h.phrase, h.excerpt, h.negated)))
    classifications = [items[0].model_copy(update={
        'pointers': tuple(sorted({p for item in items for p in item.pointers})),
        'hits': hits(h for item in items for h in item.hits)}) for items in groups.values()]
    return profiles[0].model_copy(update={
        'classifications': tuple(sorted(classifications,
                                        key=lambda c: (('explicit', 'phrase-match', 'weak').index(c.confidence), c.cwe_id))),
        'negated_hits': hits(h for p in profiles for h in p.negated_hits),
        'effect_hits': hits(h for p in profiles for h in p.effect_hits),
        'disagreements': tuple(sorted({d for p in profiles for d in p.disagreements})),
        'limitations': tuple(sorted({d for p in profiles for d in p.limitations}))})


def inspect_local_file(path: str, *, basename: str | None = None) -> LocalFile:
    """Inspect bytes, using an explicit captured Artifact name only as a manual basename hint.

    The optional name is not PE OriginalFilename authority; ordinary local/CLI callers use the path name.
    """
    target = Path(path)
    digest = hashlib.sha256()
    head = b''
    size = 0
    try:
        with open(target, 'rb') as handle:
            for block in iter(lambda: handle.read(1 << 20), b''):
                if not head:
                    head = block[:HEADER_BYTES]
                digest.update(block)
                size += len(block)
    except OSError:
        raise KbcStoreError('PT-KBC-INPUT', 'an input file cannot be read') from None
    return LocalFile(sha256=digest.hexdigest(), size=size, basename=normalise_file(target.name if basename is None else basename),
                     machine=_machine(head))


def normalise_file(name: str) -> str:
    try:
        return normalise_name(name)
    except ValueError as exc:
        raise KbcStoreError('PT-KBC-INPUT', str(exc)) from None


def _machine(head: bytes) -> Arch:
    if head[:2] != b'MZ' or len(head) < 0x40:
        raise KbcStoreError('PT-KBC-INPUT', 'an input file is not a PE file')
    offset = struct.unpack_from('<I', head, 0x3C)[0]
    if offset + 6 > len(head) or head[offset:offset + 4] != b'PE\0\0':
        raise KbcStoreError('PT-KBC-INPUT', 'an input file is not a PE file')
    return MACHINES.get(struct.unpack_from('<H', head, offset + 4)[0], 'unknown')


class RealProjectPort:
    """``ProjectPort`` over ``ProjectService`` and ``EnrichmentStore`` (the project store stays single-owner: every
    call opens, uses and closes it)."""

    def __init__(self, workspace: WorkspaceStore | None = None, name: str = 'KB comparison', *,
                 reuse_existing: bool = True):
        self.name = name
        self.reuse_existing = reuse_existing
        self._dirs: dict[str, Path] = {}
        self._workspace = workspace

    def _directory(self, project_id: str) -> Path:
        found = self._dirs.get(project_id)
        if found is None and self._workspace is not None:
            found = next((Path(b['directory']) for _, _, b in self._workspace.journal_ops()
                          if b.get('project_id') == project_id), None)
        if found is None:
            raise KbcStoreError('PT-KBC-STATE', 'the project directory for this project id is not known')
        return found

    @staticmethod
    @contextmanager
    def _opened(root: Path):
        """The project at ``root``, closed afterwards; every failure to open or read it is ``ProjectUnavailable``.
        The open never saves the recovery of an interrupted run: no kb row needs it, and a failure of that
        save would read as a project that cannot be opened."""
        from ..service import ProjectService
        try:
            service = ProjectService.open(root, maintenance=False, recover_interrupted=False)
        except Exception:
            raise ProjectUnavailable() from None
        with service:
            try:
                yield service
            except DATABASE_ERRORS:
                raise ProjectUnavailable() from None

    def create_project(self, older_path: str, newer_path: str, *, directory: str) -> Mapping[str, Any]:
        from ..service import ProjectService
        root = Path(directory)
        if self.reuse_existing and (root / 'project.sqlite3').is_file():
            service = ProjectService.open(root, maintenance=False, recover_interrupted=False)
        else:
            service = ProjectService.create(Path(older_path), Path(newer_path), self.name, root)
        try:
            side = {a.side: a.sha256 for a in service.project.artifacts}
            project_id = service.store.project_id
            self._dirs[project_id] = root
            return {'project_id': project_id, 'revision': service.project.revision,
                    'older_sha256': side['older'], 'newer_sha256': side['newer']}
        finally:
            service.close()

    def open_project(self, directory: str) -> str:
        with self._opened(Path(directory)) as service:
            project_id = service.store.project_id
            self._dirs[project_id] = Path(directory)
            return project_id

    def read_sides(self, directory: str) -> tuple[str, str]:
        """The older and newer SHA-256 of the project already in ``directory``."""
        with self._opened(Path(directory)) as service:
            sides = {a.side: a.sha256 for a in service.project.artifacts}
            return sides['older'], sides['newer']

    @staticmethod
    def _owned_acquisition(service, project_id: str, body: bytes):
        from .acquisition_evidence import UnsupportedEvidenceError, read_evidence
        try:
            evidence = read_evidence(body)
            sides = {a.side: a.sha256 for a in service.project.artifacts}
            if service.store.project_id != project_id or (evidence.verified_pair.older.sha256,
                                                          evidence.verified_pair.newer.sha256) != (
                    sides.get('older'), sides.get('newer')):
                raise ValueError('acquisition evidence belongs to another project pair')
            return evidence
        except UnsupportedEvidenceError as exc:
            raise KbcStoreError('PT-KBC-UNSUPPORTED', str(exc)) from None
        except (ValueError, TypeError):
            raise KbcStoreError('PT-KBC-VERIFY', 'the acquisition row has invalid identity or ownership') from None

    def write_acquisition_sidecar(self, project_id: str, body: bytes) -> None:
        from ..owned_publication import OwnedPublicationError, directory_anchor, publish_bytes
        from .acquisition_evidence import MAX_EVIDENCE_BYTES
        from .index_replay import MAX_RAW_BYTES
        try:
            root = self._directory(project_id)
            anchor = directory_anchor(root)
            with self._opened(root) as service:
                evidence = self._owned_acquisition(service, project_id, body)
                data = evidence.as_bytes()
                if evidence.source.replay is not None:
                    source = evidence.source.replay.source
                    raw = self._acquisition_raw(evidence, project_root=root)

                    def same_source(prior):
                        if prior != raw:
                            raise KbcStoreError('PT-KBC-VERIFY', 'the project Winbindex object holds different bytes')

                    publish_bytes(root / source.relative_path, raw, validate_existing=same_source,
                                  maximum=MAX_RAW_BYTES, anchor=anchor)

                def identical(prior):
                    if prior != data:
                        raise KbcStoreError('PT-KBC-STATE', 'the acquisition sidecar already holds different evidence')

                publish_bytes(root / evidence.relative_path, data, validate_existing=identical,
                              maximum=MAX_EVIDENCE_BYTES, anchor=anchor)
        except (OwnedPublicationError, NotImplementedError):
            raise KbcStoreError('PT-KBC-STORAGE', 'the acquisition sidecar cannot preserve publication ownership'
                                ) from None

    def _acquisition_raw(self, evidence, *, project_root: Path | None = None) -> bytes:
        source = evidence.source.replay.source
        if project_root is not None:
            saved = _read_index_source(project_root, source, project=True, missing_ok=True)
            if saved is not None:
                return saved
        if self._workspace is None:
            raise KbcStoreError('PT-KBC-STORAGE', 'the retained original Winbindex source is unavailable')
        return _read_index_source(self._workspace.root, source, project=False)

    def validate_acquisition_source(self, body: bytes, *, project_id: str | None = None) -> None:
        from .acquisition_evidence import read_evidence
        try:
            evidence = read_evidence(body)
        except ValueError:
            raise KbcStoreError('PT-KBC-VERIFY', 'the acquisition source has invalid evidence identity') from None
        if evidence.source.replay is not None:
            root = self._directory(project_id) if project_id is not None else None
            if root is not None:
                with self._opened(root) as service:
                    self._owned_acquisition(service, project_id, body)
            self._reproduce_acquisition(evidence, self._acquisition_raw(evidence, project_root=root))

    @staticmethod
    def _reproduce_acquisition(evidence, raw: bytes):
        from .index_replay import verify_replay
        manifest = evidence.source.replay
        source = manifest.source
        snapshot = capture_winbindex(raw, file_name=source.file_name, data_date=source.data_date,
                                     compressed=source.compressed)
        try:
            result = verify_replay(snapshot, manifest, evidence.source.proposal)
            if (snapshot.entry_for(manifest.older), snapshot.entry_for(manifest.newer)) != (
                    evidence.source.older, evidence.source.newer):
                raise ValueError('normalized delivery entries differ from their original source')
            return result
        except ValueError:
            raise KbcStoreError('PT-KBC-VERIFY', 'the retained source cannot reproduce the approved acquisition'
                                ) from None

    def replay_acquisition(self, project_id: str, evidence_id: str) -> dict:
        from ..owned_publication import OwnedPublicationError, directory_anchor, read_bytes
        from .acquisition_evidence import MAX_EVIDENCE_BYTES
        if not isinstance(evidence_id, str) or not re.fullmatch(r'[0-9a-f]{64}', evidence_id):
            raise KbcStoreError('PT-KBC-INPUT', 'an acquisition evidence ID must be the complete lowercase SHA-256')
        root = self._directory(project_id)
        try:
            body = read_bytes(root / 'kb' / 'acquisitions' / f'{evidence_id}.json', maximum=MAX_EVIDENCE_BYTES,
                              anchor=directory_anchor(root))
        except (OSError, OwnedPublicationError, NotImplementedError):
            raise KbcStoreError('PT-KBC-STORAGE', 'the retained acquisition evidence is unavailable or unreadable'
                                ) from None
        with self._opened(root) as service:
            evidence = self._owned_acquisition(service, project_id, body)
            if evidence.evidence_id != evidence_id:
                raise KbcStoreError('PT-KBC-VERIFY', 'the acquisition sidecar does not match the selected evidence ID')
            base = {'contract': 'kbcorrelation/1', 'evidence_id': evidence.evidence_id,
                    'source_pair_id': evidence.source.proposal.pair_id}
            if evidence.source.replay is None:
                return {**base, 'state': 'unavailable',
                        'reason': 'Original Winbindex bytes and resolver membership were not retained '
                                  'for this historical acquisition.'}
            manifest = evidence.source.replay
            raw = _read_index_source(root, manifest.source, project=True)
            result = self._reproduce_acquisition(evidence, raw)
            return {**base, 'state': 'reproduced', 'source_sha256': manifest.source.sha256,
                    'source_bytes': manifest.source.byte_count, 'file_name': manifest.source.file_name,
                    'data_date': manifest.source.data_date, 'mapping_count': manifest.mapping_count,
                    'lineage_count': manifest.lineage_count, 'skipped_rows': result.skipped_rows,
                    'resolution_sha256': manifest.resolution_sha256,
                    'older': {**manifest.older.model_dump(mode='json'), 'pointer': manifest.older.pointer},
                    'newer': {**manifest.newer.model_dump(mode='json'), 'pointer': manifest.newer.pointer}}

    def check_room(self, directory: str, rows: Sequence[tuple[str, str, bytes]]) -> None:
        """Refuse, before anything is written, rows that would take the project over its storage limits or that a
        project of a newer PatchTrace does not take."""
        from ..enrichment.contracts import EnrichmentError
        from ..enrichment.storage import EnrichmentStore
        with self._opened(Path(directory)) as service:
            try:
                EnrichmentStore(service.store).check_room(
                    (f'{kind}:{key}', json.loads(body)) for kind, key, body in rows)
            except EnrichmentError as exc:
                raise _refused_row(exc) from None

    def put_row(self, project_id: str, kind: str, key: str, body: bytes) -> None:
        from ..enrichment.contracts import EnrichmentError
        from ..enrichment.storage import EnrichmentStore, Guard
        from .acquisition_evidence import MAX_EVIDENCE_BYTES, read_evidence
        with self._opened(self._directory(project_id)) as service:
            storage = EnrichmentStore(service.store)
            if kind == 'kb-acquisition':
                try:
                    evidence = self._owned_acquisition(service, project_id, body)
                    if evidence.evidence_id != key:
                        raise ValueError('acquisition row has another content identity')
                    prior = storage.entry(kind, f'{kind}:{key}', max_bytes=MAX_EVIDENCE_BYTES)
                    if prior is not None:
                        if prior.guard.project_id != service.store.project_id or read_evidence(
                                prior.body_json.encode('utf-8')) != evidence:
                            raise ValueError('acquisition row already holds different evidence')
                        return  # identical content is immutable; keep its original publication receipt
                except (ValueError, TypeError):
                    raise KbcStoreError('PT-KBC-VERIFY', 'the acquisition row has invalid identity or ownership'
                                        ) from None
            guard = Guard(project_id, 'kb', hashlib.sha256(body).hexdigest(), f'{kind}:{key}')
            try:
                storage.publish(kind, guard, guard, service.project.revision, 'ok', json.loads(body),
                                f'{kind}:{key}', evict=False)
            except EnrichmentError as exc:
                raise _refused_row(exc) from None
            except DATABASE_ERRORS as exc:  # the project was opened and read: only the write failed
                raise KbcStoreError('PT-KBC-STORAGE', 'a project row could not be written',
                                    details={'cause': type(exc).__name__}) from None

    def list_rows(self, project_id: str, kind: str) -> dict[str, bytes]:
        from ..enrichment.contracts import EnrichmentError
        from ..enrichment.storage import EnrichmentStore
        with self._opened(self._directory(project_id)) as service:
            try:
                return encode_rows(EnrichmentStore(service.store).entries(kind), kind)
            except (EnrichmentError, ValueError):
                raise KbcStoreError('PT-KBC-VERIFY', 'a stored project row cannot be read: it failed its integrity '
                                    'check or is not valid JSON') from None

    def get_row(self, project_id: str, kind: str, key: str) -> bytes | None:
        """One row; ``None`` when there is none, empty bytes when a stored one cannot be read (other damaged rows
        of the kind do not matter)."""
        from ..enrichment.contracts import EnrichmentError
        from ..enrichment.storage import EnrichmentStore
        with self._opened(self._directory(project_id)) as service:
            try:
                entry = EnrichmentStore(service.store).entry(kind, f'{kind}:{key}')
            except EnrichmentError:
                return b''
        return None if entry is None else json.dumps(entry.body, sort_keys=True).encode()

    def unreadable_rows(self, project_id: str) -> tuple[tuple[str, str], ...]:
        """(kind, row id as far as it can be read) of every stored kb row that cannot be read."""
        from ..enrichment.storage import EnrichmentStore
        found: list[tuple[str, str]] = []
        with self._opened(self._directory(project_id)) as service:
            for kind in KB_KINDS:
                EnrichmentStore(service.store).entries(
                    kind, on_corrupt=lambda row_id, kind=kind: found.append((kind, row_id)))
        return tuple(found)

    def backup(self, project_id: str, label: str) -> str:
        """A new verified copy of the project database (``verified_backup``: written aside, re-opened read-only,
        integrity-checked and compared with the live rows) before a repair replaces a row; never reuses an older
        copy, which may predate the rows being replaced. Returns its path inside the project."""
        directory = self._directory(project_id)
        with self._opened(directory) as service:
            try:
                path = service.store.copy_verified(label, compare=(KB_ROWS,))
            except (ValueError, DATABASE_ERRORS) as exc:  # verified_backup.BackupError, or a failed write
                raise KbcStoreError('PT-KBC-STORAGE', 'the verified backup of the project database failed; nothing '
                                    'was repaired or changed', details={'cause': str(exc)[:200]}) from None
        return path.relative_to(directory).as_posix()


def _refused_row(exc) -> KbcStoreError:
    """A row that the enrichment store (``EnrichmentError``) did not take; its code stays in ``details``."""
    details = {'cause': exc.code}
    if exc.code == 'PT-ENRICH-LIMIT':
        return KbcStoreError('PT-KBC-LIMIT', 'an advisory context row does not fit the storage limits of the '
                             'project (128 MiB for all stored results, 32 MiB for one); no stored result was '
                             'removed to make room', details=details)
    if exc.code == 'PT-ENRICH-STALE':
        return KbcStoreError('PT-KBC-STORAGE', 'a newer PatchTrace wrote the stored results of the project, so this '
                             'one only reads them', details=details)
    return KbcStoreError('PT-KBC-STORAGE', 'a project row could not be written', details=details)


def encode_rows(entries, kind: str) -> dict[str, bytes]:
    """Stored enrichment entries of ``kind`` as the ``{key: body}`` rows of ``ProjectAccess.list_rows``."""
    prefix = f'{kind}:'
    return {e.id[len(prefix):]: json.dumps(e.body, sort_keys=True).encode() for e in entries if e.id.startswith(prefix)}


class SnapshotProjectPort:
    """Read-only ``ProjectAccess`` over enrichment entries that the owner of an open project read on its own thread
    (``entries`` maps a kind to them). It opens no project and reaches no store, so any thread may use it. A kind that
    was not taken is refused instead of read as empty (unknown is not "no rows"), and so is every write."""

    def __init__(self, project_id: str, entries: Mapping[str, Sequence]):
        self.project_id = project_id
        self._entries = {kind: tuple(found) for kind, found in entries.items()}

    def open_project(self, directory: str) -> str:
        return self.project_id

    def list_rows(self, project_id: str, kind: str) -> dict[str, bytes]:
        if project_id != self.project_id or kind not in self._entries:
            raise KbcStoreError('PT-KBC-STATE', 'the project snapshot does not hold these rows')
        return encode_rows(self._entries[kind], kind)

    def get_row(self, project_id: str, kind: str, key: str) -> bytes | None:
        return self.list_rows(project_id, kind).get(key)

    def create_project(self, older_path: str, newer_path: str, *, directory: str) -> Mapping[str, Any]:
        raise KbcStoreError('PT-KBC-UNSUPPORTED', 'a project snapshot is read-only')

    def write_acquisition_sidecar(self, project_id: str, body: bytes) -> None:
        raise KbcStoreError('PT-KBC-UNSUPPORTED', 'a project snapshot is read-only')

    def validate_acquisition_source(self, body: bytes, *, project_id: str | None = None) -> None:
        raise KbcStoreError('PT-KBC-UNSUPPORTED', 'a project snapshot has no retained raw-source access')

    def replay_acquisition(self, project_id: str, evidence_id: str) -> dict:
        raise KbcStoreError('PT-KBC-UNSUPPORTED', 'a project snapshot has no retained raw-source access')

    def put_row(self, project_id: str, kind: str, key: str, body: bytes) -> None:
        raise KbcStoreError('PT-KBC-UNSUPPORTED', 'a project snapshot is read-only')


def escape_markdown(text: str) -> str:
    from ..intelligence.reports import escape_md
    return escape_md(text)


def _project_factory(workspace: WorkspaceStore | None, name: str) -> RealProjectPort:
    return RealProjectPort(workspace, name)


def new_project_factory(workspace: WorkspaceStore | None, name: str) -> RealProjectPort:
    """Desktop create-only route; ProjectService.create refuses a concurrently existing database.

    The normal CLI factory retains its journal-resume behavior.
    """
    return RealProjectPort(workspace, name, reuse_existing=False)


def build_env(*, clock=None, fault: Fault | None = None, advisory=None, acquirer=None) -> Env:
    """The production ports; ``clock``, ``fault`` (a crash-point seam) and ``acquirer`` (a fake transport) exist for
    tests. The default ``Acquirer`` opens a socket only inside a consented ``kb acquire``."""
    from ..acquisition.workflow import Acquirer
    return Env(advisory=advisory or IntelligenceAdvisory(), clock=clock or SystemClock(), rules=IntelligenceRules(),
               inspect=inspect_local_file, escape=escape_markdown, project=_project_factory, fault=fault,
               file_index=WorkspaceFileIndex,
               acquirer=acquirer or Acquirer(), winbindex_import=save_winbindex_record)


def build_service(workspace: Path, **options) -> KbService:
    return KbService(Path(workspace), build_env(**options))
