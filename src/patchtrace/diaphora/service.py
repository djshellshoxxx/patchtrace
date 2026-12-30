"""Façade for the Diaphora CLI/GUI: inspect, import into the project's enrichment store, read back. No Qt."""
from __future__ import annotations

import json
import threading
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Literal, NamedTuple

from pydantic import ValidationError

from ..enrichment.contracts import EnrichmentError
from ..enrichment.storage import EnrichmentStore, Entry, Guard
from .address_map import ImageMap
from .contracts import CONTRACT, KIND, DiaphoraError, DiaphoraMatchSet
from .provenance import bind, load_manifest
from .result_import import import_result


def image_map(artifact, root: Path, cancel: threading.Event) -> ImageMap:
    """Image base and size from the verified project copy; unreadable PEs map nothing (`ambiguous`)."""
    from ..artifact_bytes import ArtifactBytesError, VerifiedArtifactReader
    from ..pe_overview import inspect_pe
    try:
        with VerifiedArtifactReader.open_artifact(artifact, root, cancel.is_set) as reader:
            overview = inspect_pe(reader, cancel=cancel.is_set)
    except ArtifactBytesError:
        return ImageMap(None, None)
    if overview.status != 'ok' and overview.image_base is None:
        return ImageMap(None, None)
    return ImageMap(overview.image_base, overview.size_of_image)


def import_into_project(service, result: Path, *, manifest: Path | None, user_attest_pair: bool,
                        cancel: threading.Event) -> tuple[Entry, DiaphoraMatchSet]:
    """Bind, parse and publish one result as the project's `diaphora-matches` row (re-import upserts the same id)."""
    project = service.project
    run = next((r for r in reversed(project.runs) if r.status == 'completed' and r.raw_sha256), None)
    if run is None:
        raise DiaphoraError('PT-DIAPHORA-INPUT', 'project has no completed analysis run to attach Diaphora matches to')
    sides = {a.side: a for a in project.artifacts}
    older, newer = sides['older'], sides['newer']
    parsed = load_manifest(manifest) if manifest is not None else None
    # The manifest hash is re-checked against the private snapshot that is parsed (see import_result).
    trust = bind(parsed, user_attest_pair, parsed.result_sha256 if parsed else '0' * 64, older.sha256, newer.sha256)
    match_set = import_result(
        result, older_sha256=older.sha256, newer_sha256=newer.sha256, trust=trust,
        older_map=image_map(older, service.root, cancel), newer_map=image_map(newer, service.root, cancel),
        expected_result_sha256=parsed.result_sha256 if parsed else None, cancel=cancel)
    store = EnrichmentStore(service.store)
    guard = Guard(project.id, run.id, run.raw_sha256, match_set.result_sha256)
    try:
        entry = store.publish(KIND, guard, guard, project.revision, 'complete', match_set.model_dump(mode='json'),
                              match_set.entry_id)
    except EnrichmentError as exc:
        raise DiaphoraError('PT-DIAPHORA-STORAGE', str(exc)) from None
    return entry, match_set


SkipReason = Literal['other-run', 'other-pair', 'no-run', 'damaged', 'unknown-contract']
UNREADABLE: tuple[SkipReason, ...] = ('damaged', 'unknown-contract')
_ONE = 'A Diaphora result is stored, but it '
_NOT_CURRENT: dict[SkipReason, tuple[str, str]] = {   # one row, several rows
    'other-run': (f'{_ONE}belongs to an earlier analysis run. Import it again to use it with the current run.',
                  'Diaphora results are stored, but they belong to an earlier analysis run. Import them again to use them '
                  'with the current run.'),
    'other-pair': (f'{_ONE}belongs to another pair of files.',
                   'Diaphora results are stored, but they belong to another pair of files.'),
    'no-run': (f'{_ONE}cannot be used, because the project has no completed analysis run.',
               'Diaphora results are stored, but they cannot be used, because the project has no completed analysis run.')}
_UNREADABLE = {'damaged': 'Stored Diaphora row {id} is damaged and was not used. Import the result again.',
               'unknown-contract': 'Stored Diaphora row {id} has a format that this version does not read, and was not used.'}


class SkippedRow(NamedTuple):
    """A stored row that the current run cannot use, and why."""
    entry_id: str
    reason: SkipReason

    @property
    def unreadable(self) -> bool:
        return self.reason in UNREADABLE


def not_current_notes(skipped: Iterable[SkippedRow]) -> tuple[str, ...]:
    counts = Counter(row.reason for row in skipped)
    return tuple(texts[0] if counts[reason] == 1 else f'{counts[reason]} {texts[1]}'
                 for reason, texts in _NOT_CURRENT.items() if counts[reason])


def unreadable_notes(skipped: Iterable[SkippedRow]) -> tuple[str, ...]:
    return tuple(_UNREADABLE[row.reason].format(id=row.entry_id[:12]) for row in skipped if row.unreadable)


class StoredSets(NamedTuple):
    current: list[tuple[Entry, DiaphoraMatchSet]]   # usable with the current run, newest first
    skipped: tuple[SkippedRow, ...]


def read_stored(service) -> StoredSets:
    """Every `diaphora-matches` row: the valid sets of the current pair and run, and the others with the reason. A row
    that cannot be used is never fatal and never silent."""
    project = service.project
    run = next((r for r in reversed(project.runs) if r.status == 'completed' and r.raw_sha256), None)
    pair = {a.side: a.sha256 for a in project.artifacts}
    current: list[tuple[Entry, DiaphoraMatchSet]] = []
    skipped: list[SkippedRow] = []
    rows = EnrichmentStore(service.store).entries(
        KIND, None, on_corrupt=lambda entry_id: skipped.append(SkippedRow(entry_id, 'damaged')))
    for entry in rows:
        if isinstance(entry.body, dict) and entry.body.get('contract') != CONTRACT:
            skipped.append(SkippedRow(entry.id, 'unknown-contract'))
            continue
        try:
            match_set = DiaphoraMatchSet.model_validate_json(json.dumps(entry.body))
        except (ValidationError, RecursionError):
            skipped.append(SkippedRow(entry.id, 'damaged'))
            continue
        if (match_set.older_sha256, match_set.newer_sha256) != (pair.get('older'), pair.get('newer')):
            skipped.append(SkippedRow(entry.id, 'other-pair'))
        elif run is None:
            skipped.append(SkippedRow(entry.id, 'no-run'))
        elif entry.guard.run_id != run.id:
            skipped.append(SkippedRow(entry.id, 'other-run'))
        else:
            current.append((entry, match_set))
    return StoredSets(current, tuple(skipped))


def stored_sets(service) -> list[tuple[Entry, DiaphoraMatchSet]]:
    """Valid stored sets for the current pair and run, newest first (`read_stored` also names the others)."""
    return read_stored(service).current
