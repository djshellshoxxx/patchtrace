"""The live evidence behind `candidates.propose` (YRX-integration-plan section 12): the one path from an accepted match of
the open project to proposed rules, for `patchtrace rules propose` and for a caller with a window.

Two steps along the thread rule. `capture` runs on the thread that owns the project store and returns values only: it checks
that the match is one the analyst accepted in the current run and takes the ids, the hashes, the paths, the finding, the
verdict of the unified comparison and the stored tool evidence. `open_pair` may run on a worker: it opens both builds as
verified data, reads the pair's functions from them and composes the evidence sources; it touches no database. `propose`
asks `candidates.propose`, whose compile and separation checks run in the hidden rules worker, and `Loaded.close` ends the
handles on both builds. No build is executed, no tool or analysis is started, nothing is stored here (the caller appends the
candidates, after `require_current` when it waited) and nothing is accepted.

Evidence that is missing, was refused or does not fit the builds makes its own channel `unavailable` (unknown, never "none
found") and leaves a note that says so; it does not end the proposal. Materiality comes from a current, matched row of the
unified comparison for exactly this pair, or from the analyst; it is never derived from an accepted match or a finding.
"""
from __future__ import annotations

import importlib.util
import re
import sqlite3
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING

from pydantic import ValidationError

from ..gui.text import sanitize_text
from ..models import ComparisonProject, FunctionMatch
from . import candidates as cd
from .contracts import FunctionRef, PairSource
from .errors import RuleError

if TYPE_CHECKING:
    from ..intelligence.tools.snapshot import ToolSources
    from ..service import ProjectService

SIDES = ('older', 'newer')
ONE_TO_ONE = {'modified': (1, 1), 'added': (0, 1), 'removed': (1, 0)}
VERDICTS = frozenset({'unchanged', 'cosmetic', 'material', 'review'})   # of the unified comparison, for a matched pair
_CWE = re.compile(r'CWE-[1-9][0-9]{0,5}')
_IDENT = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')   # `contracts.ProjectId`
# The notes of this module: `slug:argument:...`. Those of the proposal itself are in `candidates.NOTE_TEXT`.
EVIDENCE_TEXT = {
    'tool-missing': 'The project has no {0} result for {1}',
    'tool-refused': 'The stored {0} result for {1} could not be used ({2})',
    'tool-other-base': 'The stored {0} result for {1} names another image base than the file and was not used',
    'tool-cut': 'The stored {0} result for {1} was cut at a limit',
    'tool-not-comparable': 'The two stored {0} results were made with different versions, rules or options and were not '
                           'compared',
    'capa-document': 'The stored capa document of {0} could not be read; no import was tied to its capabilities',
    'capa-library-function': 'capa took the changed function in {0} for library code and did not evaluate '
                             'it; a capability missing there is unknown, not absent',
    'capa-function-not-recovered': 'The stored capa result for {0} does not list the changed function as '
                                   'evaluated; a capability missing there is unknown, not absent',
    'capa-no-coverage': 'The stored capa result for {0} does not say which functions were evaluated; '
                        'capabilities were not compared. To record it, run `patchtrace intel-tools run --no-cache` '
                        'and propose again',
    'raw-pairs-unknown': 'The stored raw diff gave no unchanged function pairs; a capability that also matches in such a '
                         'function may be missing here',
    'unified-stale': 'The stored unified comparison is out of date and did not decide whether the change is material',
    'unified-unusable': 'The stored unified comparison could not be used ({0})',
    'no-decoder': 'The x86 decoder is not available; no byte pattern was tried',
}
UNREADABLE_POINTER = 'unified-unusable:pointer-unreadable'
WORDS = {'floss': 'FLOSS', 'capa': 'capa', 'diec': 'Detect It Easy',
         'older': 'the older build', 'newer': 'the newer build', 'both': 'either build'}


def note_sentence(note: str) -> str:
    """A note of a proposal or of its evidence as text; one this version does not know is shown as it is."""
    slug, *arguments = note.split(':')
    if slug not in EVIDENCE_TEXT:
        return cd.note_sentence(note)
    return EVIDENCE_TEXT[slug].format(*(WORDS.get(value, value) for value in arguments))


# --- what the two steps pass on --------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ProposeRequest:
    """Everything a worker may know: immutable values and paths, no service, no connection. `project` is the record at
    capture; the service replaces its record on every change and never edits one, so it stays what it was."""
    project_id: str
    revision: int
    run_id: str
    match: FunctionMatch
    builds: Mapping[str, Path]
    hashes: Mapping[str, str]
    confirm_material: bool = False
    materiality: str = 'unknown'
    finding_id: str | None = None
    cwe: str | None = None
    tools: ToolSources | None = None
    root: Path | None = None
    project: ComparisonProject | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True)
class Loaded:
    """What a project knows about one accepted match: the pair, the evidence ports and the local file of each build. `close`
    ends the handles that the ports read from: an open one blocks a file from being replaced on Windows."""
    pair: PairSource
    sources: cd.Sources
    builds: Mapping[str, str]
    flags: Sequence[str] | None = None
    notes: tuple[str, ...] = ()
    readers: tuple = ()
    request: ProposeRequest | None = None

    def close(self) -> None:
        for reader in self.readers:
            reader.close()

    def __enter__(self) -> Loaded:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def mask_available() -> bool:
    return importlib.util.find_spec('iced_x86') is not None


# --- capture: the thread that owns the project store -----------------------------------------------------------------

def prepare(project, paths: tuple[Path, Path, str, str], match_id: str, *, run_id: str | None = None,
            confirm_material: bool = False) -> ProposeRequest:
    """The part of `capture` that needs the project record only. `paths` is `(older, newer, older sha256, newer sha256)`.
    Only an accepted match one-to-one can seed rules."""
    match = next((m for m in project.matches if m.id == match_id), None)
    if match is None:
        raise RuleError('PT-RULE-INPUT', 'No such match in the project', reason='no-such-match')
    if match.review != 'accepted':
        raise RuleError('PT-RULE-INPUT', 'Rules are only proposed for a pair you have accepted', reason='not-accepted')
    if (len(match.older), len(match.newer)) != ONE_TO_ONE.get(match.category):
        raise RuleError('PT-RULE-INPUT', 'Rules need one changed function per build', reason='not-one-to-one')
    older, newer, older_sha, newer_sha = paths
    return ProposeRequest(project.id, project.revision, run_id or match.run_id, match.model_copy(),
                          {'older': Path(older), 'newer': Path(newer)}, {'older': older_sha, 'newer': newer_sha},
                          confirm_material)


def capture(service: ProjectService, match_id: str, *, confirm_material: bool = False) -> ProposeRequest:
    """Owner thread. Raises `PT-RULE-INPUT` for a match that is no accepted pair, `PT-RULE-STALE` for one of an older run and
    `PT-RULE-STORAGE` on another thread; evidence that cannot be used is a note of the request."""
    from ..intelligence.tools.snapshot import capture_tool_sources
    from ..nway.series import current_run_id
    from ..persistence import safe_path
    _require_owner(service)
    project = service.project
    artifacts = {artifact.side: artifact for artifact in project.artifacts}
    try:
        paths = [safe_path(service.root, artifacts[side].relative_path) for side in SIDES]
    except (KeyError, OSError, ValueError):
        raise _no_build() from None
    request = prepare(project, (*paths, *(artifacts[side].sha256 for side in SIDES)), match_id,
                      confirm_material=confirm_material)
    if request.run_id != current_run_id(project):
        raise RuleError('PT-RULE-STALE', 'The match belongs to an older analysis of the two builds', reason='older-run')
    materiality, notes = _materiality(service, request.match)
    finding_id, cwe = _finding(project, match_id)
    return replace(request, materiality=materiality, finding_id=finding_id, cwe=cwe, tools=capture_tool_sources(service),
                   root=Path(service.root), project=project, notes=notes)


def require_current(service: ProjectService, request: ProposeRequest) -> None:
    """Owner thread, before a caller that waited stores what was proposed: the match is still the accepted pair that was
    captured, of the current run and of the same two builds; else `PT-RULE-STALE`."""
    from ..nway.series import current_run_id
    project = service.project
    match = next((m for m in project.matches if m.id == request.match.id), None)
    hashes = {artifact.side: artifact.sha256 for artifact in project.artifacts}
    if (project.id != request.project_id or match != request.match or hashes != dict(request.hashes)
            or request.run_id != current_run_id(project)):
        raise RuleError('PT-RULE-STALE', 'The pair changed while its rules were made', reason='match-moved')


def _require_owner(service: ProjectService) -> None:
    if service.store.closed:
        raise RuleError('PT-RULE-STORAGE', 'The project is closed', reason='project-closed')
    try:
        service.store.connection.execute('SELECT 1').fetchone()
    except sqlite3.ProgrammingError:
        raise RuleError('PT-RULE-STORAGE', 'The evidence of a pair is read on the thread that opened the project',
                        reason='wrong-thread') from None


def _no_build() -> RuleError:
    return RuleError('PT-RULE-STALE', 'A build of the pair cannot be read as a PE image', reason='build-missing')


def _finding(project: ComparisonProject, match_id: str) -> tuple[str | None, str | None]:
    """(id, CWE) of the one accepted current finding about the match. Two of them are two readings, so neither is named."""
    found = [finding for run in project.interpretations for finding in run.findings
             if match_id in finding.match_ids and finding.review == 'accepted' and not finding.stale]
    if len(found) != 1 or not _IDENT.fullmatch(found[0].id):
        return None, None
    return found[0].id, found[0].cwe if found[0].cwe and _CWE.fullmatch(found[0].cwe) else None


def _materiality(service: ProjectService, match: FunctionMatch) -> tuple[str, tuple[str, ...]]:
    """(verdict, notes): the class of the current unified row that pairs exactly these two functions and is `matched`."""
    from ..enrichment.contracts import EnrichmentError
    from ..enrichment.storage import EnrichmentStore
    from ..unified import pipeline
    from ..unified.limits import UnifiedError
    from ..unified.read_model import capture_candidates, resolve_best
    if match.category != 'modified':   # one-sided: the verdict is not applicable
        return 'unknown', ()
    damaged: list[str] = []
    try:
        if not EnrichmentStore(service.store).entries('unified-result', on_corrupt=damaged.append):
            # no row, or none that can be read: the plan (a read of both builds) is not needed
            return 'unknown', (UNREADABLE_POINTER,) if damaged else ()
        plan = resolve_best(capture_candidates(service))
        loaded = pipeline.load_current(service, plan)
        if loaded.state == 'none':
            return 'unknown', (UNREADABLE_POINTER,)
        if loaded.state == 'stale':
            return 'unknown', ('unified-stale', *((UNREADABLE_POINTER,) if loaded.skipped else ()))
        if loaded.state != 'current':
            return 'unknown', (f'unified-unusable:{loaded.reason}',)
        rows = list(pipeline.read_rows(loaded))   # all of them: a damaged part after the row is damage too
    except (UnifiedError, EnrichmentError, sqlite3.Error, OSError, ValueError) as exc:
        reason = getattr(exc, 'reason', None) or getattr(exc, 'code', None) or type(exc).__name__
        return 'unknown', (f'unified-unusable:{reason}',)
    pair = [[_rva(record, layout.image_base, layout.size_of_image) for record in records]
            for records, layout in ((match.older, plan.older_layout), (match.newer, plan.newer_layout))]
    found = [row for row in rows if [[ref.rva for ref in side] for side in (row.older, row.newer)] == pair]
    if len(found) != 1 or found[0].decision != 'matched' or found[0].ghidriff_match_id not in (None, match.id):
        return 'unknown', ()
    return found[0].materiality if found[0].materiality in VERDICTS else 'unknown', ()


def _rva(record, base: int | None, size: int | None) -> int | None:
    from ..intelligence.tools.normalize import _record_rva
    return None if base is None else _record_rva(record, base, size)


# --- open: any thread, no database -----------------------------------------------------------------------------------

def open_pair(request: ProposeRequest, cancel: threading.Event | None = None, *, mask_source=None) -> Loaded:
    """Open both builds and compose the evidence of the pair. The caller closes what it gets. `mask_source` is a seam for
    tests; production uses iced-x86."""
    from ..artifact_bytes import ArtifactBytesError, VerifiedArtifactReader
    from ..pe_overview.tables import PeTableError, PeTables
    from .adapters.pe_imports import PeImports
    from .window import BytesWindows
    stopped = cancel.is_set if cancel is not None else None
    readers, tables, exact = {}, {}, {}
    try:
        for side in SIDES:
            try:
                readers[side] = VerifiedArtifactReader.open_path(request.builds[side], request.hashes[side], cancel=stopped)
                tables[side] = PeTables.open(readers[side], cancel=stopped)
            except (ArtifactBytesError, PeTableError, OSError):
                if cancel is not None and cancel.is_set():
                    raise RuleError('PT-RULE-CANCEL', 'The proposal was cancelled') from None
                raise _no_build() from None
            try:
                # a name in a rule is the name in the file, not the text that the overview shows for it
                exact[side] = replace(tables[side].overview, imports=tables[side].exact_imports())
            except PeTableError:
                exact[side] = None   # a table that cannot be read is unavailable, not empty
        pair = _pair(request, tables)
        imports = PeImports(exact)
        mask = mask_source if mask_source is not None else (_iced() if mask_available() else None)
        strings, capabilities, flags, notes = _tool_sources(request, pair, readers, tables, imports)
        if mask is None:
            notes = (*notes, 'no-decoder')
        sources = cd.Sources(strings=strings, capabilities=capabilities, imports=imports,
                             bytes=BytesWindows(mask, tables) if mask is not None else None)
        return Loaded(pair, sources, {side: str(request.builds[side]) for side in SIDES}, flags,
                      (*request.notes, *notes), tuple(readers.values()), request)
    except BaseException:
        for reader in readers.values():
            reader.close()
        raise


def _pair(request: ProposeRequest, tables: Mapping) -> PairSource:
    match = request.match
    refs = {side: _function(getattr(match, side)[0], tables[side]) for side in SIDES if getattr(match, side)}
    try:
        return PairSource(project_id=request.project_id, revision=request.revision, run_id=request.run_id,
                          older_sha256=request.hashes['older'], newer_sha256=request.hashes['newer'],
                          match_id=match.id, category=match.category, review='accepted',
                          materiality=request.materiality,
                          analyst_confirmed_material=request.confirm_material and request.materiality != 'material',
                          finding_id=request.finding_id, cwe=request.cwe, older=refs.get('older'),
                          newer=refs.get('newer'))
    except ValidationError:
        raise RuleError('PT-RULE-INPUT', 'The match cannot seed a rule', reason='bad-pair') from None


def _function(record, tables) -> FunctionRef:
    rva = _rva(record, tables.overview.image_base, tables.size_of_image)
    if rva is None:
        raise RuleError('PT-RULE-INPUT', 'The function has no address in this build', reason='no-address')
    try:
        size = tables.function_extent(rva)
    except ValueError:
        size = None
    for name in (sanitize_text(record.name, 256) or None, None):   # a name that no record can hold is left out
        try:
            return FunctionRef(name=name, rva=rva, size=size, extent='pdata' if size else 'unknown')
        except ValidationError:
            continue
    raise RuleError('PT-RULE-INPUT', 'The function has no address in this build', reason='no-address')


def _iced():
    """The only place where the decoder extension enters this process; `None` when it is there and does not load."""
    try:
        from .adapters.mask_iced import IcedMaskSource
    except ImportError:
        return None
    return IcedMaskSource()


# --- the stored evidence of the three tools --------------------------------------------------------------------------

def _tool_sources(request: ProposeRequest, pair: PairSource, readers: Mapping, tables: Mapping,
                  imports) -> tuple:
    """(strings, capabilities, DiE flags, notes); a channel whose evidence cannot be used is `None`."""
    from ..intelligence.tools import delta as delta_mod
    from ..intelligence.tools.store import stored_pairings
    from .adapters.tools_delta import CapaCapabilities, FlossStrings
    if request.tools is None:
        return None, None, None, ()
    notes: list[str] = []
    strings = capabilities = flags = None
    found = _admitted(request.tools, 'floss', tables, notes)
    if found is not None and (delta := _delta(found, notes)) is not None:
        strings = FlossStrings(delta, readers, evidence=_sets(found))
    found = _admitted(request.tools, 'capa', tables, notes)
    if found is not None:
        pairing = stored_pairings(request.root, request.project)('capa', *(
            found[side].evidence.image_base for side in SIDES))
        if (delta := _delta(found, notes, pairing=pairing)) is not None:
            if not pairing.unchanged_known:
                notes.append('raw-pairs-unknown')
            capabilities = CapaCapabilities(delta, evidence=_sets(found), apis=_apis(request.root, found, notes),
                                            imports=imports, unchanged_known=pairing.unchanged_known)
            notes += [f'capa-{reason}:{side}' for side, reason in capabilities.unread(pair).items()]
    found = _admitted(request.tools, 'diec', tables, notes)
    if found is not None:
        sets = _sets(found)
        flags = {flag.code for flag in delta_mod.quality_flags(tuple(sets[side] for side in SIDES))}
        if any(item.truncated for item in sets.values()):   # what a cut list has is there; what it lacks proves nothing
            flags &= cd.BLOCKED_BUILDS
        flags = tuple(sorted(flags)) if flags or not any(item.truncated for item in sets.values()) else None
    return strings, capabilities, flags, tuple(notes)


def _admitted(tools: ToolSources, engine: str, tables: Mapping, notes: list[str]) -> dict | None:
    """The admitted run and evidence of an engine per side, or `None` unless both builds have one that is of that very
    file. A row that was refused is not the same as no run, and both are said."""
    refused = {side: reason for name, side, reason in tools.failures if name == engine}
    items = {side: tools.admitted(engine, side) for side in SIDES if side not in refused}
    if len(items) == len(SIDES) and not any(items.values()):
        notes.append(f'tool-missing:{engine}:both')
        return None
    found = {}
    for side in SIDES:
        item = items.get(side)
        if item is None:
            notes.append(f'tool-refused:{engine}:{side}:{refused[side]}' if side in refused
                         else f'tool-missing:{engine}:{side}')
        elif item.evidence.image_base not in (None, tables[side].overview.image_base):
            notes.append(f'tool-other-base:{engine}:{side}')
        elif item.evidence.artifact_sha256 != tables[side].sha256:
            notes.append(f'tool-refused:{engine}:{side}:PT-TOOL-ARTIFACT')
        else:
            found[side] = item
    if len(found) != len(SIDES):
        return None
    notes += [f'tool-cut:{engine}:{side}' for side in SIDES if found[side].evidence.truncated]
    return found


def _sets(found: Mapping) -> dict:
    return {side: found[side].evidence for side in SIDES}


def _delta(found: Mapping, notes: list[str], **options):
    from ..intelligence.tools import delta as delta_mod
    result = delta_mod.compute(found['older'].run, found['older'].evidence, found['newer'].run, found['newer'].evidence,
                               **options)
    if not result.comparable:
        notes.append(f'tool-not-comparable:{result.engine}')
        return None
    return result


def _apis(root: Path, found: Mapping, notes: list[str]) -> dict:
    """The API names of the raw capa documents. A cached run has no document of its own: it is that of the run that made the
    evidence, and its bytes must be the ones that run recorded."""
    from ..intelligence.tools.snapshot import SIDECAR_BYTES, ReadBudget
    from .adapters.tools_delta import capa_api_names
    names = {}
    for side in SIDES:
        run = found[side].evidence_run
        try:
            if run.raw_sidecar is None:
                raise ValueError('the run kept no raw document')
            names[side] = capa_api_names(ReadBudget(root=root).read(root / run.raw_sidecar, SIDECAR_BYTES,
                                                                    run.stdout_digest))
        except (OSError, ValueError, RuntimeError, RuleError):
            notes.append(f'capa-document:{side}')
    return names


# --- propose ---------------------------------------------------------------------------------------------------------

def propose(loaded: Loaded, *, check: Callable, directions: Iterable[str] = cd.DIRECTIONS,
            confirm_material: bool = False) -> cd.Proposal:
    """`candidates.propose` over what was loaded, with the notes of the evidence after those of the proposal. The caller
    still closes `loaded`."""
    from ..artifact_bytes import ArtifactBytesError
    from ..pe_overview.tables import PeTableError
    pair = loaded.pair
    if confirm_material and pair.materiality != 'material':
        pair = pair.model_copy(update={'analyst_confirmed_material': True})
    try:
        proposal = cd.propose(pair, loaded.sources, check=check, directions=directions, flags=loaded.flags)
    except (ArtifactBytesError, PeTableError):   # a build that changed after it was opened
        raise _no_build() from None
    return replace(proposal, notes=(*proposal.notes, *loaded.notes))


def run_proposal(request: ProposeRequest, cancel: threading.Event | None = None, *,
                 checker: Callable | None = None, mask_source=None) -> cd.Proposal:
    """Worker thread: open, propose, close. `checker` and `mask_source` are seams for tests; production uses the hidden rules
    worker and iced-x86."""
    with open_pair(request, cancel, mask_source=mask_source) as loaded:
        return propose(loaded, check=checker or cd.RunnerChecker(loaded.builds, cancel=cancel))


class LiveBackend:
    """The `PairBackend` of `patchtrace rules propose`: the command has one thread, so it captures and opens in one call."""

    def load(self, service: ProjectService, match_id: str) -> Loaded:
        return open_pair(capture(service, match_id))
