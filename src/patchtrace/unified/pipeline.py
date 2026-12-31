"""SPEC-31 pipeline (01 s4-s5): inputs -> published result, in S0 mode (stored engine outputs only) or in IR mode (the
same plus the ladder and the IR channels, when a ProgramIR is placed for both sides).

Everything that touches SQLite stays on the owner thread (the CLI main thread, later the GUI thread); `execute` may
run on a plain thread (S4's `UnifiedRunThread`):

* `make_plan` / `prepare` (owner, read-only): the completed Ghidriff run, the PE layouts, the stored secondary sets,
  the analyst's corrections and the placed sidecars (found by key and verified by the worker, never extracted here)
  give the immutable `Plan` / `UnifiedRequest` and the `result_id` BEFORE the run.
* `cached` (owner): a verified result with that id is reused and recorded as a `cached` run.
* `execute` (any thread, no SQLite): private directory, then the worker child through `jobs.run_process` with C3's
  `worker_argv()`, its allow-listed environment, the L-42 memory cap and C3's OOM classification, or the same code in
  process (`compute.run_request`). In IR mode the pairs worth a decompile come back with the report: the extractor
  child (never the memory-capped worker, whose limit a JVM would inherit) decompiles them on both sides over the
  retained programs, and a second worker call judges those rows again (S3b). It returns a `WorkerOutput` value and
  never raises for a worker failure; a decompile or second call that fails only adds a limitation.
* `publish` (owner): re-derive the identity from what the worker observed, verify every part of the staged result,
  publish the pointer row and record the `unified-run` row. A failure never replaces the current result.

The project snapshot and every other enrichment kind are never written. Spawning happens here and only through
`jobs.run_process` (01 s3 rule 2).
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import ValidationError

from ..artifact_bytes import ArtifactBytesError, VerifiedArtifactReader
from ..backend import BackendConfig
from ..backend_bundle import BundleCancelled
from ..diaphora.service import SkippedRow, not_current_notes, read_stored, unreadable_notes
from ..enrichment.contracts import EnrichmentError
from ..enrichment.storage import EnrichmentStore, Guard
from ..ingestion import safe_path
from ..jobs import run_process
from ..models import AnalysisRun, Artifact
from ..runtime_discovery import EXTRACT_AGAIN, require_bundle_ok
from ..secondary.binexport_run import (  # C3's OOM rule and spawn recipe
    _out_of_memory,
    worker_argv,
    worker_env,
)
from ..secondary.store import analysis_sets
from . import keys, store
from .addressing import AddressMap, PeLayout, layout_from_reader
from .compute import Identity, plan_identity, run_request
from .contracts import Counts, ProgramIrManifest, StageRecord, UnifiedResultManifest, UnifiedRun
from .exchange import (
    ALL_SOURCES,
    StageEvent,
    WorkerFile,
    WorkerIr,
    WorkerLayout,
    WorkerReport,
    WorkerRequest,
    fail,
    read_report,
    slug,
    write_refacts,
)
from .extract.decomp import DecompRecord, part_lines
from .extract.runner import DecompileJob, ExtractProgress, decompile_side
from .ir.ingest import is_current
from .ir.pe_tables import read_pe_tables
from .ir.place import list_ir
from .limits import DEFAULT_LIMITS, ERROR_CODES, Budget, BudgetExhausted, UnifiedError, UnifiedLimits
from .read_text import clean
from .registry import REGISTRY, Registry
from .sources import (
    GhidriffRun,
    LoadedDiaphora,
    LoadedSecondary,
    RawGhidriff,
    SnapshotMatch,
    SourceInputs,
    snapshot_from_project,
    write_snapshot,
)
from .sources.diaphora import write_loaded as write_diaphora
from .sources.ghidriff import MAX_RAW_BYTES, load_raw
from .sources.secondary import write_loaded

__all__ = ['ALL_SOURCES', 'CapturedInputs', 'PlacedIr', 'Plan', 'RunReport', 'StageEvent', 'UnifiedOptions', 'UnifiedRequest',
           'WorkerOutput', 'cached', 'capture_plan', 'capture_request', 'capture_results', 'execute', 'load_current',
           'make_plan', 'prepare', 'publish', 'read_plan', 'recent_runs', 'resolve_plan', 'resolve_request', 'result_guard',
           'run_unified', 'total_ram_bytes', 'with_sources']

SECONDARY_ENGINES = ('bindiff', 'rz-diff')
MODE_S0, MODE_IR = 's0', 'ir'
WORKER_GRACE_S = 30   # the child's own deadline precedes the parent's kill by this much (at most a quarter of the timeout)
RUN_STATUS = {'PT-UNIFIED-CANCEL': 'cancelled', 'PT-UNIFIED-TIMEOUT': 'timeout', 'PT-UNIFIED-UNSUPPORTED': 'unsupported'}
IR_ASYMMETRIC = ('The ProgramIR of the two sides was produced differently (producer, mode, options or symbols), so '
                 'the result uses stored engine outputs only.')
IR_OUTDATED = ('The stored ProgramIR was built with other ingest rules or limits than this version uses, so the result '
               'uses stored engine outputs only.')


@dataclass(frozen=True)
class UnifiedOptions:
    sources: tuple[str, ...] = ALL_SOURCES
    isolate: bool = True                    # worker child (default); False = in process (tests, debugging, B-20)
    timeout_s: int = DEFAULT_LIMITS.l34_worker_timeout_s
    refresh: bool = False                   # recompute even when a verified result with this id exists
    total_ram_bytes: int | None = None      # None: probe (POSIX); unknown -> the absolute L-42 cap
    runner: Callable = field(default=run_process, compare=False)
    use_ir: bool = True                     # False = S0 mode even when a ProgramIR is placed (`--no-extract`, B-00)
    residual: bool = True                   # False = backup B-07: the ladder without the residual passes P16-P19
    decompile: bool = True                  # False = no on-demand decompile of review pairs (`--no-decompile`, B-08)
    backend: BackendConfig | None = None    # the configured Python and Ghidra; without them nothing can be decompiled


@dataclass(frozen=True)
class PlacedIr:
    """One placed ProgramIR sidecar a plan uses: where it is and what the result key records of it. Found by the
    cheap manifest check of `ir.place.list_ir`; the worker verifies the database before it reads a row."""
    directory: Path
    ir_key: str
    content_digest: str
    functions: int


@dataclass(frozen=True)
class Plan:
    """What a result would be OF (everything in `result_key`), read from the project without running anything."""
    project_id: str
    revision: int
    run_id: str
    raw_sha256: str
    raw_path: Path | None
    raw_status: str
    backend_version: str
    older_sha256: str
    newer_sha256: str
    older_layout: PeLayout
    newer_layout: PeLayout
    sources: tuple[str, ...]
    secondary: tuple[LoadedSecondary, ...]
    manual: tuple[SnapshotMatch, ...]
    identity: Identity | None = None
    ir: tuple[PlacedIr, PlacedIr] | None = None     # older, newer; None = S0 mode
    ir_note: str | None = None                      # why placed sidecars were not used (a warning of the report)
    residual: bool = True
    raw_verdict: str | None = None                  # the worker's own classification of a raw output that hashed fine
    use_ir: bool = True                             # what the run asked for; `ir` says what it got (None: S0)
    diaphora: tuple[LoadedDiaphora, ...] = ()       # stored `diaphora-matches` sets (06 s5); () leaves every id unchanged
    diaphora_unused: tuple[SkippedRow, ...] = ()    # stored rows this run cannot use; named in the report, no key input
    raw_identity: tuple[str | None, str | None] = (None, None)   # the raw document's own sides (A-28), from `load_raw`
    _identity_inputs: SourceInputs | None = field(default=None, init=False, compare=False, repr=False)
    _raw_judged: tuple | None = field(default=None, init=False, compare=False, repr=False)   # what `raw_verdict` is about

    @property
    def result_id(self) -> str:
        if self.identity is None:
            raise fail('PT-UNIFIED-INPUT', 'plan-unresolved')
        return self.identity.result_id

    @property
    def config_digest(self) -> str:
        if self.identity is None:
            raise fail('PT-UNIFIED-INPUT', 'plan-unresolved')
        return self.identity.config_digest

    @property
    def mode(self) -> str:
        return MODE_S0 if self.ir is None else MODE_IR

    def unused_limitations(self) -> tuple[str, ...]:
        unreadable = sum(row.unreadable for row in self.diaphora_unused)
        counts = {'diaphora-not-current': len(self.diaphora_unused) - unreadable, 'diaphora-row-skipped': unreadable}
        return tuple(f'{slug}:{count}' for slug, count in counts.items() if count)

    def ir_digests(self) -> tuple[str, str] | None:
        return None if self.ir is None else (self.ir[0].content_digest, self.ir[1].content_digest)

    def ir_keys(self) -> tuple[str, str] | None:
        return None if self.ir is None else (self.ir[0].ir_key, self.ir[1].ir_key)

    def addr(self) -> AddressMap:
        return AddressMap(self.older_layout, self.newer_layout)

    def inputs(self, matches: Iterable[SnapshotMatch] | None = None, raw_status: str | None = None) -> SourceInputs:
        raw = RawGhidriff(status=raw_status or self.raw_verdict or self.raw_status, sha256=self.raw_sha256,  # type: ignore[arg-type]
                          older_sha256=self.raw_identity[0], newer_sha256=self.raw_identity[1])
        inputs = SourceInputs(older_sha256=self.older_sha256, newer_sha256=self.newer_sha256,
                              run=GhidriffRun(self.run_id, self.backend_version, raw),
                              matches=self.manual if matches is None else tuple(matches), secondary=self.secondary,
                              diaphora=self.diaphora)
        if matches is None and self._identity_inputs is not None:
            # This exact immutable plan owns the completed digest; replace() drops its private cache.
            object.__setattr__(inputs, '_manual_digest', self._identity_inputs._manual_digest)
        return inputs

    def guard(self, result_id: str | None = None) -> Guard:
        return Guard(self.project_id, self.run_id, self.raw_sha256, result_id or self.result_id)


@dataclass(frozen=True)
class UnifiedRequest:
    """Immutable, built on the owner thread; `execute` needs nothing else (01 s4)."""
    root: Path
    plan: Plan
    snapshot: tuple[SnapshotMatch, ...]
    timeout_s: int
    isolate: bool
    refresh: bool
    total_ram_bytes: int | None
    started_utc: str
    started_monotonic: float
    prepare_ms: int
    sections: tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...]] | None = None   # PE sections, IR mode
    decompile: bool = True
    backend: BackendConfig | None = None
    artifacts: Mapping[str, Path] = field(default_factory=dict)       # side -> verified artifact path
    gzf_recorded: Mapping[str, str] = field(default_factory=dict)     # side -> SHA-256 the run's settings recorded


@dataclass(frozen=True)
class WorkerOutput:
    """What `execute` hands back to the owner thread: exactly one of `report` (with a staged directory) or `error`."""
    report: WorkerReport | None
    error: UnifiedError | None
    staged: Path | None
    stderr_tail: str = ''
    peak_rss_bytes: int | None = None
    compute_ms: int = 0
    stages: tuple[StageRecord, ...] = ()     # stages of their own between compute and verify (the decompile)
    notes: tuple[str, ...] = ()              # limitations the owner added to the staged manifest
    refused: str = ''                        # the PT-BUNDLE line of a bundled runtime that was not started


@dataclass(frozen=True)
class RunReport:
    status: Literal['ok', 'partial', 'cached']
    result_id: str
    run_id: str
    counts: Counts
    limitations: tuple[str, ...]
    sources: tuple[str, ...]            # the sources that are inputs of the result (the manifest's)
    selected: tuple[str, ...]           # the sources the run was asked to use
    stages: tuple[StageRecord, ...]
    warnings: tuple[str, ...]
    directory: Path
    result_status: Literal['complete', 'partial']
    mode: str = MODE_S0


def refusal_text(output: WorkerOutput) -> str:
    """What a run says about a bundled runtime that failed the check before the decompile, or ''. A long path
    is cut, the way out after it is not."""
    if not output.refused:
        return ''
    problem, way_out, _ = output.refused.rpartition(f' - {EXTRACT_AGAIN}')
    return ('This run decompiled nothing: the bundled runtime was not started '
            f'({clean(problem or output.refused, 300)}{way_out})')


def total_ram_bytes() -> int | None:
    """Physical memory for the L-42 cap. stdlib `os.sysconf` on POSIX; Windows would need ctypes, which `unified/`
    must not import (01 s3), so the absolute 4 GiB cap applies there (02 s10 item 8d)."""
    try:
        return os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')
    except (AttributeError, ValueError, OSError):
        return None


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec='microseconds')


def _ms(since: float) -> int:
    return max(0, int((time.monotonic() - since) * 1000))


def _stage(name: str, since: float, status: str = 'ok') -> StageRecord:
    return StageRecord(stage=name, status=status, duration_ms=_ms(since))  # type: ignore[arg-type]


def _stderr_text(text: str) -> str:
    """Printable, bounded diagnostics for the run row (no control or bidi characters)."""
    clean = ''.join(ch if ch.isprintable() or ch in '\t\n' else ' ' for ch in text or '')
    return clean.encode('utf-8')[-DEFAULT_LIMITS.l31_stderr_tail_bytes:].decode('utf-8', errors='ignore')


def _completed_run(project):
    return next((r for r in reversed(project.runs) if r.status == 'completed' and r.raw_sha256), None)


def _current_guard(project, result_id: str) -> Guard:
    run = _completed_run(project)
    return Guard(project.id, run.id if run else '', run.raw_sha256 if run else '', result_id)


def _raw_state(root: Path, run, budget: Budget | None = None) -> tuple[Path | None, str]:
    """Existence, size and SHA-256 of the preserved raw output; the (heavy) parse is the worker's job."""
    if not run.raw_path or not run.raw_sha256:
        return None, 'missing'
    try:
        path = safe_path(root, run.raw_path)
        if path.is_symlink() or not path.is_file():
            return None, 'missing'
        if path.stat().st_size > MAX_RAW_BYTES:
            return path, 'hash-mismatch'
        digest = hashlib.sha256()
        with open(path, 'rb') as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b''):
                if budget is not None:
                    budget.check()
                digest.update(chunk)
    except (OSError, ValueError):
        return None, 'missing'
    return path, 'ok' if digest.hexdigest() == run.raw_sha256 else 'hash-mismatch'


def _layouts(artifacts, root: Path, budget: Budget | None = None) -> tuple[PeLayout, PeLayout]:
    found: dict[str, PeLayout] = {}
    cancel = None if budget is None or budget.cancel is None else budget.cancel.is_set
    for artifact in artifacts:
        try:
            reader = VerifiedArtifactReader.open_artifact(artifact, root, cancel)
        except ArtifactBytesError:
            if budget is not None:
                budget.check()      # a cancelled read is a cancellation, never an unreadable file
            raise fail('PT-UNIFIED-INPUT', 'artifact-unreadable') from None
        try:
            found[artifact.side] = layout_from_reader(reader)
        finally:
            reader.close()
    if set(found) != {'older', 'newer'}:
        raise fail('PT-UNIFIED-INPUT', 'artifact-missing')
    return found['older'], found['newer']


def _validate_sources(sources: Iterable[str]) -> tuple[str, ...]:
    chosen = tuple(sorted(set(sources)))
    if not chosen or not set(chosen) <= set(ALL_SOURCES):
        raise fail('PT-UNIFIED-INPUT', 'bad-sources')
    return chosen


def _stored_sets(service, sources: tuple[str, ...], pair: tuple[str, str] | None = None) -> tuple[LoadedSecondary, ...]:
    wanted = set(sources) & set(SECONDARY_ENGINES)
    if not wanted:
        return ()
    try:
        rows = analysis_sets(EnrichmentStore(service.store), pair=pair)
    except (EnrichmentError, sqlite3.Error, ValueError):
        raise fail('PT-UNIFIED-STORE', 'secondary-unreadable') from None
    return tuple(LoadedSecondary.from_verified_body(entry.id, match_set, entry.body_json, entry.body_sha256)
                 if entry.body_json is not None and entry.body_sha256 is not None else LoadedSecondary(entry.id, match_set)
                 for entry, match_set in rows if match_set.engine in wanted)


def _stored_diaphora(service, sources: tuple[str, ...]) -> tuple[tuple[LoadedDiaphora, ...], tuple[SkippedRow, ...]]:
    """Owner thread, read-only: the project's valid `diaphora-matches` sets for the current pair and run, and the rows that
    it cannot use. The store rows are re-validated by `diaphora.service.read_stored`; no `.diaphora` file is ever opened."""
    if 'diaphora' not in sources:
        return (), ()
    try:
        stored = read_stored(service)
    except (EnrichmentError, sqlite3.Error, ValueError):
        raise fail('PT-UNIFIED-STORE', 'diaphora-unreadable') from None
    sets = (LoadedDiaphora(entry.id, match_set) for entry, match_set in stored.current)
    return tuple(sorted(sets, key=lambda s: s.entry_id)), stored.skipped


def _producer(manifest: ProgramIrManifest) -> tuple:
    """What F1 (05 s3) wants equal on both sides: producer, mode, analysis options and symbol policy."""
    p = manifest.producer
    return p.kind, p.mode, p.ghidra, p.analysis_options_digest, p.symbols


def _find_ir(root: Path, run_id: str, older: tuple[str, PeLayout], newer: tuple[str, PeLayout],
             limits: UnifiedLimits) -> tuple[tuple[PlacedIr, PlacedIr] | None, str | None]:
    """The placed sidecars of this run for this pair: of the right artifact and image layout, built by the present
    ingest rules, produced the same way on both sides (F1); the newest pair wins (ties: the smaller key), so the choice
    is a function of what is stored. Returns `(pair, None)`, `(None, None)` when a side has none, or `(None, note)` when
    both have some but none that fit (the run then stays in S0 mode and the report says why)."""
    def candidates(sha256: str, layout: PeLayout):
        usable = [(d, m) for d, m in list_ir(root, run_id)
                  if m.artifact_sha256 == sha256 and (m.image_base, m.size_of_image) == (layout.image_base,
                                                                                         layout.size_of_image)]
        return sorted(usable, key=lambda item: (item[1].created_utc, item[1].ir_key), reverse=True)
    first, second = candidates(*older), candidates(*newer)
    if not first or not second:
        return None, None
    first, second = ([(d, m) for d, m in side if is_current(m, limits)] for side in (first, second))
    if not first or not second:
        return None, IR_OUTDATED
    for a in first:
        for b in second:
            if _producer(a[1]) == _producer(b[1]):
                return tuple(PlacedIr(d, m.ir_key, m.content_digest, m.counts.functions) for d, m in (a, b)), None
    return None, IR_ASYMMETRIC


@dataclass(frozen=True)
class CapturedInputs:
    """What a plan takes from the service and its store, read on the owner thread. It holds no layout, no state of the
    raw output and no placed ProgramIR: `read_plan` reads those from the files, on any thread."""
    root: Path
    artifacts: tuple[Artifact, ...]     # copies: what the files are verified against
    run: AnalysisRun                    # a copy of the completed run
    project_id: str
    revision: int
    sources: tuple[str, ...]
    secondary: tuple[LoadedSecondary, ...]
    manual: tuple[SnapshotMatch, ...]
    diaphora: tuple[LoadedDiaphora, ...]
    diaphora_unused: tuple[SkippedRow, ...]
    use_ir: bool
    residual: bool
    limits: UnifiedLimits


@dataclass(frozen=True)
class _ReadFiles:
    older: PeLayout
    newer: PeLayout
    raw_path: Path | None
    raw_status: str


def _read_files(root: Path, artifacts, run, budget: Budget | None = None) -> _ReadFiles:
    older, newer = _layouts(artifacts, root, budget)
    raw_path, raw_status = _raw_state(root, run, budget)
    return _ReadFiles(older, newer, raw_path, raw_status)


def capture_plan(service, sources: Iterable[str] = ALL_SOURCES, *, limits: UnifiedLimits = DEFAULT_LIMITS,
                 use_ir: bool = True, residual: bool = True, read_files: bool = True) -> Plan | CapturedInputs:
    """Owner-thread snapshot only. The returned capture has no result identity until `resolve_plan`. With
    `read_files=False` no input file and no raw output is opened: the returned `CapturedInputs` go to `read_plan`."""
    chosen = _validate_sources(sources)
    project = service.project
    run = _completed_run(project)
    if run is None:
        raise fail('PT-UNIFIED-INPUT', 'no-completed-run')
    artifacts = tuple(a.model_copy() for a in project.artifacts)
    files = _read_files(service.root, artifacts, run) if read_files else None
    manual = snapshot_from_project(project, run.id, limits, manual_only=True)
    sides = {a.side: a.sha256 for a in artifacts}
    secondary = _stored_sets(service, chosen, (sides['older'], sides['newer']) if {'older', 'newer'} <= sides.keys() else None)
    diaphora, unused = _stored_diaphora(service, chosen)
    captured = CapturedInputs(root=service.root, artifacts=artifacts, run=run.model_copy(), project_id=project.id,
                              revision=project.revision, sources=chosen, secondary=secondary, manual=manual,
                              diaphora=diaphora, diaphora_unused=unused, use_ir=use_ir, residual=residual,
                              limits=limits)
    return captured if files is None else _plan(captured, files)


def read_plan(captured: CapturedInputs, *, budget: Budget | None = None) -> Plan:
    """Read, verify and lay out the files of `captured`, and find the placed ProgramIR: no SQLite, any thread. Every
    file is verified against the captured records, with the refusals of `capture_plan`; a spent `budget` stops
    between two chunks."""
    return _plan(captured, _read_files(captured.root, captured.artifacts, captured.run, budget))


def _plan(captured: CapturedInputs, files: _ReadFiles) -> Plan:
    run, sides = captured.run, {a.side: a.sha256 for a in captured.artifacts}
    placed, note = (_find_ir(captured.root, run.id, (sides['older'], files.older), (sides['newer'], files.newer),
                             captured.limits) if captured.use_ir else (None, None))
    return Plan(project_id=captured.project_id, revision=captured.revision, run_id=run.id, raw_sha256=run.raw_sha256,
                raw_path=files.raw_path, raw_status=files.raw_status, backend_version=str(run.backend_version)[:64],
                older_sha256=sides['older'], newer_sha256=sides['newer'], older_layout=files.older,
                newer_layout=files.newer, sources=captured.sources, secondary=captured.secondary,
                manual=captured.manual, ir=placed, ir_note=note, residual=captured.residual,
                diaphora=captured.diaphora, diaphora_unused=captured.diaphora_unused, use_ir=captured.use_ir)


def with_sources(plan: Plan, sources: Iterable[str]) -> Plan:
    """What `capture_plan` returns for fewer sources, from the capture of all of them."""
    chosen = _validate_sources(sources)
    diaphora = (plan.diaphora, plan.diaphora_unused) if 'diaphora' in chosen else ((), ())
    return dataclasses.replace(plan, sources=chosen, diaphora=diaphora[0], diaphora_unused=diaphora[1],
                               secondary=tuple(s for s in plan.secondary if s.match_set.engine in chosen))


def resolve_plan(plan: Plan, *, limits: UnifiedLimits = DEFAULT_LIMITS, registry: Registry = REGISTRY,
                 budget: Budget | None = None, previous: Plan | None = None) -> Plan:
    """Pure task work over validated captures; never accesses the project or trusts a transported digest."""
    budget = budget or Budget()
    budget.check()
    if plan.raw_status == 'ok' and plan.raw_verdict is None and plan.raw_path is not None:
        # The capture only hashed the file; the worker also shape-checks it (`load_raw`: no `address_matches` is
        # `missing`, a malformed table `unparsable`) and those give other source refs. Predict the id it will publish.
        # Judged against the plan's current sides, as the worker does (A-28: a document of other inputs is `identity-mismatch`).
        judged = plan.raw_path, plan.raw_sha256, plan.older_sha256, plan.newer_sha256, limits
        if previous is not None and previous._raw_judged == judged:  # the same bytes, as the capture has just seen
            verdict, identity = previous.raw_verdict, previous.raw_identity
        else:
            loaded = load_raw(plan.raw_path, plan.raw_sha256, limits, (plan.older_sha256, plan.newer_sha256))
            verdict, identity = loaded.status, (loaded.older_sha256, loaded.newer_sha256)
        plan = dataclasses.replace(plan, raw_verdict=verdict, raw_identity=identity)
        if verdict in ('ok', 'identity-mismatch'):  # a statement about these bytes; the others can be about a failed read
            object.__setattr__(plan, '_raw_judged', judged)
        budget.check()
    inputs = plan.inputs()
    prior = None if previous is None else previous._identity_inputs
    if prior is not None and prior._manual_digest is not None and len(prior.matches) == len(inputs.matches):
        for old, new in zip(prior.matches, inputs.matches, strict=True):
            budget.check()
            if old != new:
                break
        else:
            budget.check()
            object.__setattr__(inputs, '_manual_digest', prior._manual_digest)
    identity = plan_identity(inputs, plan.addr(), plan.sources, registry, limits, ir=plan.ir_digests(),
                             ir_keys=plan.ir_keys(), residual=plan.residual, budget=budget)
    budget.check()
    resolved = dataclasses.replace(plan, identity=identity)
    object.__setattr__(resolved, '_identity_inputs', inputs)
    object.__setattr__(resolved, '_raw_judged', plan._raw_judged)
    return resolved


def make_plan(service, sources: Iterable[str] = ALL_SOURCES, *, limits: UnifiedLimits = DEFAULT_LIMITS,
              registry: Registry = REGISTRY, use_ir: bool = True, residual: bool = True) -> Plan:
    """Synchronous owner-thread API for CLI callers; Qt captures first and resolves in task work."""
    return resolve_plan(capture_plan(service, sources, limits=limits, use_ir=use_ir, residual=residual),
                        limits=limits, registry=registry)


def _sections(service) -> tuple[tuple[tuple[int, int], ...], tuple[tuple[int, int], ...]]:
    """The PE sections of the two verified artifacts as (start rva, end rva): DATA-MAP/1 needs them for its region
    shift. Read only for a run that uses ProgramIR."""
    found: dict[str, tuple[tuple[int, int], ...]] = {}
    for artifact in service.project.artifacts:
        try:
            reader = VerifiedArtifactReader.open_artifact(artifact, service.root)
        except ArtifactBytesError:
            raise fail('PT-UNIFIED-INPUT', 'artifact-unreadable') from None
        try:
            found[artifact.side] = tuple((s.start, s.end) for s in read_pe_tables(reader).sections)
        finally:
            reader.close()
    return found['older'], found['newer']


def capture_request(service, options: UnifiedOptions | None = None, *,
                    limits: UnifiedLimits = DEFAULT_LIMITS) -> UnifiedRequest:
    """Owner thread: capture validated inputs; identity resolution remains separate task work."""
    options = options or UnifiedOptions()
    timeout = limits.checked_timeout(options.timeout_s, kind='worker')
    started_utc, started = _now(), time.monotonic()
    plan = capture_plan(service, options.sources, limits=limits, use_ir=options.use_ir,
                     residual=options.residual)
    snapshot = snapshot_from_project(service.project, plan.run_id, limits)
    ram = options.total_ram_bytes if options.total_ram_bytes is not None else total_ram_bytes()
    run = _completed_run(service.project)
    recorded = (run.settings or {}).get('gzf') if run is not None else None
    return UnifiedRequest(root=service.root, plan=plan, snapshot=snapshot, timeout_s=timeout,
                          isolate=options.isolate, refresh=options.refresh, total_ram_bytes=ram,
                          started_utc=started_utc, started_monotonic=started, prepare_ms=_ms(started),
                          sections=None if plan.ir is None else _sections(service), decompile=options.decompile,
                          backend=options.backend,
                          artifacts={a.side: safe_path(service.root, a.relative_path)
                                     for a in service.project.artifacts},
                          gzf_recorded={side: info['sha256'] for side, info in (recorded or {}).items()
                                        if isinstance(info, dict) and isinstance(info.get('sha256'), str)})


def resolve_request(request: UnifiedRequest, *, cancel=None, limits: UnifiedLimits = DEFAULT_LIMITS,
                    registry: Registry = REGISTRY, previous: Plan | None = None) -> UnifiedRequest:
    """Complete a captured request off-thread before executing or publishing it."""
    budget = Budget(request.started_monotonic + request.timeout_s, cancel)
    plan = resolve_plan(request.plan, limits=limits, registry=registry, budget=budget, previous=previous)
    return dataclasses.replace(request, plan=plan, prepare_ms=_ms(request.started_monotonic))


def prepare(service, options: UnifiedOptions | None = None, *, limits: UnifiedLimits = DEFAULT_LIMITS,
            registry: Registry = REGISTRY) -> UnifiedRequest:
    """Synchronous capture and identity resolution for CLI callers."""
    return resolve_request(capture_request(service, options, limits=limits), limits=limits, registry=registry)


# --- execute (no SQLite; any thread) ------------------------------------------------------------------------------

def worker_budget_seconds(timeout_s: int) -> int:
    """The deadline the child works to. The parent kills the process tree at `timeout_s` after the spawn, but the
    child's clock starts only after its interpreter booted and its inputs were read, so an equal budget would always
    lose that race and U7-06's partial result (a spent deadline after the ladder) could never be written; the child
    therefore stops `WORKER_GRACE_S` earlier (at most a quarter of the timeout)."""
    return max(1, timeout_s - min(WORKER_GRACE_S, timeout_s // 4))


def _write_request(request: UnifiedRequest, private: Path) -> Path:
    plan = request.plan
    snapshot_path = private / 'matches.jsonl'
    digest, size, lines = write_snapshot(snapshot_path, request.snapshot)
    files = []
    for index, loaded in enumerate(sorted(plan.secondary, key=lambda s: (s.match_set.engine, s.entry_id))):
        path = private / f'secondary-{index}.json'
        sha, length = write_loaded(path, loaded)
        files.append(WorkerFile(path=str(path), sha256=sha, size=length))
    diaphora_files = []
    for index, loaded in enumerate(sorted(plan.diaphora, key=lambda s: s.entry_id)):
        path = private / f'diaphora-{index}.json'
        sha, length = write_diaphora(path, loaded)
        diaphora_files.append(WorkerFile(path=str(path), sha256=sha, size=length))
    req = WorkerRequest(
        older_sha256=plan.older_sha256, newer_sha256=plan.newer_sha256,
        older_layout=WorkerLayout(image_base=plan.older_layout.image_base,
                                  size_of_image=plan.older_layout.size_of_image),
        newer_layout=WorkerLayout(image_base=plan.newer_layout.image_base,
                                  size_of_image=plan.newer_layout.size_of_image),
        run_id=plan.run_id, backend_version=plan.backend_version, raw_sha256=plan.raw_sha256,
        raw_status=plan.raw_status,  # type: ignore[arg-type]
        raw_path=str(plan.raw_path) if plan.raw_path is not None and plan.raw_status == 'ok' else None,
        snapshot=WorkerFile(path=str(snapshot_path), sha256=digest, size=size), snapshot_lines=lines,
        secondary=tuple(files), diaphora=tuple(diaphora_files), sources=plan.sources,  # type: ignore[arg-type]
        report_path=str(private / 'report.json'), progress_path=str(private / 'progress.json'),
        budget_seconds=worker_budget_seconds(request.timeout_s), residual=plan.residual, **_ir_fields(request))
    request_path = private / 'request.json'
    request_path.write_text(req.model_dump_json(), encoding='utf-8')
    return request_path


def _ir_fields(request: UnifiedRequest) -> dict:
    ir = request.plan.ir
    if ir is None:
        return {}
    sections = request.sections or ((), ())
    return {f'ir_{side}': WorkerIr(directory=str(placed.directory), ir_key=placed.ir_key,
                                   content_digest=placed.content_digest, sections=sections[index])
            for index, (side, placed) in enumerate(zip(('older', 'newer'), ir, strict=True))}


def _error_from_report(report: WorkerReport) -> UnifiedError:
    code = report.error_code if report.error_code in ERROR_CODES else 'PT-UNIFIED-INTERNAL'
    return fail(code, report.reason)


def _exit_reason(returncode: int) -> str:
    return f'worker-signal-{-returncode}' if returncode < 0 else f'worker-exit-{returncode}'


def _spawn(request: UnifiedRequest, request_path: Path, staged: Path, private: Path, cancel: threading.Event,
           emit, runner, limits: UnifiedLimits,
           report_name: str = 'report.json') -> tuple[WorkerReport | None, UnifiedError | None, str, int | None]:
    """Run `patchtrace unified _worker` as a child: C3's argv and environment recipe, L-42 cap, C3's OOM rule."""
    memory = limits.worker_memory_cap(request.total_ram_bytes)
    argv = [*worker_argv(), 'unified', '_worker', '--request', str(request_path), '--result-dir', str(staged)]
    env = {k: v for k, v in worker_env().items() if k != 'PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION'}
    last: dict = {}

    def poll() -> str | None:
        """Progress events from the child's `progress.json` (absent = indeterminate); never ends the run."""
        if emit is not None:
            try:
                path = private / 'progress.json'
                if path.stat().st_size <= limits.l37_progress_bytes:
                    data = json.loads(path.read_text(encoding='utf-8'))
                    if data != last:
                        last.clear()
                        last.update(data)
                        emit(StageEvent(str(data['stage']), int(data['done']),
                                        None if data.get('total') is None else int(data['total'])))
            except (OSError, ValueError, KeyError, TypeError):
                pass
        return None
    try:
        res = runner(argv, cwd=private, env=env, cancel=cancel, timeout_seconds=request.timeout_s, check_output=poll,
                     log_limit=64 * 1024, separate_streams=True, stderr_limit=limits.l31_stderr_tail_bytes,
                     memory_limit_bytes=memory)
    except (OSError, ValueError, RuntimeError):
        return None, fail('PT-UNIFIED-INTERNAL', 'worker-spawn-failed'), '', None
    tail, peak = _stderr_text(res.stderr_tail), res.peak_memory_bytes
    if res.reason == 'cancelled' or cancel.is_set():
        return None, fail('PT-UNIFIED-CANCEL', 'cancelled'), tail, peak
    if res.reason == 'timeout':
        return None, fail('PT-UNIFIED-TIMEOUT', 'worker-deadline'), tail, peak
    report = read_report(private / report_name)
    if report is not None and not report.ok:
        return None, _error_from_report(report), tail, peak
    if res.returncode == 0 and report is not None:
        return report, None, tail, peak
    if _out_of_memory(res, memory):
        return None, fail('PT-UNIFIED-LIMIT', 'worker-oom'), tail, peak
    return None, fail('PT-UNIFIED-INTERNAL', 'worker-no-report' if res.returncode == 0
                      else _exit_reason(res.returncode)), tail, peak


def _discard(path: Path | None) -> None:
    if path is not None:
        shutil.rmtree(path, ignore_errors=True)


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 22), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _retained_gzf(request: UnifiedRequest, side: str) -> tuple[Path, str] | str:
    """The program Ghidriff left for this side (`runs/<run>/unified/gzf/<side>.gzf`, 03 s8) and its SHA-256, or the
    reason it cannot be used: `no-gzf` (absent, a link, not a file) or `gzf-changed` (the run recorded another hash)."""
    try:
        path = safe_path(request.root, f'runs/{request.plan.run_id}/unified/gzf/{side}.gzf')
        if path.is_symlink() or not path.is_file():
            return 'no-gzf'
        digest = _file_sha256(path)
    except (OSError, ValueError):
        return 'no-gzf'
    recorded = request.gzf_recorded.get(side)
    return 'gzf-changed' if recorded is not None and recorded != digest else (path, digest)


class _RuntimeRefused(Exception):
    """A bundled runtime failed the fast check of `require_bundle_ok`; the text is its PT-BUNDLE line."""


def _decompile(request: UnifiedRequest, pairs: tuple[tuple[int, int], ...], cancel: threading.Event, emit, runner,
               limits: UnifiedLimits) -> tuple[dict[str, dict[int, str]], str | None, dict[str, dict[int, DecompRecord]]]:
    """The C text of the chosen functions, per side and RVA, from one extractor child per side (05 s2.8), and the
    validated records of the sides that ran (every status, for the stored part). The reason is set when no text could
    be had (`no-backend`, `no-gzf`, `gzf-changed`, `timeout` or the extractor's slug); a cancel is not a reason, it
    ends the run. Raises `_RuntimeRefused` instead of starting a bundled runtime that Compare would refuse."""
    texts: dict[str, dict[int, str]] = {'older': {}, 'newer': {}}
    records: dict[str, dict[int, DecompRecord]] = {}
    if request.backend is None:
        return texts, 'no-backend', records
    programs = {side: _retained_gzf(request, side) for side in texts}
    unusable = next((found for found in programs.values() if isinstance(found, str)), None)
    if unusable is not None:
        return texts, unusable, records
    try:
        require_bundle_ok(request.backend, cancel)
    except BundleCancelled:
        raise fail('PT-UNIFIED-CANCEL', 'cancelled') from None
    except ValueError as exc:
        raise _RuntimeRefused(str(exc)) from None
    except Exception as exc:  # noqa: BLE001 - an unchecked runtime is not started either
        return texts, _skip_reason(exc, cancel), records
    sha = {'older': request.plan.older_sha256, 'newer': request.plan.newer_sha256}
    rvas = {'older': sorted({o for o, _ in pairs}), 'newer': sorted({n for _, n in pairs})}

    def progress(event: ExtractProgress) -> None:
        if emit is not None:
            emit(StageEvent('decompile', event.done, event.total))
    for side in texts:
        path, digest = programs[side]
        job = DecompileJob(side=side, artifact_path=request.artifacts[side], artifact_sha256=sha[side],
                           backend=request.backend, gzf_path=path, gzf_sha256=digest, rvas=tuple(rvas[side]),
                           limits=limits, total_ram_bytes=request.total_ram_bytes)
        try:
            output = decompile_side(job, Budget(None, cancel), progress, runner=runner)
        except BudgetExhausted as exc:
            if exc.code == 'PT-UNIFIED-CANCEL':
                raise
            return texts, 'timeout', records
        except UnifiedError as exc:
            return texts, exc.reason or 'extract-failed', records
        except Exception as exc:  # noqa: BLE001 - memory, files: the first result needs no texts
            return texts, _skip_reason(exc, cancel), records
        try:
            records[side] = dict(output.records)
            texts[side] = {rva: rec.code for rva, rec in output.records.items()
                           if rec.status == 'ok' and rec.code is not None}
        finally:
            output.cleanup()
    return texts, None, records


def _skip_reason(exc: Exception, cancel: threading.Event) -> str:
    """The slug of a failure in the optional second phase, never its message (01 s6). A cancel is raised: it
    ends the run."""
    code = exc.code if isinstance(exc, UnifiedError) else None
    if code == 'PT-UNIFIED-CANCEL' or cancel.is_set():
        raise fail('PT-UNIFIED-CANCEL', 'cancelled') from None
    if isinstance(exc, UnifiedError) and exc.reason:
        return exc.reason
    if code == 'PT-UNIFIED-TIMEOUT':
        return 'timeout'
    return 'worker-oom' if isinstance(exc, MemoryError) else slug(type(exc).__name__) or 'failed'


def _store_decomp(staged: Path, records: dict[str, dict[int, DecompRecord]], limits: UnifiedLimits) -> tuple[str, ...]:
    """Write the additive part `decomp.jsonl.gz` into the staged result (07 s6): the code pane reads it, readers that
    do not know it ignore it. Its hash, size and record count are in the manifest. A part that cannot be stored costs
    the text only, never the run: it comes back as a limitation."""
    lines = part_lines(records, limits)
    if not lines:
        return ()
    manifest_path = staged / store.MANIFEST
    previous = None
    try:
        with manifest_path.open('rb') as stream:
            previous = stream.read(store.MANIFEST_MAX_BYTES + 1)
        if len(previous) > store.MANIFEST_MAX_BYTES:
            raise fail('PT-UNIFIED-STORE', 'manifest-too-large')
        store.add_part(staged, store.write_part(staged, store.DECOMP, lines, limits))
    except (UnifiedError, OSError) as exc:
        try:
            if previous is not None and len(previous) <= store.MANIFEST_MAX_BYTES:
                with manifest_path.open('rb') as stream:
                    current = stream.read(store.MANIFEST_MAX_BYTES + 1)
                if current != previous:
                    temporary = staged / f'{store.MANIFEST}.part'
                    temporary.write_bytes(previous)
                    os.replace(temporary, manifest_path)
            for name in (store.DECOMP, f'{store.DECOMP}.part', f'{store.MANIFEST}.part'):
                (staged / name).unlink(missing_ok=True)
        except OSError:
            raise fail('PT-UNIFIED-STORE', 'decompile-cleanup-failed') from None
        return (f'decompile-part-skipped:{getattr(exc, "reason", None) or "io-error"}',)
    return ()


def _decompile_stage(started: float, pairs, texts, reason: str | None) -> tuple[StageRecord, tuple[str, ...]]:
    """The stage record and the limitations of one decompile attempt (informational: the status stays)."""
    ms = _ms(started)
    if reason is not None:
        status = ('skipped' if reason in ('no-backend', 'no-gzf', 'gzf-changed') or reason.startswith('pt-bundle-')
                  else 'failed')
        return StageRecord(stage='decompile', status=status, duration_ms=ms, reason=reason), (
            f'decompile-skipped:{reason}',)
    missing = sum(1 for o, n in pairs if o not in texts['older'] or n not in texts['newer'])
    if missing:
        return StageRecord(stage='decompile', status='partial', duration_ms=ms), (f'decompile-failed:{missing}',)
    return StageRecord(stage='decompile', status='ok', duration_ms=ms), ()


def _judge_again(request: UnifiedRequest, report: WorkerReport, texts, request_path: Path, staged: Path,
                 private: Path, cancel, emit, runner, limits, registry) -> tuple[WorkerReport, str, int | None]:
    """Second worker call: the result in `staged` is read back and the pairs with a text on both sides are
    judged again."""
    refacts = write_refacts(private / 'refacts.json', pairs=report.refacts, texts=texts)
    again = WorkerRequest.model_validate_json(request_path.read_text(encoding='utf-8')).model_copy(
        update={'refacts': refacts, 'report_path': str(private / 'report-refacts.json')})
    second = private / 'request-refacts.json'
    second.write_text(again.model_dump_json(), encoding='utf-8')
    if request.isolate:
        done, error, tail, peak = _spawn(request, second, staged, private, cancel, emit, runner, limits,
                                         'report-refacts.json')
        if error is not None or done is None:
            raise error or fail('PT-UNIFIED-INTERNAL', 'worker-no-report')
        return done, tail, peak
    return run_request(second, staged, cancel=cancel, emit=emit, limits=limits, registry=registry), '', None


def execute(request: UnifiedRequest, cancel: threading.Event | None = None,
            emit: Callable[[StageEvent], None] | None = None, *, runner: Callable = run_process,
            limits: UnifiedLimits = DEFAULT_LIMITS, registry: Registry = REGISTRY) -> WorkerOutput:
    """Any thread, no SQLite. Cancel and deadline never leave a staged directory behind."""
    cancel = cancel or threading.Event()
    if cancel.is_set():
        return WorkerOutput(None, fail('PT-UNIFIED-CANCEL', 'cancelled'), None)
    started = time.monotonic()
    private = staged = second = None
    report, error, tail, peak = None, None, '', None
    stage, notes, decompile_ms, refused = None, (), 0, ''
    try:
        if request.isolate and (limits is not DEFAULT_LIMITS or registry is not REGISTRY):
            raise fail('PT-UNIFIED-INPUT', 'custom-config-in-process-only')  # the child always uses the defaults
        private = Path(tempfile.mkdtemp(prefix='pt-unified-')).resolve()
        staged = store.new_staging_dir(request.root, request.plan.run_id)
        request_path = _write_request(request, private)
        if request.isolate:
            report, error, tail, peak = _spawn(request, request_path, staged, private, cancel, emit, runner, limits)
        else:
            report = run_request(request_path, staged, cancel=cancel, emit=emit, limits=limits, registry=registry)
        if error is None and report is not None and report.refacts and request.decompile:
            began = time.monotonic()
            try:
                texts, reason, records = _decompile(request, report.refacts, cancel, emit, runner, limits)
            except _RuntimeRefused as exc:
                refused = str(exc)
                texts, reason, records = {}, slug(refused.partition(':')[0]) or 'failed', {}
            stage, notes = _decompile_stage(began, report.refacts, texts, reason)
            decompile_ms = stage.duration_ms
            if reason is None and any(o in texts['older'] and n in texts['newer'] for o, n in report.refacts):
                try:  # on a copy: a call that fails or is killed halfway leaves the first result as it is
                    second = store.new_staging_dir(request.root, request.plan.run_id)
                    shutil.copytree(staged, second, dirs_exist_ok=True)
                    report, tail, peak = _judge_again(request, report, texts, request_path, second, private,
                                                      cancel, emit, runner, limits, registry)
                    staged, second = second, staged
                except Exception as exc:  # noqa: BLE001 - costs the second pass only (05 s5)
                    reason, records = _skip_reason(exc, cancel), {}
                    stage = StageRecord(stage='decompile', status='failed', duration_ms=decompile_ms,
                                        reason=reason)
                    notes = (f'decompile-skipped:{reason}',)
            notes = (*notes, *_store_decomp(staged, records, limits))
            if notes:
                store.add_limitations(staged, notes)
        if error is None and report is not None and (unused := request.plan.unused_limitations()):
            notes = (*notes, *unused)
            store.add_limitations(staged, unused)
    except UnifiedError as exc:
        error = exc
    except MemoryError:
        error = fail('PT-UNIFIED-LIMIT', 'worker-oom')
    except Exception as exc:  # noqa: BLE001 - class name only, never the message (01 s6)
        error = fail('PT-UNIFIED-INTERNAL', type(exc).__name__)
    except BaseException:   # an interrupt or exit: no staging directory may outlive it (the sweep takes a day)
        _discard(staged)
        raise
    finally:
        _discard(private)
        _discard(second)
    if error is not None or report is None:
        _discard(staged)
        return WorkerOutput(None, error or fail('PT-UNIFIED-INTERNAL', 'worker-no-report'), None, tail, peak,
                            _ms(started))
    return WorkerOutput(report, None, staged, tail, peak, _ms(started) - decompile_ms,
                        stages=() if stage is None else (stage,), notes=notes, refused=refused)


# --- publish (owner thread) ------------------------------------------------------------------------------------------

def _provenance(request: UnifiedRequest, config_digest: str | None) -> dict[str, str]:
    out = {'mode': request.plan.mode, 'engine_version': keys.ENGINE_VERSION, 'sources': ','.join(request.plan.sources),
           'worker': 'child' if request.isolate else 'in-process',
           'python': '.'.join(str(n) for n in sys.version_info[:3]), 'registry': REGISTRY.digest()[:16]}
    # the options the result was asked for: the read model judges staleness against the plan of these (GUI-09)
    out['use_ir'] = 'yes' if request.plan.use_ir else 'no'
    out['residual'] = 'yes' if request.plan.residual else 'no'
    if config_digest:
        out['config'] = config_digest[:16]
    return out


def _record(enrichment: EnrichmentStore, service, request: UnifiedRequest, *, status: str, result_id: str | None,
            error: UnifiedError | None, stages: list[StageRecord], stderr_tail: str = '',
            peak: int | None = None, config_digest: str | None = None) -> tuple[str, ...]:
    """The `unified-run` row of this attempt; failing to store it never hides the real outcome."""
    plan = request.plan
    key = result_id or plan.result_id
    try:
        row = UnifiedRun(
            run_id=keys.unified_run_id(key, request.started_utc), result_id=result_id,
            status=status, error_code=None if error is None else error.code,  # type: ignore[arg-type]
            stages=tuple(stages)[:16], provenance=_provenance(request, config_digest or plan.config_digest),
            stderr_tail=stderr_tail, peak_rss_bytes=peak, started_utc=request.started_utc,
            duration_ms=_ms(request.started_monotonic))
        store.publish_run(enrichment, row, guard=plan.guard(key), current=_current_guard(service.project, key),
                          revision=service.project.revision)
    except (UnifiedError, EnrichmentError, sqlite3.Error, ValueError) as exc:
        return (f'The unified-run row could not be stored ({type(exc).__name__}).',)
    return ()


def _report(status: str, manifest: UnifiedResultManifest, directory: Path, run_id: str, plan: Plan,
            stages: list[StageRecord], warnings: tuple[str, ...]) -> RunReport:
    """`manifest` is the one of this attempt: a stored result that stays may name another decompile failure."""
    return RunReport(status=status, result_id=manifest.result_id, run_id=run_id,  # type: ignore[arg-type]
                     counts=manifest.counts,
                     # a reused result can be older than a stored row that this run left out
                     limitations=tuple(sorted({*manifest.limitations, *plan.unused_limitations()})),
                     sources=tuple(sorted({s.source for s in manifest.sources})), selected=plan.sources,
                     stages=tuple(stages),
                     warnings=(*((plan.ir_note,) if plan.ir_note else ()), *not_current_notes(plan.diaphora_unused),
                               *unreadable_notes(plan.diaphora_unused), *warnings),
                     directory=Path(directory), result_status=manifest.status, mode=plan.mode)


def cached(service, request: UnifiedRequest, *, enrichment: EnrichmentStore | None = None,
           limits: UnifiedLimits = DEFAULT_LIMITS) -> RunReport | None:
    """Owner thread: a verified, not-stale result with the planned id, or None (then `execute`)."""
    if request.refresh:
        return None
    enrichment = enrichment or EnrichmentStore(service.store)
    hit = store.cached_result(enrichment, request.plan.result_id, limits)  # a damaged result is a miss, not an error
    if hit is None or hit.manifest is None or hit.directory is None or (hit.entry is not None and hit.entry.stale):
        return None
    if store.is_timeout_partial(hit.manifest):
        return None     # the deadline, not the inputs, cut it short: compute again (publish may replace it)
    t = time.monotonic()
    stages = [StageRecord(stage='prepare', status='ok', duration_ms=request.prepare_ms), _stage('cache', t)]
    warnings = _record(enrichment, service, request, status='cached', result_id=hit.manifest.result_id, error=None,
                       stages=stages, config_digest=hit.manifest.config_digest)
    return _report('cached', hit.manifest, hit.directory,
                   keys.unified_run_id(hit.manifest.result_id, request.started_utc), request.plan, stages, warnings)


def publish(service, request: UnifiedRequest, output: WorkerOutput, *, enrichment: EnrichmentStore | None = None,
            limits: UnifiedLimits = DEFAULT_LIMITS) -> RunReport:
    """Owner thread. Raises the worker's error (after recording it) or `UnifiedError(STORE)`; on success the staged
    directory has been moved into the project and the pointer row is current (or stale if the project moved)."""
    enrichment = enrichment or EnrichmentStore(service.store)
    plan, refused = request.plan, refusal_text(output)
    stages = [StageRecord(stage='prepare', status='ok', duration_ms=request.prepare_ms)]
    try:
        if output.error is not None or output.report is None or output.staged is None:
            raise output.error or fail('PT-UNIFIED-INTERNAL', 'worker-no-report')
        report = output.report
        stages.append(StageRecord(stage='compute', status='partial' if report.status == 'partial' else 'ok',
                                  duration_ms=output.compute_ms))
        stages.extend(output.stages)
        expected = plan_identity(plan.inputs(raw_status=report.raw_status or plan.raw_status), plan.addr(),
                                 plan.sources, REGISTRY, limits, ir=plan.ir_digests(), ir_keys=plan.ir_keys(),
                                 residual=plan.residual)
        if report.result_id != expected.result_id:
            raise fail('PT-UNIFIED-STORE', 'result-id-mismatch')
        t = time.monotonic()
        manifest = store.verify_result_dir(output.staged, expected_result_id=expected.result_id, limits=limits)
        stages.append(_stage('verify', t))
        t = time.monotonic()
        # A skipped or incomplete attempt must not replace a committed decompile and its verdicts.
        published = store.publish_result(enrichment, output.staged, guard=plan.guard(expected.result_id),
                                         current=_current_guard(service.project, expected.result_id),
                                         revision=service.project.revision, limits=limits,
                                         upgrade=any(stage.stage == 'decompile' and stage.status == 'ok'
                                                     for stage in output.stages)
                                         and not any(note.startswith('decompile-part-skipped:')
                                                     for note in output.notes))
        stages.append(_stage('publish', t))
    except UnifiedError as error:
        _discard(output.staged)
        _record(enrichment, service, request, status=RUN_STATUS.get(error.code, 'failed'), result_id=None,
                error=error, stages=stages, stderr_tail=output.stderr_tail, peak=output.peak_rss_bytes)
        if refused and error.reason == 'result-drift':   # the usual cause: the stored result has its decompile
            raise UnifiedError(error.code, f'{refused}. Its result differs from the stored one, which stays',
                               reason=error.reason) from None
        raise
    except BaseException:
        _discard(output.staged)
        raise
    status = 'partial' if manifest.status == 'partial' else 'ok'
    warnings = (refused,) if refused else ()
    warnings += _record(enrichment, service, request, status=status, result_id=expected.result_id, error=None,
                        stages=stages, stderr_tail=output.stderr_tail, peak=output.peak_rss_bytes,
                        config_digest=expected.config_digest)
    return _report(status, manifest, published.directory,
                   keys.unified_run_id(expected.result_id, request.started_utc), plan, stages, warnings)


def run_unified(service, options: UnifiedOptions | None = None, *, cancel: threading.Event | None = None,
                emit: Callable[[StageEvent], None] | None = None,
                enrichment: EnrichmentStore | None = None) -> RunReport:
    """prepare -> cached -> execute -> publish on the calling (owner) thread; the CLI's path."""
    options = options or UnifiedOptions()
    cancel = cancel or threading.Event()
    if cancel.is_set():
        raise fail('PT-UNIFIED-CANCEL', 'cancelled')
    request = resolve_request(capture_request(service, options), cancel=cancel)
    hit = cached(service, request, enrichment=enrichment)
    if hit is not None:
        return hit
    output = execute(request, cancel, emit, runner=options.runner)
    return publish(service, request, output, enrichment=enrichment)


# --- reading the current result (never creates the enrichment tables) ----------------------------------------------------

def _has_enrichment(service) -> bool:
    try:
        row = service.store.connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='enrichment_entries'").fetchone()
    except sqlite3.Error:
        return False
    return row is not None


def capture_results(service) -> store.StoredResults:
    """Owner thread: the pointer rows `load_current` answers from. `store.open_results` reads and checks the files."""
    if not _has_enrichment(service):
        return store.StoredResults(Path(service.root))
    try:
        return store.stored_results(EnrichmentStore(service.store))
    except EnrichmentError:
        raise fail('PT-UNIFIED-STORE', 'enrichment-unreadable') from None


def result_guard(service, plan: Plan | None) -> Guard:
    return plan.guard() if plan is not None else _current_guard(service.project, '')


def load_current(service, plan: Plan | None = None, *, limits: UnifiedLimits = DEFAULT_LIMITS) -> store.LoadedResult:
    """The current verified result, else the newest stale one, else `none`/`invalid`. Without a plan every stored
    result counts as stale (its inputs cannot be compared)."""
    return store.open_results(capture_results(service), result_guard(service, plan), limits)


def read_rows(loaded: store.LoadedResult) -> Iterator:
    """The rows of a loaded result, streamed; a damaged part is a typed STORE error."""
    yield from store.read_rows(loaded.directory, loaded.manifest)


def read_facts(loaded: store.LoadedResult) -> Iterator:
    yield from store.read_facts(loaded.directory, loaded.manifest)


def recent_runs(service, limit: int = 5) -> list[UnifiedRun]:
    """The newest `unified-run` rows (valid ones only)."""
    if not _has_enrichment(service):
        return []
    out: list[UnifiedRun] = []
    try:
        entries = EnrichmentStore(service.store).entries(store.RUN_KIND, on_corrupt=lambda _row: None)
    except (EnrichmentError, sqlite3.Error):
        return []
    for entry in entries:
        try:
            out.append(UnifiedRun.model_validate_json(json.dumps(entry.body)))
        except ValidationError:
            continue
        if len(out) >= limit:
            break
    return out
