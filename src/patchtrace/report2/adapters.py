"""Headless section adapters (SPEC-50 RPT2-6): read the stored producers of one `ProjectService` into `SectionInputs`.

Qt-free and read-only. Like `EnrichmentStore`, `collect_from_service` runs only on the thread that owns the project
store (the GUI opens the dialog on it; the CLI is single-threaded). Every producer is read inside its own guard: a
producer that raises leaves its section `None` and adds a line to `unknowns`; it never aborts the export. A contract
refusal by a section builder (`PT-EXPORT-SECTION`) is not a producer failure and still stops the export (7.3).

Sections without a stored producer stay `None`: `series` (an `nway/1` series lives in a series folder with its own
`series.json`, not in a project, so no project-scoped record exists to read).

`advisories` has two producers, each behind its own guard: the project's CSAF store and the KB context a project made
by `kb import-pair` or `kb attach` carries (amendment A-2, `kb_context`). The KB records follow the CSAF records; a
project without a KB context exports what it did before.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import TypeVar

from ..models import shared_copy
from . import text
from .inputs import SectionInputs, SectionNote
from .sections import collect
from .sections.advisories import AdvisoryRecord
from .sections.build_facts import FactRecord
from .sections.leads import LeadRecord

T = TypeVar('T')
MAX_UNKNOWN_WARNINGS = 5
KNOWN_ENGINES = ('rz-diff', 'bindiff')
FACTS_NOT_PARSED = ('build_facts: signer_subject, manifest_exec_level, original_filename and company_name are not '
                    'read by any available producer; unknown, not absent')


class _Unknowns(list):
    def about(self, section: str, *lines: str) -> None:
        """Add the lines as notes of one section (`SectionNote`)."""
        self.extend(SectionNote(section, line) for line in lines)

    def attempt(self, section: str, producer: Callable[[], T], omitted: str = 'section omitted') -> T | None:
        try:
            return producer()
        except Exception as exc:  # noqa: BLE001 - a failing producer degrades its section only
            # the label of a second producer names its origin: 'advisories (KB context)'
            self.about(section.partition(' ')[0], f'{section}: producer failed ({type(exc).__name__}); {omitted}')
            return None


@dataclass(frozen=True)
class _EvidencePort:
    value: object
    stale: bool

    def assessment(self):
        return self.value

    def is_stale(self) -> bool:
        return self.stale


@dataclass(frozen=True)
class _Loaded:
    value: object

    def load(self):
        return self.value


@dataclass(frozen=True)
class _Rows:
    rows: tuple

    def advisories(self) -> Sequence:
        return self.rows

    def facts(self) -> Sequence:
        return self.rows

    def leads(self) -> Sequence:
        return self.rows


class UnifiedReferencePort:
    """The verified pointer of the stored unified result for the plan that most closely matches it, so a result made
    with `--sources`, `--no-extract` or `--no-residual` is not exported as stale (read model `resolve_best`)."""

    def __init__(self, service):
        self._service = service

    def load(self):
        from ..unified import pipeline
        from ..unified.limits import UnifiedError
        from ..unified.read_model import capture_candidates, resolve_best
        try:
            plan = resolve_best(capture_candidates(self._service))
        except UnifiedError:
            plan = None
        return pipeline.load_current(self._service, plan)

    def capture(self) -> Callable[[object], object]:
        """`load` in two halves. Owner thread: the store rows. The returned function reads, verifies and lays out
        the files, on any thread; `token` is None or the cancel token of the task that runs it."""
        from ..unified import pipeline, store
        from ..unified.limits import Budget, BudgetExhausted, UnifiedError
        from ..unified.read_model import capture_candidates, read_capture, resolve_best
        try:
            captured = capture_candidates(self._service, read_files=False)
        except UnifiedError:
            captured = None
        stored = pipeline.capture_results(self._service)
        unmatched = pipeline.result_guard(self._service, None)

        def load(token=None):
            plan = None
            if captured is not None:
                budget = Budget(cancel=token)
                try:
                    plan = resolve_best(read_capture(captured, budget=budget), budget=budget)
                except BudgetExhausted:
                    raise
                except UnifiedError:
                    plan = None
            return store.open_results(stored, unmatched if plan is None else plan.guard())

        return load


def _pair(project) -> tuple[str, str] | None:
    sides = {a.side: a.sha256 for a in project.artifacts}
    return (sides['older'], sides['newer']) if {'older', 'newer'} <= sides.keys() else None


def _evidence(service) -> Callable[[_Unknowns], _EvidencePort] | None:
    """Owner thread: the stored match sets. The returned function reconciles them, on any thread."""
    from ..enrichment.storage import EnrichmentStore
    from ..secondary import load_secondary
    from ..secondary.evidence import assess_reports
    from ..secondary.reconcile import reconcile
    from ..secondary.store import select_current
    project, pair = service.project, _pair(service.project)
    chosen, _ = select_current(load_secondary(EnrichmentStore(service.store)), pair)
    if not chosen:
        return None
    sets = [match_set for _, match_set in chosen]
    matches = tuple(shared_copy(project).matches)

    def finish(unknowns: _Unknowns) -> _EvidencePort:
        assessment = assess_reports(tuple(reconcile(matches, s) for s in sets))
        stored = {s.engine for s in sets}
        unknowns.about('engine_evidence', *(f'engine_evidence: {engine} has no stored match set; unknown, not a '
                                            'negative result' for engine in KNOWN_ENGINES if engine not in stored))
        return _EvidencePort(assessment, any((s.older_sha256, s.newer_sha256) != pair for s in sets))

    return finish


def _advisory_text(advisory, vulnerability) -> str:
    facts = advisory.facts
    note = '; superseded by a newer revision' if advisory.superseded else ''
    title = f'{vulnerability.title}: ' if vulnerability.title else ''
    return f'{title}{facts.title} (tracking id {facts.tracking_id}, revision {facts.revision}{note})'


def _advisories(service, read_files: bool) -> Callable[[_Unknowns], _Rows | None]:
    """Owner thread: the store rows. The returned function reads the advisory files, on any thread; with
    `read_files` they are read here."""
    from ..enrichment.storage import EnrichmentStore
    from ..intelligence.storage import AdvisoryStore
    project = service.project
    store = AdvisoryStore(service.root, EnrichmentStore(service.store), project.id, project.revision)
    if read_files:
        read = store.advisories()
        return lambda unknowns: _advisory_records(*read, unknowns)
    load = store.capture()
    return lambda unknowns: _advisory_records(*load(), unknowns)


def _advisory_records(stored, warnings, unknowns: _Unknowns) -> _Rows | None:
    unknowns.about('advisories', *(f'advisories: {w}' for w in warnings[:MAX_UNKNOWN_WARNINGS]))
    records: list[AdvisoryRecord] = []
    for advisory in stored:
        source = advisory.source
        common = dict(vendor=source.publisher_name, url=source.uri or '', fetched_at=source.retrieved_at,
                      snapshot_digest=source.sha256)
        for vulnerability in advisory.facts.vulnerabilities:
            if vulnerability.cve:
                records.append(AdvisoryRecord('cve', vulnerability.cve, _advisory_text(advisory, vulnerability),
                                              **common))
            if vulnerability.cwe:
                records.append(AdvisoryRecord('cwe', vulnerability.cwe.id, vulnerability.cwe.name, **common))
    return _Rows(tuple(records)) if records else None


def _kb_context(service, unknowns: _Unknowns) -> tuple[AdvisoryRecord, ...]:
    """The `kb` and `cve` records of the KB context the project carries (A-2). Read-only: `entries` creates no
    table, and the guard keeps that true if the store ever changes. A context prepared for another file pair says
    nothing about these two files, so it is named in `unknowns` and left out."""
    import json

    from ..enrichment.storage import EnrichmentStore
    from . import kb_context
    if not _has_enrichment(service):
        return ()
    bundle = kb_context.latest(json.dumps(e.body) for e in EnrichmentStore(service.store).entries('kb-context'))
    if bundle is None:
        return ()
    if bundle.older_sha is None or bundle.newer_sha is None or None in _pair(service.project):
        unknowns.about('advisories', kb_context.NOTE_NO_PAIR)
        return ()
    if (bundle.older_sha, bundle.newer_sha) != _pair(service.project):
        unknowns.about('advisories', kb_context.NOTE_OTHER_PAIR)
        return ()
    records, notes = kb_context.records(bundle)
    unknowns.about('advisories', *notes)
    return records


def _with_kb_context(advisories: _Rows | None, kb_rows: tuple[AdvisoryRecord, ...] | None) -> _Rows | None:
    if not kb_rows:
        return advisories
    return _Rows((*(advisories.rows if advisories else ()), *kb_rows))


def _pe_facts(artifact, root, unknowns: _Unknowns, cancel=None) -> list[FactRecord]:
    from ..artifact_bytes import ArtifactBytesError, VerifiedArtifactReader
    from ..intelligence.csaf.identity import read_version_info
    from ..pe_overview import inspect_pe
    side, facts = artifact.side, []
    try:
        with VerifiedArtifactReader.open_artifact(artifact, root, cancel) as reader:
            overview = inspect_pe(reader, cancel=cancel)
            if overview.status in ('not_pe', 'cancelled'):
                return facts
            version = read_version_info(reader, overview)
    except ArtifactBytesError as exc:
        unknowns.about('build_facts',
                       f'build_facts: {side} artifact could not be read ({exc.code}); its facts are unknown')
        return facts
    if version.file_version:
        facts.append(FactRecord(side, 'file_version', version.file_version, 'pe-version-resource'))
    if version.product_version:
        facts.append(FactRecord(side, 'product_version', version.product_version, 'pe-version-resource'))
    if overview.codeview is not None:
        guid = ''.join(c for c in overview.codeview.guid if c in '0123456789abcdefABCDEF').upper()
        if len(guid) == 32:
            facts.append(FactRecord(side, 'pdb_guid_age', f'{guid}{overview.codeview.age:X}', 'pe-codeview'))
    stamp = overview.coff_timestamp
    if stamp is not None:
        shown = stamp.iso_utc or f'raw 0x{stamp.raw:08X}'
        facts.append(FactRecord(side, 'timestamp_claim', f'claimed {shown}; {stamp.note}', 'pe-coff-header'))
    return facts


def _build_facts(artifacts, root, unknowns: _Unknowns, cancel=None) -> _Rows | None:
    records = []
    for artifact in sorted(artifacts, key=lambda a: a.side):
        if artifact.side in ('older', 'newer'):
            records.extend(_pe_facts(artifact, root, unknowns, cancel))
    if not records:
        return None
    unknowns.about('build_facts', FACTS_NOT_PARSED)
    return _Rows(tuple(records))


def _lead_record(lead, channels_of: dict[str, str], disputes: dict[str, str]) -> LeadRecord | None:
    channels = tuple(sorted({channels_of[i] for i in lead.support_ids if i in channels_of}))
    if not channels:
        return None
    gate = f'advisory {lead.cve}, gate {lead.gate}' if lead.cve else 'code evidence only, no advisory'
    if note := disputes.get(lead.cve):  # the gate stays; the reader of this lead alone must see the dispute
        gate += f' ({note.rstrip(".")})'
    statement = (f'Candidate function pair, class {lead.lead_class}, mechanism {lead.mechanism}, identity '
                 f'{lead.identity}; {gate}; {lead.components.count} independent origin component(s); position '
                 f'{lead.tie.first}-{lead.tie.last} of a ranked list. A rank, not a probability.')
    lead_id = f'{lead.candidate_key[:16]}:{lead.cve}' if lead.cve else lead.candidate_key[:16]
    return LeadRecord(lead_id, lead.lead_class, channels, statement,
                      tuple(sorted(lead.support_ids))[:64])


def _has_enrichment(service) -> bool:
    """The pilot store creates the enrichment tables on first use; an export must not write to the project."""
    row = service.store.connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='enrichment_entries'").fetchone()
    return row is not None


def _leads(service) -> Callable[[_Unknowns], _Rows | None] | None:
    """Owner thread: the store rows. The returned function reads the result files and those that decide whether
    the result is current, on any thread."""
    from ..enrichment.storage import EnrichmentStore
    from ..pilot import current_inputs, store
    if not _has_enrichment(service):
        return None
    enrichment = EnrichmentStore(service.store)
    current = current_inputs.capture_deferred(service, enrichment)
    load = store.capture_load(enrichment)
    return lambda unknowns: _lead_rows(load(current().changed), unknowns)


def _lead_rows(loaded, unknowns: _Unknowns) -> _Rows | None:
    from ..pilot.read_model import changed_words
    from ..pilot.why import disputed_copy
    if loaded.state == 'none':
        return None
    if loaded.state != 'current':
        why = loaded.reason or 'unverified'
        if loaded.changed:  # the same words as the command line and the dock
            why += f': {changed_words(loaded.changed)} changed'
        unknowns.about('leads', f'leads: the stored pilot result is {loaded.state} ({why}); leads omitted')
        return None
    assessment = loaded.assessment
    channels_of = {o.obs_id: o.channel for o in assessment.observations}
    disputes = {c.cve: note for c in assessment.cves if (note := disputed_copy(c))}
    records = [r for lead in assessment.leads if (r := _lead_record(lead, channels_of, disputes)) is not None]
    return _Rows(tuple(records)) if records else None


def stored_rows(service) -> tuple:
    """Owner thread: which rows the producers of the sections would find now. A row that is written again, also under
    the same id, makes a difference: the files behind it may be others."""
    if not _has_enrichment(service):
        return ()
    return tuple(service.store.connection.execute(
        'SELECT id, created, stale, status, body_sha256 FROM enrichment_entries ORDER BY id'))


def capture_from_service(service, *, read_files: bool = False) -> Callable[..., SectionInputs]:
    """Owner thread: run what needs the project store. The returned function reads the files (advisory facts, the
    stored pilot result, the build facts of both inputs, the stored unified result), reconciles the engine sets and
    assembles the sections; it opens no database, so it runs on any thread. `token`, when given, is the cancel
    token of its task: the work then ends between two producers, or between two chunks of an input file, with the
    exception of the token. With `read_files=True` the function runs on the owner thread only."""
    # one list of notes per producer, joined in the order of the sections
    evidence_notes, advisory_notes, kb_notes = _Unknowns(), _Unknowns(), _Unknowns()
    facts_notes, lead_notes, unified_notes = _Unknowns(), _Unknowns(), _Unknowns()
    evidence_rest = evidence_notes.attempt('engine_evidence', lambda: _evidence(service))
    advisory_rest = advisory_notes.attempt('advisories', lambda: _advisories(service, read_files),
                                           'its CSAF-store records are omitted')
    kb_rows = kb_notes.attempt('advisories (KB context)', lambda: _kb_context(service, kb_notes),
                               'its kb and cve records are omitted')
    artifacts, root = tuple(a.model_copy() for a in service.project.artifacts), service.root
    lead_rest = lead_notes.attempt('leads', lambda: _leads(service))
    port = UnifiedReferencePort(service)
    load = (lambda _token=None: port.load()) if read_files else unified_notes.attempt('unified_result', port.capture)

    def finish(token=None) -> SectionInputs:
        cancel = None if token is None else token.checkpoint

        def step() -> None:
            if cancel is not None and cancel():
                token.raise_if_cancelled()

        step()
        evidence = None if evidence_rest is None else evidence_notes.attempt(
            'engine_evidence', lambda: evidence_rest(evidence_notes))
        step()
        advisories = None if advisory_rest is None else advisory_notes.attempt(
            'advisories', lambda: advisory_rest(advisory_notes), 'its CSAF-store records are omitted')
        advisories = _with_kb_context(advisories, kb_rows)
        step()
        leads = None if lead_rest is None else lead_notes.attempt('leads', lambda: lead_rest(lead_notes))
        step()
        facts = facts_notes.attempt('build_facts', lambda: _build_facts(artifacts, root, facts_notes, cancel))
        step()
        unified = None if load is None else unified_notes.attempt('unified_result', lambda: load(token))
        step()
        sections = collect(evidence=evidence, unified=_Loaded(unified), build_facts=facts,
                           advisories=advisories, leads=leads)
        return _with_unknowns(sections, _Unknowns(
            (*evidence_notes, *advisory_notes, *kb_notes, *facts_notes, *lead_notes, *unified_notes)))

    return finish


def collect_from_service(service) -> SectionInputs:
    """Every optional section a stored producer can supply, plus `unknowns` for what could not be read."""
    return capture_from_service(service, read_files=True)()


def _with_unknowns(sections: SectionInputs, unknowns: _Unknowns) -> SectionInputs:
    return replace(sections, unknowns=tuple(
        SectionNote(u.section, text.normalize_text(u, max_chars=text.CAP_NAME)) for u in unknowns))
