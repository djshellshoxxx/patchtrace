"""Owner-thread current evidence for PIL reads/publication; no ranking, Qt, network or second project open.

The immutable capture compares each assessment separately: above P-03 a stored
assessment can legitimately cover an explicit CVE subset. Advisory identity uses
the same tracking groups as StoredAdvisorySource, including withdrawing revisions.
Unavailable sources stay distinguishable from intentionally empty local inputs.
The unified result a run used is checked from the stored pointer rows alone: this
module opens no PE file and parses no raw output, because readers call it per click.
"""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial

from pydantic import ValidationError

from ..enrichment.contracts import EnrichmentError
from ..enrichment.storage import EnrichmentStore
from ..intelligence.contracts import AdvisorySource, IntelError
from ..intelligence.hypotheses import rules_digest
from ..intelligence.lexicon import lexicon_digest
from ..intelligence.storage import SOURCE_KIND, AdvisoryStore
from ..kev import store as kev_store
from ..kev.contracts import KevError
from ..secondary.reconcile import RECONCILE_VERSION
from . import store
from .contracts import PilotAssessment
from .limits import DEFAULT_LIMITS, PilotError
from .origins import DefaultOriginRegistry
from .rules.data import pilot_rules_digest
from .sources import kb_context
from .sources.advisory import ADVISORY_GATE_VERSION
from .tiers import TIERS_VERSION


@dataclass(frozen=True, slots=True)
class AdvisoryIdentity:
    facts_id: str
    group: tuple[str, str]
    cves: frozenset[str]


@dataclass(frozen=True, slots=True)
class UnifiedIdentity:
    """A stored unified result that this build would still make for the current run and file pair."""
    result_id: str
    stored: datetime
    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class CurrentInputs:
    project_id: str | None
    revision: int | None
    project_current: bool
    known: tuple[tuple[str, object], ...]
    advisories: tuple[AdvisoryIdentity, ...] | None
    kev_available: bool
    retained: kb_context.ContextSnapshot
    csaf_readable: bool
    unified: tuple[UnifiedIdentity, ...] | None = ()  # None: the stored results could not be read

    def changed(self, assessment: PilotAssessment) -> tuple[str, ...]:
        """Pure check: names of changed or unverifiable required inputs, without changing history."""
        changed = [name for name, value in self.known if getattr(assessment.inputs, name) != value]
        if assessment.project_id != self.project_id:
            changed.append('project_id')
        if not self.project_current or assessment.revision != self.revision:
            changed.append('project_revision')
        if not self._same_advisories(assessment):
            changed.append('advisory_facts_ids')
        if not self.kev_available:
            changed.append('kev_snapshot_id')
        if unified := self._unified_change(assessment):
            changed.append(unified)
        inputs = assessment.inputs  # leads that used no second engine claim nothing about its rules
        if inputs.secondary_set_ids and inputs.secondary_rules_version != RECONCILE_VERSION:
            changed.append('secondary_rules_version')
        return tuple(dict.fromkeys(changed))

    def _unified_change(self, assessment: PilotAssessment) -> str | None:
        """The input to name when the unified result behind the leads can no longer be used, another was stored
        after they were prepared, or its content was replaced under the same id (a run cut short by its deadline
        that was finished, a decompile that added text). A result stored earlier was there for the collector,
        which chose this one. Leads that used no unified result claim nothing about one."""
        inputs = assessment.inputs
        if inputs.unified_result_id is None:
            return None
        mine = next((u for u in self.unified or () if u.result_id == inputs.unified_result_id), None)
        if mine is None:
            return 'unified_result_id'
        since = max(mine.stored, datetime.fromisoformat(assessment.created_utc))
        if any(u.stored > since for u in self.unified if u is not mine):
            return 'unified_result_id'
        # A build that recorded no gate version recorded no digest either: that alone makes its leads stale.
        recorded = inputs.advisory_gate_version is not None
        return 'unified_manifest_sha256' if recorded and inputs.unified_manifest_sha256 != mine.manifest_sha256 else None

    def _same_advisories(self, assessment: PilotAssessment) -> bool:
        if self.advisories is None:
            return False
        csaf = {cve for advisory in self.advisories for cve in advisory.cves}
        have = set(kb_context.available_cves(self.retained, csaf, csaf_readable=self.csaf_readable))
        selected = {context.cve for context in assessment.cves}
        if len(have) <= DEFAULT_LIMITS.p03_cves:
            if selected != have:
                return False
        elif not selected or not selected <= have:
            return False
        # Match StoredAdvisorySource.facts_ids: a later revision may withdraw all
        # selected CVEs and must still invalidate its earlier tracking-group facts.
        groups = {item.group for item in self.advisories if item.cves & selected}
        facts = {item.facts_id for item in self.advisories if item.group in groups}
        try:
            facts.update(kb_context.fallback_facts_ids(self.retained, csaf, selected,
                                                      csaf_readable=self.csaf_readable))
        except PilotError:
            return False  # a current source limit cannot certify an earlier subset of the evidence
        return assessment.inputs.advisory_facts_ids == tuple(sorted(facts))


_Advisories = tuple[tuple[AdvisoryIdentity, ...] | None, bool]
_UNREADABLE = (IntelError, EnrichmentError, ValidationError, sqlite3.Error, OSError, ValueError, TypeError,
               AttributeError)


def _advisories(service, enrichment: EnrichmentStore, project) -> Callable[[], _Advisories]:
    """Verify every source; cache recovery is allowed for CSAF but warnings withhold CVRF fallback. Owner thread:
    the rows. The returned function reads the files."""
    def unreadable() -> _Advisories:
        return None, False

    try:
        corrupt = []
        rows = enrichment.entries(SOURCE_KIND, on_corrupt=corrupt.append)
        expected = set()
        for entry in rows:
            if not isinstance(entry.body, dict) or entry.guard.project_id != project.id:
                return unreadable
            source = AdvisorySource.model_validate_json(json.dumps(entry.body.get('source')))
            if entry.guard.raw_sha256 != source.sha256:
                return unreadable
            expected.add(source.sha256)
        if corrupt:
            return unreadable
        stored = AdvisoryStore(service.root, enrichment, project.id, project.revision).capture()
    except _UNREADABLE:
        return unreadable
    return partial(_identities, stored, expected)


def _identities(stored, expected: set[str]) -> _Advisories:
    try:
        advisories, warnings = stored()
        if expected != {item.source.sha256 for item in advisories}:
            return None, False  # an old revision cannot silently become current after a source was skipped
        return tuple(AdvisoryIdentity(item.facts.facts_id,
                                     (item.facts.publisher_namespace, item.facts.tracking_id),
                                     frozenset(item.facts.cves())) for item in advisories), not warnings
    except _UNREADABLE:
        return None, False


def _unified(enrichment: EnrichmentStore, sides: dict[str, str], run) -> tuple[UnifiedIdentity, ...] | None:
    """The stored unified results of this run and pair whose configuration this build still has; `unified
    status` calls any other one stale. A damaged row, or one of a newer PatchTrace, is left out."""
    try:
        rows = enrichment.entries('unified-result', on_corrupt=lambda _row: None)
        if not rows or run is None:
            return ()
        from ..unified import compute
        from ..unified.contracts import parse_pointer
        from ..unified.limits import UnifiedError
        settings = {compute.compute_config_digest(residual=residual) for residual in (True, False)}
        found = []
        for entry in rows:
            try:
                pointer = parse_pointer(entry.body)
                stored = datetime.fromisoformat(entry.created).astimezone(UTC)
            except (UnifiedError, ValueError):  # a pydantic ValidationError is a ValueError
                continue
            pair = tuple(getattr(pointer, f'{side}_sha256', sides.get(side)) for side in ('older', 'newer'))
            if (not entry.stale and pointer.config_digest in settings
                    and (entry.guard.run_id, entry.guard.raw_sha256) == (run.id, run.raw_sha256)
                    and pair == (sides.get('older'), sides.get('newer'))):
                found.append(UnifiedIdentity(pointer.result_id, stored, pointer.manifest_sha256))
        return tuple(found)
    except (EnrichmentError, sqlite3.Error, ValueError, TypeError):
        return None


def _kev() -> tuple[str | None, bool]:
    try:
        status = kev_store.KevStore(kev_store.default_kev_dir()).status()
        if status.current is not None:
            return status.current.snapshot_id, True  # includes the store's verified recovery fallback
        return None, not status.notes
    except (KevError, OSError, ValueError):
        return None, False


def capture(service, enrichment: EnrichmentStore, project=None) -> CurrentInputs:
    """Read on the existing connection's owner thread. Workers receive no connection or service."""
    return capture_deferred(service, enrichment, project)()


def capture_deferred(service, enrichment: EnrichmentStore, project=None) -> Callable[[], CurrentInputs]:
    """`capture` in two halves. Owner thread: the store rows. The returned function reads the KEV store and the
    advisory files, on any thread."""
    project = service.project if project is None else project
    project_id, revision = store.project_owner(enrichment)
    sides = {artifact.side: artifact.sha256 for artifact in project.artifacts}
    run = store.completed_run(project)
    stored_advisories = _advisories(service, enrichment, project)
    retained = kb_context.capture(service, enrichment, project=project)
    unified = _unified(enrichment, sides, run)
    project_current = (project.id, project.revision) == (project_id, revision)

    def finish() -> CurrentInputs:
        kev_id, kev_available = _kev()
        advisories, csaf_readable = stored_advisories()
        known = (
            ('older_sha256', sides.get('older')), ('newer_sha256', sides.get('newer')),
            ('ghidriff_run_id', run.id if run else None), ('raw_sha256', run.raw_sha256 if run else None),
            ('kev_snapshot_id', kev_id), ('kb_link_digest', retained.digest),
            ('lexicon_digest', lexicon_digest()), ('rules_digest', rules_digest()),
            ('pilot_rules_digest', pilot_rules_digest()), ('origins_digest', DefaultOriginRegistry().digest()),
            ('tiers_version', TIERS_VERSION), ('advisory_gate_version', ADVISORY_GATE_VERSION))
        return CurrentInputs(project_id, revision, project_current, known,
                             advisories, kev_available, retained, csaf_readable, unified)

    return finish
