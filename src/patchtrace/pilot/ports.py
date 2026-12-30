"""Ports of the patch-intent localization core: Protocols only, no behaviour, no I/O (PIL-integration-plan.md s4).

The core (`localize`, PIL-B2) depends on these seams and on `contracts`, never on another feature's internals. Concrete
implementations are adapters in `pilot/sources/*` (PIL-A2/A3) over stored K, B1, SPEC-31, T, PE and KEV data, or fakes in
tests. The signatures are provisional until A2/A3/B2 land (they are not persisted contracts) and may be amended by
their owners; the persisted records they exchange are frozen in `contracts`.

Rules every implementation follows: a source that is missing, not run, unsupported, failed or stale reports it through
a `ChannelStatus` and yields fewer observations (unknown, never a negative vote); free text in a returned observation is
already plain text (`contracts.clean_line`); nothing here executes a target binary, opens a socket or transmits data.
Two seams belong to the insight fabric since FAB-3 and are re-exported here, so PIL's import path stays and nothing is
copied: `OriginRegistry` (origin tags per evidence source and the components calculus; `origins.DefaultOriginRegistry`
is PIL's flavour) and `AnchorSink` (`publish(project_key, anchors)` over fabric `Anchor`s; PIL's `PilotAnchor` offers
become anchors through `fabric.convert.from_pilot_anchor`, and `fabric.memory.NullAnchorSink` is the no-op sink).
`Navigator` is not a fabric seam (navigation is the GUI's), so it stays here.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Sequence
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from ..fabric.ports import AnchorSink, OriginRegistry  # noqa: F401 - re-exported
from .contracts import Candidate, ChannelStatus, Kev, Nav, Observation, ToolKey

if TYPE_CHECKING:
    from ..intelligence.contracts import AnchorSet, HypothesisSet


@runtime_checkable
class Navigator(Protocol):
    """One click to the code, inside the single main window; nothing is fabricated."""

    def unavailable_reason(self, candidate_key: str, nav: Nav | None) -> str | None:
        """None when the location can be revealed; else a short reason slug for the disabled button's tooltip."""
        ...

    def go(self, candidate_key: str, nav: Nav | None) -> bool:
        """Reveal the location (older or newer side); False when it could not be revealed."""
        ...


@runtime_checkable
class AdvisoryRuleView(Protocol):
    """The rule inputs used by pilot; a CSAF IntelligenceReport also satisfies this view.

    Retained KB context supplies these fields without inventing CSAF source metadata.
    Applicability and field observations travel through the existing AdvisoryContext.
    """

    @property
    def hypotheses(self) -> HypothesisSet: ...

    @property
    def anchors(self) -> AnchorSet: ...


@runtime_checkable
class AdvisorySource(Protocol):
    """Source-bound advisory rule inputs per CVE, with exact source identities."""

    def cves(self) -> Sequence[str]:
        """CVE ids with stored advisory facts, sorted."""
        ...

    def report(self, cve: str) -> AdvisoryRuleView | None:
        """Hypotheses and anchors for one CVE; None when nothing usable is stored."""
        ...

    def facts_ids(self) -> Sequence[str]:
        """Sorted `facts_id` of every advisory document used (a `PilotInputs.advisory_facts_ids` input)."""
        ...


@runtime_checkable
class ChangeEvidenceSource(Protocol):
    """Code-channel observations per candidate: B1 signals (`b1:*`) and SPEC-31 ChangeFacts (`cf:*`)."""

    def status(self) -> ChannelStatus:
        """State of the code channel (a project without a typed result is `partial`: lexical evidence only)."""
        ...

    def observations(self, candidate_keys: Iterable[str]) -> Iterator[tuple[str, Observation]]:
        """(candidate_key, observation) pairs for the given candidates, in a deterministic order."""
        ...


@runtime_checkable
class ToolEvidenceSource(Protocol):
    """capa, FLOSS and DiE deltas as observations (`capa:*`, `str:*`, `die:*`); T owns running the tools."""

    def statuses(self) -> Sequence[ChannelStatus]:
        """States of the capa, strings and build channels (not-run until the tool results exist)."""
        ...

    def observations(self, candidate_keys: Iterable[str]) -> Iterator[tuple[str, Observation]]:
        """Function-attributed observations only: an unlocalized capability or a static string never attaches."""
        ...

    def pair_observations(self) -> Sequence[Observation]:
        """Binary-level observations (toolchain changed, packed, unlocalized capability) that apply to every lead."""
        ...

    def cache_keys(self) -> Sequence[ToolKey]:
        """Cache keys of the tool results used, sorted by engine and side (a `PilotInputs.tool_keys` input)."""
        ...


@runtime_checkable
class KevSource(Protocol):
    """CISA KEV status per CVE: context for ordering CVEs, never evidence about a function."""

    def lookup(self, cve: str) -> Kev:
        """`listed`, `not-in-snapshot` or `unknown`; absence from a snapshot says nothing about exploitation."""
        ...

    def snapshot_id(self) -> str | None:
        """Id of the snapshot consulted (a `PilotInputs.kev_snapshot_id` input), or None when none is loaded."""
        ...


@runtime_checkable
class CallDeltaSource(Protocol):
    """Call observations per candidate (`call:added`, `call:removed`) from imports, IR call keys and Ghidriff labels."""

    def status(self) -> ChannelStatus:
        """State of the calls channel."""
        ...

    def observations(self, candidate_keys: Iterable[str]) -> Iterator[tuple[str, Observation]]:
        """Label-only calls carry verification `label-only` and support at most a tentative lead."""
        ...


@runtime_checkable
class PairingSource(Protocol):
    """The candidate universe and its pairing verdicts (unified result when current, else secondary or Ghidriff).
    A source that names a unified result also offers `unified_manifest_sha256`, the digest of what it read.
    One that names secondary sets offers `secondary_rules_version`, the version of the comparison rules."""

    def status(self) -> ChannelStatus:
        """State of the pairing channel."""
        ...

    def candidates(self) -> Iterator[Candidate]:
        """Every candidate once, in a deterministic order; the verdict follows the identity map of s7."""
        ...

    def unified_result_id(self) -> str | None:
        """Id of the unified result used (a `PilotInputs.unified_result_id` input), or None."""
        ...

    def secondary_set_ids(self) -> Sequence[str]:
        """Sorted ids of the secondary match sets used (a `PilotInputs.secondary_set_ids` input)."""
        ...
