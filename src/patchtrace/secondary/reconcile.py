"""Pure reconciliation of a secondary match set against Ghidriff matches by address (SPEC-10 §5).

Read-only by construction: it takes Ghidriff matches and returns new records, so it
cannot change Ghidriff records, manual corrections or attention scores. `agreement`
means both engines paired the same endpoints; it is not independent proof.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Literal

from ..enrichment.identity import parse_address
from ..models import FunctionMatch
from ..normalization import is_abstention
from .contracts import AlternativeMatch, SecondaryMatch, SecondaryMatchSet

Status = Literal['agreement', 'disagreement', 'absent', 'not-comparable']
# One number for the rules that turn stored engine rows into a statement about a pair: `reconcile` here,
# `evidence.assess_reports`, and their use for leads in `pilot.sources.code.IDENTITY_OF_VERDICT`. Leads record
# it (`PilotInputs.secondary_rules_version`), so raise it when one of them gives another verdict for the same
# stored rows: earlier leads then read as stale. 1 (never recorded): a row with one side counted against a
# pair. 2: such a row says that the engine found no counterpart.
RECONCILE_VERSION = 2


@dataclass(frozen=True)
class Reconciliation:
    match_id: str
    status: Status
    older_address: int | None
    newer_address: int | None
    secondary: tuple[SecondaryMatch, ...]
    note: str
    # Additive (SPEC-28 §6): alternatives anchored at this row's endpoints. They never change `status`.
    alternatives: tuple[AlternativeMatch, ...] = ()
    alternative_rank: int | None = None
    disagreement_kind: str | None = None  # conflicting-endpoints | matches-alternative-rank-N
    manual: bool = False  # additive: the endpoints are an analyst correction, not a Ghidriff pairing; attribution only


@dataclass(frozen=True)
class ReconciliationReport:
    engine: str
    engine_version: str
    rows: tuple[Reconciliation, ...]
    secondary_only: tuple[SecondaryMatch, ...]
    limitations: tuple[str, ...]

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in ('agreement', 'disagreement', 'absent', 'not-comparable')}
        for row in self.rows:
            out[row.status] += 1
        return out


def _endpoints(match: FunctionMatch) -> tuple[int | None, int | None] | None:
    if len(match.older) > 1 or len(match.newer) > 1:
        return None
    older = parse_address(match.older[0].address) if match.older else None
    newer = parse_address(match.newer[0].address) if match.newer else None
    if (match.older and older is None) or (match.newer and newer is None):
        return None
    return older, newer


def _addresses(records) -> list[int]:
    return [a for a in (parse_address(r.address) for r in records) if a is not None]


def reconcile(matches: Iterable[FunctionMatch], secondary: SecondaryMatchSet) -> ReconciliationReport:
    by_older: dict[int, list[SecondaryMatch]] = defaultdict(list)
    by_newer: dict[int, list[SecondaryMatch]] = defaultdict(list)
    for record in secondary.matches:
        if record.older_address is not None:
            by_older[record.older_address].append(record)
        if record.newer_address is not None:
            by_newer[record.newer_address].append(record)
    anchored: dict[tuple[str, int], list[AlternativeMatch]] = defaultdict(list)
    for alternative in secondary.alternatives:
        anchored[(alternative.anchor_side, alternative.anchor_address)].append(alternative)
    used: set[int] = set()
    rows = []

    def not_compared(match: FunctionMatch, note: str, manual: bool = False) -> None:
        """A match without one endpoint pair. Records at any of its addresses belong to it, not to the engine alone."""
        records = {id(r): r for address in _addresses(match.older) for r in by_older.get(address, [])}
        records.update((id(r), r) for address in _addresses(match.newer) for r in by_newer.get(address, []))
        used.update(records)
        rows.append(Reconciliation(match.id, 'not-comparable', None, None, tuple(records.values()), note,
                                   manual=manual))

    for match in matches:
        if is_abstention(match):  # A-32: Ghidriff claimed several counterparts; no endpoint pair to compare
            not_compared(match, 'Ghidriff abstained: one-to-many')
            continue
        manual = match.manual
        owner = 'analyst correction' if manual else 'Ghidriff match'
        ends = _endpoints(match)
        if ends is None:
            not_compared(match, f'{owner} is many-to-many or has an unparsable address', manual)
            continue
        older, newer = ends
        related = {id(r): r for r in by_older.get(older, []) + by_newer.get(newer, [])}
        candidates = tuple(related.values())
        alts = tuple(a for side, addr in (('older', older), ('newer', newer)) if addr is not None
                     for a in anchored.get((side, addr), ()))
        used.update(related)
        # A row with one side says that the engine found no counterpart. That names no other pair, so against a pair
        # only rows with both sides count.
        if older is not None and newer is not None:
            paired = tuple(r for r in candidates if r.older_address is not None and r.newer_address is not None)
            if candidates and not paired:
                rows.append(Reconciliation(match.id, 'absent', older, newer, candidates,
                                           f'{secondary.engine} lists this function as unmatched (no counterpart); '
                                           'not a negative vote', alts, manual=manual))
                continue
            candidates = paired
        if not candidates:
            rows.append(Reconciliation(match.id, 'absent', older, newer, (),
                                       f'{secondary.engine} has no record for these addresses', manual=manual))
        elif all((r.older_address, r.newer_address) == (older, newer) for r in candidates):
            rows.append(Reconciliation(match.id, 'agreement', older, newer, candidates,
                                       f'{secondary.engine} pairs the same endpoints (agreement, not proof)',
                                       manual=manual))
        else:
            rank = min((a.rank for a in alts if (a.candidate.older_address, a.candidate.newer_address) ==
                        (older, newer)), default=None)
            kind = 'conflicting-endpoints' if rank is None else f'matches-alternative-rank-{rank}'
            note = f'{secondary.engine} pairs at least one endpoint differently'
            if rank is not None:
                note += (f'; the {"analyst correction" if manual else "Ghidriff pairing"} equals its alternative '
                         f'rank {rank}')
            rows.append(Reconciliation(match.id, 'disagreement', older, newer, candidates, note,
                                       alts, rank, kind, manual))
            continue
        rows[-1] = replace(rows[-1], alternatives=alts)
    only = tuple(r for r in secondary.matches if id(r) not in used)
    limitations = secondary.limitations
    if secondary.image_base_subtracted != 'no':
        limitations += (f'Image-base subtraction is {secondary.image_base_subtracted}; '
                        'absent rows may reflect an address-space difference.',)
    return ReconciliationReport(secondary.engine, secondary.engine_version, tuple(rows), only, limitations)
