"""Conservative cross-engine evidence adjudication.

Scores are *ordinal evidence-strength indices*, NOT calibrated probabilities that
a vulnerability exists or that a function correspondence is correct. Absence,
non-comparability and correlated tools must not be scored as affirmative votes.
This pure module consumes reconciled, artifact-verified secondary match reports.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from .reconcile import Reconciliation, ReconciliationReport

MANUAL_LIMITATION = 'manual correction (not engine output)'
Verdict = Literal['corroborated', 'contested', 'single-engine', 'insufficient']
Tier = Literal['high', 'moderate', 'low', 'unassessed']


@dataclass(frozen=True)
class MatchEvidence:
    match_id: str
    verdict: Verdict
    tier: Tier
    evidence_index: int | None
    supporting_engines: tuple[str, ...]
    contradicting_engines: tuple[str, ...]
    missing_engines: tuple[str, ...]
    limitations: tuple[str, ...]
    explanation: str
    # (engine, rank): Ghidriff's pairing equals that engine's alternative candidate; verdict is unchanged.
    alternative_ranks: tuple[tuple[str, int], ...] = ()
    manual: bool = False  # additive: the assessed endpoints are an analyst correction; verdict is unchanged


@dataclass(frozen=True)
class EvidenceAssessment:
    rows: tuple[MatchEvidence, ...]
    engine_versions: tuple[str, ...]
    warnings: tuple[str, ...]


def assess_reports(reports: tuple[ReconciliationReport, ...]) -> EvidenceAssessment:
    """Adjudicate per-match agreement while separating disagreement from missing data.

    Indices deliberately never use upstream similarity/confidence values (different
    scales). No probability calibration exists yet. 55 is the single-engine baseline,
    +20 for BinDiff structural corroboration, +8 for rz-diff's byte-level
    corroboration. The maximum is 83 to avoid false certainty from dependent tools.
    A contradiction takes priority, regardless of corroborating majority.
    A manual correction is judged by the same rules; only the wording names the analyst instead of Ghidriff.
    """
    if not reports:
        return EvidenceAssessment((), (), ('No secondary engines ran; cross-engine evidence unavailable.',))
    engine_names = [r.engine for r in reports]
    if len(set(engine_names)) != len(engine_names):
        raise ValueError('one report per distinct secondary engine required')
    row_ids = {row.match_id for row in reports[0].rows}
    for report in reports[1:]:
        if {row.match_id for row in report.rows} != row_ids:
            raise ValueError('secondary reports must describe the same Ghidriff match set')
    # Pre-index once per report: a per-match `next(...)` scan is quadratic at 10k matches (C6 9.4).
    # The first row per match id wins, exactly as the former linear scan did.
    indexed = []
    for report in reports:
        index: dict[str, Reconciliation] = {}
        for row in report.rows:
            index.setdefault(row.match_id, row)
        indexed.append((report.engine, index))
    rows = []
    for match_id in sorted(row_ids):
        selected = [(engine, index[match_id]) for engine, index in indexed]
        support = tuple(engine for engine, row in selected if row.status == 'agreement')
        conflict = tuple(engine for engine, row in selected if row.status == 'disagreement')
        missing = tuple(engine for engine, row in selected if row.status in ('absent', 'not-comparable'))
        manual = any(row.manual for _, row in selected)
        limitations = ((MANUAL_LIMITATION,) if manual else ()) + tuple(
            f'{engine}: {row.note}' for engine, row in selected if row.status != 'agreement')
        ranks = tuple((engine, row.alternative_rank) for engine, row in selected
                      if row.status == 'disagreement' and row.alternative_rank is not None)
        if conflict:
            verdict, tier, index = 'contested', 'low', 0
            reason = ('At least one engine proposes endpoints that conflict with the analyst correction.' if manual
                      else 'At least one engine proposes conflicting endpoints.')
            reason += ' Review identities manually before interpreting a patch.'
            if ranks:
                owner = 'The analyst correction' if manual else 'Ghidriff'
                reason += ' ' + '; '.join(f'{owner} matches {e} alternative rank {r}' for e, r in ranks) + '.'
        elif support:
            index = min(83, 55 + (20 if 'bindiff' in support else 0) +
                        (8 if 'rz-diff' in support else 0))
            verdict, tier = 'corroborated', ('high' if index >= 75 else 'moderate')
            reason = ('Match endpoints agree' + (' with the analyst correction' if manual else '') +
                      ', but engines can share disassembly artifacts and '
                      'failure modes. Evidence index is an uncalibrated triage aid.')
        elif all(row.status == 'not-comparable' for _, row in selected):
            verdict, tier, index = 'insufficient', 'unassessed', None
            reason = f'The secondary engine output cannot be compared to this {"analyst correction" if manual else "match"}.'
        else:
            verdict, tier, index = 'single-engine', 'low', 55
            reason = (f'Only {"the analyst correction" if manual else "Ghidriff"} has an address-comparable match; '
                      'absence is not contradiction.')
        rows.append(MatchEvidence(match_id, verdict, tier, index, support, conflict, missing,
                                  limitations, reason, ranks, manual))
    return EvidenceAssessment(
        tuple(rows),
        tuple(f'{r.engine} {r.engine_version}' for r in reports),
        ('Scores are ordinal, uncalibrated indices of function MATCH corroboration only; '
         'never vulnerability probability, patch validity, exploitability, or independent proof.',
         'Function matching and semantic security findings require separate validation.',
         'Engine agreement may reflect shared disassembly or compiler artifacts; do not average upstream scores.')
    )
