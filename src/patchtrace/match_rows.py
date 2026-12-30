"""The rows of the navigator: which matches of a project it lists, in which order, and what each row says
(docs/specs/ui.md, "Workspace controls"). Pure; no Qt."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import NamedTuple

from .models import ComparisonProject, FunctionMatch

UNRANKED = 10**9


class Row(NamedTuple):
    id: str
    text: str
    tip: str  # plain text


@dataclass(frozen=True)
class MatchFilter:
    query: str = ''
    category: str | None = None
    review: str | None = None
    manual_only: bool = False
    with_findings_only: bool = False
    by_attention: bool = False


def _listed(project: ComparisonProject, ranking: Mapping, chosen: MatchFilter) -> list[FunctionMatch]:
    matches = list(project.matches)
    if chosen.by_attention and ranking:
        # Unranked matches (other runs) keep project order after ranked ones.
        matches.sort(key=lambda m: ranking[m.id].rank if m.id in ranking else UNRANKED)
    if chosen.manual_only:
        matches = [m for m in matches if m.manual]
    if chosen.with_findings_only:
        found = {mid for run in project.interpretations for finding in run.findings
                 for mid in finding.match_ids}
        matches = [m for m in matches if m.id in found]
    if chosen.category is not None:
        matches = [m for m in matches if m.category == chosen.category]
    if chosen.review is not None:
        matches = [m for m in matches if m.review == chosen.review]
    if query := chosen.query.lower().strip():
        matches = [m for m in matches
                   if any(query in f'{f.name} {f.address or ""}'.lower() for f in m.older + m.newer)]
    return matches


def _origin(settings: dict) -> str:
    """The tooltip line of a run whose raw output came out of the cache, or ''."""
    origin = settings.get('cache_origin')
    if not isinstance(origin, dict):
        return ''
    return (f"\nRaw output reused from cache (entry {str(origin.get('key', ''))[:12]}, "
            f"created {origin.get('created', 'unknown')}); validated like a fresh run")


def match_rows(project: ComparisonProject | None, ranking: Mapping, chosen: MatchFilter) -> list[Row]:
    """`ranking`: the shown ranking entry of each ranked match ID."""
    if project is None:
        return []
    origins = {run.id: _origin(run.settings) for run in project.runs}
    rows = []
    for match in _listed(project, ranking, chosen):
        entry = ranking.get(match.id)
        score = ''
        if entry is not None:
            score = '[ — ] ' if entry.evidence == 'unavailable' else f'[{entry.score:>3}] '
        old, new = (', '.join([f.name for f in side]) or '—' for side in (match.older, match.newer))
        tip = (f'Run {match.run_id}\nMatch quality: {match.quality} (not vulnerability confidence)'
               f'{origins.get(match.run_id, "")}')
        if entry:
            tip += (f'\nAttention {entry.score}/100 (raw {entry.raw}/80, rank {entry.rank}, '
                    f'{len(entry.groups)} edit group(s), evidence {entry.evidence})')
        rows.append(Row(match.id, f'{score}{old} → {new}\n{match.category} · {match.review}', tip))
    return rows


def first_choice(rows: Sequence[Row]) -> int:
    """The row to select when the selected one is gone: the first modified pair, else the first row."""
    return next((index for index, row in enumerate(rows)
                 if row.text.rpartition('\n')[2].startswith('modified')), 0)
