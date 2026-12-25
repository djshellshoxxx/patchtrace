"""Which rows of a project one report/2 holds, and what the report says about the others (SPEC-50 A-11, A-12). Pure.

Three things shorten a report: the findings the analyst selected, the row caps of 7.3 and the size limit of a report.
Every rule here answers two questions: which rows stay, and how the readable part names the number that went."""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Collection, Sequence
from dataclasses import replace

from ..models import ComparisonProject
from . import text
from .contracts import EngineEvidence, Truncated
from .inputs import SectionInputs
from .sections.engine_evidence import evidence_row, pick_rows

_UNFILTERED = {'build_facts': 'build facts', 'advisories': 'advisories', 'leads': 'leads', 'series': 'series context'}


def selection_note(project: ComparisonProject, snapshot: dict, sections: SectionInputs) -> str | None:
    """One line when only selected findings are exported: how many of what, and which sections ignore the selection."""
    chosen = set(snapshot['selection']['finding_ids'])
    findings = [f.id for run in project.interpretations for f in run.findings]
    kept = {m['id'] for m in snapshot['matches']}
    if len(chosen) == len(findings) and len(kept) == len(project.matches):
        return None
    lines = [f'Selected findings only: {len(chosen)} of {len(findings)} findings and {len(kept)} of {len(project.matches)} '
             'matches are in this report.']
    others = sum(row.match_id not in kept for row in _evidence_rows(sections))
    if others:
        lines.append(f'{others} engine evidence row{"s" * (others != 1)} about other matches {"are" if others != 1 else "is"} left out.')
    whole = [name for key, name in _UNFILTERED.items() if getattr(sections, key) is not None]
    if whole:
        named = ' and '.join([', '.join(whole[:-1])] * (len(whole) > 1) + whole[-1:])
        lines.append(f'{named[0].upper()}{named[1:]} are not limited to the selection.')
    return ' '.join(lines)


def _evidence_rows(sections: SectionInputs) -> Sequence:
    """All stored rows when the producer supplied them, else those of the section as it was handed in."""
    return () if sections.engine_evidence is None else sections.evidence_rows or sections.engine_evidence.rows


def match_order(project: ComparisonProject, snapshot: dict, sections: SectionInputs) -> list[str]:
    """Match ids of the snapshot, the ones to keep first (`blocks.KEPT_FIRST` states this order to the reader)."""
    noted = {a.target_id for a in project.annotations}
    cited = {i for run in snapshot['interpretations'] for f in run['findings'] for i in f['match_ids']}
    contested = {r.match_id for r in _evidence_rows(sections) if r.verdict == 'contested'}
    ranks = {e['match_id']: e['rank'] for e in (snapshot['change_ranking'] or {'entries': ()})['entries']}

    def group(match: dict) -> int:
        if match['manual']:
            return 0
        if match['review'] != 'unreviewed' or not noted.isdisjoint((match['id'], *(f['id'] for s in ('older', 'newer') for f in match[s]))):
            return 1
        return 2 if match['id'] in cited else 3 if match['id'] in contested else 5 if match['category'] == 'unchanged' else 4
    matches = sorted(snapshot['matches'], key=lambda m: (group(m), ranks.get(m['id'], len(ranks) + 1), m['id']))
    return [m['id'] for m in matches]


def cut(snapshot: dict, sections: SectionInputs, keep: Collection[str]) -> tuple[dict, SectionInputs]:
    """Snapshot and sections with the matches of `keep` only, their ranking entries and their evidence rows, each with
    a `truncated` record. The evidence row cap applies last, so a kept match cannot lose its row to one that left."""
    scope, keep = {m['id'] for m in snapshot['matches']}, set(keep)
    omitted = [t for t in sections.truncated if t.section != 'engine_evidence']
    if keep != scope:
        snapshot = dict(snapshot, matches=[m for m in snapshot['matches'] if m['id'] in keep])
        omitted.append(Truncated(section='matches', omitted_count=len(scope) - len(keep)))
        ranking = snapshot['change_ranking']
        if ranking is not None:
            entries = [e for e in ranking['entries'] if e['match_id'] in keep]
            if len(entries) < len(ranking['entries']):
                omitted.append(Truncated(section='change_ranking', omitted_count=len(ranking['entries']) - len(entries)))
            snapshot['change_ranking'] = {**ranking, 'entries': entries}
    evidence, gone = _evidence(sections, scope, keep)
    if gone:
        omitted.append(Truncated(section='engine_evidence', omitted_count=gone))
    return snapshot, replace(sections, engine_evidence=evidence, truncated=tuple(omitted))


def _evidence(sections: SectionInputs, scope: set[str], keep: set[str]) -> tuple[EngineEvidence | None, int]:
    section, rows = sections.engine_evidence, _evidence_rows(sections)
    if section is None:
        return None, 0
    # Rows the caller's own section lost before it came here: known only by its record.
    lost = 0 if sections.evidence_rows else sum(t.omitted_count for t in sections.truncated if t.section == 'engine_evidence')
    wanted = [r for r in rows if r.match_id in scope]
    kept = pick_rows([r for r in wanted if r.match_id in keep], text.MAX_EVIDENCE_ROWS)
    gone = len(wanted) - len(kept) + lost
    if not gone and [r.match_id for r in kept] == [r.match_id for r in section.rows]:
        return section, 0
    limitations = list(section.limitations)
    if gone and not lost:
        total, shown = Counter(r.verdict for r in wanted), Counter(r.verdict for r in kept)
        limitations.append('Rows shown by verdict: ' + ', '.join(f'{v} {shown[v]} of {n}' for v, n in sorted(total.items())) + '.')
    built = kept if section.rows is rows else [evidence_row(r) for r in kept]
    return section.model_copy(update={'rows': built, 'limitations': limitations}), gone


def fewer(data: dict, size: int, limit: int) -> int:
    """How many matches fit when the JSON of `data` has `size` bytes: always fewer than now, and 0 when none do."""
    rows = {'matches': data['matches'], 'ranking': (data['change_ranking'] or {}).get('entries'),
            'evidence': (data.get('engine_evidence') or {}).get('rows')}
    now = len(data['matches'])
    each = len(json.dumps(rows, ensure_ascii=False, indent=2).encode('utf-8', 'replace')) / max(now, 1)
    return max(0, min(now - 1, now - int((size - limit) / each * 1.03) - 1))
