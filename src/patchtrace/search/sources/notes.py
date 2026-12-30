"""Groups `ann` (analyst notes) and `fnd` (findings) from the project aggregate (WB1 section 7).

Model-generated findings and analyst conclusions are separate documents whose `extra` names the origin, so a
model hypothesis never reads as analyst evidence. `validation` annotations hold JSON, not prose, and are skipped.
A note whose match was replaced is found by the functions it was written about; it belongs to a current match only when
that match holds exactly the recorded pair (docs/specs/manual-corrections-exchange.md s.10).
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterable

from patchtrace.models import AnalystAnnotation, ComparisonProject, Finding
from patchtrace.note_functions import (
    NotePlace,
    carried_text,
    changed_text,
    describe_in,
    function_text,
    not_recorded,
    note_places,
)
from patchtrace.search.segment import SegmentDoc
from patchtrace.search.sources.base import SourceSpec

TABLE_SETS = ('text',)
NOTE_KINDS = frozenset({'note', 'bookmark', 'match-override'})


def _digest(rows: Iterable[tuple]) -> str:
    """sha256 of the sorted rows (section 7 'Digest': `(id, kind, text, stale)`)."""
    digest = hashlib.sha256()
    for row in sorted(rows):
        digest.update(repr(row).encode('utf-8') + b'\n')
    return digest.hexdigest()


def _placed(place: NotePlace, project: ComparisonProject) -> tuple[str, str]:
    """The subject and the line that a note on a replaced or changed match gets. The line always has the recorded names and
    addresses, also when the match that shows the note reads the same: the text is what a query finds."""
    where = (carried_text(place, project) if place.status == 'carried' else
             changed_text(place) if place.status == 'changed' else 'no current function')
    pair = not_recorded(place) if place.pair is None else f'recorded for {describe_in(place.pair, project)}'
    return place.match_id or place.note.target_id, f'[{"; ".join(filter(None, [function_text(place), where, pair]))}]'


def _notes(annotations: tuple[AnalystAnnotation, ...], placed: dict[str, tuple[str, str]]) -> Iterable[SegmentDoc]:
    for ref, note in enumerate(annotations):
        subject, line = placed.get(note.id, (note.target_id, ''))
        text = f'{note.text} {line}' if line else note.text
        yield SegmentDoc('note', None, subject[:64], text, ref, extra='stale' if note.stale else '',
                         text_title=note.kind, text_body=text)


def annotation_spec(project: ComparisonProject) -> SourceSpec:
    notes = tuple(sorted((a.model_copy() for a in project.annotations if a.kind in NOTE_KINDS), key=lambda a: a.id))
    placed = {place.note.id: _placed(place, project) for place in note_places(project).places
              if place.status not in ('current', 'other')}
    rows = [(a.id, a.kind, a.text, a.stale, *placed.get(a.id, ())) for a in notes]
    return SourceSpec('ann', ('note',), TABLE_SETS, None, {'notes': _digest(rows)}, lambda: _notes(notes, placed))


def _model_text(finding: Finding) -> str:
    parts = [finding.fix_purpose, finding.hypothesis.explanation, finding.cwe or '', finding.cwe_rationale or '']
    return '\n'.join(part for part in parts if part)


def _findings(rows: tuple[tuple[str, Finding], ...]) -> Iterable[SegmentDoc]:
    ref = 0
    for subject, finding in rows:
        stale = ' stale' if finding.stale else ''
        yield SegmentDoc('finding', None, subject[:64], finding.summary, ref, extra=f'model{stale}',
                         text_title=finding.summary, text_body=_model_text(finding))
        ref += 1
        if finding.analyst_conclusion:
            yield SegmentDoc('finding', None, subject[:64], finding.analyst_conclusion, ref, extra=f'analyst{stale}',
                             text_title=finding.summary, text_body=finding.analyst_conclusion)
            ref += 1


def finding_spec(project: ComparisonProject) -> SourceSpec:
    rows = tuple(sorted(((f.id, f.model_copy(deep=True)) for run in project.interpretations
                         if run.status == 'completed' for f in run.findings), key=lambda row: row[0]))
    inputs = [(fid, f.summary, _model_text(f), f.analyst_conclusion, f.stale) for fid, f in rows]
    return SourceSpec('fnd', ('finding',), TABLE_SETS, None, {'findings': _digest(inputs)}, lambda: _findings(rows))
