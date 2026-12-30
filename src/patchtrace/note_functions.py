"""Which function pair a saved note, bookmark or finding was written about, and where that pair is in the current
result (docs/specs/manual-corrections-exchange.md s.10). Pure: no Qt, no writes; `recover_functions` reads the
project's own history table.

A current note needs no record: its match is unchanged in the same snapshot since the note was written. The
change that marks it stale appends one identity record before anything else happens to the match
(`record_functions`). Only a bookmark on evidence that an earlier interpretation holds gets its record when
it is saved (`record_evidence`): a later interpretation can hold the same evidence for another pair. The
record is an ordinary stale `validation` annotation whose target is the note, or the context of a finding, so
a release that does not know it opens the project all the same. Placement depends on the project alone: the
desktop, the report and the search always agree.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import Any, Literal

from .enrichment.identity import parse_address
from .hostile_text import escape_text
from .models import (
    AnalysisContext,
    AnalystAnnotation,
    ComparisonProject,
    FunctionMatch,
    FunctionRecord,
)

NOTE_KINDS = frozenset({'note', 'bookmark'})
NOT_RECORDED = 'function not recorded'
PAIR_NOT_RECORDED = 'function pair not recorded'  # of a note about one function that is known
_PREFIX = '{"action": "record-functions"'  # `_record_text` sorts its keys, so the action comes first
# Bytes of stored snapshots read to recover the functions of an older project: those that must hold them, then any other.
# What the first limit leaves out is looked for again on the next open.
MAX_RECOVERY_BYTES = 256 * 1024 * 1024
MAX_SEARCH_BYTES = 64 * 1024 * 1024

Status = Literal['current', 'changed', 'carried', 'detached', 'other']


@dataclass(frozen=True)
class RecordedFunction:
    id: str
    name: str
    address: str | None
    address_space: str


@dataclass(frozen=True)
class RecordedSide:
    sha256: str
    functions: tuple[RecordedFunction, ...]


@dataclass(frozen=True)
class RecordedPair:
    match_id: str
    run_id: str
    older: RecordedSide
    newer: RecordedSide

    def ids(self) -> set[str]:
        return {function.id for function in self.older.functions + self.newer.functions}

    def as_dict(self) -> dict[str, Any]:
        def side(recorded: RecordedSide) -> dict[str, Any]:
            return {'sha256': recorded.sha256, 'functions': [
                {'id': f.id, 'name': f.name, 'address': f.address, 'address_space': f.address_space}
                for f in recorded.functions]}
        return {'match_id': self.match_id, 'run_id': self.run_id, 'older': side(self.older), 'newer': side(self.newer)}


@dataclass(frozen=True)
class NotePlace:
    """`match_id` is the current match the note is shown on. `current`: the match still holds the functions the note was
    written about. `changed`: the same match holds other functions now, or what it held then is not recorded. `carried`:
    another match of the current result holds exactly the recorded pair. `detached`: none does. `other`: the note is not
    about functions at all, for example a note on a finding."""
    note: AnalystAnnotation
    status: Status
    match_id: str | None = None
    pair: RecordedPair | None = None
    # The note is about this one function, not about the whole match. `side` is the one it is on now in the
    # match that shows the note; when none does, the one it was on.
    side: str | None = None
    function: RecordedFunction | None = None
    # For a changed match and a note on evidence whose pair is not known: 'excluded' when every interpretation it can
    # come from is about a recorded pair that the match does not hold now, 'possible' when one is not.
    present_pair: Literal['possible', 'excluded'] | None = None
    # The matches of these interpretations, as far as they are recorded.
    candidate_match_ids: tuple[str, ...] = ()

    @property
    def match_ids(self) -> tuple[str, ...]:
        """The match the note was written on, or without a record every match it can have been written on, and the one
        that shows it now."""
        return tuple(match_id for match_id in (self.pair and self.pair.match_id, self.match_id,
                                               *self.candidate_match_ids) if match_id)


@dataclass(frozen=True)
class NotePlaces:
    places: tuple[NotePlace, ...] = ()

    @property
    def attached(self) -> tuple[str, ...]:
        """The notes that a current match shows, by annotation id."""
        return tuple(place.note.id for place in self.places if place.match_id is not None)

    @property
    def detached(self) -> tuple[NotePlace, ...]:
        return tuple(place for place in self.places if place.status == 'detached')

    def on(self, match_id: str) -> tuple[NotePlace, ...]:
        return tuple(place for place in self.places if place.match_id == match_id)

    def of(self, annotation_id: str) -> NotePlace | None:
        return next((place for place in self.places if place.note.id == annotation_id), None)


@dataclass(frozen=True)
class NoteOutcome:
    """Where the notes that a match showed before a change are after it, and how many others a match shows again."""
    total: int
    attached: int
    detached: int
    returned: int = 0


# ---- names and addresses as text ---------------------------------------------------------------------------------

def _side_text(functions: tuple[RecordedFunction, ...], limit: int | None) -> str:
    shown = functions if limit is None else functions[:limit]
    named = ', '.join(f'{escape_text(f.name)} @ {escape_text(f.address) if f.address else "address unknown"}'
                      for f in shown)
    more = len(functions) - len(shown)
    return (named + (f' and {more} more' if more else '')) or 'none'


def describe(pair: RecordedPair, limit: int | None = None) -> str:
    """One line: `older: name @ address; newer: name @ address`."""
    return f'older: {_side_text(pair.older.functions, limit)}; newer: {_side_text(pair.newer.functions, limit)}'


EXCHANGED = ', before older and newer were exchanged'


def _exchanged(pair: RecordedPair, sha256: dict[str, str]) -> bool:
    """Whether the file that was the older one when the pair was recorded is the newer one now."""
    return pair.older.sha256 != sha256['older'] and pair.older.sha256 == sha256['newer']


def describe_in(pair: RecordedPair, project: ComparisonProject, limit: int | None = None) -> str:
    """`describe`, and that older and newer were the other way round then, when they were."""
    return describe(pair, limit) + (EXCHANGED if _exchanged(pair, _hashes(project)) else '')


# ---- records -----------------------------------------------------------------------------------------------------

def is_record(annotation: AnalystAnnotation) -> bool:
    return annotation.kind == 'validation' and annotation.text.startswith(_PREFIX)


def _recorded(functions: Iterable[FunctionRecord | RecordedFunction]) -> tuple[RecordedFunction, ...]:
    return tuple(RecordedFunction(f.id, f.name, f.address, f.address_space) for f in functions)


def pair_of(match: FunctionMatch, sha256: dict[str, str]) -> RecordedPair:
    """`sha256` maps each side to the hash of its artifact."""
    return RecordedPair(match.id, match.run_id, RecordedSide(sha256['older'], _recorded(match.older)),
                        RecordedSide(sha256['newer'], _recorded(match.newer)))


def _record(target_id: str, origin: str, pairs: Iterable[RecordedPair]) -> AnalystAnnotation:
    text = json.dumps({'action': 'record-functions', 'origin': origin, 'pairs': [pair.as_dict() for pair in pairs]},
                      ensure_ascii=False, sort_keys=True)
    return AnalystAnnotation(target_id=target_id, kind='validation', text=text, stale=True)


def _parse_side(value: Any) -> RecordedSide:
    functions = []
    for item in value['functions']:
        address = item['address']
        if not all(isinstance(item[key], str) for key in ('id', 'name', 'address_space')) or not (
                address is None or isinstance(address, str)):
            raise ValueError('function')
        functions.append(RecordedFunction(item['id'], item['name'], address, item['address_space']))
    if not isinstance(value['sha256'], str):
        raise ValueError('sha256')
    return RecordedSide(value['sha256'], tuple(functions))


def _parse(annotation: AnalystAnnotation) -> tuple[RecordedPair, ...] | None:
    """None for a record this release cannot read; keys it does not know are ignored."""
    try:
        pairs = []
        for item in json.loads(annotation.text)['pairs']:
            if not isinstance(item['match_id'], str) or not isinstance(item['run_id'], str):
                raise ValueError('identity')
            pairs.append(RecordedPair(item['match_id'], item['run_id'], _parse_side(item['older']),
                                      _parse_side(item['newer'])))
        return tuple(pairs)
    except (ValueError, KeyError, TypeError, RecursionError):
        return None


_Records = dict[str, tuple[RecordedPair, ...]]


def _records(project: ComparisonProject) -> _Records:
    """Target id (a note or a context) to its recorded pairs; the first readable record of a target counts."""
    found: _Records = {}
    for annotation in project.annotations:
        if is_record(annotation) and annotation.target_id not in found:
            pairs = _parse(annotation)
            if pairs is not None:
                found[annotation.target_id] = pairs
    return found


def _hashes(project: ComparisonProject) -> dict[str, str]:
    return {artifact.side: artifact.sha256 for artifact in project.artifacts}


def _holders(matches: Iterable[FunctionMatch]) -> dict[str, FunctionMatch]:
    return {function.id: match for match in matches for function in match.older + match.newer}


def _context_matches(context: AnalysisContext, matches: dict[str, FunctionMatch],
                     holders: dict[str, FunctionMatch]) -> list[FunctionMatch]:
    """The matches a finding or an evidence bookmark of this context can be about."""
    cited = (holders.get(evidence.function_id) for evidence in context.evidence)
    found = {match.id: match for match in (*map(matches.get, context.match_ids), *cited) if match is not None}
    return list(found.values())


def _notes(project: ComparisonProject) -> list[AnalystAnnotation]:
    return [annotation for annotation in project.annotations if annotation.kind in NOTE_KINDS]


def _contexts(project: ComparisonProject, stale: bool) -> list[AnalysisContext]:
    """Each context once: a selection interpreted twice in one state has the same context both times."""
    contexts = {run.context.id: run.context for run in project.interpretations}
    return [context for context in contexts.values() if context.stale == stale]


def record_functions(candidate: ComparisonProject) -> None:
    """Call before the matches change and before anything is marked stale: every note, bookmark and finding that is
    still current gets its function pair recorded, in the same commit as the change."""
    known = _records(candidate)
    notes = [note for note in _notes(candidate) if not note.stale and note.id not in known]
    contexts = [context for context in _contexts(candidate, stale=False) if context.id not in known]
    if not notes and not contexts:
        return
    sha256, cites = _hashes(candidate), _cites(candidate)
    matches = {match.id: match for match in candidate.matches}
    holders = _holders(candidate.matches)
    added = []
    for note in notes:
        cited = cites.get(note.target_id, [])
        match = matches.get(note.target_id) or holders.get(cited[0].function_id if cited else note.target_id)
        pair = pair_of(match, sha256) if match is not None else None
        if cited:
            pair = _agreed(_possible(note, cited), known, pair)
        if cited or pair is not None:
            added.append(_record(note.id, 'project', [pair] if pair is not None else []))
    for context in contexts:
        found = _context_matches(context, matches, holders)
        if found:
            added.append(_record(context.id, 'project', [pair_of(match, sha256) for match in found]))
    candidate.annotations.extend(added)


# ---- bookmarks on evidence ---------------------------------------------------------------------------------

@dataclass(frozen=True)
class _Cite:
    """One interpretation that holds a piece of evidence."""
    context_id: str
    created: str
    stale: bool
    function_id: str


def _by_evidence(held: Iterable[tuple[str, _Cite]]) -> dict[str, list[_Cite]]:
    """Evidence id to every interpretation that holds it. The id depends on the function, its side and its
    text, not on the match: an interpretation made after a correction can hold the same evidence for another
    pair."""
    found: dict[str, list[_Cite]] = {}
    for evidence_id, cite in held:
        found.setdefault(evidence_id, []).append(cite)
    return found


def _cites(project: ComparisonProject) -> dict[str, list[_Cite]]:
    return _by_evidence((item.id, _Cite(run.context.id, run.created, run.context.stale, item.function_id))
                        for run in project.interpretations for item in run.context.evidence)


def _possible(note: AnalystAnnotation, cites: list[_Cite]) -> list[_Cite]:
    """The interpretations a bookmark can have been selected in, when that is not recorded: one that was made after
    the bookmark cannot be it. Nothing tells the others apart, so the current one has no precedence."""
    return [cite for cite in cites if cite.created <= note.created] or cites


def _cited_pairs(cites: list[_Cite], records: _Records, now: RecordedPair | None) -> list[RecordedPair | None]:
    """The pair of the function of the evidence in each of these interpretations; None where it is not recorded. `now`
    is the pair that holds the function in the present state, which is that of a current interpretation."""
    return [next((pair for pair in records.get(cite.context_id, ()) if cite.function_id in pair.ids()), None)
            if cite.stale else now for cite in cites]


def _agreed(cites: list[_Cite], records: _Records, now: RecordedPair | None) -> RecordedPair | None:
    """The pair of the function of the evidence when all these interpretations have the same functions; None when
    they differ or when the pair of one is not recorded. The matches may differ: a correction can put a pair on
    another row."""
    pairs = _cited_pairs(cites, records, now)
    known = [pair for pair in pairs if pair is not None]
    return known[0] if len(known) == len(pairs) and len({frozenset(pair.ids()) for pair in known}) == 1 else None


def record_evidence(candidate: ComparisonProject, note: AnalystAnnotation, context_id: str | None) -> None:
    """Call before a new bookmark is added: when an earlier interpretation holds the evidence, the pair is
    recorded at once. `context_id` is the interpretation the evidence was selected in. Without it the pair is recorded
    only when all interpretations that hold the evidence have the same one."""
    cites = _cites(candidate).get(note.target_id, [])
    if not any(cite.stale for cite in cites):
        return
    match = _holders(candidate.matches).get(cites[0].function_id)
    pair = _agreed([cite for cite in cites if cite.context_id == context_id] or cites, _records(candidate),
                   pair_of(match, _hashes(candidate)) if match is not None else None)
    candidate.annotations.append(_record(note.id, 'project', [pair] if pair is not None else []))


def record_before_late(candidate: ComparisonProject, late: AnalysisContext) -> None:
    """Call before an interpretation of an earlier revision is added. A bookmark on evidence it holds as well was
    selected in one the project already has, so what these say of the pair is recorded while they are the only ones."""
    known, cites, held = _records(candidate), _cites(candidate), {evidence.id for evidence in late.evidence}
    sha256, holders = _hashes(candidate), _holders(candidate.matches)
    added = []
    for note in _notes(candidate):
        cited = cites.get(note.target_id, []) if note.target_id in held else []
        if cited and not note.stale and note.id not in known:
            match = holders.get(cited[0].function_id)
            pair = _agreed(_possible(note, cited), known, pair_of(match, sha256) if match is not None else None)
            if pair is not None:
                added.append(_record(note.id, 'project', [pair]))
    candidate.annotations.extend(added)


# ---- placement ---------------------------------------------------------------------------------------------------

_Key = tuple[tuple[str, tuple[tuple[str, int], ...]], ...]


def _place(function: RecordedFunction | FunctionRecord) -> tuple[str, int] | None:
    address = parse_address(function.address)
    return None if address is None else (function.address_space, address)


def _key(sides: Iterable[tuple[str, Iterable[RecordedFunction | FunctionRecord]]]) -> _Key | None:
    """Both binaries by hash, each with the exact addresses in it; None when one address is missing or
    unreadable. Which of the two is called older is not part of it: an exchange of the sides keeps every
    match and its functions."""
    result = []
    for sha256, functions in sides:
        addresses = [_place(function) for function in functions]
        if None in addresses:
            return None
        result.append((sha256, tuple(sorted(addresses))))
    return tuple(sorted(result))


class _Finder:
    """Current matches by exact function pair, indexed on first use: most projects need no lookup."""

    def __init__(self, project: ComparisonProject):
        self._project = project
        self._index: dict[_Key, str | None] | None = None

    def find(self, pair: RecordedPair) -> str | None:
        """The one match that holds exactly this pair, each function in its own file. Never by name."""
        key = _key(((pair.older.sha256, pair.older.functions), (pair.newer.sha256, pair.newer.functions)))
        if key is None:
            return None
        if self._index is None:
            sha256, self._index = _hashes(self._project), {}
            for match in self._project.matches:
                found = _key(((sha256['older'], match.older), (sha256['newer'], match.newer)))
                if found is not None:
                    self._index[found] = None if found in self._index else match.id
        return self._index.get(key)


def _other_ids(project: ComparisonProject) -> set[str]:
    """What a note can be about that is neither a match nor a function; none of it leaves a project."""
    ids = {project.id, *(a.id for a in project.artifacts), *(r.id for r in project.runs),
           *(a.id for a in project.annotations)}
    for run in project.interpretations:
        ids |= {run.id, run.context.id}
        for finding in run.findings:
            ids |= {finding.id, *(h.id for h in [finding.hypothesis, *finding.alternatives])}
    return ids


def _held_on(source: FunctionMatch | RecordedPair, function_id: str) -> tuple[str, RecordedFunction] | None:
    for side in ('older', 'newer'):
        members = getattr(source, side)
        for function in members if isinstance(source, FunctionMatch) else members.functions:
            if function.id == function_id:
                return side, _recorded([function])[0]
    return None


def _side_in(match: FunctionMatch, side: str, pair: RecordedPair, function: RecordedFunction,
             sha256: dict[str, str]) -> str:
    """The side a recorded function is on in the match that holds exactly its pair."""
    for now in (side, 'newer' if side == 'older' else 'older'):
        if sha256[now] == getattr(pair, side).sha256 and _place(function) in map(_place, getattr(match, now)):
            return now
    return side


def note_places(project: ComparisonProject) -> NotePlaces:
    """Every note and bookmark of the project with the current match that shows it, if any."""
    notes = _notes(project)
    if not notes:
        return NotePlaces()
    records, finder, sha256 = _records(project), _Finder(project), _hashes(project)
    matches = {match.id: match for match in project.matches}
    holders = _holders(project.matches) if any(note.target_id not in matches for note in notes) else {}
    cites, others = _cites(project), _other_ids(project)
    places = []
    for note in notes:
        function_id, stale = None, note.stale or note.id in records
        pair = next(iter(records.get(note.id, ())), None)
        match = matches.get(note.target_id)
        cited = cites.get(note.target_id, []) if match is None else []
        choices: list[RecordedPair | None] = []
        if cited:
            function_id = cited[0].function_id
            match = holders.get(function_id)
            now = pair_of(match, sha256) if match is not None else None
            # A stale note was written before the present state, so before every current interpretation.
            possible = _possible(note, [cite for cite in cited if cite.stale or not note.stale])
            if note.id not in records:
                stale = stale or any(cite.stale for cite in possible)
                if stale:
                    pair = _agreed(possible, records, now)
            if pair is None:
                choices = _cited_pairs(possible, records, now)
        elif match is None and note.target_id in others:
            places.append(NotePlace(note, 'other'))
            continue
        elif match is None:
            match = holders.get(note.target_id)
            if match is not None or (pair is not None and pair.match_id != note.target_id):
                function_id = note.target_id
        shown = match
        if match is not None:
            same = not stale if pair is None else pair.ids() == {f.id for f in match.older + match.newer}
            status: Status = 'current' if same else 'changed'
        else:
            shown = matches.get(finder.find(pair) or '') if pair is not None else None
            status = 'carried' if shown is not None else 'detached'
        side, function = None, None
        if function_id is not None:
            # Evidence names its function even when the pair is not known: the records of its interpretations have it.
            sources = [match, pair, *(found for cite in cited for found in records.get(cite.context_id, ()))]
            held = next(filter(None, (_held_on(source, function_id) for source in sources if source)), None)
            if held:
                side, function = held
                if status == 'carried':
                    side = _side_in(shown, side, pair, function, sha256)
        present: Literal['possible', 'excluded'] | None = None
        if choices and status == 'changed':
            held_now = {f.id for f in match.older + match.newer}
            present = 'possible' if any(choice is None or choice.ids() == held_now for choice in choices) else 'excluded'
        places.append(NotePlace(note, status, shown.id if shown is not None else None, pair, side, function, present,
                                tuple(dict.fromkeys(choice.match_id for choice in choices if choice is not None))))
    return NotePlaces(tuple(places))


def not_recorded(place: NotePlace) -> str:
    return NOT_RECORDED if place.function is None else PAIR_NOT_RECORDED


def recorded_text(place: NotePlace, project: ComparisonProject) -> str:
    """What a note shown on a current match must say about the pair it was written about; empty when the match reads
    exactly as it did then."""
    if place.pair is None:
        return '' if place.status == 'current' else not_recorded(place)
    match = next((m for m in project.matches if m.id == place.match_id), None)
    sha256 = _hashes(project)
    if match is not None and not _exchanged(place.pair, sha256) and describe(place.pair) == describe(
            pair_of(match, sha256)):
        return ''
    return f'recorded for {describe_in(place.pair, project, 3)}'


def function_text(place: NotePlace) -> str:
    """The one function a note is about; empty for a note about a whole match. The address is added when no recorded
    pair has it; without a match nothing says which side that function is on now."""
    if place.function is None:
        return ''
    side = f'{place.side} ' if place.match_id is not None or place.pair is not None else ''
    unpaired = place.pair is None and place.status != 'current'
    address = f' @ {escape_text(place.function.address or "address unknown")}' if unpaired else ''
    return f'about {side}function {escape_text(place.function.name)}{address}'


def carried_text(place: NotePlace, project: ComparisonProject) -> str:
    """Why a note is on a match it was not written on. A correction or its undo replaces matches inside one result: a note
    of the same run does not come from an earlier one."""
    match = next(m for m in project.matches if m.id == place.match_id)
    if place.pair.run_id == match.run_id:
        return ('written on the same function pair of this result, before a match was corrected or a correction '
                'undone')
    return f'carried from an earlier result, run {escape_text(place.pair.run_id[:8])}'


def changed_text(place: NotePlace) -> str:
    """Why a note whose target is still in the project does not simply belong to the match that shows it;
    empty for a note on earlier evidence that was saved in the present state and can be about the present pair."""
    if place.pair is not None or place.present_pair == 'excluded':
        return 'written about another function pair than this match holds now'
    return 'written on an earlier state of this project' if place.note.stale else ''


def finding_pairs(project: ComparisonProject) -> dict[str, list[tuple[RecordedPair, str | None]]]:
    """Finding id to the pairs a stale finding was written about, each with the current match that holds exactly that
    pair. A finding without recorded pairs has an empty list; a current finding is not in the result."""
    stale = [(run.context, finding) for run in project.interpretations for finding in run.findings if finding.stale]
    if not stale:
        return {}
    records, finder = _records(project), _Finder(project)
    matches = {match.id: match for match in project.matches}

    def holder(pair: RecordedPair) -> str | None:
        match = matches.get(pair.match_id)
        if match is not None and pair.ids() == {f.id for f in match.older + match.newer}:
            return match.id
        return finder.find(pair)
    return {finding.id: [(pair, holder(pair)) for pair in records.get(context.id, ())
                         if pair.match_id in finding.match_ids] for context, finding in stale}


# ---- the report --------------------------------------------------------------------------------------------------

REPORT_TITLE = 'Analyst notes on replaced or unrecorded function pairs'
REPORT_COLUMNS = ('Kind', 'Written', 'Written about', 'Now', 'Text')


def _pair_fields(pair: RecordedPair, project: ComparisonProject) -> dict[str, Any]:
    return {'sides_exchanged': True} if _exchanged(pair, _hashes(project)) else {}


def report_fields(place: NotePlace | None, project: ComparisonProject) -> dict[str, Any]:
    """What the report adds to a note whose match was replaced or changed after it was written; nothing otherwise."""
    if place is None or place.status == 'other' or (place.status == 'current' and place.pair is None):
        return {}
    fields: dict[str, Any] = {'placement': place.status, 'current_match_id': place.match_id,
                              'recorded_functions': None if place.pair is None else place.pair.as_dict()}
    if place.pair is not None:
        fields |= _pair_fields(place.pair, project)
    if place.present_pair is not None:
        fields['present_pair'] = place.present_pair
    if place.function is not None:
        held = _held_on(place.pair, place.function.id) if place.pair is not None else None
        fields['recorded_function'] = {'side': held[0] if held else place.side, 'name': place.function.name,
                                       'address': place.function.address}
    return fields


def _affected(annotations: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in annotations if item.get('placement', 'current') != 'current']


def report_limitations(annotations: Iterable[dict[str, Any]]) -> list[str]:
    affected = _affected(annotations)
    earlier = [item for item in affected if item.get('present_pair') != 'possible']
    said = [f'For {len(affected) - len(earlier)} analyst note(s) or bookmark(s) in this report it is not recorded which '
            'function pair they are about: an earlier interpretation has the same evidence.'
            ] if len(affected) > len(earlier) else []
    affected = earlier
    if not affected:
        return said
    count = {status: sum(item['placement'] == status for item in affected) for status in ('carried', 'changed', 'detached')}
    return [(
        f'{len(affected)} analyst note(s) or bookmark(s) in this report are about an earlier state of the '
        f'function matches: {count["carried"]} on the same function pair of the current result, '
        f'{count["changed"]} on a match that holds another pair now or whose earlier pair is not recorded, '
        f'{count["detached"]} without a current function. A note with no current function is listed with the '
        'functions it was written about, when they are recorded.'), *said]


def _written_about(recorded: dict[str, Any] | None, exchanged: bool | None) -> str:
    if recorded is None:
        return NOT_RECORDED
    return describe(RecordedPair(recorded['match_id'], recorded['run_id'], _parse_side(recorded['older']),
                                 _parse_side(recorded['newer']))) + (EXCHANGED if exchanged else '')


def report_rows(annotations: Iterable[dict[str, Any]]) -> list[list[str]]:
    """One row per affected note, in the order of REPORT_COLUMNS, from the report's own data."""
    now = {'carried': 'the same function pair, match {}',
           'changed': 'on match {}, which holds another pair now',
           'unknown': 'on match {}; it is not recorded whether that was changed', 'detached': 'no current function'}
    rows = []
    for item in _affected(annotations):
        recorded, one = item['recorded_functions'], item.get('recorded_function')
        about = _written_about(recorded, item.get('sides_exchanged'))
        if one is not None:
            name = escape_text(one['name'])
            if item['placement'] == 'detached' and not recorded:  # neither a pair nor a match in the row has it
                name += f' @ {escape_text(one["address"] or "address unknown")}'
            about = (f'{one["side"]} function {name} of {about}' if recorded else
                     f'function {name}; its pair is not recorded')
        placement = item['placement']
        if placement == 'changed' and recorded is None and item.get('present_pair') != 'excluded':
            placement = 'unknown'
        rows.append([item['kind'], item['created'], about, now[placement].format(item['current_match_id']), item['text']])
    return rows


def report_finding(pairs: list[tuple[RecordedPair, str | None]],
                   project: ComparisonProject) -> list[dict[str, Any]]:
    return [pair.as_dict() | {'current_match_id': current} | _pair_fields(pair, project)
            for pair, current in pairs]


def report_finding_text(recorded: list[dict[str, Any]]) -> str:
    return 'Written about: ' + ('; and '.join(_written_about(item, item.get('sides_exchanged')) + (
        f' (match {item["current_match_id"]})' if item['current_match_id'] else
        ' (no single current match was found for this pair)')
        for item in recorded) or NOT_RECORDED)


# ---- a change in numbers -------------------------------------------------------------------------------------------

def outcome(before: NotePlaces, after: NotePlaces) -> NoteOutcome:
    had, lacked, now = set(before.attached), {place.note.id for place in before.detached}, set(after.attached)
    return NoteOutcome(len(had), len(had & now), len(had - now), len(lacked & now))


def lost_text(count: int, planned: bool = False) -> str:
    """For a correction or its undo, which can take a function out of a match that has notes."""
    return (f'{count} analyst note(s) or bookmark(s) {"would have" if planned else "have"} no current function after this '
            'change. They stay in the project, with the functions they were written about when these are recorded; the '
            'desktop, the report and the search list them')


# ---- projects of releases that recorded nothing --------------------------------------------------------------------

def _unrecorded(project: ComparisonProject) -> tuple[list[AnalystAnnotation], list[AnalysisContext]]:
    known = {a.target_id for a in project.annotations if is_record(a)}
    notes = [note for note in _notes(project) if note.stale and note.id not in known]
    if notes:
        others = _other_ids(project)
        notes = [note for note in notes if note.target_id not in others]
    return notes, [context for context in _contexts(project, stale=True) if context.id not in known]


class _History:
    """The last stored snapshot of each revision, read one at a time within a budget of bytes."""

    def __init__(self, connection: sqlite3.Connection):
        self._connection = connection
        self.rows = {revision: (sequence, created, size) for sequence, revision, created, size in connection.execute(
            'SELECT sequence,revision,created,length(CAST(payload AS BLOB)) FROM history ORDER BY sequence')}
        self.budget = MAX_RECOVERY_BYTES
        self.exhausted = False

    def revision_at(self, created: str) -> int | None:
        """The revision a note of that time was written in: the first whose last snapshot is not older than it."""
        return next((revision for revision in sorted(self.rows) if self.rows[revision][1] >= created), None)

    def snapshot(self, revision: int | None) -> _Snapshot | None:
        if revision not in self.rows:
            return None
        sequence, _created, size = self.rows[revision]
        if size > self.budget:
            self.exhausted = True
            return None
        self.budget -= size
        row = self._connection.execute('SELECT payload,sha256 FROM history WHERE sequence=?', (sequence,)).fetchone()
        try:
            if row is None or hashlib.sha256(row[0].encode()).hexdigest() != row[1]:
                raise ValueError('hash')
            return _Snapshot(json.loads(row[0]))
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return None  # a damaged row proves nothing about a note


class _Snapshot:
    def __init__(self, payload: dict[str, Any]):
        self._sha256 = {item['side']: item['sha256'] for item in payload['artifacts']}
        self.current = {item['id'] for item in payload['annotations'] if not item['stale']}
        self._matches = {item['id']: item for item in payload['matches']}
        self._holders = {function['id']: item for item in payload['matches']
                         for function in item['older'] + item['newer']}
        held = [(run['created'], run['context']) for run in payload['interpretations']]
        self._cites = _by_evidence(
            (item['id'], _Cite(context['id'], created, context['stale'], item['function_id']))
            for created, context in held for item in context['evidence'])

    def of_note(self, note: AnalystAnnotation, records: _Records) -> RecordedPair | None:
        """The pair of a note that is current in this snapshot. Its match has not changed since it was
        written; the pair of an earlier interpretation that holds its evidence is in the record of that one."""
        cited = self._cites.get(note.target_id)
        if cited is None:
            return self.pair(note.target_id)
        return _agreed(_possible(note, cited), records, self.pair(cited[0].function_id))

    def pair(self, target_id: str) -> RecordedPair | None:
        found = self._matches.get(target_id) or self._holders.get(target_id)
        try:
            return None if found is None else pair_of(FunctionMatch.model_validate(found), self._sha256)
        except (ValueError, KeyError):
            return None


def _recovered(project: ComparisonProject, history: _History) -> Iterator[AnalystAnnotation]:
    notes, contexts = _unrecorded(project)
    records = _records(project)
    pending, wanted = {note.id: note for note in notes}, {context.id: context for context in contexts}

    def record(target_id: str, pairs: Iterable[RecordedPair]) -> AnalystAnnotation:
        records[target_id] = tuple(pairs)
        return _record(target_id, 'history', records[target_id])

    def from_snapshot(snapshot: _Snapshot | None) -> Iterator[AnalystAnnotation]:
        for note in [note for note in pending.values() if snapshot is not None and note.id in snapshot.current]:
            pair = snapshot.of_note(note, records)
            if pair is None and history.exhausted:
                continue  # it may depend on a context whose snapshot was not read: the next open looks again
            del pending[note.id]
            yield record(note.id, [pair] if pair is not None else [])
    likely = {history.revision_at(note.created) for note in notes} | {item.revision for item in contexts}
    for revision in sorted(r for r in likely if r is not None):
        snapshot = history.snapshot(revision)
        yield from from_snapshot(snapshot)
        for context in contexts if snapshot is not None else ():
            if context.revision == revision:
                targets = [*context.match_ids, *(evidence.function_id for evidence in context.evidence)]
                pairs = {pair.match_id: pair for pair in map(snapshot.pair, targets) if pair is not None}
                del wanted[context.id]
                yield record(context.id, pairs.values())
    if history.exhausted:
        return
    history.budget = MAX_SEARCH_BYTES
    for revision in sorted(set(history.rows) - likely):  # only needed when the clock was set back in between
        if not pending:
            break
        yield from from_snapshot(history.snapshot(revision))
    for target_id in [*pending, *wanted]:  # looked for: do not read the history again on every open
        yield _record(target_id, 'history', [])


def recover_functions(project: ComparisonProject, store: object) -> None:
    """Add, in memory, the records an older release did not write, from the project's own history. The next commit
    stores them. What cannot be read leaves its notes as they are, `function not recorded`, and the next open
    tries again; what was found before that is kept."""
    connection = getattr(store, 'connection', None)
    if connection is None or not any(_unrecorded(project)):
        return
    found: list[AnalystAnnotation] = []
    try:
        for record in _recovered(project, _History(connection)):
            found.append(record)
    except (sqlite3.Error, ValueError, KeyError, TypeError):
        pass
    project.annotations.extend(found)


def adopt_records(project: ComparisonProject, source: ComparisonProject) -> None:
    """Give a freshly loaded snapshot the recovered records that `source`, the open project, already has."""
    known = {annotation.id for annotation in project.annotations}
    present = known | {run.context.id for run in project.interpretations}
    project.annotations.extend(annotation.model_copy() for annotation in source.annotations
                               if is_record(annotation) and annotation.id not in known
                               and annotation.target_id in present)
