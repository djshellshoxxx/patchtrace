"""Read-only view of a comparison project's current run: emitted records, pairs and the manual digest."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from ..enrichment.identity import domain_id, parse_address
from ..models import ComparisonProject, FunctionMatch, FunctionRecord
from .contracts import RawMatchesReader, Side
from .labels import is_default_name, is_import_label
from .limits import GraphError
from .raw_matches import RawMatchesResult, Target, load_raw_matches

_EXTERNAL = 'EXTERNAL:'
SHARED_NAME = 'several functions can have this name; the stored lists do not say which one is meant'
SHARED_RECORDS = 'several functions have this name; the stored lists do not say which one is meant'


@dataclass(frozen=True)
class Entry:
    """One function record Ghidriff emitted (modified, added or removed), with its stored call lists."""
    side: Side
    label: str
    function_id: str
    match_id: str
    address: int | None
    external: bool
    callees: tuple[str, ...]
    callers: tuple[str, ...]


@dataclass(frozen=True)
class EmittedPair:
    match_id: str
    category: str
    older: tuple[str, ...]  # labels
    newer: tuple[str, ...]
    via: str
    manual: bool


@dataclass(frozen=True)
class ProjectInput:
    project_id: str
    revision: int
    run_id: str
    backend_version: str
    raw_sha256: str | None
    older_sha256: str
    newer_sha256: str
    entries: tuple[Entry, ...]
    pairs: tuple[EmittedPair, ...]
    manual_digest: str
    raw: RawMatchesResult

    def side_entries(self, side: Side) -> tuple[Entry, ...]:
        return tuple(e for e in self.entries if e.side == side)


class SharedNames:
    """Names that more than one function of a build can have (WB2 A1 rung 1).

    Call lists hold names without addresses. Ghidriff stores a record for a changed function only, and its raw
    name_matches list also the unchanged ones. A name with one record and a raw pair that is not the pair of
    that record can mean another function (`has`): a call belongs to the record only when its lists say so.
    A name with several records, or with none and several raw pairs, never says which one is meant (`several`
    holds for all three kinds). An import and a default name, which holds the address, mean one function."""

    def __init__(self, data: ProjectInput) -> None:
        self._callers: dict[tuple[Side, str], frozenset[str]] = {}
        self._callees: dict[tuple[Side, str], frozenset[str]] = {}
        found: dict[tuple[Side, str], list[Entry]] = {}
        for entry in data.entries:
            found.setdefault((entry.side, entry.label), []).append(entry)
        self._many = frozenset(key for key, entries in found.items() if len(entries) > 1)
        self._unrecorded: frozenset[tuple[Side, str]] = frozenset()
        raw = data.raw.matches
        self._blind = raw is None
        if raw is None:
            return
        tables: tuple[tuple[Side, Mapping[str, tuple[Target, ...]]], ...] = (
            ('older', raw.names), ('newer', raw.reverse_names))
        self._unrecorded = frozenset(
            (side, name) for side, table in tables for name, partners in table.items()
            if len(partners) > 1 and (side, name) not in found and not _one_function(name))
        pairs = {pair.match_id: pair for pair in data.pairs}
        for key, entries in found.items():
            entry = entries[0]
            table = raw.names if entry.side == 'older' else raw.reverse_names
            partners = [name for name, _ in table.get(entry.label, ())]
            if (len(entries) > 1 or entry.external or is_default_name(entry.label)
                    or not _another(entry.side, pairs.get(entry.match_id), partners)):
                continue
            self._callers[key], self._callees[key] = frozenset(entry.callers), frozenset(entry.callees)

    def has(self, side: Side, label: str) -> bool:
        """Whether the name has exactly one record and can mean another function too."""
        return (side, label) in self._callers

    def several_records(self, side: Side, label: str) -> bool:
        return (side, label) in self._many

    def several(self, side: Side, label: str) -> bool:
        """Whether the stored data show that several functions can have the name."""
        return (side, label) in self._many or (side, label) in self._unrecorded or self.has(side, label)

    def unknown(self, label: str) -> bool:
        """Whether the stored data cannot show how many functions have the name: without the raw pairs an unchanged
        function of that name leaves no trace."""
        return self._blind and not _one_function(label)

    def ties_callee(self, side: Side, callee: str, caller: str) -> bool:
        """Whether a call from `caller` to the name `callee` means the record of that name. A caller whose own
        name is shared ties nothing: the list of the record says that some function of that name calls it."""
        callers = self._callers.get((side, callee))
        return callers is None or (caller in callers and not self.several(side, caller))

    def ties_caller(self, side: Side, caller: str, callee: str) -> bool:
        """Whether the record of the name `caller` calls a function named `callee`."""
        callees = self._callees.get((side, caller))
        return callees is None or callee in callees


def _one_function(label: str) -> bool:
    return is_import_label(label) or is_default_name(label)


def _another(side: Side, pair: EmittedPair | None, partners: list[str]) -> bool:
    """Whether raw `partners` of a record's name hold a pair that is not its own."""
    if pair is None or pair.manual:  # the raw table still holds the pair that the analyst rejected or replaced
        return len(partners) > 1
    left = list(partners)
    for own in pair.newer if side == 'older' else pair.older:
        if own in left:
            left.remove(own)
    return bool(left)


def _is_external(record: FunctionRecord) -> bool:
    return bool(record.metadata.get('external')) or (record.address or '').startswith(_EXTERNAL)


def _entry(record: FunctionRecord, side: Side, match_id: str) -> Entry:
    return Entry(side, record.name, record.id, match_id, parse_address(record.address), _is_external(record),
                 tuple(record.callees), tuple(record.callers))


def _via(match: FunctionMatch) -> str:
    if match.manual:
        return 'manual'
    return f'ghidriff:{match.match_types[0] if match.match_types else match.category}'


def _manual_digest(project: ComparisonProject, run_id: str) -> str:
    matches = [m for m in project.matches if m.run_id == run_id]
    manual = sorted((m.id, m.category, m.review, [f.name for f in m.older], [f.name for f in m.newer])
                    for m in matches if m.manual)
    rejected = sorted(m.id for m in matches if not m.manual and m.review == 'rejected')
    overrides = sorted((a.id, a.target_id, a.text, a.stale)
                       for a in project.annotations if a.kind == 'match-override')
    return domain_id('callgraph-manual', 1, {'manual': manual, 'rejected': rejected, 'overrides': overrides})


def read_project_input(project: ComparisonProject, root: object = None,
                       reader: RawMatchesReader | None = None, raw: RawMatchesResult | None = None) -> ProjectInput:
    """`raw` is the answer of the reader for this project, when the caller has it."""
    run = next((r for r in reversed(project.runs) if r.status == 'completed'), None)
    if run is None:
        raise GraphError('PT-GRAPH-INPUT', 'the project has no completed analysis run')
    sides = {a.side: a.sha256 for a in project.artifacts}
    entries: dict[str, Entry] = {}
    pairs: list[EmittedPair] = []
    for match in project.matches:
        if match.run_id != run.id:
            continue
        for side, records in (('older', match.older), ('newer', match.newer)):
            for record in records:
                entries.setdefault(record.id, _entry(record, side, match.id))
        paired = bool(match.older and match.newer) and match.review != 'rejected'
        if paired or match.category in {'added', 'removed'}:
            pairs.append(EmittedPair(match.id, match.category, tuple(f.name for f in match.older),
                                     tuple(f.name for f in match.newer), _via(match), match.manual))
    return ProjectInput(
        project.id, project.revision, run.id, run.backend_version, run.raw_sha256, sides['older'], sides['newer'],
        tuple(entries.values()), tuple(pairs), _manual_digest(project, run.id),
        raw or load_raw_matches(reader, root, project))
