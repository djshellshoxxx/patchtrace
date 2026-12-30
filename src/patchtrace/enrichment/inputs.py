"""What a ranking was computed from (SPEC-07 section 10): the input digest, the guard of a stored row, and the
parts of the digest that a reader of an open project keeps between two edits. Pure; no Qt, no database.

The digest covers the code of every function of the run. An edit changes a few matches, so `KeptInputs` works
out the parts of those only. It compares each input with the one it holds, never a revision or an object
identity: whatever changed a match, its part is made again."""
from __future__ import annotations

from collections.abc import Iterable

from ..models import ComparisonProject, FunctionMatch
from . import identity, views
from .storage import Guard

_Part = tuple[str, str, bytes]  # pairing ID, match ID, canonical JSON of the pairing


def _part(view: views.MatchView) -> _Part:
    return view.pairing_id, view.match_id, identity.canonical_json(
        {'pairing_id': view.pairing_id, 'match_id': view.match_id, 'quality': view.quality,
         'code': [identity.excerpt_sha256(f.code) if f.code is not None else None
                  for f in view.older + view.newer]})


def _digest(diff_id: str, parts: Iterable[_Part]) -> str:
    """`domain_id('enrichment-input', 1, {'diff_id': ..., 'pairings': [...]})`, from encoded pairings."""
    ordered = sorted(parts, key=lambda part: part[:2])
    return identity.domain_id_of_json('enrichment-input', 1, b'{"diff_id":%s,"pairings":[%s]}' % (
        identity.canonical_json(diff_id), b','.join(part[2] for part in ordered)))


def input_digest(run: views.RunView) -> str:
    """Everything derived stages depend on from the project: diff identity, pairings, code."""
    return _digest(run.diff_id, map(_part, run.matches))


def guard_for(project: ComparisonProject, run_id: str | None = None) -> Guard:
    return KeptInputs().guard(project, run_id)


def _inputs(match: FunctionMatch) -> tuple:
    """Every field that `views.match_view` and `_part` read, those of its ownership check included."""
    return (match.category, match.manual, match.quality,
            [(f.run_id, f.artifact_id, f.name, f.address, f.code) for f in match.older],
            [(f.run_id, f.artifact_id, f.name, f.address, f.code) for f in match.newer])


class KeptInputs:
    """`guard` answers what `guard_for` answers for a project never seen before. One thread at a time."""

    def __init__(self) -> None:
        self._scope: tuple | None = None
        self._held: dict[str, tuple[tuple, _Part]] = {}

    def guard(self, project: ComparisonProject, run_id: str | None = None) -> Guard:
        run, diff, artifacts = views.run_scope(project, run_id)
        scope = run.id, diff, artifacts
        known, held, parts = self._held if self._scope == scope else {}, {}, []
        self._scope, self._held = None, {}  # nothing is kept when a match is refused below
        for match in project.matches:
            if match.run_id == run.id:
                inputs, last = _inputs(match), known.get(match.id)
                if last is None or last[0] != inputs:
                    last = inputs, _part(views.match_view(match, diff, artifacts))
                held[match.id] = last
                parts.append(last[1])
        self._scope, self._held = scope, held
        return Guard(project.id, run.id, run.raw_sha256, _digest(diff, parts))
