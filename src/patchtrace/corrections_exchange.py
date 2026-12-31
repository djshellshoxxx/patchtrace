"""`corrections-exchange/1`: manual corrections and review state as a document (docs/specs/manual-corrections-exchange.md).

No CLI and no Qt. A project's effective corrections are its relations with `manual: true`; the document names their
functions by side and address, so it applies to any project of the same two files. Every change is made by
`ProjectService` methods: an import runs them against an in-memory candidate (a second service whose store validates
as `ProjectStore.save` does and writes nothing) and the caller commits the candidate once, so a document is applied
completely or not at all.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .hostile_text import escape_text
from .models import ComparisonProject, Finding, FunctionMatch, FunctionRecord, InterpretationRun
from .normalization import is_abstention
from .persistence import strict_json, validate_project

CONTRACT = 'corrections-exchange/1'
MAX_DOCUMENT_BYTES = 16 * 1024 * 1024
MAX_IMPORT_WORK_BYTES = 64 * 1024 * 1024
MAX_CORRECTIONS = 2000
MAX_MEMBERS = 256
MAX_NOTE = 32767   # the longest reason the desktop's one-line field accepts
MAX_NAME = 4096
MAX_REVIEWED_MATCHES = 100_000
MAX_REVIEWED_FINDINGS = 10_000
MAX_WARNINGS = 20
MAX_NAMED_CONFLICTS = 20
SIDES = ('older', 'newer')
_SHA256 = r'^[0-9a-f]{64}$'
# The vocabularies are the models' own, so a new category or review state needs no edit here.
_Category = FunctionMatch.model_fields['category'].annotation
_MatchReview = FunctionMatch.model_fields['review'].annotation
_FindingReview = Finding.model_fields['review'].annotation


class ExchangeError(Exception):
    """A refusal with its `PT-CORR-*` code; nothing was written."""

    def __init__(self, code: str, message: str):
        super().__init__(f'{code}: {message}')
        self.code = code


class Cancelled(Exception):
    """The caller's cancel signal was seen between two corrections; nothing was written."""


class _Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, frozen=True)


class Member(_Strict):
    address: str | None = Field(default=None, max_length=64)
    name: str = Field(max_length=MAX_NAME)
    id: str | None = Field(default=None, max_length=128)


class _Relation(_Strict):
    older: list[Member] = Field(max_length=MAX_MEMBERS)
    newer: list[Member] = Field(max_length=MAX_MEMBERS)

    @model_validator(mode='after')
    def names_a_function(self):
        if not self.older and not self.newer:
            raise ValueError('at least one function must be named')
        return self


class Correction(_Relation):
    category: _Category
    note: str = Field(min_length=1, max_length=MAX_NOTE)

    @model_validator(mode='after')
    def has_a_reason(self):
        if not self.note.strip():
            raise ValueError('the note must not be blank')
        return self


class ReviewedMatch(_Relation):
    status: _MatchReview


class ReviewedFinding(_Strict):
    id: str = Field(min_length=1, max_length=128)
    digest: str = Field(pattern=_SHA256)
    summary: str = Field(max_length=MAX_NAME)
    status: _FindingReview
    conclusion: str = Field(max_length=MAX_NOTE)


class Review(_Strict):
    matches: list[ReviewedMatch] = Field(max_length=MAX_REVIEWED_MATCHES)
    findings: list[ReviewedFinding] = Field(max_length=MAX_REVIEWED_FINDINGS)


class Pair(_Strict):
    older_sha256: str = Field(pattern=_SHA256)
    newer_sha256: str = Field(pattern=_SHA256)


class CorrectionsExchange(_Strict):
    contract: Literal['corrections-exchange/1']
    pair: Pair
    corrections: list[Correction] = Field(max_length=MAX_CORRECTIONS)
    review: Review | None = None


# --- export ----------------------------------------------------------------------------------------------------------

def _first_error(exc: ValidationError) -> str:
    error = exc.errors(include_url=False, include_input=False)[0]
    where = '.'.join(str(part) for part in error['loc'])
    return f'{where}: {error["msg"]}'[:300] if where else error['msg'][:300]


def service_text(exc: ValueError) -> str:
    """One line for a refusal raised by the service or the store (a pydantic error prints a page otherwise)."""
    return _first_error(exc) if isinstance(exc, ValidationError) else str(exc)


def pair_of(project: ComparisonProject) -> Pair:
    sha = {artifact.side: artifact.sha256 for artifact in project.artifacts}
    return Pair(older_sha256=sha['older'], newer_sha256=sha['newer'])


def member_of(function: FunctionRecord) -> Member:
    return Member(address=function.address, name=function.name[:MAX_NAME], id=function.id)


def finding_digest(run: InterpretationRun, finding: Finding, *, stale: bool | None = None) -> str:
    """Bind a stored claim to its complete evidence and provider context, excluding review state. `stale`: the
    digest that the claim has with this flag on its context; any correction or undo sets the flag."""
    context = run.context.model_dump(mode='json') | ({} if stale is None else {'stale': stale})
    payload = [run.provider, run.model, run.prompt_version, context,
               finding.model_dump(mode='json', exclude={'review', 'analyst_conclusion', 'stale'})]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('ascii')).hexdigest()


def analyst_reviewed(match: FunctionMatch) -> bool:
    """A review state a new result would lose. Normalization itself marks its one-to-many abstentions `needs-review`
    (A-32); until an analyst accepts or rejects such a relation, that mark is part of the engine's result."""
    return match.review != 'unreviewed' and not (match.review == 'needs-review' and is_abstention(match))


def _limit(exc: ValidationError, where: str = '') -> ExchangeError:
    return ExchangeError('PT-CORR-LIMIT', 'the project state does not fit the contract bounds '
                         f'({_first_error(exc)}){where}')


def _relation[R: _Relation](kind: type[R], match: FunctionMatch, **fields) -> R:
    """The document entry of one relation; a refusal names it, so the analyst knows which one to change."""
    try:
        return kind(older=[member_of(f) for f in match.older], newer=[member_of(f) for f in match.newer], **fields)
    except ValidationError as exc:
        name = escape_text((match.older + match.newer)[0].name)[:120]
        raise _limit(exc, f' at relation {escape_text(match.id)} ({name})') from None


def _reviewed_matches(matches: Iterable[FunctionMatch]) -> list[ReviewedMatch]:
    return [_relation(ReviewedMatch, match, status=match.review) for match in matches]


def _review_of(project: ComparisonProject) -> Review:
    findings = [ReviewedFinding(id=finding.id, digest=finding_digest(run, finding), summary=finding.summary[:MAX_NAME],
                                status=finding.review, conclusion=finding.analyst_conclusion)
                for run in project.interpretations for finding in run.findings
                if finding.review != 'unreviewed' or finding.analyst_conclusion]
    return Review(matches=_reviewed_matches(m for m in project.matches if m.review != 'unreviewed'),
                  findings=findings)


def _assemble(project: ComparisonProject,
              review: Callable[[ComparisonProject], Review] | None) -> CorrectionsExchange:
    try:
        corrections = [_relation(Correction, match, category=match.category, note=match.reason)
                       for match in project.matches if match.manual]
        return CorrectionsExchange(contract=CONTRACT, pair=pair_of(project), corrections=corrections,
                                   review=None if review is None else review(project))
    except ValidationError as exc:
        raise _limit(exc) from None


def build_document(project: ComparisonProject, *, include_review: bool = False) -> CorrectionsExchange:
    _project_bytes(project)  # bound the source before constructing review/correction arrays
    return _assemble(project, _review_of if include_review else None)


def build_superseded(project: ComparisonProject) -> CorrectionsExchange:
    """What a new result takes off the relations (section 9): corrections and the relation reviews an analyst set.
    Finding reviews are left out because they stay in the project. The snapshot size is not bounded here: a large
    project must still keep its corrections, and `render` bounds the document."""
    return _assemble(project, lambda source: Review(
        matches=_reviewed_matches(filter(analyst_reviewed, source.matches)), findings=[]))


def render(document: CorrectionsExchange) -> bytes:
    """The bytes of a document: ASCII (a hidden character in a note is a visible escape), sorted keys, one newline."""
    data = document.model_dump(mode='json', exclude_none=True)
    raw = bytearray()
    for chunk in json.JSONEncoder(indent=2, sort_keys=True).iterencode(data):
        encoded = chunk.encode('ascii')
        if len(raw) + len(encoded) + 1 > MAX_DOCUMENT_BYTES:
            raise ExchangeError('PT-CORR-LIMIT', 'the rendered document exceeds 16 MiB')
        raw.extend(encoded)
    raw.extend(b'\n')
    return bytes(raw)


def unresolvable(document: CorrectionsExchange) -> int:
    """Corrections no import will accept because a member has no usable address."""
    from .unified.addressing import parse_va_text
    return sum(any(parse_va_text(member.address) is None for member in item.older + item.newer)
               for item in document.corrections)


# --- import ----------------------------------------------------------------------------------------------------------

def read_document(path: Path) -> CorrectionsExchange:
    path = Path(path)
    try:
        if not path.is_file():
            raise ExchangeError('PT-CORR-JSON', 'the document is not a regular file')
        descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
        with os.fdopen(descriptor, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ExchangeError('PT-CORR-JSON', 'the document is not a regular file')
            raw = stream.read(MAX_DOCUMENT_BYTES + 1)
    except OSError as exc:
        raise ExchangeError('PT-CORR-JSON', f'the document cannot be read ({exc.strerror or type(exc).__name__})') from None
    if len(raw) > MAX_DOCUMENT_BYTES:
        raise ExchangeError('PT-CORR-JSON', f'the document is larger than {MAX_DOCUMENT_BYTES} bytes')
    try:
        value = strict_json(raw.decode('utf-8'))
    except UnicodeDecodeError:
        raise ExchangeError('PT-CORR-JSON', 'the document is not UTF-8') from None
    except ValueError as exc:  # json.JSONDecodeError included: syntax errors and data after the document
        raise ExchangeError('PT-CORR-JSON', f'the document is not strict JSON ({exc})') from None
    try:
        return CorrectionsExchange.model_validate(value)
    except ValidationError as exc:
        raise ExchangeError('PT-CORR-CONTRACT', f'the document is not a {CONTRACT} document ({_first_error(exc)})') from None


@dataclass(frozen=True)
class Counts:
    total: int
    new: int

    def as_dict(self) -> dict[str, int]:
        return {'total': self.total, 'new': self.new, 'already_present': self.total - self.new}


@dataclass
class ImportPlan:
    """What a document changes in one project, already applied to `candidate` and not yet stored."""
    candidate: ComparisonProject
    revision_before: int
    source_sha256: str
    corrections: Counts
    matches: Counts | None = None
    findings: Counts | None = None
    changes: list[dict] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    review_changes: list[dict] = field(default_factory=list)

    @property
    def writes(self) -> bool:
        return any(counts is not None and counts.new for counts in (self.corrections, self.matches, self.findings))


class _CandidateStore:
    """Stands in for `ProjectStore` under a second `ProjectService`: validates as `save` does, writes nothing."""

    def __init__(self):
        self.work_bytes = 0

    def save(self, project: ComparisonProject) -> ComparisonProject:
        size = len(_project_bytes(project))
        self.work_bytes += size
        if size > MAX_DOCUMENT_BYTES or self.work_bytes > MAX_IMPORT_WORK_BYTES:
            raise ExchangeError('PT-CORR-LIMIT', 'candidate growth exceeds the bounded planning work budget')
        return validate_project(project)


def _shown(text: str | None) -> str:
    return repr(text if text is None or len(text) <= 120 else text[:117] + '...')


def _check_pair(project: ComparisonProject, pair: Pair) -> None:
    own = pair_of(project)
    if pair == own:
        return
    if (pair.older_sha256, pair.newer_sha256) == (own.newer_sha256, own.older_sha256):
        raise ExchangeError('PT-CORR-ORIENTATION', 'the document was exported with older and newer the other way '
                            'round (its older file is this project\'s newer file). Nothing was imported: a '
                            'correction is never mirrored silently. Swap the orientation of one of the two projects, '
                            'then export or import again')
    raise ExchangeError('PT-CORR-PAIR', 'the document belongs to another pair of files (older '
                        f'{pair.older_sha256[:16]}, newer {pair.newer_sha256[:16]}; this project: older '
                        f'{own.older_sha256[:16]}, newer {own.newer_sha256[:16]})')


class _Resolver:
    """(side, address) -> the one function of the project that has it; refuses everything else."""

    def __init__(self, project: ComparisonProject):
        from .unified.addressing import parse_va_text  # the parser the unified engine reads corrections with
        self._parse = parse_va_text
        self._found: dict[tuple[str, int], list[FunctionRecord]] = {}
        self.warnings: list[str] = []
        for match in project.matches:
            for side in SIDES:
                for function in getattr(match, side):
                    address = parse_va_text(function.address)
                    if address is not None:
                        self._found.setdefault((side, address), []).append(function)

    def one(self, side: str, member: Member, where: str) -> FunctionRecord:
        address = self._parse(member.address)
        if address is None:
            raise ExchangeError('PT-CORR-MEMBER', f'{where}: the {side} function {_shown(member.name)} has no usable '
                                f'address ({_shown(member.address)}), so it cannot be resolved in this project')
        found = self._found.get((side, address), [])
        if len(found) != 1:
            raise ExchangeError('PT-CORR-MEMBER', f'{where}: this project has {len(found) or "no"} {side} '
                                f'function{"s" if len(found) > 1 else ""} at address {member.address.strip()} '
                                f'({_shown(member.name)} in the document)')
        if found[0].name[:MAX_NAME] != member.name:
            self.warnings.append(f'{where}: the {side} function at {member.address.strip()} is named '
                                 f'{_shown(found[0].name)} in this project and {_shown(member.name)} in the document')
        return found[0]

    def sides(self, relation: _Relation, where: str) -> tuple[list[str], list[str]]:
        return ([self.one('older', member, where).id for member in relation.older],
                [self.one('newer', member, where).id for member in relation.newer])


def _resolve_corrections(resolver: _Resolver, corrections: list[Correction]) -> list[tuple[list[str], list[str]]]:
    resolved, named = [], {}
    for number, correction in enumerate(corrections, 1):
        older, newer = resolver.sides(correction, f'correction {number}')
        for function_id in older + newer:
            if function_id in named:
                first = named[function_id]
                raise ExchangeError('PT-CORR-DUPLICATE', f'correction {number} names a function that '
                                    f'{"it already names" if first == number else f"correction {first} already names"}; '
                                    'one function belongs to one relation')
            named[function_id] = number
        resolved.append((older, newer))
    return resolved


def _apply_corrections(scratch, document: CorrectionsExchange, resolved, cancelled: Callable[[], bool]) -> list[dict]:
    changes, owner = [], None
    for number, (correction, (older, newer)) in enumerate(zip(document.corrections, resolved, strict=True), 1):
        if cancelled():
            raise Cancelled
        if owner is None:  # function id -> the relation that holds it now; rebuilt after every applied correction
            owner = {f.id: match for match in scratch.project.matches for f in match.older + match.newer}
        holders = {owner[function_id].id: owner[function_id] for function_id in older + newer}
        present = any(match.manual and match.category == correction.category and match.reason == correction.note
                      and {f.id for f in match.older} == set(older) and {f.id for f in match.newer} == set(newer)
                      for match in holders.values())
        names = {side: [_name(owner[function_id], function_id) for function_id in ids]
                 for side, ids in (('older', older), ('newer', newer))}
        changes.append({'index': number, 'action': 'already-present' if present else 'apply',
                        'category': correction.category, **names})
        if present:
            continue
        if any(match.manual for match in holders.values()):
            own = '; '.join(_relation_name(_relation_change(match, None, None))
                            for match in holders.values() if match.manual)
            raise ExchangeError('PT-CORR-CONFLICT', f'correction {number} ({_entry_name(correction)}) names a function '
                                f'of a different manual correction of this project ({own}). An import never '
                                'overwrites an existing correction. Import a copy of the document without entry '
                                f'{number} of `corrections` and without the reviews of relations that only this entry '
                                'makes. If the correction of this project is its latest one, you can undo it instead')
        try:
            scratch.correct_match(owner[(older + newer)[0]].id, older, newer, correction.category, correction.note)
        except ValueError as exc:
            raise ExchangeError('PT-CORR-INVALID', f'correction {number}: {service_text(exc)}') from None
        owner = None
    return changes


def _name(match: FunctionMatch, function_id: str) -> str:
    return next(f.name for f in match.older + match.newer if f.id == function_id)[:MAX_NAME]


def _functions(match: FunctionMatch) -> tuple[frozenset[str], frozenset[str]]:
    """What a relation is about."""
    return frozenset(f.id for f in match.older), frozenset(f.id for f in match.newer)


def _apply_match_reviews(scratch, entries: list[ReviewedMatch], resolved, cancelled) -> tuple[Counts, list[str]]:
    """The counts and a warning for each decision that stays because the document may hold only the mark of the
    engine. An export writes states as they stand, so nobody can tell that mark from an analyst's."""
    relations = {_functions(match): match for match in scratch.project.matches}
    state = {match.id: match.review for match in scratch.project.matches}
    new = 0
    kept = []
    seen = set()
    for number, (entry, (older, newer)) in enumerate(zip(entries, resolved, strict=True), 1):
        if cancelled():
            raise Cancelled
        identity = (frozenset(older), frozenset(newer))
        if identity in seen or len(set(older + newer)) != len(older + newer):
            raise ExchangeError('PT-CORR-DUPLICATE', 'a relation review target is repeated')
        seen.add(identity)
        match = relations.get(identity)
        if match is None:
            raise ExchangeError('PT-CORR-REVIEW', f'review of relation {number} ({_entry_name(entry)}): this project '
                                'has no relation with exactly these functions')
        if entry.status == 'needs-review' and is_abstention(match) and analyst_reviewed(match):
            kept.append(f'relation {_relation_name(_relation_change(match, None, None))}: {match.review!r} was kept; '
                        "the document has 'needs-review', which PatchTrace also sets itself on such a relation")
        elif state[match.id] != entry.status:
            scratch.review_match(match.id, entry.status)
            state[match.id] = entry.status
            new += 1
    return Counts(len(entries), new), kept


def _relation_changes(before: ComparisonProject, after: ComparisonProject) -> list[tuple[FunctionMatch, dict]]:
    """Every relation review that differs afterwards, with its relation. `replaces`: a state that an analyst set
    gives way to the document. `correction`: the review ends because a correction of the document replaces the
    relation; that is what a correction of a rejected or open relation is for, and a conflict only for an accepted
    one."""
    left = {_functions(match): match for match in after.matches}
    changes = []
    for match in before.matches:
        now = left.pop(_functions(match), None)
        review = None if now is None else now.review
        if review == match.review or now is None and not analyst_reviewed(match):
            continue
        ends = now is None or now.manual and not match.manual and review == 'unreviewed'
        replaces = analyst_reviewed(match) and (not ends or match.review == 'accepted')
        changes.append((match, _relation_change(match, match.review, review, correction=ends, replaces=replaces)))
    return changes + [(match, _relation_change(match, None, match.review, correction=False, replaces=False))
                      for match in left.values() if match.review != 'unreviewed']


def _relation_change(match: FunctionMatch, old: str | None, new: str | None, **flags: bool) -> dict:
    return {'kind': 'relation', 'older': [f.name[:MAX_NAME] for f in match.older],
            'newer': [f.name[:MAX_NAME] for f in match.newer],
            'status': {'before': old, 'after': new}, **flags}


def _apply_finding_reviews(scratch, entries: list[ReviewedFinding], cancelled) -> tuple[Counts, list[dict]]:
    """A written conclusion outlives an empty one in the document."""
    by_digest: dict[str, list[Finding]] = {}
    for run in scratch.project.interpretations:
        for finding in run.findings:  # the flag may differ from the exporting project; the claim is the same
            for stale in (False, True):
                by_digest.setdefault(finding_digest(run, finding, stale=stale), []).append(finding)
    state = {finding.id: (finding.review, finding.analyst_conclusion)
             for found in by_digest.values() for finding in found}
    changes = []
    seen = set()
    for number, entry in enumerate(entries, 1):
        if cancelled():
            raise Cancelled
        if entry.id in seen:
            raise ExchangeError('PT-CORR-DUPLICATE', 'a finding review target is repeated')
        seen.add(entry.id)
        found = [finding for finding in by_digest.get(entry.digest, []) if finding.id == entry.id]
        if len(found) != 1:
            raise ExchangeError('PT-CORR-REVIEW', f'review of finding {number}: this project has no single finding '
                                f'with the digest {entry.digest[:16]} ({_shown(entry.summary)} in the document)')
        review, conclusion = state[found[0].id]
        if (review, conclusion) == (entry.status, entry.conclusion):
            continue
        kept = entry.conclusion or conclusion
        changes.append({'kind': 'finding', 'id': entry.id, 'summary': found[0].summary[:MAX_NAME],
                        'status': {'before': review, 'after': entry.status},
                        'conclusion': {'before': conclusion, 'after': kept, 'document': entry.conclusion},
                        'replaces': review not in ('unreviewed', entry.status)
                        or conclusion not in ('', entry.conclusion)})
        if (review, conclusion) != (entry.status, kept):
            scratch.review_finding(found[0].id, entry.status, kept)
    return Counts(len(entries), sum(_differs(change) for change in changes)), changes


def _differs(change: dict) -> bool:
    values = [change['status'], change.get('conclusion', {'before': '', 'after': ''})]
    return any(value['before'] != value['after'] for value in values)


def _relation_name(change: dict) -> str:
    return ' -> '.join(escape_text(', '.join(change[side]) or '-')[:120] for side in SIDES)


def _conflict_text(change: dict) -> str:
    old, new = (change['status'][key] for key in ('before', 'after'))
    if change['kind'] == 'relation':
        other = f'{new!r} in the document'
        if change['correction']:
            other = 'but a correction of the document replaces it'
        return f'relation {_relation_name(change)}: {old!r} in this project, {other}'
    own, other = ('no conclusion' if not text else f'conclusion {_shown(text)}'
                  for text in (change['conclusion']['before'], change['conclusion']['document']))
    return (f'finding {_shown(change["summary"])}: {old!r} with {own} in this project, '
            f'{new!r} with {other} in the document')


def _entry_name(entry: _Relation) -> str:
    return ' -> '.join(escape_text(', '.join(member.name for member in getattr(entry, side)) or '-')[:120]
                       for side in SIDES)


def _entries_in_the_way(project: ComparisonProject, document: CorrectionsExchange, resolved, reviewed,
                        lost: list[FunctionMatch], plan: ImportPlan) -> list[str]:
    """The entries without which the document is no conflict and still imports; `lost` are the relations in conflict.
    An accepted relation stays only without every correction that names one of its functions. Then the relations that
    these corrections make do not exist either, the remainders included, so a review of one goes too, like each
    review in conflict. Reviews come first: whoever removes only a part of the list is told the rest as a conflict
    again, and never about a review whose relation is gone."""
    applied = {change['index'] for change in plan.changes if change['action'] == 'apply'}
    accepted = {f.id for match in lost if match.review == 'accepted' for f in match.older + match.newer}
    out = [n for n in sorted(applied) if not accepted.isdisjoint(sum(resolved[n - 1], []))]
    kept = {tuple(map(frozenset, resolved[n - 1])) for n in applied.difference(out)}
    moved = frozenset().union(*(side for relation in kept for side in relation))
    stands = set(kept)
    for match in project.matches:
        older, newer = _functions(match)
        stands |= ({(older - moved, frozenset()), (frozenset(), newer - moved)} if moved & (older | newer) else
                   {(older, newer)})
    stands.difference_update(map(_functions, lost))
    findings = {change['id'] for change in plan.review_changes if change['kind'] == 'finding' and change['replaces']}
    review = document.review or Review(matches=[], findings=[])
    return [*(f'entry {n} of `review.matches` ({_entry_name(entry)})'
              for n, (entry, sides) in enumerate(zip(review.matches, reviewed, strict=True), 1)
              if tuple(map(frozenset, sides)) not in stands),
            *(f'entry {n} of `review.findings` ({_shown(entry.summary)})'
              for n, entry in enumerate(review.findings, 1) if entry.id in findings),
            *(f'entry {n} of `corrections` ({_entry_name(document.corrections[n - 1])})' for n in out)]


def _conflict(changes: list[dict], entries: list[str]) -> ExchangeError:
    conflicts = [change for change in changes if change['replaces']]
    named = '; '.join(_conflict_text(change) for change in conflicts[:MAX_NAMED_CONFLICTS])
    if len(conflicts) > MAX_NAMED_CONFLICTS:
        named += f'; and {len(conflicts) - MAX_NAMED_CONFLICTS} more'
    listed = '; '.join(entries[:MAX_NAMED_CONFLICTS])
    if len(entries) > MAX_NAMED_CONFLICTS:
        listed += f'; and {len(entries) - MAX_NAMED_CONFLICTS} more: the next import lists them in the same way'
    return ExchangeError(
        'PT-CORR-CONFLICT', f'{len(conflicts)} review(s) of this project differ from the document: {named}. '
        'An import never replaces a review or a conclusion by itself, so nothing was imported. Import the document '
        f'with --replace-reviews, or import a copy of it without {len(entries)} entr'
        f'{"y" if len(entries) == 1 else "ies"} (counted from 1 in the document as it is): {listed}')


def _capacity(snapshot_bytes: int) -> int:
    """How many entries (corrections plus reviews) one import may hold: each one copies the whole snapshot."""
    return MAX_IMPORT_WORK_BYTES // snapshot_bytes


def import_capacity(project: ComparisonProject) -> int:
    """The most entries one import accepts at this project's size; 0 when it accepts none. An upper bound: applied
    corrections make the candidate larger, and `_CandidateStore` charges that too."""
    try:
        return _capacity(len(_project_bytes(project)))
    except ExchangeError:  # the snapshot itself is over MAX_DOCUMENT_BYTES
        return 0


def plan_import(service, document: CorrectionsExchange, cancelled: Callable[[], bool] = lambda: False, *,
                replace_reviews: bool = False) -> ImportPlan:
    """Check the whole document against `service.project` and apply it to a candidate. Raises `ExchangeError` on
    the first broken rule and `Cancelled`; never touches the project's store. A review or a conclusion of an
    analyst that the document has differently is a broken rule unless `replace_reviews`."""
    from .service import ProjectService
    project = service.project
    if cancelled():
        raise Cancelled
    source = _project_bytes(project)
    count = len(document.corrections)
    if document.review:
        count += len(document.review.matches) + len(document.review.findings)
    if len(source) > MAX_DOCUMENT_BYTES or max(1, count) > _capacity(len(source)):
        raise ExchangeError('PT-CORR-LIMIT', 'the project/import exceeds the bounded planning work budget')
    _check_pair(project, document.pair)
    resolver = _Resolver(project)
    resolved = _resolve_corrections(resolver, document.corrections)
    review = document.review
    reviewed = [resolver.sides(entry, f'review of relation {number}')
                for number, entry in enumerate(review.matches, 1)] if review is not None else []
    if cancelled():
        raise Cancelled
    scratch = ProjectService(service.root, project.model_copy(deep=True), _CandidateStore())
    changes = _apply_corrections(scratch, document, resolved, cancelled)
    warnings = resolver.warnings[:MAX_WARNINGS]
    if len(resolver.warnings) > MAX_WARNINGS:
        warnings.append(f'{len(resolver.warnings) - MAX_WARNINGS} more functions are named differently in this project')
    plan = ImportPlan(candidate=project, revision_before=project.revision, source_sha256=hashlib.sha256(source).hexdigest(), changes=changes, warnings=warnings,
                      corrections=Counts(len(changes), sum(change['action'] == 'apply' for change in changes)))
    if review is not None:
        plan.matches, kept = _apply_match_reviews(scratch, review.matches, reviewed, cancelled)
        plan.warnings += kept[:MAX_WARNINGS]
        if len(kept) > MAX_WARNINGS:
            plan.warnings.append(f'{len(kept) - MAX_WARNINGS} more reviews were kept in the same way')
        plan.findings, plan.review_changes = _apply_finding_reviews(scratch, review.findings, cancelled)
    relations = _relation_changes(project, scratch.project)
    plan.review_changes = [change for _match, change in relations] + plan.review_changes
    if not replace_reviews and any(change['replaces'] for change in plan.review_changes):
        lost = [match for match, change in relations if change['replaces']]
        raise _conflict(plan.review_changes,
                        _entries_in_the_way(project, document, resolved, reviewed, lost, plan))
    _keep_conclusions(plan)
    plan.candidate = scratch.project
    return plan


def _keep_conclusions(plan: ImportPlan) -> None:
    """Say which written conclusions stay, then list the actual changes only."""
    kept = [_shown(change['summary']) for change in plan.review_changes if change['kind'] == 'finding'
            and change['conclusion']['before'] and not change['conclusion']['document']]
    plan.warnings += [f'the conclusion of the finding {name} was kept: the document has none'
                      for name in kept[:MAX_WARNINGS]]
    if len(kept) > MAX_WARNINGS:
        plan.warnings.append(f'{len(kept) - MAX_WARNINGS} more conclusions were kept in the same way')
    plan.review_changes = [change for change in plan.review_changes if _differs(change)]


def _project_bytes(project: ComparisonProject) -> bytes:
    raw = bytearray()
    encoder = json.JSONEncoder(sort_keys=True, separators=(',', ':'))
    for chunk in encoder.iterencode(project.model_dump(mode='json')):
        encoded = chunk.encode('ascii')
        if len(raw) + len(encoded) > MAX_DOCUMENT_BYTES:
            raise ExchangeError('PT-CORR-LIMIT', 'the project snapshot exceeds 16 MiB')
        raw.extend(encoded)
    return bytes(raw)


def commit(service, plan: ImportPlan, cancelled: Callable[[], bool] = lambda: False) -> bool:
    """Store the plan's candidate with one `ProjectService.save()` (one transaction). False when nothing is new."""
    if cancelled():
        raise Cancelled
    if hashlib.sha256(_project_bytes(service.project)).hexdigest() != plan.source_sha256:
        raise ExchangeError('PT-CORR-STALE', 'the project changed after this import was planned')
    if not plan.writes:
        return False
    prior = service.project
    service.project = plan.candidate
    try:
        service.save()
    except BaseException:
        try:
            service.project = service.store.load(recover_interrupted=False)
        except Exception:
            service.project = prior  # disk outcome is uncertain; do not report rollback or delete evidence
        raise
    return True


def list_corrections(project: ComparisonProject) -> list[dict]:
    """The manual relations in stored order; `annotation_id` is set where the service can still restore one."""
    active = {annotation.target_id: annotation.id for annotation in project.annotations
              if annotation.kind == 'match-override' and not annotation.stale}
    rows = []
    for match in project.matches:
        if match.manual:
            rows.append({'index': len(rows) + 1, 'match_id': match.id, 'category': match.category,
                         'review': match.review, 'note': match.reason,
                         'older': [member_of(f).model_dump(mode='json') for f in match.older],
                         'newer': [member_of(f).model_dump(mode='json') for f in match.newer],
                         'annotation_id': active.get(match.id), 'undoable': match.id in active})
    return rows
