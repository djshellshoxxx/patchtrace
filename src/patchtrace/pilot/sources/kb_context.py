"""Retained KB cards (CVRF or CSAF) as conservative pilot context, never a fabricated CSAF report.

`capture` is owner-thread I/O; everything after it consumes immutable values. The
project holds import-time field bindings, not raw advisory objects. Their recorded
SHA/pointers are preserved without claiming a fresh byte or authenticity check.
A CVE the context names without a usable card is reported with its reason, never dropped.
See program-e/pilot-retained-cvrf-context.md for selection, bounds and precedence.
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace

from ...enrichment.contracts import EnrichmentError
from ...enrichment.identity import domain_id
from ...intelligence.contracts import AnchorSet, HypothesisSet
from ...kbcorrelation.card_provenance import FIELDS, fact_key
from ...kbcorrelation.context import ContextBundle, context_key
from ...kbcorrelation.contracts import Coverage
from ...kbcorrelation.wiring import IntelligenceRules
from ...persistence import strict_json
from ..contracts import MAX_SOURCES, ApplicabilitySummary, ChannelStatus
from ..limits import DEFAULT_LIMITS, Budget, PilotError
from ..why import RETAINED_CONFLICT, RETAINED_COPY, RETAINED_DISPUTES
from . import advisory

MAX_ROWS = 1000
MAX_BYTES = 16 * 1024 * 1024
MAX_NODES, MAX_DEPTH = 100_000, 32
MAX_CARDS, MAX_REFS = 4096, 16_384
_TEXT_COLUMNS = ('id', 'kind', 'project_id', 'run_id', 'raw_sha256', 'input_digest',
                 'status', 'created', 'body', 'body_sha256')
_INTEGER_COLUMNS = ('project_revision', 'stale')
_STORAGE_CLASSES = ('text',) * len(_TEXT_COLUMNS) + ('integer',) * len(_INTEGER_COLUMNS)
_SHA = re.compile(r'[0-9a-f]{64}')
_CVE_POINTER = re.compile(r'(/Vulnerability/[0-9]+)/CVE|(/vulnerabilities/[0-9]+)/cve')
RECORDED = ('Raw source bytes and upstream freshness were not reverified; this is retained documentary context. '
            'Import authenticity is not established.')
NO_LOCALITY = ('Retained advisory fields do not establish binary applicability, a fix boundary or code '
               'locality.')
CSAF_FIRST = ('Retained KB context also lists this CVE; stored CSAF takes precedence, including negative, '
              'conflicting and withdrawn statements. Repeated vendor text adds no independent support.')
OTHER_CWE = 'A retained CSAF card states another CWE for this CVE; the CVRF card is used.'
# What a context records about a CVE it has no card for, the most telling first, and the words for it. The truth
# table in program-e/pilot-retained-cvrf-context.md gives every state behind each of them. "Current fix row" and
# "found" are the words of the KB search (SPEC-31-B B6.1): a row that the import did not accept is in no context.
_ROW_WORDS = {
    'disputed': RETAINED_DISPUTES[0] + '{product} in the documents checked is disputed',
    'kb-disputed': RETAINED_DISPUTES[1],
    'unplaced': 'no advisory card could be tied to an exact place in a source document',
    'no-row': 'no undisputed current fix row was found{product} in the documents checked',
    'conflict': RETAINED_DISPUTES[2],  # about one row, which need not be why there is no card
    'none': 'the retained context records no advisory card'}
_ROWS = tuple(_ROW_WORDS)
_DISPUTES = frozenset({'disputed', 'kb-disputed', 'conflict'})
_COVERAGE_WORDS = {'complete': '', 'partial': '; not every requested document was checked',
                   'nothing': '; complete document coverage is not recorded',
                   'unrecorded': '; complete document coverage is not recorded'}
NOTHING_CHECKED = 'no document in the requested scope was checked'
CARDS_DISAGREE = 'the retained CSAF cards disagree'  # they come from several contexts, so from no one search
CHANNEL_REASON = 'no usable retained advisory card for {cve}: {reason}'
_CVE_LINE = re.compile(r'(?:([A-Z_]+): )?(CVE-[0-9]{4}-[0-9]{4,19})\b(.*)', re.DOTALL)
_EVERY_ROW_DISPUTED = re.compile(r': (?:every|all) .*\bdisputed\b', re.DOTALL)
_KB_ROW_DISPUTED = re.compile(r'.*\bKB[0-9]+\b.*\bdisputed\b', re.DOTALL)
_NO_FIX_ROW = re.compile(r'(?: has|:) no (?:advisory text|(?:[a-z]+ ){0,4}fix)\b')
_MENTIONED = 'mentioned in advisory text only'
NAMED_IN_NOTE = 3
ONE = 'a CVE'


class _Unavailable(Exception):
    """A fixed, plain reason for withholding the fallback, never untrusted source text."""


@dataclass(frozen=True, slots=True)
class ContextSnapshot:
    bundles: tuple[ContextBundle, ...] = ()
    digest: str | None = None
    warnings: tuple[str, ...] = ()
    unavailable: bool = False
    withdrawn: tuple[str, ...] = ()
    cards: tuple[tuple[str, str], ...] = ()  # (CVE, source kind of the card that is used for it), sorted
    left_out: tuple[tuple[str, str], ...] = ()  # (CVE, why a current context has no card for it), one per reason
    conflicts: tuple[str, ...] = ()  # CVEs with a status conflict that a current context records and no reason states

    @property
    def cves(self) -> tuple[str, ...]:
        return tuple(cve for cve, _kind in self.cards)

    def no_card(self, cve: str) -> tuple[str, ...]:
        """Why current contexts name this CVE without a card, one reason per context that differs; yet another
        context may still have one."""
        return tuple(reason for name, reason in self.left_out if name == cve)

    def notes(self, cve: str) -> tuple[str, ...]:
        """What the leads of this CVE must say about the retained contexts, whatever decides their gate."""
        return (*(RETAINED_COPY.format(reason=reason) for reason in self.no_card(cve)),
                *((RETAINED_CONFLICT,) if cve in self.conflicts else ()))


def _metadata_value(value):
    """Only bounded SQLite metadata reaches identity encoding, including on refusal."""
    if value is None or type(value) in (str, int):
        return value
    if type(value) is bytes:
        return {'storage': 'blob', 'hex': value.hex()}
    if type(value) is float:
        return {'storage': 'real', 'hex': value.hex()}
    return {'storage': 'unsupported'}


def _bounded(entries, budget: Budget) -> None:
    """Bound decoded structure before Pydantic allocates the richer context records."""
    nodes = cards = refs = 0
    for entry in entries:
        # The shared multi-row reader is permissive; its checksum does not make
        # duplicate object members unambiguous. Validate the bounded original.
        body = strict_json(entry.body_json)
        if not isinstance(body, dict):
            raise _Unavailable('a retained context has no object body')
        cards += len(body.get('context', {}).get('cards', ())) if isinstance(body.get('context'), dict) else 0
        refs += len(body.get('card_facts', ())) if isinstance(body.get('card_facts', ()), (list, tuple)) else 0
        if cards > MAX_CARDS or refs > MAX_REFS:
            raise _Unavailable('retained context exceeds the card or field-reference limit')
        stack = [(body, 0)]
        while stack:
            value, depth = stack.pop()
            nodes += 1
            budget.tick()
            if nodes > MAX_NODES or depth > MAX_DEPTH:
                raise _Unavailable('retained context exceeds the structure limit')
            children = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
            if len(children) + len(stack) + nodes > MAX_NODES:
                raise _Unavailable('retained context exceeds the structure limit')
            stack.extend((child, depth + 1) for child in children)


def _key(bundle: ContextBundle) -> str:
    return context_key(investigation_id=bundle.investigation_id, base_revision=bundle.base_revision,
                       edge_set_digest=bundle.edge_set_digest, sources=bundle.sources,
                       rules_digest=bundle.rules_digest, lexicon_digest=bundle.lexicon_digest,
                       older_sha=bundle.older_sha, newer_sha=bundle.newer_sha, scope_id=bundle.scope_id,
                       context=bundle.context)


def _fields(bundle: ContextBundle, budget: Budget) -> None:
    sources = {s.doc_id: s for s in bundle.sources}
    if len(sources) != len(bundle.sources) or any(
            source.doc_id != domain_id('kbc.source', 1, {'kind': source.kind, 'sha256': source.sha256})
            for source in bundle.sources):
        raise _Unavailable('a retained source document identity is inconsistent')
    if bundle.context.cards and not bundle.card_facts:
        raise _Unavailable('the retained context has no exact field bindings; legacy evidence stays unknown')
    by_cve = {}
    for ref in bundle.card_facts:
        by_cve.setdefault(ref.cve, []).append(ref)
    for card in bundle.context.cards:
        budget.check()
        by_doc = {}
        for ref in by_cve.get(card.cve, ()):
            by_doc.setdefault(ref.doc_id, []).append(ref)
        if len(by_doc) > MAX_SOURCES:
            raise _Unavailable('a retained card exceeds the advisory source limit')
        for group in by_doc.values():
            cve_refs = [r for r in group if r.field == 'cve']
            if len(cve_refs) != 1 or any(getattr(card, field) is not None and not any(
                    r.field == field for r in group) for field in FIELDS):
                raise _Unavailable('a retained source lacks a complete CVE field binding')
            match = _CVE_POINTER.fullmatch(cve_refs[0].pointer)
            if match is None:
                raise _Unavailable('a retained field has an unsupported original JSON location')
            native = match[1] is not None
            base = match[1] or match[2]
            patterns = ({'cve': re.escape(base) + '/CVE', 'title': re.escape(base) + '/Title/Value',
                         'stated_cwe': re.escape(base) + r'/CWE/[0-9]+/ID'} if native else
                        {'cve': re.escape(base) + '/cve', 'title': re.escape(base) + '/title',
                         'stated_cwe': re.escape(base) + '/cwe/id'})
            if any(r.field not in patterns or re.fullmatch(patterns[r.field], r.pointer) is None for r in group):
                raise _Unavailable('a retained field is not bound to its original CVE field location')


def missing_card_reason(row: str, *, coverage: str, product: bool) -> str:
    """The reason for a CVE without a card, from what its context records: a row of `_ROW_WORDS`, the coverage of
    its search (`coverage_state`) and whether a product was selected. Pure; true for every state in the truth
    table of the spec, which is also what a context of an earlier build can mean by the same record."""
    if coverage == 'nothing' and row in ('no-row', 'none'):
        return NOTHING_CHECKED
    return _ROW_WORDS[row].format(product=' for the selected product' if product else '') + _COVERAGE_WORDS[coverage]


def coverage_state(records: Sequence[Coverage]) -> str:
    """What the recorded search says about the documents it was to check: all (`complete`), some (`partial`) or none
    (`nothing`) of them were checked, or the record does not tell (`unrecorded`, as in a context without one)."""
    if not records or any(c.state == 'unknown_scope' for c in records):
        return 'unrecorded'
    if all(c.is_complete for c in records):
        return 'complete'
    if all(c.state == 'not_searched' for c in records):
        return 'nothing'
    left = {i for c in records for i in c.requested_ids} - {i for c in records for i in c.inspected_ids}
    return 'partial' if left else 'unrecorded'


def _row(code: str | None, words: str) -> str | None:
    """What one line about a CVE without a card records; None for a CVE that is only mentioned in advisory text,
    which was never selected. The KB feature owns the words, so they are read by their structure, and a line that
    this build does not know is no statement about a fix row."""
    if code is not None:
        return {'CARD_FACT_SOURCE_MISSING': 'unplaced', 'SOURCE_STATUS_CONFLICT': 'conflict'}.get(code, 'none')
    if _MENTIONED in words:
        return None
    return ('disputed' if _EVERY_ROW_DISPUTED.match(words) else 'kb-disputed' if _KB_ROW_DISPUTED.match(words) else
            'no-row' if _NO_FIX_ROW.match(words) else 'none')


def _named(head: ContextBundle) -> tuple[dict[str, str], set[str]]:
    """What this context records about the CVEs it names: CVE -> row for each one without a card, and the CVEs with a
    status conflict that such a row does not state, for example because the CVE has a card."""
    have = {card.cve for card in head.context.cards}
    found = {head.lead.value: 'none'} if head.lead.kind == 'cve' and head.lead.value not in have else {}
    conflicts = set()
    for line in head.context.unknowns:
        if (match := _CVE_LINE.match(line)) is None:
            continue
        code, cve, words = match.groups()
        row = _row(code, words)
        if row == 'conflict':
            conflicts.add(cve)
        if row is not None and cve not in have:
            found[cve] = min(found.get(cve, 'none'), row, key=_ROWS.index)
    return found, {cve for cve in conflicts if found.get(cve) not in _DISPUTES}


def _heads(entries, project, budget: Budget) -> ContextSnapshot:
    """The current contexts without a digest: one head per investigation, the card used for each CVE, and the
    CVEs that have none."""
    groups: dict[str, list[ContextBundle]] = {}
    sides = {a.side: a.sha256 for a in project.artifacts}
    for entry in entries:
        budget.check()
        bundle = ContextBundle.model_validate_json(entry.body_json)
        expected_id = 'kb-context:' + bundle.context_key
        if (entry.kind != 'kb-context' or entry.id != expected_id or entry.guard.project_id != project.id
                or entry.guard.run_id != 'kb' or entry.guard.input_digest != expected_id
                or _SHA.fullmatch(entry.guard.raw_sha256) is None
                or type(entry.project_revision) is not int or not 0 <= entry.project_revision <= project.revision):
            raise _Unavailable('a retained context row does not belong to this project and context identity')
        if entry.status != 'ok' or entry.stale:
            raise _Unavailable('a retained context is failed or explicitly stale; older cards are withheld')
        uuid.UUID(bundle.investigation_id)
        groups.setdefault(bundle.investigation_id, []).append(bundle)
    selected, withdrawn = [], set()
    for _investigation, versions in sorted(groups.items()):
        revision = max(b.base_revision for b in versions)
        newest = [b for b in versions if b.base_revision == revision]
        if len(newest) != 1:
            raise _Unavailable('retained contexts have divergent heads at the same investigation revision')
        head = newest[0]
        if head.context_key != _key(head):
            raise _Unavailable('a retained context key does not match its recorded inputs')
        if (head.older_sha, head.newer_sha) != (sides.get('older'), sides.get('newer')):
            raise _Unavailable('the newest retained context belongs to another ordered file pair')
        _fields(head, budget)
        current = {card.cve for card in head.context.cards}
        withdrawn.update({card.cve for b in versions for card in b.context.cards} - current)
        selected.append(head)
    # A project does not retain enough revision metadata to order competing monthly snapshots.
    # Refuse ambiguity rather than treating digest order as publication chronology.
    revisions: dict[tuple[str, str], set[str]] = {}
    cards = {}
    left_out: dict[str, dict[str, int]] = {}  # CVE -> reason -> its place in the order of `_ROWS`
    conflicts, disagree = set(), set()
    for bundle in selected:
        for source in bundle.sources:
            if source.kind == 'cvrf-month' and source.release_id:
                revisions.setdefault((source.kind, source.release_id), set()).add(source.sha256)
        named, unstated = _named(bundle)
        conflicts |= unstated
        coverage = coverage_state(bundle.context.coverage)
        for cve, row in named.items():
            reason = missing_card_reason(row, coverage=coverage, product=bundle.scope_id is not None)
            left_out.setdefault(cve, {})[reason] = _ROWS.index(row)
        for card in bundle.context.cards:
            if card.cve in withdrawn:
                continue
            value = card.title, card.stated_cwe, card.severity_context
            if cards.setdefault((card.cve, card.source_kind), value) != value:
                if card.source_kind == 'cvrf':
                    raise _Unavailable('current retained CVRF cards disagree; their claims are withheld')
                disagree.add(card.cve)
    if any(len(shas) > 1 for shas in revisions.values()):
        raise _Unavailable('retained monthly source revisions cannot be ordered from the project context')
    # CVRF first, as in the KB feature; a CSAF card is used only for a CVE without one.
    used = {cve: kind for cve, kind in sorted(cards) if kind == 'csaf' and cve not in disagree}
    used |= {cve: kind for cve, kind in cards if kind == 'cvrf'}
    for cve in disagree - set(used):
        left_out.setdefault(cve, {})[CARDS_DISAGREE] = len(_ROWS)
    reasons = sorted((cve, place, reason) for cve, found in left_out.items() for reason, place in found.items())
    return ContextSnapshot(bundles=tuple(selected), withdrawn=tuple(sorted(withdrawn)),
                           cards=tuple(sorted(used.items())), conflicts=tuple(sorted(conflicts)),
                           left_out=tuple((cve, reason) for cve, _place, reason in reasons))


def capture(service, enrichment, *, project=None, budget: Budget | None = None) -> ContextSnapshot:
    """Bounded owner-thread read; the immutable result is also the current-input comparison seam.

    All-context identity is deliberately conservative. A corrupt/ambiguous row
    withholds the fallback instead of silently selecting an older or convenient prefix.
    No source object, workspace, second project or external process is opened.
    """
    budget = budget or Budget.after(None, check_every=64)
    budget.check()
    project = service.project if project is None else project
    sides = {a.side: a.sha256 for a in project.artifacts}
    identity = {'project': project.id, 'older': sides.get('older'), 'newer': sides.get('newer')}
    try:
        if 'enrichment_entries' not in enrichment._tables():
            return ContextSnapshot()
        columns = (*_TEXT_COLUMNS, *_INTEGER_COLUMNS)
        types = ','.join(f'typeof({column})' for column in columns)
        row_bytes = '+'.join(f'length(CAST({column} AS BLOB))' for column in columns)
        metadata = enrichment._db.execute(
            f'SELECT substr(id,1,160),length(id),length(CAST(body AS BLOB)),substr(body_sha256,1,65),'
            f'{types},{row_bytes} '
            'FROM enrichment_entries WHERE kind=? ORDER BY id LIMIT ?', ('kb-context', MAX_ROWS + 1)).fetchall()
        if not metadata:
            return ContextSnapshot()
        # Preserve valid-row identity; never pass BLOB/real/NULL type accidents into
        # the shared body reader or an exception-path identity payload.
        identity['rows'] = [tuple(_metadata_value(value) for value in row[:4]) for row in metadata]
        if len(metadata) > MAX_ROWS:
            raise _Unavailable('retained context exceeds the row or byte limit')
        if any(row[4:-1] != _STORAGE_CLASSES or type(row[0]) is not str or type(row[1]) is not int
               or type(row[2]) is not int or type(row[3]) is not str or type(row[-1]) is not int for row in metadata):
            raise _Unavailable('a retained context has invalid SQLite storage classes; older cards are withheld')
        if sum(row[-1] for row in metadata) > MAX_BYTES:
            raise _Unavailable('retained context exceeds the row or byte limit')
        corrupt = []
        entries = enrichment.entries('kb-context', on_corrupt=corrupt.append)
        budget.check()
        identity['corrupt'] = tuple(sorted(hashlib.sha256(s.encode()).hexdigest() for s in corrupt))
        if corrupt or len(entries) != len(metadata):
            raise _Unavailable('a retained context failed row integrity; older cards are withheld')
        if sum(len(e.body_json.encode()) for e in entries) > MAX_BYTES:
            raise _Unavailable('retained context exceeds the byte limit')
        identity['guards'] = [(e.id, e.guard.project_id, e.guard.run_id, e.guard.raw_sha256,
                               e.guard.input_digest, e.project_revision, e.status, e.stale)
                              for e in sorted(entries, key=lambda e: e.id)]
        _bounded(entries, budget)
        found = _heads(entries, project, budget)
        identity['state'] = 'available'
        notes = ('A newer retained context withdrew earlier CVE cards; older copies do not restore them.',
                 ) if found.withdrawn else ()
        return replace(found, digest=domain_id('pilot-kb-context', 1, identity), warnings=notes)
    except (EnrichmentError, sqlite3.Error, ValueError, TypeError, RecursionError, _Unavailable) as exc:
        reason = str(exc) if isinstance(exc, _Unavailable) else 'a retained context failed validation'
        identity['state'] = 'unavailable'
        identity['reason'] = reason
        return ContextSnapshot(digest=domain_id('pilot-kb-context', 1, identity),
                               warnings=(reason + '; CVRF evidence is unknown.',), unavailable=True)


def available_cves(snapshot: ContextSnapshot, csaf_cves: Iterable[str], *, csaf_readable: bool = True
                   ) -> tuple[str, ...]:
    """The identical universe for localization and current-input subset comparison.

    An unreadable CSAF universe cannot authorize a fallback that might override a
    lost negative or withdrawn statement. Valid CSAF remains independently usable.
    """
    return tuple(sorted(set(csaf_cves) | (set(snapshot.cves) if csaf_readable else set())))


def fallback_facts_ids(snapshot: ContextSnapshot, csaf_cves: Iterable[str], selected: Iterable[str], *,
                       csaf_readable: bool = True
                       ) -> tuple[str, ...]:
    """Exact recorded source SHA values for the admitted subset, excluding every CSAF overlap."""
    if not csaf_readable:
        return ()
    names = set(selected) - set(csaf_cves)
    use = {cve: kind for cve, kind in snapshot.cards if cve in names}
    found = {ref.source_sha256 for b in snapshot.bundles for ref in b.card_facts
             if use.get(ref.cve) == ref.source_kind and ref.field == 'cve'}
    if len(found) > MAX_SOURCES:
        raise PilotError('PT-PILOT-LIMIT', 'Retained KB context exceeds the advisory source limit',
                         reason='advisory-sources')
    return tuple(sorted(found))


@dataclass(frozen=True, slots=True)
class _RuleView:
    hypotheses: HypothesisSet
    anchors: AnchorSet


def _prepare(snapshot: ContextSnapshot, cve: str, budget: Budget):
    kind = dict(snapshot.cards)[cve]
    found = [(b, card) for b in snapshot.bundles for card in b.context.cards if card.cve == cve]
    cards = [(bundle, card) for bundle, card in found if card.source_kind == kind]
    card = cards[0][1]  # capture already rejected disagreeing current cards
    other = any(c.stated_cwe and card.stated_cwe and c.stated_cwe != card.stated_cwe for _b, c in found)
    refs = tuple(sorted({ref for bundle, _card in cards for ref in bundle.card_facts if ref.cve == cve},
                        key=fact_key))
    rules = IntelligenceRules()
    budget.check()
    profile, hypotheses = rules.interpret(card, refs)
    observations = {}
    for source_id in sorted({r.source_sha256 for r in refs}):
        budget.check()
        per_source = tuple(r for r in refs if r.source_sha256 == source_id)
        stated, _ = rules.interpret(card, per_source)
        for observation in advisory._cwe_observations(
                cve, stated, noun=f'retained {kind.upper()} card', ref_kind=f'{kind}-card-fact',
                owner=lambda _pointer, sha=source_id: sha, registry=advisory._REGISTRY):
            observations[observation.obs_id] = observation
    source_ids = tuple(sorted({r.source_sha256 for r in refs}))
    summary = ApplicabilitySummary(older='unknown', newer='unknown', older_mapping='unknown', newer_mapping='unknown')
    notes = (RECORDED, NO_LOCALITY, advisory.NO_APPLICABILITY, *((OTHER_CWE,) if other else ()),
             *(note for b, _c in cards for note in (*b.context.unknowns, *b.context.limitations)),
             *profile.disagreements, *profile.limitations, *hypotheses.unknowns, *hypotheses.limitations)
    result = advisory.AdvisoryContext(
        cve=cve, gate='unverified', applicability=summary, cwe=advisory.cwe_summary(profile),
        source_ids=source_ids, facts_ids=source_ids, hypotheses=hypotheses.hypotheses, anchors=(),
        observations=tuple(observations[k] for k in sorted(observations)),
        limitations=advisory._bounded_notes(notes))
    return _RuleView(hypotheses, AnchorSet(cve=cve, limitations=(NO_LOCALITY,))), result


class ProjectAdvisorySource:
    """Loaded CSAF plus the retained KB cards as fallback. No I/O after construction; CSAF wins every overlap.

    `stored` is every CVE the project's CSAF advisories list, when `csaf` was narrowed to a selection."""

    def __init__(self, csaf: advisory.StoredAdvisorySource, snapshot: ContextSnapshot,
                 selected: Sequence[str], *, stored: Iterable[str] = (), budget: Budget | None = None):
        self.csaf, self.snapshot = csaf, snapshot
        covered = {*csaf.cves(), *stored, *snapshot.cves}
        self._without_card = tuple((cve, reason) for cve, reason in snapshot.left_out if cve not in covered)
        readable = csaf.status().state not in ('failed', 'partial')
        self._cves = tuple(sorted(set(selected) & set(available_cves(snapshot, csaf.cves(),
                                                                   csaf_readable=readable))))
        self._budget = budget or Budget.after(None, check_every=64)
        self._prepared = {}
        self.kb_link_digest = snapshot.digest
        self.gate_version = advisory.ADVISORY_GATE_VERSION
        self._facts_ids = tuple(sorted(set(csaf.facts_ids()) | set(
            fallback_facts_ids(snapshot, csaf.cves(), self._cves, csaf_readable=readable))))
        if len(self._facts_ids) > MAX_SOURCES:
            raise PilotError('PT-PILOT-LIMIT', 'Combined advisory context exceeds the source limit',
                             reason='advisory-sources')

    def cves(self) -> tuple[str, ...]:
        return self._cves

    def facts_ids(self) -> tuple[str, ...]:
        return self._facts_ids

    def _fallback(self, cve):
        if cve not in self._prepared:
            self._prepared[cve] = _prepare(self.snapshot, cve, self._budget)
        return self._prepared[cve]

    def report(self, cve):
        if cve not in self._cves:
            return None
        return self.csaf.report(cve) if cve in self.csaf.cves() else self._fallback(cve)[0]

    def context(self, cve: str, *, assume_applies: bool = False) -> advisory.AdvisoryContext:
        if cve not in self._cves:
            raise PilotError('PT-PILOT-NOTFOUND', 'No usable current advisory context lists this CVE',
                             reason='cve-not-stored')
        if cve in self.csaf.cves():
            result = advisory.context_from_report(self.csaf.report(cve), assume_applies=assume_applies)
            notes = (CSAF_FIRST,) if cve in self.snapshot.cves else ()
        else:
            result = self._fallback(cve)[1]
            notes = advisory._assumption_notes(result.applicability, assume_applies)
            result = replace(result, gate=advisory.cve_gate(result.applicability, assumed=assume_applies))
        return replace(result, limitations=advisory._bounded_notes((
            *notes, *self.snapshot.notes(cve), *result.limitations, *self.snapshot.warnings)))

    def status(self) -> ChannelStatus:
        state = self.csaf.status()
        if self.snapshot.digest is None:
            return state
        usable = bool(self._cves)
        lost = self.snapshot.unavailable or state.state in ('failed', 'partial')
        if self._without_card and not lost:
            (cve, reason), *more = self._without_card
            count = len({name for name, _reason in self._without_card})
            if more:
                cve, reason = cve if count == 1 else f'{count} CVEs', 'the limitations give the reasons'
            withdrew = bool(self.snapshot.warnings)
            return ChannelStatus(channel='advisory',
                                 state='partial' if usable else 'failed' if withdrew else 'not-run',
                                 reason=CHANNEL_REASON.format(cve=cve, reason=reason))
        if lost or self.snapshot.warnings:
            return ChannelStatus(channel='advisory', state='partial' if usable else 'failed',
                                 reason='some retained advisory context could not be used; missing evidence is unknown')
        return ChannelStatus(channel='advisory', state='available' if usable else 'not-run',
                             reason=None if usable else 'no eligible advisory context is retained')

    def limitations(self) -> tuple[str, ...]:
        """One bounded line per reason for the CVEs a retained context names and no advisory covers, and one for the
        recorded conflicts of CVEs that have no context in this run to state them."""
        lines = []
        for reason in dict.fromkeys(reason for _cve, reason in self._without_card):
            cves = [cve for cve, why in self._without_card if why == reason]
            who = ('The retained KB context names' if len(self.snapshot.bundles) == 1 else
                   'A retained KB context names' if len(cves) == 1 else 'The retained KB contexts name')
            for named in range(NAMED_IN_NOTE, -1, -1):  # an assessment cuts a longer line, and with it the caution
                count, names = _counted(cves, named)
                line = (f'{who} {count} without a usable advisory card{f" ({names})" if names else ""}: {reason}. '
                        f'No lead for {"it" if len(cves) == 1 else "them"}; that is unknown, not a negative '
                        'result.')
                if len(line) <= DEFAULT_LIMITS.p05_text_chars:
                    break
            lines.append(line)
        if left := [cve for cve in self.snapshot.conflicts if cve not in self._cves]:
            count, names = _counted(left)
            lines.append(f'Retained KB documents disagree about a vendor fix row of {count} ({names}).')
        return tuple(lines)


def _counted(cves: Sequence[str], named: int = NAMED_IN_NOTE) -> tuple[str, str]:
    more = f' and {len(cves) - named} more' if named and len(cves) > named else ''
    return ONE if len(cves) == 1 else f'{len(cves)} CVEs', ', '.join(cves[:named]) + more
