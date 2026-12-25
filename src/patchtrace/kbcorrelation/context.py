"""Documentary context of an investigation (KB-integration-plan 7.2 `ContextReport`, 7.4 keys; slice K3). Pure.

The context records what advisory documents state about the CVEs of a lead (title, vendor-stated CWE with its source
kind, the curated hypothesis a stated CWE implies) and what could not be checked (applicability to the two files,
KEV, product mapping). It never claims that a changed function addresses a vulnerability.

``ContextBundle`` is the persisted body of a ``kb-context:<context_key>`` row. The CWE profile and hypotheses come
from the reused ``intelligence`` rules through the :class:`RulesPort` that ``wiring`` binds; a CVRF-only CVE has no
``intelligence/1`` report (that needs a CSAF source), so the profile and hypothesis set travel beside the
``ContextReport`` instead of inside it.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, Protocol

from pydantic import Field, model_validator

from ..intelligence.contracts import CweProfile, HypothesisSet
from .card_provenance import FIELDS, CardFactRef, bind_consensus, fact_key
from .contracts import (
    CONTRACT,
    ContextReport,
    Contract,
    Coverage,
    CveCard,
    KbCveEdge,
    Lead,
    Record,
    SearchScope,
    Sha256,
    Short,
    Uuid,
    domain_id,
)
from .index import Lookup, ReverseIndex, named_docs
from .products import clean_text, scope_for
from .saved_scope import resolve as saved_scope
from .sources.importer import ImportedDocument

BUNDLE_VERSION = 1
CONTEXT_KEY_VERSION = 3  # New field attribution; old bundles remain readable as recorded.
HOOKS = ('kb.meaning.coverage', 'kb.meaning.hypothesis', 'kb.meaning.kev', 'kb.meaning.relation',
         'kb.next.run_comparison')
LIMITATION = ('The context records what advisory documents state and which checks could not be made; it does not '
              'show that any changed function addresses a vulnerability.')
APPLICABILITY = 'unknown (no loaded document states applicability to these two files)'
#: Before the source list, so a reader that cuts the text (the Leads chip keeps 500 characters) still shows it.
VENDOR_STATEMENT = ('a vendor statement about products tied to the recorded SHA-256 of each file (a candidate mapping, '
                    'not verified), not proof that any changed function is the fix')
#: ``AdvisoryPort.report_for`` bound to the two files: (CVE, the revisions of its advisories, replaced SHA-256s).
ReportFor = Callable[[str, Sequence[ImportedDocument], Collection[str]], Mapping[str, Any]]
STATED_CONFLICTS = ('CARD_FACT_CONFLICT:', 'CARD_SOURCE_CONFLICT:', 'SOURCE_STATUS_CONFLICT:')
_VULN = re.compile(r'^(/vulnerabilities/[0-9]+)')


class RulesPort(Protocol):
    """The reused CWE classifier and hypothesis rules (``intelligence``), bound by ``wiring``."""
    rules_digest: str
    lexicon_digest: str

    def interpret(self, card: CveCard, facts: tuple[CardFactRef, ...]) -> tuple[CweProfile, HypothesisSet]: ...


class SourceDigest(Record):
    doc_id: Sha256
    sha256: Sha256
    kind: Short
    release_id: Short | None = None


class ContextBundle(Contract):
    context_key: Sha256
    investigation_id: Uuid
    base_revision: Annotated[int, Field(ge=1)]
    lead: Lead
    scope_id: Sha256 | None = None
    pair_id: Sha256 | None = None
    older_sha: Sha256 | None = None
    newer_sha: Sha256 | None = None
    edge_set_digest: Sha256
    rules_digest: Sha256
    lexicon_digest: Sha256
    sources: tuple[SourceDigest, ...] = ()
    context: ContextReport
    cwe_profiles: tuple[CweProfile, ...] = ()
    hypotheses: tuple[HypothesisSet, ...] = ()
    card_facts: tuple[CardFactRef, ...] = ()  # Absent in legacy bundles; never backfill invented provenance.

    @model_validator(mode='after')
    def _same_cves(self):
        cves = [c.cve for c in self.context.cards]
        if [p.cve for p in self.cwe_profiles] != cves or [h.cve for h in self.hypotheses] != cves:
            raise ValueError('profiles and hypotheses must follow the cards, one each')
        if self.card_facts:
            sources = {s.doc_id: s for s in self.sources}
            cards = {c.cve: c for c in self.context.cards}
            if tuple(sorted(set(self.card_facts), key=fact_key)) != self.card_facts:
                raise ValueError('card facts must be unique and canonical')
            for ref in self.card_facts:
                card, source = cards.get(ref.cve), sources.get(ref.doc_id)
                if card is None or source is None or card.source_kind != ref.source_kind \
                        or source.sha256 != ref.source_sha256 or getattr(card, ref.field) != ref.value \
                        or source.kind != ('cvrf-month' if ref.source_kind == 'cvrf' else 'csaf'):
                    raise ValueError('card fact must match its displayed value and retained source')
            for card in cards.values():
                for field in FIELDS:
                    if getattr(card, field) is not None and not any(r.cve == card.cve and r.field == field
                                                                 for r in self.card_facts):
                        raise ValueError('displayed advisory field has no source reference')
            for profile, hypotheses in zip(self.cwe_profiles, self.hypotheses, strict=True):
                refs = [r for r in self.card_facts if r.cve == profile.cve and r.field != 'cve']
                pointers = {r.pointer for r in refs}
                used = {p for item in profile.classifications for p in item.pointers}
                hits = [h for item in profile.classifications for h in item.hits]
                used.update(h.pointer for h in (*hits, *profile.negated_hits, *profile.effect_hits))
                if not used <= pointers:
                    raise ValueError('classification pointer has no card field source')
                expected = ('explicit-csaf-cwe' if cards[profile.cve].source_kind == 'csaf'
                            else 'explicit-advisory-cwe')
                for item in profile.classifications:
                    if item.basis.startswith('explicit-') and (item.basis != expected or not any(
                            r.field == 'stated_cwe' and r.value == item.cwe_id and r.pointer in item.pointers
                            for r in refs)):
                        raise ValueError('explicit classification lacks its stated CWE source')
                classified = {(item.cwe_id, item.basis) for item in profile.classifications}
                if any((item.cwe_id, item.basis) not in classified for item in hypotheses.hypotheses):
                    raise ValueError('hypothesis lacks its source-bound classification')
        return self


def context_key(*, investigation_id: str, base_revision: int, edge_set_digest: str, sources: Sequence[SourceDigest],
                rules_digest: str, lexicon_digest: str, older_sha: str | None, newer_sha: str | None,
                scope_id: str | None, context: ContextReport | None = None) -> str:
    """Plan 7.4 context key; ``kev_snapshot_sha`` is None until the KEV adapter (K8) loads a snapshot.

    ``context`` adds what its cards restate from CSAF: superseded documents decide that text and are not sources. A
    context without such a card adds nothing, so its key is the one it always had."""
    restated = {c.cve: c.applicability for c in (context.cards if context else ())
                if c.applicability not in (None, APPLICABILITY)}
    extra = {'csaf_applicability': {'cards': restated, 'unknowns': list(context.unknowns)}} if restated else {}
    return domain_id('kbc.context', CONTEXT_KEY_VERSION, {
        'inv': investigation_id, 'revision': base_revision, 'edge_set_digest': edge_set_digest,
        'advisory_sources': [d.model_dump(mode='json') for d in sorted(sources, key=lambda d: d.doc_id)],
        'rules_digest': rules_digest, 'lexicon_digest': lexicon_digest,
        'kev_snapshot_sha': None, 'older': older_sha, 'newer': newer_sha, 'scope_id': scope_id,
        'versions': {'contract': CONTRACT, 'bundle': BUNDLE_VERSION}, **extra})


def vulnerability_pointer(pointer: str) -> str:
    """The ``/vulnerabilities/N`` prefix of an edge pointer (the item the CVE's text came from), else the root."""
    match = _VULN.match(pointer)
    return match.group(1) if match else '/'


def card_kind(index: ReverseIndex, edge: KbCveEdge) -> str:
    """The card source kind ("cvrf" or "csaf") of the document an edge cites."""
    return 'csaf' if index.get(edge.ref.doc_id).source.kind == 'csaf' else 'cvrf'


@dataclass(frozen=True)
class CardChoice:
    """The cards of one CVE lookup, best first; never the only record of a disagreement (the lookup warns)."""
    cards: tuple[CveCard, ...]
    stating: frozenset[str]  # source kinds with an undisputed fix row in the lookup
    cwe_withheld: bool


def choose_cards(lookup: Lookup, index: ReverseIndex, scope_id: str | None) -> CardChoice:
    """With a selected product, a source that states a fix for it comes before one that does not; then CVRF before
    CSAF. When both state the fix but different CWEs there is no winner: the CWE is withheld from both cards."""
    stating = frozenset(card_kind(index, edge) for edge in lookup.edges)
    cards = sorted(lookup.cards, key=lambda c: (scope_id is not None and c.source_kind not in stating,
                                                c.source_kind != 'cvrf', c.source_kind))
    withheld = len({c.stated_cwe for c in cards if c.stated_cwe and c.source_kind in stating}) > 1
    if withheld:
        cards = [c.model_copy(update={'stated_cwe': None}) if c.source_kind in stating else c for c in cards]
    return CardChoice(tuple(cards), stating, withheld)


def conflict_lines(bundle: ContextBundle, cve: str) -> tuple[str, ...]:
    """The contradictions a stored context records about one CVE, those about its card first."""
    own = [u for u in bundle.context.unknowns if u.startswith(tuple(f'{code} {cve} ' for code in STATED_CONFLICTS))]
    return tuple(sorted(own, key=lambda u: not u.startswith('CARD_')))


def withheld_reason(bundle: ContextBundle, card: CveCard, field: str) -> str | None:
    """Why an empty card field is not the same as an unstated one; None when nothing was withheld."""
    if getattr(card, field) is not None:
        return None
    for line in conflict_lines(bundle, card.cve):
        if (line.startswith('CARD_SOURCE_CONFLICT:') and field == 'stated_cwe') or (
                line.startswith(f'CARD_FACT_CONFLICT: {card.cve} {card.source_kind} ') and field in line):
            return 'withheld, because the sources disagree'
    if any(u.startswith(f'CARD_FACT_SOURCE_MISSING: {card.cve} ') and field in u for u in bundle.context.unknowns):
        return 'withheld, because its place in the source could not be located'
    return None


def unstated_text(card: CveCard) -> str:
    """What an empty field means when nothing was withheld: a statement about this card's source, not the vendor."""
    return f'not stated in the {card.source_kind.upper()} source of this card'


def _conflict_doc_ids(lookup: Lookup) -> set[str]:
    """Both sides of every status conflict: the raw bytes behind a displayed contradiction are kept."""
    return {doc_id for c in lookup.status_conflicts for doc_id in (c.fix.doc_id, *(s.doc_id for s in c.statuses))}


@dataclass(frozen=True)
class _Restated:
    """What a card says about the two files, what stays unknown, and the current documents behind the unknowns."""
    text: str
    unknowns: tuple[str, ...]
    doc_ids: frozenset[str]


def _restate(cve: str, index: ReverseIndex, scope: SearchScope, scope_id: str | None, report_for: ReportFor
             ) -> _Restated | None:
    """The CSAF statements of the saved search about products tied to the two files (KBF-03 s5.3); None when no
    document of the search states one, whatever another document says."""
    documents = index.advisory_revisions(cve, scope)
    if not documents:
        return None
    active, selected = index.active_ids(), index.selected_ids(scope)
    by_sha = {d.source.sha256: d for d in documents}
    answer = report_for(cve, documents, frozenset(sha for sha, d in by_sha.items() if d.doc_id not in active))
    report = answer['applicability']
    if report is None:
        return None
    stated = {(s['source_id'], s['tracking_id'], s['revision'], s['superseded'])
              for side in ('older', 'newer') for s in report[side]['statuses']
              if by_sha[s['source_id']].doc_id in selected}
    if not stated:
        return None
    dropped = {d.doc_id for d in documents if d.doc_id in active and all(c.cve != cve for c in d.cards)}
    unknowns = [clean_text(f'CSAF {text}.') for text in answer['withdrawn']] if dropped else []
    doc_ids, resolutions = set(dropped), []
    for side in ('older', 'newer'):
        resolution, reasons, more = _side(cve, index, scope_id, selected, by_sha, report[side])
        resolutions.append(resolution)
        unknowns += [f'{cve} (CSAF): {side} file: {reason}' for reason in reasons]
        doc_ids |= more
    if resolutions == [report[side]['resolution'] for side in ('older', 'newer')] and any(
            c['kind'] == 'orientation' for c in report['contradictions']):
        unknowns.append(f'{cve} (CSAF): the older file is stated as {resolutions[0].replace("_", " ")} and the newer '
                        'file as affected; check the build order and the product mapping.')
    order = [d.source.sha256 for d in documents]
    names = [f'{clean_text(tracking, 100)} revision {clean_text(revision, 40)}{" (superseded)" if old else ""}'
             for _source, tracking, revision, old in sorted(stated, key=lambda s: (order.index(s[0]), s))]
    assessment = 'unknown' if set(resolutions) == {'unknown'} else 'advisory-claim'
    return _Restated(
        f'{assessment}: older file {resolutions[0]}, newer file {resolutions[1]}; {VENDOR_STATEMENT}; restated from '
        f'CSAF {", ".join(names[:3])}{f" and {len(names) - 3} more" if len(names) > 3 else ""}',
        tuple(unknowns), frozenset(doc_ids))


def _side(cve: str, index: ReverseIndex, scope_id: str | None, selected: frozenset[str],
          by_sha: Mapping[str, ImportedDocument], side: Mapping[str, Any]) -> tuple[str, list[str], set[str]]:
    """(resolution, what is unknown about it, documents to keep) for one file."""
    current = [s for s in side['statuses'] if not s['superseded']]
    outside = [s for s in current if by_sha[s['source_id']].doc_id not in selected]
    if outside:
        names = sorted({f'{clean_text(s["tracking_id"], 100)} revision {clean_text(s["revision"], 40)}'
                        for s in outside})
        more = f' and {len(names) - 2} more' if len(names) > 2 else ''
        return 'unknown', [f'the current statement is outside the saved search ({", ".join(names[:2])}{more}) and was '
                           'not used; repeat the search to include it.'], {by_sha[s['source_id']].doc_id for s in outside}
    resolution = side['resolution']
    if resolution == 'unknown':
        return resolution, ['applicability is unknown.' if side['mappings'] else
                            'no advisory product is tied to its SHA-256, so its applicability is unknown.'], set()
    stated = set()
    for status in current:
        doc_id = by_sha[status['source_id']].doc_id
        stated.add((doc_id, scope_for(doc_id, status['product_id'], status['product_name']).scope_id,
                    status['status_class']))
    dispute = index.disputes(cve, stated)
    against, reasons = {*dispute.opposing, *dispute.both, *dispute.competing, *dispute.rows}, []
    for doc_ids, reason in (
            (dispute.opposing, '{} states the opposite for the same product, and neither statement is resolved.'),
            (dispute.both, '{} lists both a fix and "not affected" for the same product, and neither statement is '
                           'resolved.'),
            (dispute.competing, '{} is another active revision of the same advisory and does not say the same about the '
                                'product; their order is unknown.'),
            (dispute.rows, 'the index disputes a fix row for the same product (documents: {}).')):
        if doc_ids:
            names = named_docs((index.get(doc_id).source.kind, doc_id) for doc_id in doc_ids)
            reasons.append(f'applicability is contradictory; {reason.format(names)}')
    if against:
        resolution = 'contradictory'
    elif resolution in ('contradictory', 'ambiguous'):
        one_status = len({s['status_class'] for s in current if s['status_class']}) == 1
        reasons.append(f'applicability is {resolution}; ' + (
            'a superseded revision stated another status for the same product.' if one_status else
            'the CSAF statements for the products tied to it disagree.'))
    if scope_id is not None and all(product != scope_id for _doc_id, product, _klass in stated):
        reasons.append('the statement is not about the product you selected.')
    return resolution, reasons, against


def build_bundle(*, investigation_id: str, base_revision: int, lead: Lead, cves: Iterable[str], index: ReverseIndex,
                 rules: RulesPort, now: str, coverage: Sequence[Coverage], scope_id: str | None,
                 pair_id: str | None, older_sha: str | None, newer_sha: str | None,
                 mention_only: Iterable[str] = (), scope: SearchScope | None = None,
                 report_for: ReportFor | None = None) -> ContextBundle:
    scope = saved_scope(lead, coverage, index=index, scope=scope)
    cards: list[CveCard] = []
    profiles: list[CweProfile] = []
    hypotheses: list[HypothesisSet] = []
    facts: list[CardFactRef] = []
    docs: dict[str, SourceDigest] = {}
    unknowns: list[str] = ['KEV listing was not loaded, so exploitation status is unknown.']
    if lead.kind in {'pair', 'file'} and scope_id is not None:
        selected = next((scope for scope in index.active_scopes() if scope.scope_id == scope_id), None)
        if selected is not None:
            for ref in selected.source_product_ids:
                source = index.get(ref.doc_id).source
                docs[source.doc_id] = SourceDigest(doc_id=source.doc_id, sha256=source.sha256, kind=source.kind,
                                                   release_id=source.release_id)
        unknowns.append('No KB/CVE was selected; product choice alone does not establish vulnerability attribution.')

    def retain(doc_ids: Iterable[str]) -> None:
        for doc_id in doc_ids:
            source = index.get(doc_id).source
            docs[doc_id] = SourceDigest(doc_id=doc_id, sha256=source.sha256, kind=source.kind,
                                        release_id=source.release_id)

    for cve in sorted(set(cves)):
        lookup = index.lookup_cve(cve, scope=scope, scope_id=scope_id, now=now)
        unknowns.extend(w for w in lookup.warnings if w.startswith(STATED_CONFLICTS))
        retain(lookup.card_doc_ids)
        retain(_conflict_doc_ids(lookup))
        if not lookup.edges:
            product = ' for the selected product' if scope_id is not None else ''
            unknowns.append(f'{cve}: ' + (
                f'every current fix row found{product} in the documents checked is disputed' if lookup.disputed else
                f'no undisputed current fix row was found{product} in the documents checked'
            ) + '; no interpretation was made.')
            continue
        # Do not let an unlocatable XML/duplicate-row card hide a bindable card.
        choice = choose_cards(lookup, index, scope_id)
        bound = None
        missing_by_kind = {}
        for candidate in choice.cards:
            candidate_card, refs, missing = bind_consensus(
                candidate, (index.get(doc_id) for doc_id in lookup.card_doc_ids))
            if candidate_card is not None:
                bound = candidate_card, refs, missing
                break
            missing_by_kind[candidate.source_kind] = missing
        if bound is None:
            details = '; '.join(f'{kind}: {", ".join(fields)}' for kind, fields in sorted(missing_by_kind.items()))
            unknowns.append(f'CARD_FACT_SOURCE_MISSING: {cve} has no JSON-located advisory card; '
                            f'the CVE was left out of the context ({details or "no source card"})')
            continue
        card, refs, missing = bound
        if choice.cwe_withheld:
            unknowns.append(f'{cve}: no CWE is shown, because the sources that state its fix disagree.')
        elif card.stated_cwe and any(w.startswith('CARD_SOURCE_CONFLICT:') for w in lookup.warnings):
            unknowns.append(f'{cve}: the CWE shown is the {card.source_kind} statement; the other source states '
                            'another one.')
        if scope_id is not None and card.source_kind not in choice.stating:
            unknowns.append(f'{cve}: the card comes from a {card.source_kind} source that states no fix for the '
                            'selected product.')
        if missing:
            unknowns.append(f'CARD_FACT_SOURCE_MISSING: {cve} {", ".join(missing)} has no complete JSON '
                            'field provenance; unavailable fields were withheld')
        restated = _restate(cve, index, scope, scope_id, report_for) if report_for else None
        if restated:
            unknowns.extend(restated.unknowns)
            retain(restated.doc_ids)
        shown = card.model_copy(update={'title': clean_text(card.title, 1000) if card.title else None,
                                        'applicability': restated.text if restated else APPLICABILITY})
        profile, hypothesis = rules.interpret(shown, refs)
        cards.append(shown)
        profiles.append(profile)
        hypotheses.append(hypothesis)
        facts.extend(refs)
    if lead.kind == 'kb':  # a disputed row of the KB gives no card, but the analyst must see that it exists
        held = index.lookup_kb(lead.value, scope=scope, scope_id=scope_id, now=now)
        left_out = {e.cve for e in held.disputed} - set(cves)
        unknowns += [w for w in held.warnings if w.startswith('SOURCE_STATUS_CONFLICT:') and w not in unknowns]
        retain(_conflict_doc_ids(held))
        unknowns += [f'{cve} is left out of the context: its {lead.value} row is disputed.'
                     for cve in sorted(left_out)]
    unknowns += [f'{cve} is mentioned in advisory text only and is left out of the context.'
                 for cve in sorted(set(mention_only))]
    unknowns.append('Applicability of the advisory to these two files is unverified until you confirm the product.'
                    if scope_id is None else
                    'The product was chosen by you; no document verifies that these two files belong to it.')
    report = ContextReport(cards=tuple(cards), coverage=tuple(coverage), unknowns=tuple(unknowns),
                           limitations=(LIMITATION,), hooks=HOOKS)
    edge_digest = index.edge_set_digest(scope)
    key = context_key(investigation_id=investigation_id, base_revision=base_revision,
                      edge_set_digest=edge_digest,
                      sources=tuple(docs.values()),
                      rules_digest=rules.rules_digest, lexicon_digest=rules.lexicon_digest, older_sha=older_sha,
                      newer_sha=newer_sha, scope_id=scope_id, context=report)
    return ContextBundle(
        context_key=key, investigation_id=investigation_id, base_revision=base_revision, lead=lead,
        scope_id=scope_id, pair_id=pair_id, older_sha=older_sha, newer_sha=newer_sha,
        edge_set_digest=edge_digest, rules_digest=rules.rules_digest,
        lexicon_digest=rules.lexicon_digest, sources=tuple(sorted(docs.values(), key=lambda d: d.doc_id)),
        context=report, cwe_profiles=tuple(profiles), hypotheses=tuple(hypotheses),
        card_facts=tuple(sorted(facts, key=fact_key)))
