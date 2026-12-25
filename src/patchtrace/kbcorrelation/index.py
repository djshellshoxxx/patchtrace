"""In-memory local reverse index: KB -> CVE -> product scope (KB-integration-plan 7.3, 8.1 `search`; slice K1). Pure.

The index holds :class:`ImportedDocument` results. It answers "which CVEs and product scopes does this KB belong to,
and what was actually checked", nothing more: no file, no fetch, no sqlite (the durable workspace is slice K2; this
class is its in-memory counterpart and the reference for its lookups).

Honest answers:

* every lookup carries a `Coverage` computed against an explicit, finite scope (default: the whole loaded corpus,
  stated as `cached_corpus` with its digest); "not observed" is the strongest negative, and an empty result under
  partial coverage is `partial`, never "this KB has no CVEs";
* `edges` are vendor-remediation / vendor-association rows only. Mention-only rows (a KB named in a known-issue
  text) and disputed rows (a negative product status or a competing revision contradicts the fix) are listed apart;
  neither counts as a fix.
  The negative status may come from another active document: `status_conflicts` then names both;
* a revised document replaces an older one for the same release month (or CSAF tracking id) as the *active*
  revision; the older snapshot stays in the index and is reported as `superseded`, never silently dropped. Revisions
  whose order is unknown (no readable date, or equal dates, and no usable revision number) all stay active, and two
  files of one CSAF revision (equal date and number) are named as such;
* edges are product-scoped: a `scope_id` filter leaves other scopes out and reports how many, with no cross-join.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from .contracts import (
    Coverage,
    CveCard,
    KbCveEdge,
    ProductScope,
    ProductStatus,
    SearchScope,
    SourceRef,
    domain_id,
)
from .ids import canonical_kb, cve_sort_key, is_cve, kb_sort_key
from .products import merge_scopes, safe_label
from .sources.cvrf import DIALECT_MSRC, StatusRow
from .sources.importer import ImportedDocument
from .sources.scope import (
    REVISION_LAG_NOTE,
    STALE_AFTER_DAYS,
    build_coverage,
    corpus_digest,
    coverage_text,
    release_ordinal,
)

REMEDIATION_RELATIONS = ('vendor-remediation', 'vendor-association')
FIX_ROWS = (*REMEDIATION_RELATIONS, 'disputed')  # a disputed row is a fix that its own document contradicts
EXIT_BY_STATUS = {'found': 0, 'not_observed': 4, 'partial': 3, 'not_searched': 3}


@dataclass(frozen=True)
class EdgeGroup:
    """Edges that differ only by source position, shown once (S05); every position stays in ``refs``."""
    kb: str
    cve: str
    scope_id: str
    relation: str
    refs: tuple[SourceRef, ...]
    edge_ids: tuple[str, ...]
    release_ids: tuple[str, ...]
    fixed_builds: tuple[str, ...]
    product_status: ProductStatus | None
    supersedes: tuple[str, ...] = ()  # the union the vendor states in these rows


@dataclass(frozen=True)
class SupersededBy:
    """An update whose vendor rows for one product say that it supersedes the queried KB."""
    kb: str
    scope_id: str
    product: str
    refs: tuple[SourceRef, ...]


@dataclass(frozen=True)
class TimelineEntry:
    doc_id: str
    release_id: str | None
    current_release_date: str | None
    active: bool
    kbs: tuple[str, ...]
    relations: tuple[str, ...]
    status_values: tuple[str, ...]
    date_known: bool = True


@dataclass(frozen=True)
class NegativeStatus:
    """One "not affected" product status and the active document that states it."""
    doc_id: str
    kind: str
    value: str
    pointer: str


@dataclass(frozen=True)
class StatusConflict:
    """A vendor-fix row and the negative statuses other active documents state for the same CVE and product."""
    edge_id: str  # of the disputed row
    kb: str
    cve: str
    scope_id: str
    fix: SourceRef
    fix_kind: str
    statuses: tuple[NegativeStatus, ...]


@dataclass(frozen=True)
class Dispute:
    """The active documents that keep a product statement from being settled, by reason."""
    opposing: tuple[str, ...]  # state the opposite for the same product
    both: tuple[str, ...]  # make the statement, and list both a fix and "not affected" for the product (NEG-08)
    competing: tuple[str, ...]  # other revisions of the same advisory, order unknown, that do not say the same
    rows: tuple[str, ...]  # take part in the dispute of a fix row, and no other field names one of them


@dataclass(frozen=True)
class Lookup:
    query_kind: str  # 'kb' | 'cve'
    query: str
    status: str  # found | not_observed | partial | not_searched
    coverage: Coverage
    edges: tuple[KbCveEdge, ...]
    groups: tuple[EdgeGroup, ...]
    mention_only: tuple[KbCveEdge, ...]
    disputed: tuple[KbCveEdge, ...]
    superseded: tuple[KbCveEdge, ...]
    scopes: tuple[ProductScope, ...]
    excluded: tuple[tuple[str, int], ...]
    cards: tuple[CveCard, ...]
    card_doc_ids: tuple[str, ...]  # exact active documents contributing card consensus, including warnings
    warnings: tuple[str, ...]
    status_conflicts: tuple[StatusConflict, ...] = ()
    superseded_by: tuple[SupersededBy, ...] = ()  # KB lookups only; a vendor statement, never a fix or an order

    @property
    def exit_code(self) -> int:
        return EXIT_BY_STATUS[self.status]

    @property
    def text(self) -> str:
        return coverage_text(self.coverage)


def _label(doc: ImportedDocument) -> str:
    """The id a document carries on the coverage's document axis: its release month, else its document id."""
    return doc.source.release_id or doc.source.doc_id


def _group_key(doc: ImportedDocument) -> tuple:
    s = doc.source
    if s.kind == 'cvrf-month':
        return ('cvrf-month', s.release_id)
    return (s.kind, doc.publisher, doc.tracking_id) if doc.tracking_id else (s.kind, None, s.doc_id)


def _group_label(doc: ImportedDocument) -> str:
    """How a message names the group of revisions a document belongs to: its release month or its tracking id."""
    return doc.source.release_id or safe_label(doc.tracking_id or doc.source.doc_id)


def _known_instant(value: str | None) -> datetime | None:
    """The UTC instant of a stored release timestamp; None when absent or unreadable, which is not "oldest"."""
    try:
        return datetime.fromisoformat(value).astimezone(UTC) if value else None
    except (ValueError, OverflowError):
        return None


def _instant(value: str | None) -> datetime:
    """A sort key only: the earliest instant when absent or unreadable."""
    return _known_instant(value) or datetime.min.replace(tzinfo=UTC)


_VERSION_TEXT = re.compile(r'([0-9]+)(?:\.([0-9]+)\.([0-9]+))?(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?')


def _revision_order(text: str | None) -> tuple[int, ...]:
    """CSAF ``version`` precedence (an integer, or SemVer where a pre-release sorts before its release); text that is
    neither gives no order, ``()``."""
    match = _VERSION_TEXT.fullmatch(text) if text else None
    if match is None:
        return ()
    major, minor, patch, pre = match.groups()
    return int(major), int(minor or 0), int(patch or 0), 0 if pre else 1


def _revision_key(doc: ImportedDocument) -> tuple:
    """Release instant, then revision number, then document id. Instants, not strings: '...00.5Z' sorted before
    '...00Z' and '10:00+05:00' after '08:00Z' as text (issue #105 BUG-KBC-6, audit KBA-03). A total order for counting
    one logical document per group; it puts an unknown date first, so it admits no claim on its own."""
    return (_instant(doc.source.current_release_date), _revision_order(doc.revision), doc.source.doc_id)


def _newest_revisions(docs: list[ImportedDocument]) -> list[ImportedDocument]:
    """The revisions of one group that nothing shows to be replaced: one, or several when their order is unknown.

    The newest release instant wins. Revisions that share it and revisions without a readable instant are then ordered
    by the CSAF revision number, if each of them states one. Snapshots with the same readable instant and the same
    number are one revision to their publisher: one of them stands for it, and lookups say this is not an order."""
    instants = {d.doc_id: _known_instant(d.source.current_release_date) for d in docs}
    newest = max((i for i in instants.values() if i is not None), default=None)
    open_ = [d for d in docs if instants[d.doc_id] in (None, newest)]
    orders = {d.doc_id: _revision_order(d.revision) if d.source.kind == 'csaf' else () for d in open_}
    if not all(orders.values()):
        return open_
    top = [d for d in open_ if orders[d.doc_id] == max(orders.values())]
    return top if any(instants[d.doc_id] is None for d in top) else [max(top, key=_revision_key)]


def _native_revision_ambiguous(docs: list[ImportedDocument]) -> bool:
    if len(docs) < 2 or not any(d.source.dialect == DIALECT_MSRC for d in docs):
        return False
    # An unzoned native time is not an instant. Neither retrieval time, a raw digest, nor an
    # unverified interpretation of RevisionHistory.Number can safely pick the current snapshot.
    if any(d.source.current_release_date is None for d in docs):
        return True
    newest = max(_instant(d.source.current_release_date) for d in docs)
    return sum(_instant(d.source.current_release_date) == newest for d in docs) > 1


def _revision_heads(documents: Iterable[ImportedDocument], *, counting: bool = False) -> frozenset[str]:
    """Logical revision heads within a population; only full-index heads admit current claims.

    ``counting`` names one document per group for a coverage receipt, exactly as receipts have always been written:
    a stored receipt is compared with this count and would be refused if an unknown order changed it."""
    groups: dict[tuple, list[ImportedDocument]] = {}
    for doc in documents:
        groups.setdefault(_group_key(doc), []).append(doc)
    heads = set()
    for docs in groups.values():
        if _native_revision_ambiguous(docs):
            heads.update(d.doc_id for d in docs)
        else:
            heads.update(d.doc_id for d in ([max(docs, key=_revision_key)] if counting else _newest_revisions(docs)))
    return frozenset(heads)


def _card_consensus(docs: Iterable[ImportedDocument], active: frozenset[str], cves: set[str]
                    ) -> tuple[tuple[CveCard, ...], tuple[str, ...], tuple[str, ...]]:
    """Keep agreeing vendor facts by CVE/source kind; never pick a conflicting active snapshot's metadata. The CVRF
    and CSAF cards stay apart, and different stated CWEs are reported with a document of each."""
    groups: dict[tuple[str, str], list[CveCard]] = {}
    stating: dict[tuple[str, str], set[tuple[str, str]]] = {}
    contributors: set[str] = set()
    for doc in docs:
        if doc.doc_id in active:
            for card in doc.cards:
                if card.cve in cves:
                    groups.setdefault((card.cve, card.source_kind), []).append(card)
                    stating.setdefault((card.cve, card.source_kind), set()).add((doc.source.kind, doc.doc_id))
                    contributors.add(doc.doc_id)
    cards, warnings = [], []
    for (cve, kind), group in sorted(groups.items()):
        values = {field: {getattr(card, field) for card in group}
                  for field in ('title', 'stated_cwe', 'severity_context')}
        conflict = [field for field, candidates in values.items() if len(candidates) > 1]
        cards.append(CveCard(cve=cve, source_kind=kind, **{
            field: next(iter(candidates)) if len(candidates) == 1 else None
            for field, candidates in values.items()}))
        if conflict:
            warnings.append(f'CARD_FACT_CONFLICT: {cve} {kind} active source cards disagree on '
                            f'{", ".join(conflict)}; conflicting facts were withheld')
    for cve in sorted({cve for cve, _kind in groups}):
        rows = [card for card in cards if card.cve == cve and card.stated_cwe]
        if len({card.stated_cwe for card in rows}) > 1:
            sides = ', '.join(f'{card.stated_cwe} in {named_docs(stating[cve, card.source_kind], 1)}' for card in rows)
            warnings.append(f'CARD_SOURCE_CONFLICT: {cve} active sources state different CWEs: {sides}')
    return tuple(cards), tuple(warnings), tuple(sorted(contributors))


def named_docs(docs: Iterable[tuple[str, str]], shown: int = 2) -> str:
    """`kind doc_id` of the first documents and the exact number left out; keeps a warning under 500 characters."""
    names = sorted(set(docs))
    more = len(names) - shown
    return ', '.join(f'{kind} {doc_id}' for kind, doc_id in names[:shown]) + (f' and {more} more' if more > 0 else '')


def _status_conflict_warnings(conflicts: Iterable[StatusConflict]) -> tuple[str, ...]:
    """One line per CVE, KB and fixing document; every source position stays in ``Lookup.status_conflicts``."""
    grouped: dict[tuple, list[StatusConflict]] = {}
    for item in conflicts:
        grouped.setdefault((cve_sort_key(item.cve), kb_sort_key(item.kb), item.fix.doc_id), []).append(item)
    out = []
    for _key, items in sorted(grouped.items()):
        first = items[0]
        against = named_docs((s.kind, s.doc_id) for item in items for s in item.statuses)
        out.append(f'SOURCE_STATUS_CONFLICT: {first.cve} {first.kb}: a vendor fix in {first.fix_kind} '
                   f'{first.fix.doc_id}, but not affected in {against}, for {len({i.scope_id for i in items})} '
                   'product scope(s); disputed, not presented as a fix')
    return tuple(out)


def _supersedence(rows: Iterable[KbCveEdge], kb: str, names: dict[str, str]
                  ) -> tuple[tuple[SupersededBy, ...], tuple[str, ...]]:
    """Which updates the rows say supersede ``kb``, per product, and a warning per contradictory cycle through it.
    Products are never joined: opposite statements for two products are not a cycle."""
    refs: dict[tuple[str, str], set[SourceRef]] = {}
    newer: dict[str, dict[str, set[str]]] = {}  # scope -> KB -> the KBs that supersede it
    older: dict[str, dict[str, set[str]]] = {}
    for edge in rows:
        for other in edge.supersedes:
            newer.setdefault(edge.scope_id, {}).setdefault(other, set()).add(edge.kb)
            older.setdefault(edge.scope_id, {}).setdefault(edge.kb, set()).add(other)
            if other == kb:
                refs.setdefault((edge.kb, edge.scope_id), set()).add(edge.ref)

    def reached(graph: dict[str, set[str]]) -> set[str]:
        seen, todo = set(), [kb]
        while todo:
            for item in graph.get(todo.pop(), set()) - seen:
                seen.add(item)
                todo.append(item)
        return seen

    found = tuple(SupersededBy(by, scope, names.get(scope, ''), tuple(sorted(items, key=lambda r: (r.doc_id, r.pointer))))
                  for (by, scope), items in sorted(refs.items(), key=lambda i: (kb_sort_key(i[0][0]), i[0][1])))
    cycles: dict[tuple[str, ...], int] = {}
    for scope in {item.scope_id for item in found}:
        members = reached(newer[scope]) & reached(older.get(scope, {}))
        if members:
            key = tuple(sorted(members, key=kb_sort_key))
            cycles[key] = cycles.get(key, 0) + 1
    return found, tuple(
        f'SUPERSEDENCE_CYCLE: the vendor rows say that {", ".join(kbs[:10])}'
        f'{f" and {len(kbs) - 10} more" if len(kbs) > 10 else ""} supersede each other for {count} product scope(s); '
        'no order is derived' for kbs, count in sorted(cycles.items()))


def distinct_groups(edges: Iterable[KbCveEdge]) -> tuple[EdgeGroup, ...]:
    grouped: dict[tuple, list[KbCveEdge]] = {}
    for edge in edges:
        grouped.setdefault((edge.kb, edge.cve, edge.scope_id, edge.relation), []).append(edge)
    out = []
    for (kb, cve, scope_id, relation), items in grouped.items():
        items.sort(key=lambda e: (e.ref.doc_id, e.ref.pointer))
        statuses = sorted((e.product_status for e in items if e.product_status),
                          key=lambda s: (s.value, s.pointer))
        out.append(EdgeGroup(
            kb=kb, cve=cve, scope_id=scope_id, relation=relation, refs=tuple(e.ref for e in items),
            edge_ids=tuple(e.edge_id for e in items),
            release_ids=tuple(sorted({e.release_id for e in items if e.release_id})),
            fixed_builds=tuple(sorted({e.fixed_build for e in items if e.fixed_build})),
            product_status=statuses[0] if statuses else None,
            supersedes=tuple(sorted({kb for e in items for kb in e.supersedes}, key=kb_sort_key))))
    return tuple(sorted(out, key=lambda g: (cve_sort_key(g.cve), kb_sort_key(g.kb), g.scope_id, g.relation)))


class ReverseIndex:
    """A set of imported documents with scope-aware lookups. Adding the same document twice changes nothing."""

    def __init__(self) -> None:
        self._docs: dict[str, ImportedDocument] = {}
        self._negatives: tuple[frozenset[str], dict[tuple[str, str], tuple[NegativeStatus, ...]]] | None = None
        self._conflicts: tuple[frozenset[str], tuple[dict[tuple, frozenset[str]], dict[tuple, str]]] | None = None

    # ------------------------------------------------------------------------------------------ contents

    def add(self, doc: ImportedDocument) -> bool:
        """Add a document; False when this exact document (kind and SHA-256) is already present."""
        if doc.doc_id in self._docs:
            return False
        self._docs[doc.doc_id] = doc
        self._negatives = self._conflicts = None
        return True

    def get(self, doc_id: str) -> ImportedDocument | None:
        return self._docs.get(doc_id)

    @property
    def documents(self) -> tuple[ImportedDocument, ...]:
        def key(d: ImportedDocument):
            s = d.source
            order = release_ordinal(s.release_id) if s.release_id else -1
            return (s.kind, order, s.current_release_date or '', s.doc_id)
        return tuple(sorted(self._docs.values(), key=key))

    def active_ids(self) -> frozenset[str]:
        """The newest revision of each group; revisions whose order is unknown all remain active, never hash-ordered."""
        return _revision_heads(self._docs.values())

    def _revision_conflicts(self, active: frozenset[str]) -> tuple[dict[tuple, frozenset[str]], dict[tuple, str]]:
        """Disputed edge keys with the active revisions of their group, and the label of every group with several active
        revisions, across ALL source inputs. Kept until a document is added: a context asks per CVE and side."""
        if self._conflicts is not None and self._conflicts[0] == active:
            return self._conflicts[1]
        groups: dict[tuple, list[ImportedDocument]] = {}
        for doc in self._docs.values():
            if doc.doc_id in active:
                groups.setdefault(_group_key(doc), []).append(doc)
        conflicted, ambiguous = {}, {}
        for group, docs in groups.items():
            if len(docs) < 2:
                continue
            ambiguous[group] = _group_label(docs[0])
            per_doc = [{(edge.kb, edge.cve, edge.scope_id, edge.relation) for edge in doc.edges
                        if edge.relation in REMEDIATION_RELATIONS} for doc in docs]
            all_keys = set.union(*per_doc)
            revisions = frozenset(doc.doc_id for doc in docs)
            conflicted.update(((group, *key), revisions) for key in all_keys
                              if any(key not in rows for rows in per_doc))
        self._conflicts = active, (conflicted, ambiguous)
        return conflicted, ambiguous

    def _negative_statuses(self, active: frozenset[str]) -> dict[tuple[str, str], tuple[NegativeStatus, ...]]:
        """(CVE, product scope) -> every "not affected" status of the active documents, in document order."""
        if self._negatives is None or self._negatives[0] != active:
            found: dict[tuple[str, str], list[NegativeStatus]] = {}
            for doc_id in sorted(active):
                doc = self._docs[doc_id]
                for row in doc.statuses:
                    if row.klass == 'not_affected':
                        found.setdefault((row.cve, row.scope_id), []).append(
                            NegativeStatus(doc_id, doc.source.kind, row.value or 'unnamed', row.pointer))
            self._negatives = active, {key: tuple(sorted(rows, key=lambda s: (s.doc_id, s.pointer, s.value)))
                                       for key, rows in found.items()}
        return self._negatives[1]

    def disputes(self, cve: str, stated: Collection[tuple[str, str, str | None]]) -> Dispute:
        """What keeps the ``stated`` statements about one CVE, each (active document, product scope, status class), from
        being settled; nothing does when every field is empty. ``_admit`` decides which fix rows of the products are
        disputed, as it does for a lookup, and every such row puts a document in some field. The first three fields
        also name what contradicts a status without a fix row. One pass over the index, however many statements."""
        wanted = {scope_id for _doc_id, scope_id, _klass in stated}
        active = self.active_ids()
        conflicted, _labels = self._revision_conflicts(active)
        negatives = self._negative_statuses(active)
        revisions: dict[tuple, set[str]] = {}
        says: dict[str, dict[str, set[tuple[str, str]]]] = {scope_id: {} for scope_id in wanted}
        disputed: set[frozenset[str]] = set()
        for doc_id in active:
            doc = self._docs[doc_id]
            revisions.setdefault(_group_key(doc), set()).add(doc_id)
            for edge in doc.edges:
                if edge.cve == cve and edge.scope_id in wanted and edge.relation in FIX_ROWS:
                    says[edge.scope_id].setdefault(doc_id, set()).add((edge.relation, edge.kb))
                    admitted, _conflict, parties = self._admit(doc, edge, conflicted, negatives)
                    if admitted.relation == 'disputed':
                        disputed.add(parties)
            for row in doc.statuses:
                if row.cve == cve and row.scope_id in wanted:
                    says[row.scope_id].setdefault(doc_id, set()).add(('status', row.klass))

        def opposes(facts: set[tuple[str, str]], klass: str | None) -> bool:
            classes = {value for kind, value in facts if kind == 'status'}
            if klass == 'not_affected':
                return bool(classes & {'affected', 'fixed'}) or any(kind != 'status' for kind, _value in facts)
            return klass in ('affected', 'fixed') and 'not_affected' in classes

        opposing, both, competing = set(), set(), set()
        for doc_id, scope_id, klass in stated:
            product = says[scope_id]
            own = product.get(doc_id, set())
            opposing |= {d for d, facts in product.items() if d != doc_id and opposes(facts, klass)}
            competing |= {d for d in revisions[_group_key(self._docs[doc_id])] if product.get(d, set()) != own}
            if any(kind == 'disputed' for kind, _kb in own):
                both.add(doc_id)
        named = opposing | both | competing
        rows = {doc_id for parties in disputed if not parties & named for doc_id in parties}
        return Dispute(tuple(sorted(opposing)), tuple(sorted(both)), tuple(sorted(competing)), tuple(sorted(rows)))

    def advisory_revisions(self, cve: str, scope: SearchScope) -> tuple[ImportedDocument, ...]:
        """The CSAF advisories in which a document of ``scope`` lists ``cve``: their revisions in the scope and their
        current revision, oldest first. The current one replaces the others even when it is outside the scope or
        dropped the CVE; a replaced revision outside the scope has no say."""
        picked = self._select(scope)[2]
        groups = {_group_key(d) for d in picked if d.source.kind == 'csaf' and any(c.cve == cve for c in d.cards)}
        wanted = self.active_ids() | {d.doc_id for d in picked}
        return tuple(sorted((d for d in self._docs.values() if d.doc_id in wanted and _group_key(d) in groups),
                            key=_revision_key))

    def _admit(self, doc: ImportedDocument, edge: KbCveEdge, conflicted: dict[tuple, frozenset[str]],
               negatives: dict[tuple[str, str], tuple[NegativeStatus, ...]]
               ) -> tuple[KbCveEdge, StatusConflict | None, frozenset[str]]:
        """An active document's row as a current claim: a fix that a competing revision lacks, or that another active
        document contradicts with a negative product status, is disputed. Its own document's status is the parser's.
        The one decision for lookups, digests and cards; the last value names every document that takes part in a
        dispute, and is empty when the row stands."""
        if edge.relation not in REMEDIATION_RELATIONS:
            return edge, None, frozenset([doc.doc_id] if edge.relation == 'disputed' else ())
        ids = []
        revisions = conflicted.get((_group_key(doc), edge.kb, edge.cve, edge.scope_id, edge.relation), frozenset())
        if revisions:
            advisory = {} if doc.source.release_id else {'publisher': doc.publisher, 'tracking_id': doc.tracking_id}
            ids.append(domain_id('kbc.revision-conflict', 1, {
                'release_id': edge.release_id, 'kb': edge.kb, 'cve': edge.cve, 'scope_id': edge.scope_id, **advisory}))
        against = tuple(s for s in negatives.get((edge.cve, edge.scope_id), ()) if s.doc_id != doc.doc_id)
        if against:
            ids.append(domain_id('kbc.status-conflict', 1, {
                'kb': edge.kb, 'cve': edge.cve, 'scope_id': edge.scope_id, 'doc_id': doc.doc_id,
                'not_affected_in': sorted({s.doc_id for s in against})}))
        if not ids:
            return edge, None, frozenset()
        disputed = self._as_disputed(edge, ids)
        conflict = StatusConflict(disputed.edge_id, edge.kb, edge.cve, edge.scope_id, edge.ref, doc.source.kind,
                                  against) if against else None
        return disputed, conflict, frozenset([doc.doc_id, *revisions, *(s.doc_id for s in against)])

    def corpus_digest(self) -> str:
        return corpus_digest(self._docs)

    def cached_scope(self) -> SearchScope:
        ids = tuple(sorted(self._docs))
        if not ids:
            return SearchScope(kind='cached_corpus', corpus_digest=self.corpus_digest())
        return SearchScope(kind='cached_corpus', doc_ids=ids, corpus_digest=self.corpus_digest())

    def scopes(self) -> tuple[ProductScope, ...]:
        return merge_scopes(s for d in self.documents for s in d.scopes)

    def active_scopes(self) -> tuple[ProductScope, ...]:
        """Products present in the active source snapshots, with their exact source product identities."""
        active = self.active_ids()
        return merge_scopes(s for d in self.documents if d.doc_id in active for s in d.scopes)

    def selected_ids(self, scope: SearchScope) -> frozenset[str]:
        """The loaded documents a finite scope selects, superseded revisions included."""
        return frozenset(d.doc_id for d in self._select(scope)[2])

    # ------------------------------------------------------------------------------------------ coverage

    def _select(self, scope: SearchScope) -> tuple[set[str], set[str], list[ImportedDocument], bool]:
        """(requested labels, inspected labels, documents in scope incl. superseded revisions, explicit files)."""
        docs = list(self._docs.values())
        active = self.active_ids()
        if scope.kind == 'selected_months':
            requested = set(scope.months)
            picked = [d for d in docs if d.source.release_id in requested]
        elif scope.kind == 'provided_files':
            requested = set(scope.doc_ids)
            picked = [d for d in docs if d.doc_id in requested]
        elif scope.kind == 'mixed':
            requested = set(scope.months) | set(scope.doc_ids)
            picked = [d for d in docs if d.source.release_id in requested or d.doc_id in requested]
        else:  # cached_corpus
            named = set(scope.doc_ids)
            picked = [d for d in docs if d.doc_id in named]
            # Reproduce the saved population's logical-document accounting, not
            # claim admission. active_ids() and revision conflicts remain global.
            inspected_heads = _revision_heads(picked, counting=True)
            requested = {_label(d) for d in picked if d.doc_id in inspected_heads} | (named - self._docs.keys())
        inspected = set()
        for d in picked:
            if d.doc_id in active or scope.kind in ('provided_files', 'mixed', 'cached_corpus'):
                inspected.add(d.doc_id if d.doc_id in requested else _label(d))
        return requested, inspected & requested, picked, scope.kind == 'cached_corpus'

    def coverage(self, scope: SearchScope | None = None, *, now: str) -> Coverage:
        return self._coverage(scope or self.cached_scope(), now)[0]

    def _coverage(self, scope: SearchScope, now: str) -> tuple[Coverage, list[ImportedDocument]]:
        requested, inspected, picked, corpus = self._select(scope)
        in_scope = [d for d in picked if (d.doc_id in inspected) or (_label(d) in inspected)]
        sources = {d.source.kind for d in in_scope}
        kind = 'csaf' if sources == {'csaf'} else 'cvrf-month'
        marks = [d.source.current_release_date for d in in_scope if d.source.current_release_date]
        newest = max(marks, key=_instant, default=None)          # instants, not text (audit KBA-02)
        stamps = [d.source.retrieved_at for d in in_scope]
        stale = corpus and (scope.corpus_digest != self.corpus_digest() or _older_than(max(stamps, default=None), now))
        coverage = build_coverage(source_kind=kind, scope=scope, requested=requested, inspected=inspected,
                                  watermark=newest, retrieved_at=max(stamps, default=now),
                                  stale=bool(stale and requested and requested == inspected))
        return coverage, picked

    # ------------------------------------------------------------------------------------------ lookups

    def lookup_kb(self, kb: str, *, scope: SearchScope | None = None, scope_id: str | None = None,
                  now: str) -> Lookup:
        """CVEs and product scopes of one canonical KB id. ``scope`` None means the whole loaded corpus."""
        canonical_kb(kb)
        return self._lookup('kb', kb, lambda e: e.kb == kb, scope, scope_id, now)

    def lookup_cve(self, cve: str, *, scope: SearchScope | None = None, scope_id: str | None = None,
                   now: str) -> Lookup:
        """KBs per product scope of one CVE (no cross-join of KBs between scopes)."""
        if not is_cve(cve):
            raise ValueError('not a canonical CVE id')
        return self._lookup('cve', cve, lambda e: e.cve == cve, scope, scope_id, now)

    def _lookup(self, query_kind: str, query: str, match, scope: SearchScope | None, scope_id: str | None,
                now: str) -> Lookup:
        scope = scope or self.cached_scope()
        coverage, picked = self._coverage(scope, now)
        active = self.active_ids()
        chosen: list[KbCveEdge] = []
        old: list[KbCveEdge] = []
        selected_groups = {_group_key(doc) for doc in picked}
        conflicted_keys, ambiguous = self._revision_conflicts(active)
        revision_conflicts = {(ambiguous[group], cve, kb, product)
                              for group, kb, cve, product, _relation in conflicted_keys
                              if group in selected_groups and (scope_id is None or product == scope_id)
                              and ((query_kind == 'cve' and cve == query) or (query_kind == 'kb' and kb == query))}
        stated = Counter((_group_key(d), *_revision_key(d)[:2]) for d in self._docs.values())
        ordered = selected_groups - ambiguous.keys()
        same = sorted(_group_label(d) for d in self._docs.values() if d.doc_id in active and d.source.kind == 'csaf'
                      and _group_key(d) in ordered and stated[_group_key(d), *_revision_key(d)[:2]] > 1)
        negatives = self._negative_statuses(active)
        status_conflicts: list[StatusConflict] = []
        for doc in picked:
            rows = [e for e in doc.edges if match(e)]
            if doc.doc_id not in active:
                old.extend(rows)
                continue
            for edge in rows:
                admitted, contradiction, _parties = self._admit(doc, edge, conflicted_keys, negatives)
                chosen.append(admitted)
                if contradiction is not None and scope_id in (None, edge.scope_id):
                    status_conflicts.append(contradiction)
        status_conflicts.sort(key=lambda c: (cve_sort_key(c.cve), kb_sort_key(c.kb), c.scope_id, c.fix.doc_id,
                                             c.fix.pointer))
        excluded: dict[str, int] = {}
        if scope_id is not None:
            for edge in chosen:
                if edge.scope_id != scope_id:
                    excluded[edge.scope_id] = excluded.get(edge.scope_id, 0) + 1
            chosen = [e for e in chosen if e.scope_id == scope_id]
            old = [e for e in old if e.scope_id == scope_id]
        key = lambda e: (cve_sort_key(e.cve), kb_sort_key(e.kb), e.scope_id, e.relation, e.ref.doc_id, e.ref.pointer)  # noqa: E731
        edges = tuple(sorted((e for e in chosen if e.relation in REMEDIATION_RELATIONS), key=key))
        mention = tuple(sorted((e for e in chosen if e.relation == 'mention-only'), key=key))
        disputed = tuple(sorted((e for e in chosen if e.relation == 'disputed'), key=key))
        superseded = tuple(sorted(old, key=key))
        named_old = (sorted({e.ref.doc_id for e in superseded} & set(scope.doc_ids))
                     if scope.kind in ('provided_files', 'mixed') else [])
        status = self._status(coverage, edges)
        used = {e.scope_id for e in (*edges, *mention, *disputed, *superseded)}
        scopes = tuple(s for s in self.scopes() if s.scope_id in used)
        superseded_by, cycles = _supersedence(
            (e for doc in picked if doc.doc_id in active for e in doc.edges if scope_id in (None, e.scope_id)), query,
            {s.scope_id: s.display_name for s in self.scopes()}) if query_kind == 'kb' else ((), ())
        cards, card_warnings, card_doc_ids = _card_consensus(
            picked, active, {query} if query_kind == 'cve' else {e.cve for e in chosen})
        return Lookup(query_kind=query_kind, query=query, status=status, coverage=coverage, edges=edges,
                      groups=distinct_groups(edges), mention_only=mention, disputed=disputed,
                      superseded=superseded, scopes=scopes, excluded=tuple(sorted(excluded.items())),
                      cards=cards if query_kind == 'cve' else (), card_doc_ids=card_doc_ids,
                      warnings=self._warnings(coverage, picked, edges, mention, disputed, superseded, status, named_old,
                                              sorted(ambiguous[g] for g in ambiguous.keys() & selected_groups), same)
                      + tuple(f'REVISION_EDGE_CONFLICT: {label} has competing snapshots for {cve} {kb}; '
                              'the applicability is disputed and is not presented as current'
                              for label, cve, kb, _scope in sorted(revision_conflicts))
                      + _status_conflict_warnings(status_conflicts) + card_warnings + cycles,
                      status_conflicts=tuple(status_conflicts), superseded_by=superseded_by)

    @staticmethod
    def _as_disputed(edge: KbCveEdge, conflict_ids: Iterable[str]) -> KbCveEdge:
        edge_id = domain_id('kbc.edge', 1, {'kb': edge.kb, 'cve': edge.cve, 'scope_id': edge.scope_id,
                                            'relation': 'disputed', 'doc_id': edge.ref.doc_id,
                                            'pointer': edge.ref.pointer})
        return edge.model_copy(update={'relation': 'disputed', 'edge_id': edge_id, 'conflict_ids': tuple(sorted(conflict_ids))})

    @staticmethod
    def _status(coverage: Coverage, edges: tuple[KbCveEdge, ...]) -> str:
        if coverage.state in ('not_searched', 'unknown_scope'):
            return 'not_searched'
        if coverage.state == 'partial_in_scope':
            return 'partial'
        return 'found' if edges else 'not_observed'

    @staticmethod
    def _warnings(coverage, picked, edges, mention, disputed, superseded, status, named_old=(),
                  unordered=(), same=()) -> tuple[str, ...]:
        out = []
        if status == 'partial':
            out.append('PARTIAL: some requested documents are not loaded or unreadable; absence proves nothing')
        if status == 'not_searched':
            out.append('NOT_SEARCHED: no document is loaded for this scope')
        if coverage.state == 'stale_cache':
            out.append(f'STALE_CACHE: the loaded corpus is older than {STALE_AFTER_DAYS} days or changed since the '
                       'scope was written')
        inspected = [d for d in picked if d.doc_id in set(coverage.inspected_ids) or _label(d) in
                     set(coverage.inspected_ids)]
        if inspected and all(d.vulnerabilities == 0 for d in inspected):
            out.append('EMPTY_DOCUMENTS: the inspected documents contain no vulnerability rows; this is not "0 CVEs"')
        if status == 'not_observed' and mention and not disputed:
            out.append('MENTION_ONLY: the current documents give no fix row for this search, only known-issue text, which '
                       'is not a remediation')
        if disputed:
            out.append('DISPUTED: a negative product status or another active revision contradicts the fix; the row is '
                       'left out of leads')
        if superseded:
            out.append('SUPERSEDED: older revisions of a loaded document are retained and listed apart')
        if named_old:
            # Validated SHA-256 IDs are 64 characters; five plus the count/wording stay below 500.
            names = ', '.join(named_old[:5]) + (f' and {len(named_old) - 5} more' if len(named_old) > 5 else '')
            out.append(f'NAMED_SUPERSEDED: {names}. Matching rows in these selected sources are superseded in '
                       'the loaded index and excluded from active results.')
        def named(labels):
            return ', '.join(labels[:3]) + (f' and {len(labels) - 3} more' if len(labels) > 3 else '')

        if same:
            out.append(f'REVISION_ORDER_UNKNOWN: {named(same)}: different loaded files state the same date and revision '
                       'number; one is used and the others are listed as superseded, which is not a known order')
        if unordered:
            out.append(f'REVISION_ORDER_UNKNOWN: {named(unordered)}: the release dates of the loaded revisions are missing, '
                       'unreadable or equal, and no usable revision number orders them; all of them remain active '
                       'without a newest-revision claim')
        out.append(REVISION_LAG_NOTE[0].upper() + REVISION_LAG_NOTE[1:])
        return tuple(out)

    # ------------------------------------------------------------------------------------------ timeline

    def timeline(self, cve: str, scope_id: str) -> tuple[TimelineEntry, ...]:
        """Every loaded revision that says something about this CVE and product scope, oldest first (S15). Revisions
        without a readable date come last with ``date_known`` False: their place in the order is unknown."""
        active = self.active_ids()
        out = []
        for doc in self.documents:
            edges = [e for e in doc.edges if e.cve == cve and e.scope_id == scope_id]
            statuses = [s for s in doc.statuses if s.cve == cve and s.scope_id == scope_id]
            if not edges and not statuses:
                continue
            out.append(TimelineEntry(
                doc_id=doc.doc_id, release_id=doc.source.release_id,
                current_release_date=doc.source.current_release_date, active=doc.doc_id in active,
                kbs=tuple(sorted({e.kb for e in edges}, key=kb_sort_key)),
                relations=tuple(sorted({e.relation for e in edges})),
                status_values=tuple(sorted({s.value for s in statuses})),
                date_known=_known_instant(doc.source.current_release_date) is not None))
        return tuple(sorted(out, key=lambda t: (not t.date_known, _instant(t.current_release_date),
                                                t.release_id or '', t.doc_id)))

    def status_rows(self, cve: str) -> tuple[StatusRow, ...]:
        active = self.active_ids()
        return tuple(sorted((s for d in self.documents if d.doc_id in active for s in d.statuses if s.cve == cve),
                            key=lambda s: (s.scope_id, s.value, s.pointer)))

    def edge_set_digest(self, scope: SearchScope | None = None) -> str:
        """Admitted edge identities within an optional finite selector (a context key input, plan 7.4)."""
        picked = self._docs.values() if scope is None else self._select(scope)[2]
        return domain_id('kbc.edgeset', 1, sorted(e.edge_id for e in self.admitted(picked)))

    def admitted(self, docs: Iterable[ImportedDocument]) -> tuple[KbCveEdge, ...]:
        """Every row of the active ones among ``docs`` as a lookup presents it, disputes included, in one pass."""
        active = self.active_ids()
        conflicted, _ = self._revision_conflicts(active)
        negatives = self._negative_statuses(active)
        return tuple(self._admit(d, e, conflicted, negatives)[0] for d in docs if d.doc_id in active for e in d.edges)


def _older_than(stamp: str | None, now: str) -> bool:
    if stamp is None:
        return False
    try:
        then = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
        current = datetime.fromisoformat(now.replace('Z', '+00:00'))
    except ValueError:
        return False
    if then.tzinfo is None:
        then = then.replace(tzinfo=UTC)
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    return current - then > timedelta(days=STALE_AFTER_DAYS)
