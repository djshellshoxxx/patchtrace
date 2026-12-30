"""Facade of the KB-CVE correlator (KB-integration-plan section 9; slice K3). Qt-free, offline.

``KbService`` is what the CLI (and, later, the dock controller) calls. It owns no policy of its own: lookups come from
``index``, state from ``workflow`` through ``WorkspaceStore``, files and projects from the ports in :class:`Env`
(bound by ``wiring``), and every method returns an :class:`Outcome` (exit code, envelope status, JSON-ready result,
plain text) or raises ``KbcStoreError`` carrying a ``PT-KBC-*`` code. Nothing here fetches or executes anything.

Exit codes (plan 8.1): 0 ok; 2 invalid arguments, a blocked or contradicting pair, unsupported; 3 runtime failure or
partial coverage; 4 complete in scope with nothing to report, or nothing to compute yet; 5 cancelled.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from pydantic import ValidationError

from . import components as comp
from . import pairs as pr
from . import resolver
from .acquire import AcquirePlan, AcquirePort, build_plan, row_for, target_row_membership, verify_consent
from .acquire import acquire_pair as run_acquire
from .acquisition_evidence import EvidenceLimitError, make_evidence
from .cli_index import IndexPorts, load_index
from .context import (
    ContextBundle,
    RulesPort,
    build_bundle,
    card_kind,
    choose_cards,
    vulnerability_pointer,
    withheld_reason,
)
from .contracts import (
    HARD_BLOCKS,
    AnalystDecision,
    Coverage,
    CveCard,
    InvestigationRevision,
    Lead,
    ProductScope,
    SearchScope,
    SourceRef,
    domain_id,
)
from .export import EXTENSIONS, to_json, to_markdown
from .ids import KbSyntaxError, cve_sort_key, normalise_cve, normalise_kb_edge
from .index import Lookup, ReverseIndex, StatusConflict
from .index_replay import (
    MAX_CAPTURE_BYTES,
    MAX_REPLAY_ROWS,
    CapturedIndex,
    ResolverInputs,
    capture_replay,
    verify_replay,
)
from .leads import CARD_KEV, ExploitationLookup, NullExploitation, kev_source_of, kev_text
from .limits import MAX_SEARCH_MONTHS
from .lineage import IndexRow
from .pairs import LocalFile
from .plan import index_plan, local_plan
from .ports import AdvisoryPort, ClockPort, ProjectPort
from .products import clean_text, find_scopes
from .recovery import PlannedRepair, preview, repair
from .saved_scope import SavedScopeError
from .saved_scope import resolve as saved_scope
from .sources.cvrf import SourceError, load_json
from .store import AttachRequest, Fault, KbcStoreError, ProjectAttachment, WorkspaceStore, atomic_write
from .workflow import Event

RELATION_LABEL = {
    'vendor-remediation': 'Vendor remediation (MSRC CVRF, product-specific)',
    'vendor-association': 'Vendor reference (CSAF text or URL)',
    'mention-only': 'Mentioned in advisory text only',
    'analyst-asserted': 'Entered by you',
    'disputed': 'Revisions disagree',
    'package-contains': 'Update package contains the file',
}
OUTCOME_BY_STATUS = {'found': 'METADATA_READY', 'partial': 'METADATA_PARTIAL', 'not_observed': 'NOT_OBSERVED',
                     'not_searched': 'SCOPE_REQUIRED'}
LABEL_STATUS_CONFLICT = 'Fix and product status disagree'  # a negative product status contradicts the vendor fix
UNSELECTED_SCOPE = domain_id('kbc.scope', 1, {'unselected': True})
SCOPE_FILE_BYTES = 64 * 1024
PRODUCTS_SHOWN = 200
TEXT_KB6 = 'This update applies to several products. Choose the product and architecture of the files you are analyzing.'
TEXT_CHOOSE = ('Several products are listed for this search. Choose the product and architecture of the '
               'files you are analyzing.')
TEXT_CHOOSE_ONE = 'Choose the product and architecture of the files you are analyzing.'
TEXT_NO_PRODUCT = 'No product is listed for this investigation, so there is none to choose.'
TEXT_KB7 = ('The advisory does not name the changed file. Enter a file name such as clfs.sys, or choose two files '
            'you already have.')
TEXT_KB8 = 'In the documents checked, {value} has a usable current fix row for other products only.'
TEXT_KB8_NAMED = ('In the documents checked, {value} has a usable current fix row for {cves} for other '
                  'products only. This search did not look for other KBs.')
TEXT_OTHER_PRODUCTS = 'Rows for other products are left out of the leads for {product}.'
TEXT_DISPUTED = ('Every current fix row that this search found for {value} is disputed. The statements contradict '
                 'each other, so no row is presented as a fix.')
TEXT_OTHER_DISPUTED = 'Every current fix row that this search found for other products is disputed.'
TEXT_NO_FIX = ('In the documents checked, {value} has no current fix row{where} that could be used{why}. '
               'That does not mean it has no security updates.')
TEXT_NO_ROW = ('No usable row for {value} was found in the documents checked. That does not mean it has no '
               'security updates.')
TEXT_NO_KB = ('No KB is taken from {value} for {product}, so there is no pair candidate. In the documents checked, '
              '{why}. Search a KB itself to look for its files.')
TEXT_KB13 = ('Advisory context is attached. It records what the vendor states and which checks could not be made; '
             'it does not show that any changed function addresses a vulnerability.')
TEXT_KB17 = ('This project has no advisory context. Search a KB or CVE to attach one; applicability to these two '
             'files stays unverified until you confirm it.')
TEXT_PAIRS_E0 = ('Pair candidates need the Windows file index, which is not available offline. Supply two files you '
                 'already have with "kb import-pair".')


REPAIR_BACKUP_LABEL = 'kb-repair'  # backups/project-pre-kb-repair-<UTC stamp>.sqlite3 (verified_backup)
NOT_ATTACHED = 'Context is not attached yet.'
TEXT_UNREADABLE = ('PT-KBC-VERIFY: the project holds a stored kb row that cannot be read and that this '
                   'repair does not replace; no kb command removes it.')
TEXT_UNREADABLE_CONTEXT = (' It is an advisory context row, so "kb explain" and "kb export" refuse this '
                           'project.')


def _plan_text(plan: Sequence[PlannedRepair]) -> str:
    """The ``kb attach`` preview in words: each change ``--repair`` would make; unchanged items are only counted."""
    changes = [c for p in plan for c in p.changes]
    blocked = [p.blocked for p in plan if p.blocked]
    lines = [f'{NOT_ATTACHED} "kb attach --repair" would:']
    lines += [f'  {c.action} {c.target}' + (f' {c.name}' if c.name else '') for c in changes if c.action != 'keep']
    if not changes and not blocked:
        lines.append('  write nothing in the project: no context can be rebuilt for it yet')
    if kept := sum(c.action == 'keep' for c in changes):
        lines.append(f'  leave {kept} item(s) that already match as they are')
    lines += [f'  would stop: {reason}' for reason in blocked]
    if any(p.replaces_rows() for p in plan):
        lines.append('A verified backup of the project database is written before any row is replaced.')
    if any(c.target == 'row' and c.action == 'add' for c in changes):
        lines.append('If the project holds no stored result yet, a verified backup of its database is written first.')
    if any(c.action == 'conflict' for c in changes):
        lines.append('A conflict stops the repair at that item; it is not replaced.')
    lines.append('Nothing is deleted: a differing source sidecar is kept aside under a ".replaced-" name.')
    return '\n'.join(lines)


class FileIndex(Protocol):
    """The offline Windows file index: rows of one file name plus how many index entries could not become rows;
    bound by ``wiring.WorkspaceFileIndex``."""

    def available(self) -> bool: ...

    def rows(self, file_name: str, winbindex_key: str) -> tuple[Sequence[IndexRow], int]: ...

    def rows_for(self, file_name: str, winbindex_key: str) -> list[dict]:
        """The record's rows as mappings, the shape the acquisition port downloads from."""


class ProjectAccess(ProjectPort, Protocol):
    """``ProjectPort`` plus the two reads and the lookup the service needs; bound by ``wiring.RealProjectPort``."""

    def open_project(self, directory: str) -> str: ...

    def list_rows(self, project_id: str, kind: str) -> Mapping[str, bytes]: ...

    def unreadable_rows(self, project_id: str) -> Sequence[tuple[str, str]]:
        """(kind, row id as far as it can be read) of every stored kb row that cannot be read."""

    def backup(self, project_id: str, label: str) -> str:
        """A new verified copy of the project database; its path inside the project. Raises ``KbcStoreError``."""

    def replay_acquisition(self, project_id: str, evidence_id: str) -> dict: ...


@dataclass(frozen=True)
class Env:
    advisory: AdvisoryPort
    clock: ClockPort
    rules: RulesPort
    inspect: Callable[[str], LocalFile]
    escape: Callable[[str], str]
    project: Callable[[WorkspaceStore | None, str], ProjectAccess]
    fault: Fault | None = None
    file_index: Callable[[Path], FileIndex] | None = None
    acquirer: AcquirePort | None = None
    winbindex_import: Callable[[Path, Path, str, str], dict] | None = None  # (root, file, name, date) -> summary


@dataclass
class Outcome:
    exit: int
    status: str
    result: dict[str, Any]
    text: str
    warnings: list[str] = field(default_factory=list)
    error: str | None = None


def _fail(code: str, message: str) -> KbcStoreError:
    return KbcStoreError(code, message)


MIN_PAIR_PREFIX = 8


def parse_lead(raw: str) -> tuple[str, str]:
    text = raw.strip()
    try:
        return ('cve', normalise_cve(text)) if text[:3].upper() == 'CVE' else ('kb', normalise_kb_edge(text))
    except KbSyntaxError as exc:
        raise _fail('PT-KBC-INPUT', str(exc)) from None


def _scope_dict(scope) -> dict:
    return {'scope_id': scope.scope_id, 'display_name': clean_text(scope.display_name, 200), 'family': scope.family,
            'architecture': scope.architecture, 'release': scope.release, 'mapping': scope.mapping}


def _edge_dict(group, names: Mapping[str, str], kev: ExploitationLookup | None = None) -> dict:
    context = {}
    if kev is not None:
        fact = kev.status(group.cve)
        context = {'kev': CARD_KEV[fact.state], 'kev_date_added': fact.date_added,
                   'kev_snapshot_id': fact.snapshot_sha256}
    return {'kb': group.kb, 'cve': group.cve, 'scope_id': group.scope_id, 'product': names.get(group.scope_id, ''),
            'relation': group.relation, 'label': RELATION_LABEL.get(group.relation, group.relation),
            'fixed_builds': list(group.fixed_builds), 'releases': list(group.release_ids), 'kev': 'not-loaded',
            'supersedes': list(group.supersedes),
            'refs': [{'doc_id': r.doc_id, 'pointer': r.pointer} for r in group.refs], **context}


def _plain_edge(edge, names: Mapping[str, str]) -> dict:
    return {'kb': edge.kb, 'cve': edge.cve, 'scope_id': edge.scope_id, 'product': names.get(edge.scope_id, ''),
            'relation': edge.relation, 'label': RELATION_LABEL.get(edge.relation, edge.relation),
            'ref': {'doc_id': edge.ref.doc_id, 'pointer': edge.ref.pointer}}


def _disputed_edge(edge, names: Mapping[str, str], conflicts: Mapping[str, StatusConflict]) -> dict:
    """A disputed row with the statements against it: from other documents, or from its own product status."""
    row = _plain_edge(edge, names)
    found = conflicts.get(edge.edge_id)
    against = [{'doc_id': s.doc_id, 'status': s.value, 'pointer': s.pointer} for s in found.statuses] if found else \
        [{'doc_id': edge.ref.doc_id, 'status': edge.product_status.value, 'pointer': edge.product_status.pointer}] \
        if edge.product_status is not None and not edge.conflict_ids else []
    return {**row, 'label': LABEL_STATUS_CONFLICT if against else row['label'], 'contradicted_by': against,
            'supersedes': list(edge.supersedes)}


def _card_dict(card: CveCard) -> dict:
    return {**card.model_dump(mode='json', exclude={'contract'}),
            'title': clean_text(card.title, 300) if card.title else None,
            'stated_by': f'stated by vendor ({card.source_kind.upper()})' if card.stated_cwe else None}


def closing_text(kind: str, value: str, status: str, full: Lookup, shown: Lookup,
                 product: str | None = None) -> list[str]:
    """The sentences under the rows of a search; SPEC-31-B B6.1 has the table. Pure.

    ``full`` is the lookup for every product and ``shown`` the one for the selected ``product`` (its name), or
    ``full`` again when none is selected. A current fix row is a vendor row that import accepted from an
    active revision: an edge, or a disputed row when a statement contradicts it. A sentence claims only what
    these rows show, not what a document lists: a row that import withheld, or a CVE without a KB in a replaced
    revision, is in no lookup. A KB lookup holds no fix row of another KB, so its text never says for which
    products a CVE is fixed."""
    lines = []
    if product is None and len(full.scopes) > 1:
        applies = kind == 'kb' and len({e.scope_id for e in full.edges}) > 1
        lines.append(TEXT_KB6 if applies else TEXT_CHOOSE)
    on_screen = {e.edge_id for e in shown.edges}
    elsewhere = {e.cve for e in full.edges if e.edge_id not in on_screen}
    if elsewhere:
        only = sorted(elsewhere - {e.cve for e in (*shown.edges, *shown.disputed)}, key=cve_sort_key)
        if only:
            cves = ', '.join(only[:5]) + (f' and {len(only) - 5} more' if len(only) > 5 else '')
            lines.append((TEXT_KB8 if kind == 'cve' else TEXT_KB8_NAMED).format(value=value, cves=cves))
        lines.append(TEXT_OTHER_PRODUCTS.format(product=product))
    if full.edges:
        return lines
    # From here on every current fix row that the search found for any product, if there is one, is disputed.
    if shown.disputed:
        lines.append(TEXT_DISPUTED.format(value=value))
    elif full.disputed or full.mention_only or full.superseded or full.superseded_by or full.cards:
        why = '; they name it as an update that a newer one supersedes' if shown.superseded_by else ''
        lines.append(TEXT_NO_FIX.format(value=value, where=f' for {product}' if product else '', why=why))
        if full.disputed:
            lines.append(TEXT_OTHER_DISPUTED)
    elif status == 'not_observed':  # only when every requested document was checked
        lines.append(TEXT_NO_ROW.format(value=value))
    return lines


class KbService:
    def __init__(self, root: Path, env: Env):
        self.root = Path(root).expanduser()
        self.env = env
        self.ports = IndexPorts(advisory=env.advisory, clock=env.clock)

    # PW-01 delegates keep parsing, persistence and network policy outside the facade.
    def import_inventory(self, path, context, **kwargs) -> Outcome:
        from .inventory_service import import_inventory
        return import_inventory(self, path, context, **kwargs)

    def retain_inventory(self, import_id, *, architecture='amd64', page=1, cancel=None) -> Outcome:
        from .inventory_service import retain_inventory
        return retain_inventory(self, import_id, architecture=architecture, page=page, cancel=cancel)

    def inventories(self, **kwargs) -> Outcome:
        from .inventory_service import inventories
        return inventories(self, **kwargs)

    def inventory_details(self, import_id, **kwargs) -> Outcome:
        from .inventory_service import inventory_details
        return inventory_details(self, import_id, **kwargs)

    def support_links(self, path, **kwargs) -> Outcome:
        from .inventory_service import support_links
        return support_links(self, path, **kwargs)

    def inventory_plan(self, url, **kwargs) -> Outcome:
        from .inventory_service import inventory_plan
        return inventory_plan(self, url, **kwargs)

    def fetch_inventory(self, plan, **kwargs) -> Outcome:
        from .inventory_service import fetch_inventory
        return fetch_inventory(self, plan, **kwargs)

    def select_inventory(self, investigation, import_id, entry_id, **kwargs) -> Outcome:
        from .inventory_service import select_inventory
        return select_inventory(self, investigation, import_id, entry_id, **kwargs)

    def _inventory_hints(self, ws, rev, scope_id):
        from .inventory_selection import selected_hints
        return selected_hints(self, ws, rev, scope_id)

    # ------------------------------------------------------------------------------------------ plumbing

    def _open(self, *, create: bool = True) -> WorkspaceStore:
        return WorkspaceStore(self.root, create=create, fault=self.env.fault, clock=self.env.clock)

    def _now(self) -> str:
        return self.env.clock.now_utc()

    @staticmethod
    def _get(ws: WorkspaceStore, investigation_id: str) -> InvestigationRevision:
        try:
            found = ws.current_revision(investigation_id)
        except ValidationError:
            found = None
        if found is None:
            raise _fail('PT-KBC-INPUT', 'there is no investigation with that id in this workspace')
        return found

    def _decide(self, ws: WorkspaceStore, investigation_id: str, op: str, prior: str, next_: str, reason: str) -> None:
        ws.append_decision(investigation_id, AnalystDecision(op=op, prior=prior, next=next_, reason=reason[:500],
                                                             created_at=self._now()))

    def _step(self, ws: WorkspaceStore, rev: InvestigationRevision, kind: str, **fields: Any) -> InvestigationRevision:
        return ws.apply(rev, Event(kind, rev.revision, **fields))

    def _scope(self, index: ReverseIndex, months: str | None, scope_file: Path | None) -> SearchScope | None:
        """The finite scope coverage is computed against; None means the whole loaded corpus."""
        names: list[str] = []
        doc_ids: list[str] = []
        if months:
            names = [m.strip() for m in months.split(',') if m.strip()]
        if scope_file is not None:
            # The strict source-document JSON rules apply: no duplicate keys, NaN or invalid UTF-8, bounded depth,
            # and both values must be lists of strings (issue #105 BUG-KBC-3).
            bad = _fail('PT-KBC-SCOPE', 'the scope file is not JSON with "months" and "doc_ids" lists of strings')
            try:
                data = load_json(self._read_small(scope_file))
            except SourceError:
                raise bad from None
            if not isinstance(data, dict):
                raise bad
            for key, target in (('months', names), ('doc_ids', doc_ids)):
                values = data.get(key, [])
                if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                    raise bad
                target += values
        if not names and not doc_ids:
            return None
        if len(set(names)) > MAX_SEARCH_MONTHS:
            raise _fail('PT-KBC-SCOPE', f'a search names at most {MAX_SEARCH_MONTHS} months')
        try:
            months_t, ids_t = tuple(sorted(set(names))), tuple(sorted(set(doc_ids)))
            if months_t and ids_t:
                return SearchScope(kind='mixed', months=months_t, doc_ids=ids_t, corpus_digest=index.corpus_digest())
            return SearchScope(kind='selected_months', months=months_t) if months_t else \
                SearchScope(kind='provided_files', doc_ids=ids_t)
        except (ValidationError, ValueError):
            raise _fail('PT-KBC-SCOPE', 'the scope names an invalid month (YYYY-Mon) or document id') from None

    @staticmethod
    def _read_small(path: Path) -> bytes:
        try:
            with open(path, 'rb') as handle:
                data = handle.read(SCOPE_FILE_BYTES + 1)
        except OSError:
            raise _fail('PT-KBC-INPUT', 'the scope file cannot be read') from None
        if len(data) > SCOPE_FILE_BYTES:
            raise _fail('PT-KBC-SCOPE', 'the scope file is too large')
        return data

    @staticmethod
    def _lookup(index: ReverseIndex, kind: str, value: str, scope: SearchScope | None, scope_id: str | None,
                now: str) -> Lookup:
        look = index.lookup_kb if kind == 'kb' else index.lookup_cve
        return look(value, scope=scope, scope_id=scope_id, now=now)

    # ------------------------------------------------------------------------------------------ search

    def search(self, lead: str, *, months: str | None = None, scope_file: Path | None = None,
               product: str | None = None, investigation: str | None = None,
               kev: ExploitationLookup | None = None) -> Outcome:
        kind, value = parse_lead(lead)
        with self._open() as ws:
            index, unreadable = load_index(ws, self.ports)
            scope = self._scope(index, months, scope_file)
            now = self._now()
            full = self._lookup(index, kind, value, scope, None, now)
            names = {s.scope_id: s.display_name for s in full.scopes}
            if product is not None and product not in names:
                raise _fail('PT-KBC-INPUT', 'that product is not one of the products listed for the lead')
            shown = self._lookup(index, kind, value, scope, product, now) if product else full
            rev = self._get(ws, investigation) if investigation else None
            ws.put_coverage(full.coverage)
            rev = self._record_search(ws, rev, Lead(kind=kind, value=value, raw=lead.strip()[:200]), full, product)
            cves = sorted({e.cve for e in shown.edges}) if kind == 'kb' else [value]
            cards = [_card_dict(c) for cve in cves for c in self._lookup(index, 'cve', cve, scope, None, now).cards]
        return self._search_outcome(rev, kind, value, full, shown, product, cards, names, unreadable, kev)

    def _record_search(self, ws: WorkspaceStore, rev: InvestigationRevision | None, lead: Lead, full: Lookup,
                       product: str | None) -> InvestigationRevision:
        if rev is None:
            rev = InvestigationRevision(investigation_id=str(uuid.uuid4()), revision=1, lead=lead, state='NEW')
            ws.create_investigation(rev)
        if rev.state == 'NEW':
            rev = self._step(ws, rev, 'lead_parsed')
        rev = self._step(ws, rev, 'search_done', outcome=OUTCOME_BY_STATUS[full.status],
                         scope_ids=tuple(sorted(s.scope_id for s in full.scopes)),
                         coverage_ids=(full.coverage.coverage_id,), warnings=tuple(w[:500] for w in full.warnings))
        if product:
            rev = self._step(ws, rev, 'product_selected', scope_id=product)
        return rev

    def _search_outcome(self, rev, kind, value, full, shown, product, cards, names, unreadable, kev=None) -> Outcome:
        scopes = [_scope_dict(s) for s in full.scopes]
        kept = {(e.cve, e.kb, e.scope_id) for e in shown.edges}
        elsewhere = [_plain_edge(e, names) for e in full.edges if (e.cve, e.kb, e.scope_id) not in kept]
        # These explanations belong to the product on screen, not to the unfiltered lookup.
        named = [w for w in shown.warnings if w.startswith('NAMED_SUPERSEDED:')]
        contradicted = [w for w in shown.warnings if w.startswith('SOURCE_STATUS_CONFLICT:')]
        warnings = [w for w in full.warnings if not w.startswith(('NAMED_SUPERSEDED:', 'SOURCE_STATUS_CONFLICT:'))]
        warnings += contradicted + named
        conflicts = {c.edge_id: c for c in shown.status_conflicts}
        if unreadable:
            warnings.append(f'{len(unreadable)} stored document(s) could not be read and were not searched')
        status = 'partial' if full.status in ('partial', 'not_searched') or (
            unreadable and full.status == 'not_observed') else full.status
        result = {'contract': 'kbcorrelation/1', 'investigation_id': rev.investigation_id, 'state': rev.state,
                  'revision': rev.revision,
                  'lead': {'kind': kind, 'value': value}, 'coverage': {'state': full.coverage.state,
                                                                       'text': full.text, 'detail': full.coverage
                                                                       .model_dump(mode='json')},
                  'scopes': scopes, 'edges': [_edge_dict(g, names, kev) for g in shown.groups], 'cards': cards,
                  'mention_only': [_plain_edge(e, names) for e in shown.mention_only],
                  'not_applicable': elsewhere, 'disputed': [_disputed_edge(e, names, conflicts) for e in shown.disputed],
                  'superseded_by': [{'kb': s.kb, 'scope_id': s.scope_id, 'product': s.product,
                                     'refs': [{'doc_id': r.doc_id, 'pointer': r.pointer} for r in s.refs]}
                                    for s in shown.superseded_by],
                  'warnings': warnings, 'next': 'kb.next.choose_product' if len(scopes) > 1 and not product else None}
        lines = [full.text]
        if kev is not None:
            result['kev_source'] = kev_source_of(kev).model_dump(mode='json')
            result['cards'] = [{**card, 'kev': CARD_KEV[kev.status(card['cve']).state]} for card in cards]
        lines += [f'{e["kb"]}  {e["cve"]}  {e["product"]}  {e["label"]}' for e in result['edges']]
        lines += dict.fromkeys(f'{e["kb"]} supersedes {", ".join(e["supersedes"])} (vendor-stated)  {e["product"]}'
                               for e in result['edges'] if e['supersedes'])
        lines += [f'SUPERSEDED_BY: {s["kb"]} (vendor-stated)  {s["product"]}' for s in result['superseded_by']]
        lines += [f'Disputed: {e["kb"]}  {e["cve"]}  {e["product"]}  {e["label"]}' for e in result['disputed']]
        lines += contradicted
        if result['edges'] or result['disputed']:
            lines += [w for w in warnings if w.startswith('REVISION_ORDER_UNKNOWN:')]
        lines += [f'Mentioned only: {e["cve"]} (advisory text, not a remediation)' for e in result['mention_only']]
        exit_code = {'found': 0, 'not_observed': 4}.get(status, 3)
        public = {'found': 'complete', 'not_observed': 'unavailable'}.get(status, 'partial')
        lines += named
        lines += closing_text(kind, value, status, full, shown, names[product] if product else None)
        return Outcome(exit_code, public, result, '\n'.join(lines), warnings)

    # ------------------------------------------------------------------------------------------ products, components

    def product_catalogue(self, query: str = '', *, cancel: threading.Event | None = None) -> Outcome:
        """Browse active local product records without inventing a lead or creating an investigation."""
        if not isinstance(query, str) or len(query) > 200:
            raise _fail('PT-KBC-INPUT', 'The product filter must be text of at most 200 characters.')
        if cancel is not None and cancel.is_set():
            raise _fail('PT-KBC-CANCEL', 'Product browsing was cancelled.')
        with self._open(create=False) as ws:
            sources = ws.sources()
            snapshot = tuple(source.model_dump_json() for source in sources)
            index, unreadable = load_index(ws, self.ports)
            if cancel is not None and cancel.is_set():
                raise _fail('PT-KBC-CANCEL', 'Product browsing was cancelled.')
            if tuple(source.model_dump_json() for source in ws.sources()) != snapshot:
                raise _fail('PT-KBC-STALE', 'The advisory sources changed during product browsing; list them again.')
            if unreadable:
                raise _fail('PT-KBC-VERIFY', 'Some stored sources are unreadable; restore them before listing products. '
                            'A missing newer revision could otherwise revive an older product.')
        scopes = index.active_scopes()
        if query.strip():
            scopes = find_scopes(scopes, query)
        scopes = sorted(scopes, key=lambda scope: (scope.display_name, scope.scope_id))
        shown = scopes[:PRODUCTS_SHOWN]
        result = {'contract': 'kbcorrelation/1', 'products': [scope.model_dump(mode='json') for scope in shown],
                  'source_snapshot': snapshot, 'sources': [source.model_dump(mode='json') for source in sources],
                  'unreadable': unreadable, 'total_matches': len(scopes), 'limit': PRODUCTS_SHOWN,
                  'truncated': len(scopes) > len(shown)}
        lines = ['Stored products only; no KB/CVE lookup or binary applicability is inferred.',
                 'Choose a product explicitly, then preview two local files.']
        lines += [f'{scope.scope_id[:12]}  {clean_text(scope.display_name, 150)}  '
                  f'{scope.architecture}  ({scope.mapping} mapping; {len(scope.source_product_ids)} source product refs)'
                  for scope in shown]
        if not shown:
            lines.append('No matching products in the readable active local documents. Import sources or refine the filter.')
        if result['truncated']:
            lines.append(f'Showing {len(shown)} of {len(scopes)} matches. Refine the product filter to see other rows.')
        return Outcome(0 if shown else 4, 'complete', result, '\n'.join(lines))

    def products(self, investigation: str) -> Outcome:
        with self._open() as ws:
            rev = self._get(ws, investigation)
            index = self._checked_index(ws, rev)
        wanted = set(rev.scope_ids)
        scopes = [_scope_dict(s) for s in index.scopes() if s.scope_id in wanted]
        if wanted - {s['scope_id'] for s in scopes}:
            raise _fail('PT-KBC-INPUT', 'the product mapping is no longer current; repeat the search '
                        'and select the product again before listing products')
        result = {'contract': 'kbcorrelation/1', 'investigation_id': rev.investigation_id,
                  'revision': rev.revision, 'selected_scope_id': rev.selected_scope_id, 'products': scopes}
        if not scopes:
            return Outcome(4, 'unavailable', result, 'The search found no product for this lead.')
        lines = [f'Investigation revision: {rev.revision}']
        lines += [f'{s["scope_id"]}  {s["display_name"]}  {s["architecture"]}  ({s["mapping"]} mapping)'
                 for s in scopes]
        if len(scopes) > 1 and rev.selected_scope_id is None:
            lines.append(TEXT_CHOOSE)
        return Outcome(0, 'complete', result, '\n'.join(lines))

    def components(self, investigation: str, *, product: str | None, files: Iterable[str]) -> Outcome:
        try:
            names = [comp.normalise_name(f) for f in files]
        except ValueError as exc:
            raise _fail('PT-KBC-INPUT', str(exc)) from None
        with self._open() as ws:
            rev = self._get(ws, investigation)
            index = self._checked_index(ws, rev)
            scope_id = product or rev.selected_scope_id
            if scope_id is None:
                raise _fail('PT-KBC-INPUT', TEXT_CHOOSE_ONE if rev.scope_ids else TEXT_NO_PRODUCT)
            if scope_id not in rev.scope_ids:
                raise _fail('PT-KBC-INPUT', 'that product is not one of the products listed for the lead')
            # Replay retained inventory evidence before publishing a product
            # change or newly entered filenames. A corrupt source must leave
            # the caller's previous decisions and revision unchanged.
            inventory_hints = self._inventory_hints(ws, rev, scope_id)
            if rev.selected_scope_id != scope_id:
                rev = self._step(ws, rev, 'product_selected', scope_id=scope_id)
            for name in names:
                self._decide(ws, rev.investigation_id, 'component-name', rev.state, name,
                             'File name entered by the analyst; a user assertion, not evidence.')
            entered = sorted({*names, *(d.next for d in ws.decisions(rev.investigation_id)
                                        if d.op == 'component-name')})
            cards, refs = self._lead_cards(index, rev, ws)
            hints, truncated = comp.hints_for(cards, refs, entered, scope_id)
            hints, inventory_cut = comp.with_inventory(hints, inventory_hints)
            truncated = truncated or inventory_cut
            rev = self._step(ws, rev, 'components_ready' if comp.selectable(hints) else 'needs_filename')
        result = {'contract': 'kbcorrelation/1', 'investigation_id': rev.investigation_id, 'state': rev.state,
                  'revision': rev.revision,
                  'scope_id': scope_id, 'truncated': truncated,
                  'hints': [h.model_dump(mode='json', exclude={'contract'}) for h in hints]}
        lines = [f'{h.tier}  {h.basename}  ({"; ".join(h.reasons)}); changed in this KB: {h.changed_in_kb}'
                 for h in hints]
        if rev.state == 'NEEDS_FILENAME':
            lines.append(TEXT_KB7)
        return Outcome(0 if comp.selectable(hints) else 4, 'complete' if comp.selectable(hints) else 'unavailable',
                       result, '\n'.join(lines))

    @staticmethod
    def _saved_search(ws: WorkspaceStore, rev: InvestigationRevision, index: ReverseIndex | None = None,
                      *, unreadable=()) -> tuple[tuple[Coverage, ...], SearchScope | None]:
        try:
            if rev.lead.kind in {'kb', 'cve'} and unreadable:
                raise SavedScopeError('cannot establish current admission while a stored source is unreadable')
            coverage = tuple(ws.get_coverage(key) for key in rev.coverage_ids)
            scope = saved_scope(rev.lead, coverage, keys=rev.coverage_ids, index=index)
            if rev.lead.kind not in {'kb', 'cve'}:
                coverage = tuple(item for item in coverage if item is not None)
                scope = coverage[-1].scope if coverage and coverage[-1].scope.kind != 'cached_corpus' else None
            return coverage, scope
        except (ValueError, TypeError) as exc:
            message = str(exc) if isinstance(exc, SavedScopeError) else str(SavedScopeError('is malformed'))
            raise _fail('PT-KBC-SCOPE', message) from None

    def _checked_index(self, ws: WorkspaceStore, rev: InvestigationRevision, *,
                       captured: Sequence[InvestigationRevision] = ()) -> ReverseIndex:
        try:
            index, unreadable = load_index(ws, self.ports)
        except ValidationError:
            raise _fail('PT-KBC-SCOPE', str(SavedScopeError('has an unreadable source record'))) from None
        for revision in (rev, *captured):
            self._saved_search(ws, revision, index, unreadable=unreadable)
        return index

    @staticmethod
    def _stored_scope(ws: WorkspaceStore, rev: InvestigationRevision,
                      index: ReverseIndex | None = None, *, unreadable=()) -> SearchScope | None:
        """Finite recorded selector; advisory coverage is never replaced with the current cache."""
        return KbService._saved_search(ws, rev, index, unreadable=unreadable)[1]

    def _lead_cards(self, index: ReverseIndex, rev: InvestigationRevision,
                    ws: WorkspaceStore) -> tuple[list[CveCard], dict[str, SourceRef]]:
        saved = self._saved_search(ws, rev, index)
        cves, _, _ = self._lead_cves(index, rev, ws, saved=saved)
        scope = saved[1]
        cards: list[CveCard] = []
        refs: dict[str, SourceRef] = {}
        for cve in cves:
            look = index.lookup_cve(cve, scope=scope, scope_id=rev.selected_scope_id, now=self._now())
            chosen = choose_cards(look, index, rev.selected_scope_id).cards[:1]  # the card the context prefers
            cards += chosen
            if look.edges:
                edge = next((e for e in look.edges for c in chosen if card_kind(index, e) == c.source_kind),
                            look.edges[0])
                refs[cve] = SourceRef(doc_id=edge.ref.doc_id, pointer=vulnerability_pointer(edge.ref.pointer),
                                      assertion='advisory_fact')
        return cards, refs

    def _lead_cves(self, index: ReverseIndex, rev: InvestigationRevision,
                   ws: WorkspaceStore, *, saved=None) -> tuple[tuple[str, ...], tuple[str, ...], tuple[Coverage, ...]]:
        """CVEs the lead names under the selected product, CVEs mentioned only, and the stored search coverage."""
        coverage, scope = saved if saved is not None else self._saved_search(ws, rev, index)
        now, scope_id, lead = self._now(), rev.selected_scope_id, rev.lead
        if lead.kind == 'kb':
            look = index.lookup_kb(lead.value, scope=scope, scope_id=scope_id, now=now)
            return (tuple(sorted({e.cve for e in look.edges})), tuple(sorted({e.cve for e in look.mention_only})),
                    coverage)
        if lead.kind == 'cve':
            return (lead.value,), (), coverage
        return (), (), coverage

    def _lead_kbs(self, index: ReverseIndex, rev: InvestigationRevision,
                  scope: SearchScope | None = None) -> dict[str, str | None]:
        """KB ids the lead leads to under the selected product, each with its one vendor-stated fixed build (or None
        when the documents state none or disagree)."""
        lead, scope_id, now = rev.lead, rev.selected_scope_id, self._now()
        if lead.kind == 'kb':
            look = index.lookup_kb(lead.value, scope=scope, scope_id=scope_id, now=now)
            kbs = {lead.value}
        elif lead.kind == 'cve':
            look = index.lookup_cve(lead.value, scope=scope, scope_id=scope_id, now=now)
            kbs = {e.kb for e in look.edges}
        else:
            raise _fail('PT-KBC-INPUT', 'this investigation started from two files and has no KB to look up')
        fixed = {kb: {e.fixed_build for e in look.edges if e.kb == kb and e.fixed_build} for kb in kbs}
        return {kb: next(iter(builds)) if len(builds) == 1 else None for kb, builds in sorted(fixed.items())}

    def _unanswered(self, rev: InvestigationRevision, reason: str, text: str) -> Outcome:
        result = {'contract': 'kbcorrelation/1', 'investigation_id': rev.investigation_id, 'pairs': [],
                  'reason': reason}
        return Outcome(4, 'unavailable', result, text)

    def _cve_without_kb(self, index: ReverseIndex, rev: InvestigationRevision, scope: ProductScope,
                        searched: SearchScope | None) -> Outcome | None:
        """The answer for a CVE lead without an undisputed current fix row for ``scope``; None for any other lead.
        Neither a file index nor a file name would change it."""
        if rev.lead.kind != 'cve':
            return None
        look = index.lookup_cve(rev.lead.value, scope=searched, scope_id=scope.scope_id, now=self._now())
        if look.edges:
            return None
        why = 'every current fix row that was found for this CVE and product is disputed' if look.disputed else \
            'this CVE has no current fix row for this product that could be used'
        return self._unanswered(rev, 'no KB with a usable fix row', TEXT_NO_KB.format(
            value=rev.lead.value, product=clean_text(scope.display_name, 200), why=why))

    def _resolve_pairs(self, investigation: str, product: str | None, files: Iterable[str], *,
                       _file_index=None, _captures: dict | None = None):
        """``(revision, resolutions, skipped_rows, files_without_record)``, or ``(revision, Outcome)`` when the lead
        gives no KB for the selected product, the offline file index cannot answer, or no file name is known (in
        this order). Read-only: the investigation is not advanced."""
        try:
            names = [comp.normalise_name(f) for f in files]
        except ValueError as exc:
            raise _fail('PT-KBC-INPUT', str(exc)) from None
        file_index = _file_index if _file_index is not None else (
            self.env.file_index(self.root) if self.env.file_index else None)
        with self._open() as ws:
            rev = self._get(ws, investigation)
            index = self._checked_index(ws, rev)
            searched = self._stored_scope(ws, rev, index)
            scope_id = product or rev.selected_scope_id
            scope = next((s for s in index.scopes() if s.scope_id == scope_id), None)
            if scope is not None and scope_id in rev.scope_ids:
                without_kb = self._cve_without_kb(index, rev, scope, searched)
                if without_kb is not None:
                    return rev, without_kb
            if file_index is None or not file_index.available():
                return rev, self._unanswered(rev, 'file index not available offline', TEXT_PAIRS_E0)
            if scope_id is None:
                raise _fail('PT-KBC-INPUT', TEXT_CHOOSE_ONE if rev.scope_ids else TEXT_NO_PRODUCT)
            if scope_id not in rev.scope_ids:
                raise _fail('PT-KBC-INPUT', 'that product is not one of the products listed for the lead')
            rev = rev.model_copy(update={'selected_scope_id': scope_id})
            if scope is None:
                raise _fail('PT-KBC-INPUT', 'the selected product mapping is no longer current; repeat the search '
                            'and select the product again before resolving pairs')
            # Admit bounded inventory decisions before the general decision
            # reader decodes full bodies for entered component names.
            inventory_hints = self._inventory_hints(ws, rev, scope_id)
            entered = sorted({*names, *(d.next for d in ws.decisions(rev.investigation_id)
                                        if d.op == 'component-name')})
            cards, refs = self._lead_cards(index, rev, ws)
            hints, _ = comp.hints_for(cards, refs, entered, scope_id)
            hints, _ = comp.with_inventory(hints, inventory_hints)
            chosen = sorted({h.basename for h in hints if h.tier in comp.SELECTING_TIERS})
            kbs = self._lead_kbs(index, rev, searched)
        if not chosen:
            return rev, self._unanswered(rev, 'no file name', TEXT_KB7)
        covered = scope.family != 'windows-server' and scope.winbindex_key is not None
        found, skipped, missing = [], 0, []
        captured_bytes = captured_rows = 0
        for name in chosen:  # the index is consulted only where it can answer; the resolver states why otherwise
            snapshot = None
            capture = getattr(file_index, 'capture', None)
            if covered and _captures is not None and callable(capture):
                snapshot = capture(name)
                if snapshot is not None and not isinstance(snapshot, CapturedIndex):
                    raise _fail('PT-KBC-SOURCE', 'the file index returned an invalid original-source snapshot')
                if snapshot is not None:
                    captured_bytes += len(snapshot.raw)
                    captured_rows += len(snapshot.mappings) + len(snapshot.rows)
                    if captured_bytes > MAX_CAPTURE_BYTES or captured_rows > MAX_REPLAY_ROWS:
                        raise _fail('PT-KBC-LIMIT', 'the acquisition source captures exceed their aggregate byte/row budget')
                rows, gap = (snapshot.rows, snapshot.gap) if snapshot is not None else ((), 0)
            else:
                rows, gap = file_index.rows(name, scope.winbindex_key) if covered else ((), 0)
            if covered and not rows and not gap:
                missing.append(name)
                continue
            skipped = max(skipped, gap)
            for kb, fixed in kbs.items():
                resolved = resolver.resolve(rows, kb=kb, scope=scope, file_name=name, fixed_build=fixed,
                                            skipped_rows=gap)
                found.append(resolved)
                if snapshot is not None:
                    _captures[(name, kb)] = (snapshot, ResolverInputs(scope=scope, kb=kb, fixed_build=fixed), resolved)
        return rev, found, skipped, missing

    @staticmethod
    def _candidate_dict(res: resolver.Resolution, pair) -> dict:
        return {**KbService._pair_dict(pair), 'kb': res.kb, 'file_name': res.file_name,
                'changed_in_kb': res.changed_in_kb, 'window': list(pair.window),
                'older_availability': pair.older.availability, 'newer_availability': pair.newer.availability}

    @staticmethod
    def _resolution_dict(res: resolver.Resolution) -> dict:
        return {'kb': res.kb, 'file_name': res.file_name, 'version_key': res.version_key,
                'changed_in_kb': res.changed_in_kb, 'last_changed_in': res.last_changed_in,
                'blockers': list(res.blockers), 'note': res.note, 'skipped_rows': res.skipped_rows,
                'truncated': res.truncated, 'ambiguous': res.ambiguous}

    def pairs(self, investigation: str, *, product: str | None = None, files: Iterable[str] = ()) -> Outcome:
        got = self._resolve_pairs(investigation, product, files)
        if isinstance(got[1], Outcome):
            return got[1]
        rev, found, skipped, missing = got
        candidates = [self._candidate_dict(res, pair) for res in found for pair in res.pairs]
        result = {'contract': 'kbcorrelation/1', 'investigation_id': rev.investigation_id,
                  'scope_id': rev.selected_scope_id, 'pairs': candidates,
                  'resolutions': [self._resolution_dict(r) for r in found], 'files_without_record': missing,
                  'skipped_rows': skipped}
        lines = [f'{c["grade"]}/{c["tier"]}  {c["file_name"]}  {c["kb"]}  older {c["older_sha256"][:12]} -> newer '
                 f'{c["newer_sha256"][:12]}  [{", ".join(c["reason_codes"]) or "no flags"}]  {c["pair_id"][:12]}'
                 for c in candidates]
        lines += [f'{r.file_name}  {r.kb}: {r.note}' for r in found if r.note]
        lines += [f'{name}: no Winbindex record is saved in this workspace.' for name in missing]
        text = '\n'.join(lines)
        if skipped:  # an index with unreadable entries cannot say the newest builds are absent
            return Outcome(3, 'partial', result, text,
                           [f'{skipped} file-index entries could not be read, so newer builds may be missing.'])
        return Outcome(0, 'complete', result, text) if candidates else Outcome(4, 'unavailable', result, text)

    @staticmethod
    def _block_text(pair) -> str:
        arch = next((f.machine for f in (pair.older, pair.newer) if f.machine != pr.SUPPORTED_ARCH), 'not AMD64')
        blocking = [c for c in pair.reason_codes if c in HARD_BLOCKS or c == 'ORDER_UNVERIFIED']
        return ' '.join(pr.reason_text(code, arch=arch, k=len(pair.window)) for code in blocking)

    @staticmethod
    def _pick_pair(found, pair_id: str | None):
        """The explicitly named pair, else the sole distinct unblocked candidate; never infer a choice from order."""
        every = [pair for res in found for pair in res.pairs]
        if pair_id is None:
            viable = {p.pair_id: p for p in every if p.grade != 'X'}
            if viable and any(res.ambiguous or res.truncated for res in found):
                raise _fail('PT-KBC-INPUT', 'the candidate evidence is ambiguous or truncated; list pairs with '
                            '"kb pairs" and select one with --pair')
            if len(viable) > 1:
                raise _fail('PT-KBC-INPUT', f'{len(viable)} viable pairs remain; list them with \"kb pairs\" '
                            'and select one with --pair')
            return next(iter(viable.values()), None)
        if len(pair_id) < MIN_PAIR_PREFIX:
            raise _fail('PT-KBC-INPUT', f'name a pair by at least {MIN_PAIR_PREFIX} characters of its id')
        matches = {p.pair_id: p for p in every if p.pair_id.startswith(pair_id)}
        if len(matches) > 1:                        # never pick one silently (issue #105 BUG-KBC-9)
            raise _fail('PT-KBC-INPUT', f'{len(matches)} pairs start with that prefix; give more of the id')
        if not matches:
            raise _fail('PT-KBC-INPUT', 'that pair is not a candidate for this lead; list them with "kb pairs"')
        return next(iter(matches.values()))

    def plan(self, investigation: str, *, pair_id: str | None = None, product: str | None = None,
             files: Iterable[str] = ()) -> Outcome:
        got = self._resolve_pairs(investigation, product, files)
        if isinstance(got[1], Outcome):
            return got[1]
        rev, found, _, _ = got
        pair = self._pick_pair(found, pair_id)
        result = {'contract': 'kbcorrelation/1', 'investigation_id': rev.investigation_id, 'plan': None, 'pair': None}
        if pair is None:
            return Outcome(4, 'unavailable', result, 'There is no pair candidate to plan; see "kb pairs".')
        result['pair'] = self._pair_dict(pair)
        if pair.grade == 'X':
            text = self._block_text(pair)
            return Outcome(2, 'failed', result, text, error=f'{", ".join(pair.reason_codes)}: {text}')
        plan = index_plan(pair)
        result['plan'] = plan.as_dict()
        return Outcome(0, 'complete', result, plan.text)

    # ------------------------------------------------------------------------------------------ acquire

    def _acquire_owner(self, investigation: str) -> tuple[int, str, tuple[str, ...]]:
        with self._open(create=False) as ws:
            revision = self._get(ws, investigation)
            return (revision.revision, revision.model_dump_json(),
                    tuple(source.model_dump_json() for source in ws.sources()))

    def acquire(self, investigation: str, directory: str, *, pair_id: str | None = None, product: str | None = None,
                files: Iterable[str] = (), name: str | None = None, consent_hosts: Sequence[str] = (),
                consent_plan: str = '', offline: bool = False, cancel: threading.Event | None = None,
                expected_revision: int | None = None) -> Outcome:
        """Plan the file-index pair, and fetch it only for consent naming exactly the planned hosts and ``plan_sha``.
        Without matching consent the exact plan is returned with exit 2 and nothing is requested."""
        if self.env.acquirer is None or self.env.file_index is None:
            raise _fail('PT-KBC-UNSUPPORTED', 'downloading is not available in this build')
        result = {'contract': 'kbcorrelation/1', 'investigation_id': investigation, 'plan': None, 'pair': None}
        if cancel is not None and cancel.is_set():
            return Outcome(5, 'cancelled', result, 'Acquisition cancelled; nothing was imported.')
        owner = self._acquire_owner(investigation)
        if expected_revision is not None and owner[0] != expected_revision:
            raise _fail('PT-KBC-STALE', 'the investigation changed after preview; review the acquisition again')
        file_index = self.env.file_index(self.root)
        captures = {}
        got = self._resolve_pairs(investigation, product, files, _file_index=file_index, _captures=captures)
        if isinstance(got[1], Outcome):
            return got[1]
        rev, found, _, _ = got
        pair = self._pick_pair(found, pair_id)
        if pair is None:
            return Outcome(4, 'unavailable', result, 'There is no pair candidate to acquire; see "kb pairs".')
        result['pair'] = self._pair_dict(pair)
        selected = [item for item in captures.values() if pair in item[2].pairs]
        replay, snapshot = None, None
        if selected:
            if len(selected) != 1:
                raise _fail('PT-KBC-SOURCE', 'the selected pair has ambiguous original resolver inputs')
            snapshot, inputs, resolved = selected[0]
            try:
                replay = capture_replay(snapshot, inputs, resolved, pair)
                verify_replay(snapshot, replay, pair)
                older_row = snapshot.entry_for(replay.older).model_dump(mode='json')
                newer_row = snapshot.entry_for(replay.newer).model_dump(mode='json')
            except ValueError:
                raise _fail('PT-KBC-INPUT', 'the selected pair has ambiguous or unreproducible source membership') from None
        else:
            # Legacy injected adapters have no original source; keep their strict ambiguity refusal.
            target = target_row_membership(pair)
            rows = file_index.rows_for(pair.older.basename, '')
            older_row = row_for(rows, pair.older.sha256, pair.older.basename, require_unique=True)
            newer_row = row_for(rows, pair.newer.sha256, pair.newer.basename, target=target)
        try:
            plan = build_plan(pair, older_row, newer_row, self.env.acquirer, replay=replay)
            result['plan'] = plan.as_dict()
            verify_consent(plan, consent_hosts=consent_hosts, consent_plan=consent_plan, offline=offline)
        except KbcStoreError as exc:
            if result['plan'] is None and exc.code != 'PT-KBC-UNSUPPORTED':
                raise
            text = plan.text if result['plan'] else exc.message
            return Outcome(2, 'failed', result, text, error=f'{exc.code}: {exc.message}')
        try:
            downloads = ()

            def capture_downloads(receipts):
                nonlocal downloads
                downloads = receipts

            def check_current():
                if cancel is not None and cancel.is_set():
                    raise _fail('PT-KBC-CANCEL', 'Acquisition cancelled; nothing was imported.')
                if self._acquire_owner(investigation) != owner:
                    raise _fail('PT-KBC-STALE', 'the investigation or advisory sources changed during acquisition; '
                                'review the acquisition again')

            def import_current(older, newer, destination):
                check_current()
                return self.import_pair(rev.investigation_id, older, newer, destination, name=name,
                                        expected_revision=owner[0], expected_source_snapshot=owner[2],
                                        _acquired=(rev, plan, downloads))

            check_current()
            if snapshot is not None:
                retain = getattr(file_index, 'retain', None)
                if not callable(retain):
                    raise _fail('PT-KBC-UNSUPPORTED', 'the file index cannot retain its approved original source')
                retain(snapshot)
                check_current()
            done = run_acquire(
                plan, older_row, newer_row, port=self.env.acquirer, directory=directory, consent_hosts=consent_hosts,
                consent_plan=consent_plan, offline=offline, cancel=cancel, import_pair=import_current,
                on_verified=capture_downloads)
        except KbcStoreError as exc:
            if exc.code != 'PT-KBC-CANCEL':
                raise
            return Outcome(5, 'cancelled', result, exc.message)
        return Outcome(done.outcome.exit, done.outcome.status,
                       {**done.outcome.result, 'acquisition': {**done.outcome.result.get('acquisition', {}),
                                                               'plan_sha': done.plan_sha,
                                                               'source_pair_id': plan.pair_id,
                                                               'verified_pair_id': done.outcome.result['pair']['pair_id'],
                                                               'scope_id': rev.selected_scope_id,
                                                               'downloads': list(done.downloads)}},
                       done.outcome.text, done.outcome.warnings, done.outcome.error)

    def replay_acquisition(self, project_dir: str, evidence_id: str) -> Outcome:
        """Read only the selected project's retained source; no workspace, advisory or network access."""
        if not isinstance(evidence_id, str) or len(evidence_id) != 64 or any(
                char not in '0123456789abcdef' for char in evidence_id):
            raise _fail('PT-KBC-INPUT', 'an acquisition evidence ID must be the complete lowercase SHA-256')
        port = self.env.project(None, '')
        replay = getattr(port, 'replay_acquisition', None)
        if not callable(replay):
            raise _fail('PT-KBC-UNSUPPORTED', 'this project adapter cannot replay retained acquisition sources')
        project_id = port.open_project(project_dir)
        result = replay(project_id, evidence_id)
        if result['state'] == 'unavailable':
            return Outcome(4, 'unavailable', result, result['reason'])
        text = (f'Retained Winbindex source {result["source_sha256"]} reproduced '
                f'pair {result["source_pair_id"]}.\n'
                f'{result["mapping_count"]} normalized rows, {result["lineage_count"]} lineage rows; '
                f'{result["skipped_rows"]} rejected source units retained in the replay.\n'
                'This reproduces the recorded index claims and resolver choice; source authenticity is unchanged.')
        return Outcome(0, 'complete', result, text)

    # ------------------------------------------------------------------------------------------ import-pair

    def import_pair(self, investigation: str, older: str, newer: str, directory: str, *, name: str | None = None,
                    confirm_same_component: bool = False, dry_run: bool = False,
                    expected_pair_id: str | None = None, expected_revision: int | None = None,
                    expected_source_snapshot: tuple[str, ...] | None = None,
                    selected_product: ProductScope | None = None,
                    _acquired: tuple[InvestigationRevision, AcquirePlan, tuple[dict, ...]] | None = None) -> Outcome:
        if selected_product is not None and (investigation != 'new' or expected_revision is not None
                                             or expected_source_snapshot is None):
            raise _fail('PT-KBC-INPUT', 'A product-only pair needs a new investigation and captured source records.')
        older_f, newer_f = self.env.inspect(older), self.env.inspect(newer)
        with self._open() as ws:
            rev = None if investigation == 'new' else self._get(ws, investigation)
            if expected_revision is not None and (rev is None or rev.revision != expected_revision):
                raise _fail('PT-KBC-STALE', 'the investigation changed after preview; review the pair again')
            if _acquired is not None:
                captured, acquisition_plan, downloads = _acquired
                if rev is None or (rev.investigation_id, rev.revision) != (captured.investigation_id,
                                                                        captured.revision):
                    raise _fail('PT-KBC-STALE', 'the acquisition belongs to another investigation revision')
                if (older_f.sha256, newer_f.sha256) != (acquisition_plan.older_sha, acquisition_plan.newer_sha):
                    raise _fail('PT-KBC-VERIFY', 'the staged files changed after acquisition verification')
            admitted_index = None
            admitted_search = None
            unreadable = ()
            if expected_source_snapshot is not None:
                admitted_index, unreadable = load_index(ws, self.ports)
                # Sources are append-only: check after the read, then retain this index for the whole import.
                if tuple(source.model_dump_json() for source in ws.sources()) != expected_source_snapshot:
                    raise _fail('PT-KBC-STALE', 'the advisory sources changed after preview; review the pair again')
                if selected_product is not None and unreadable:
                    raise _fail('PT-KBC-STALE', 'a stored source can no longer be read; restore it and list products again')
            if rev is not None and rev.lead.kind in {'kb', 'cve'}:
                if admitted_index is None:
                    admitted_index = self._checked_index(ws, rev)
                admitted_search = self._saved_search(ws, rev, admitted_index, unreadable=unreadable)
            scope_id = (selected_product.scope_id if selected_product is not None else
                        rev.selected_scope_id if rev and rev.selected_scope_id else UNSELECTED_SCOPE)
            if _acquired is not None:
                scope_id = captured.selected_scope_id
                if scope_id is None or scope_id not in rev.scope_ids:
                    raise _fail('PT-KBC-STALE', 'the planned product mapping changed; review the acquisition again')
            if scope_id != UNSELECTED_SCOPE:
                index = admitted_index
                if index is None:
                    index, _ = load_index(ws, self.ports)
                scopes = index.active_scopes() if selected_product is not None else index.scopes()
                selected = next((s for s in scopes if s.scope_id == scope_id), None)
                if selected is None or (selected_product is not None and selected_product != selected):
                    raise _fail('PT-KBC-STALE', 'the selected product mapping changed; select the product again')
                if selected.architecture != 'unknown' and any(
                        file.machine != selected.architecture for file in (older_f, newer_f)):
                    raise _fail('PT-KBC-VERIFY', 'the selected product architecture contradicts these files; '
                                'choose a matching product')
            pair = pr.propose_manual(older_f, newer_f, scope_id=scope_id,
                                     confirm_same_component=confirm_same_component)
            if expected_pair_id is not None and pair.pair_id != expected_pair_id:
                raise _fail('PT-KBC-STALE', 'the binary pair or product changed after preview; review the pair again')
            plan = local_plan(pair)
            if pair.grade == 'X':
                return self._blocked(pair)
            if dry_run:
                return Outcome(0, 'complete', {'contract': 'kbcorrelation/1', 'plan': plan.as_dict(),
                                               'investigation_revision': rev.revision if rev is not None else None,
                                               **({'selected_product': selected_product.model_dump(mode='json')}
                                                  if selected_product is not None else {}),
                                               'pair': self._pair_dict(pair)}, plan.text)
            evidence = None
            if _acquired is not None:
                try:
                    evidence = make_evidence(
                        investigation_id=captured.investigation_id, preview_revision=captured.revision,
                        plan_sha=acquisition_plan.plan_sha, source=acquisition_plan.source,
                        hosts=acquisition_plan.hosts, requests=acquisition_plan.requests, verified_pair=pair,
                        downloads=downloads)
                except EvidenceLimitError as exc:
                    raise _fail('PT-KBC-LIMIT', str(exc)) from None
                except ValueError:
                    raise _fail('PT-KBC-VERIFY', 'acquisition provenance does not match the approved pair') from None
            approval = ({'selected_product': selected_product,
                         'product_coverage': admitted_index.coverage(now=self._now())}
                        if selected_product is not None else {})
            if _acquired is not None and rev.selected_scope_id != scope_id:
                rev = self._step(ws, rev, 'product_selected', scope_id=scope_id)
            rev = self._approve_pair(ws, rev, pair, older_f, newer_f, confirm_same_component, **approval)
            if _acquired is not None:
                self._decide(ws, rev.investigation_id, 'acquisition-pair-binding', acquisition_plan.pair_id,
                             pair.pair_id, f'Acquisition plan {acquisition_plan.plan_sha}; scope {scope_id}; '
                             f'older {older_f.sha256}; newer {newer_f.sha256}. '
                             'Local verification is manual grade B and does not prove lineage.')
            index = admitted_index
            if index is None:
                index, _ = load_index(ws, self.ports)
            bundle = self._bundle(index, ws, rev, base=rev.revision, pair_id=pair.pair_id, older=pair.older.sha256,
                                  newer=pair.newer.sha256, saved=admitted_search)
            request = AttachRequest(revision=rev, pair_id=pair.pair_id, older_path=older, newer_path=newer,
                                    older_sha=pair.older.sha256, newer_sha=pair.newer.sha256, directory=directory,
                                    source_shas=tuple(d.sha256 for d in bundle.sources), plan_sha=plan.plan_sha,
                                    selected_product=selected_product, acquisition_evidence=evidence)
            port = self.env.project(ws, clean_text(name or '', 200) or 'KB comparison')
            outcome = ProjectAttachment(ws, port).attach(request, ((bundle.context_key,
                                                                    bundle.model_dump_json().encode()),))
        reported = self._attach_outcome(outcome, rev.investigation_id, pair, plan.plan_sha, bundle.context_key)
        if evidence is not None:
            reported.result['acquisition'] = {'evidence_id': evidence.evidence_id,
                                               'evidence_path': evidence.relative_path,
                                               'evidence_state': outcome.value.state}
        return reported

    @staticmethod
    def _pair_dict(pair) -> dict:
        return {'pair_id': pair.pair_id, 'grade': pair.grade, 'tier': pair.tier, 'bytes_state': pair.bytes_state,
                'lineage_state': pair.lineage_state, 'fix_boundary': pair.fix_boundary,
                'reason_codes': list(pair.reason_codes), 'older_sha256': pair.older.sha256,
                'newer_sha256': pair.newer.sha256, 'older_name': pair.older.basename,
                'newer_name': pair.newer.basename}

    def _blocked(self, pair) -> Outcome:
        codes = pr.blocking_reasons(pair)
        result = {'contract': 'kbcorrelation/1', 'pair': self._pair_dict(pair), 'project': None}
        text = pr.blocking_text(pair)
        if codes == ('IDENTICAL_CONTENT',):  # complete answer, nothing to compare
            return Outcome(4, 'unavailable', result, text, error=None)
        return Outcome(2, 'failed', result, text, error=f'{", ".join(codes)}: {text}')

    def _approve_pair(self, ws: WorkspaceStore, rev: InvestigationRevision | None, pair, older_f: LocalFile,
                      newer_f: LocalFile, confirmed: bool, *, selected_product: ProductScope | None = None,
                      product_coverage: Coverage | None = None) -> InvestigationRevision:
        """New or existing investigation to BYTES_VERIFIED for this pair, recording each analyst decision."""
        if selected_product is not None and product_coverage is None:
            raise _fail('PT-KBC-INPUT', 'A product-only pair requires the admitted source coverage.')
        if rev is None:
            rev = InvestigationRevision(
                investigation_id=str(uuid.uuid4()), revision=1, state='NEW',
                lead=Lead(kind='pair', value=older_f.basename, raw=f'{older_f.basename} {newer_f.basename}'))
            ws.create_investigation(rev)
        if rev.state == 'BYTES_VERIFIED' and rev.selected_pair_id == pair.pair_id:
            return rev  # an earlier run stopped before the attach finished; the attach itself is idempotent
        if rev.state == 'NEW':
            rev = self._step(ws, rev, 'lead_parsed')
        inv = rev.investigation_id
        if selected_product is not None:
            ws.put_coverage(product_coverage)
            state = 'METADATA_READY' if product_coverage.state == 'complete_in_scope' else 'METADATA_PARTIAL'
            rev = self._step(ws, rev, 'search_done', outcome=state,
                             scope_ids=(selected_product.scope_id,), coverage_ids=(product_coverage.coverage_id,))
            rev = self._step(ws, rev, 'product_selected', scope_id=selected_product.scope_id)
            ws.append_decision(inv, AnalystDecision(
                op='product-selection', prior='unselected', next=selected_product.scope_id,
                reason=f'The analyst selected stored product {clean_text(selected_product.display_name, 200)}. '
                       'Binary membership and KB/CVE attribution remain unverified.', created_at=self._now(),
                refs=tuple(SourceRef(doc_id=doc_id, pointer='/', assertion='analyst_statement')
                           for doc_id in sorted({ref.doc_id for ref in selected_product.source_product_ids}))))
        rev = self._step(ws, rev, 'pair_proposed', outcome='PAIR_PROPOSED', pair_id=pair.pair_id)
        self._decide(ws, inv, 'orientation', 'unverified',
                     f'older={pair.older.sha256[:12]} newer={pair.newer.sha256[:12]}',
                     'Older and newer were chosen by the analyst; the release order was not established.')
        if confirmed and older_f.basename != newer_f.basename:
            self._decide(ws, inv, 'name-mismatch-confirmation', 'NAME_MISMATCH', 'same component',
                         'The analyst confirmed that the two differently named files are the same component.')
        rev = self._step(ws, rev, 'pair_approved', pair_id=pair.pair_id)
        self._decide(ws, inv, 'pair-approval', 'PAIR_PROPOSED', 'PAIR_APPROVED',
                     f'Manual pair grade {pair.grade}, tier {pair.tier}; bytes {pair.bytes_state}, lineage '
                     f'{pair.lineage_state}, fix boundary {pair.fix_boundary}; reasons {", ".join(pair.reason_codes)}.')
        return self._step(ws, rev, 'bytes_verified', parsed=True, both_sides=True)

    def _bundle(self, index: ReverseIndex, ws: WorkspaceStore, rev: InvestigationRevision, *, base: int,
                pair_id: str | None, older: str | None, newer: str | None, saved=None) -> ContextBundle:
        saved = saved if saved is not None else self._saved_search(ws, rev, index)
        cves, mention, coverage = self._lead_cves(index, rev, ws, saved=saved)
        parsed: dict[str, Any] = {}  # one document can state many CVEs of the lead

        def report_for(cve, documents, superseded):
            for sha in (d.source.sha256 for d in documents):
                if sha not in parsed:
                    parsed[sha] = self.env.advisory.parse_csaf(ws.read_object(sha), source_sha256=sha)
            return self.env.advisory.report_for(cve, [parsed[d.source.sha256] for d in documents], older, newer,
                                                superseded=superseded)

        return build_bundle(investigation_id=rev.investigation_id, base_revision=base, lead=rev.lead, cves=cves,
                            index=index, rules=self.env.rules, now=self._now(), coverage=coverage,
                            scope_id=rev.selected_scope_id, pair_id=pair_id, older_sha=older, newer_sha=newer,
                            mention_only=mention, scope=saved[1], report_for=report_for if older and newer else None)

    def _attach_outcome(self, outcome, investigation_id: str, pair, plan_sha: str, context_key: str) -> Outcome:
        link = outcome.value
        result = {'contract': 'kbcorrelation/1', 'investigation_id': investigation_id,
                  'pair': self._pair_dict(pair), 'plan_sha': plan_sha, 'context_key': context_key,
                  'project': link.model_dump(mode='json', exclude={'contract'}) if link else None}
        if outcome.status == 'ok':
            return Outcome(0, 'complete', result, TEXT_KB13, list(outcome.warnings))
        warnings = list(outcome.warnings)
        if link is not None:
            result['issues'] = [i.model_dump(mode='json') for i in outcome.issues]
            return Outcome(3, 'partial', result, 'The comparison project was created, but the advisory context could '
                           'not be attached. Run "kb attach --repair"; the project is unaffected.', warnings)
        issue = outcome.issues[0]
        raise KbcStoreError(issue.code, issue.message, recoverable=issue.recoverable, details=issue.details)

    # ------------------------------------------------------------------------------------------ attach

    def attach(self, project_dir: str, investigation: str, *, repair_it: bool) -> Outcome:
        """Without ``repair_it`` a preview: the links and every project change ``--repair`` would make; nothing is
        written. With it, a verified backup of the project database comes first whenever a stored row would be
        replaced (a failed backup refuses the repair), then ``recovery.repair`` finishes this project's attaches."""
        directory = Path(project_dir).resolve().as_posix()
        with self._open(create=False) as ws:
            current = self._get(ws, investigation)
            ours = self._ops_for(ws, directory, investigation)
            if not ours:
                raise _fail('PT-KBC-UNSUPPORTED', 'this workspace did not create that project, and attaching '
                            'context to a foreign project arrives with a later slice')

            def only(body: dict) -> bool:
                return body['directory'] == directory and body['revision']['investigation_id'] == investigation

            if not repair_it and all(state == 'done' and body['link_state'] == 'attached'
                                     for _, state, body in ours):
                return self._link_outcome(ours, None, '')  # nothing to plan, so the index is not read
            try:
                prepared = self._prepared_rows(ws, current, ours)
                port = self.env.project(ws, 'KB comparison')
                plan = preview(ws, port, context_for=lambda op, body: prepared[op], only=only)
                notes = self._beyond_repair(port, plan)
            except (KbcStoreError, OSError) as exc:
                if isinstance(exc, OSError):  # the path stays out of the message: it can name the analyst's folders
                    exc = KbcStoreError('PT-KBC-STORAGE', 'a file the repair needs cannot be read '
                                        f'({type(exc).__name__}); nothing was repaired')
                if repair_it:
                    raise exc
                # Inspecting the links must still work; an unbuilt preview is not an empty one.
                reason = f'{exc.issue().code}: {exc.issue().message}'
                return self._link_outcome(ours, None, f'{NOT_ATTACHED} The repair could not be previewed: {reason}',
                                          warnings=[reason])
            if not repair_it:
                return self._link_outcome(ours, None, _plan_text(plan), plan=plan, notes=notes)
            backups = [port.backup(project_id, REPAIR_BACKUP_LABEL)
                       for project_id in dict.fromkeys(p.project_id for p in plan if p.replaces_rows())]
            result = repair(ws, port, context_for=lambda op, body: prepared[op], only=only)
            return self._link_outcome(self._ops_for(ws, directory, investigation), result,
                                      'The context is still pending; see the issues.', plan=plan,
                                      backups=backups, notes=notes)

    @staticmethod
    def _beyond_repair(port: ProjectAccess, plan: Sequence[PlannedRepair]) -> list[str]:
        """What to say about stored kb rows that cannot be read and that the plan does not touch: a row with a
        damaged id, for example, is not the row that the repair writes, also when its id reads the same."""
        planned = {change.name for step in plan for change in step.changes
                   if change.target == 'row' and change.action in ('replace', 'conflict')}
        projects = dict.fromkeys(step.project_id for step in plan if step.project_id and step.changes)
        kinds = {kind for project_id in projects for kind, row_id in port.unreadable_rows(project_id)
                 if row_id not in planned}
        if not kinds:
            return []
        return [TEXT_UNREADABLE + (TEXT_UNREADABLE_CONTEXT if 'kb-context' in kinds else '')]

    def _prepared_rows(self, ws: WorkspaceStore, current: InvestigationRevision,
                       ours: list[tuple[str, str, dict]]) -> dict[str, tuple[tuple[str, bytes], ...]]:
        """The context rows of every unfinished or context-pending attach, built once so that a repair writes exactly
        the bytes its preview compared."""
        captured = []
        for _, _, body in ours:
            try:
                captured.append(InvestigationRevision.model_validate_json(json.dumps(body['revision'])))
            except (ValueError, TypeError):
                raise _fail('PT-KBC-SCOPE', str(SavedScopeError('has a malformed captured revision'))) from None
        index = self._checked_index(ws, current, captured=captured)
        return {op: self._rebuilt_rows(index, ws, body) for op, state, body in ours
                if state != 'done' or body.get('link_state') == 'context-pending'}

    @staticmethod
    def _link_outcome(ops: list[tuple[str, str, dict]], result, pending_text: str, *,
                      plan: Sequence[PlannedRepair] = (), backups: Sequence[str] = (),
                      warnings: Sequence[str] = (), notes: Sequence[str] = ()) -> Outcome:
        """``notes`` are warnings that the text answer repeats."""
        links = [{'project_id': body['project_id'], 'project_revision': body['project_revision'],
                  'state': (body['link_state'] or 'context-pending') if state == 'done' else 'intent',
                  'pair_id': body['pair_id']} for _, state, body in ops]
        done = all(link['state'] == 'attached' for link in links)
        payload = {'contract': 'kbcorrelation/1', 'links': links,
                   'issues': [i.model_dump(mode='json') for i in result.issues] if result else [],
                   'repair_plan': [asdict(p) for p in plan], 'backups': list(backups)}
        text = (TEXT_KB13 if done else pending_text) + ''.join(
            [f'\nThe repair stopped: {i.code}: {i.message}' for i in (result.issues if result else ())]
            + [f'\nThe project database was backed up first: {name}' for name in backups]
            + [f'\n{note}' for note in notes])
        return Outcome(0 if done else 3, 'complete' if done else 'partial', payload, text,
                       [*(result.warnings if result else ()), *warnings, *notes])

    @staticmethod
    def _ops_for(ws: WorkspaceStore, directory: str, investigation: str) -> list[tuple[str, str, dict]]:
        return [(op, state, body) for op, state, body in ws.journal_ops()
                if body['directory'] == directory and body['revision']['investigation_id'] == investigation]

    def _rebuilt_rows(self, index: ReverseIndex, ws: WorkspaceStore, body: dict) -> tuple[tuple[str, bytes], ...]:
        rev = InvestigationRevision.model_validate_json(json.dumps(body['revision']))
        product_only = ('selected_product' in body or
                        (rev.lead.kind in {'pair', 'file'} and rev.selected_scope_id is not None))
        if product_only:
            try:
                selected = ProductScope.model_validate_json(json.dumps(body.get('selected_product')))
            except ValidationError:
                raise _fail('PT-KBC-STALE', 'the original product snapshot is unavailable; the project is retained') from None
            if rev.lead.kind not in {'pair', 'file'} or selected.scope_id != rev.selected_scope_id:
                raise _fail('PT-KBC-STALE', 'the original product does not match its investigation; the project is retained')
            source_shas = body.get('source_shas')
            if not isinstance(source_shas, list) or not source_shas or not all(isinstance(sha, str) for sha in source_shas):
                raise _fail('PT-KBC-STALE', 'the original product source set is unavailable; the project is retained')
            historical = ReverseIndex()
            expected_sources = set(source_shas)
            for doc in index.documents:
                if doc.source.sha256 in expected_sources:
                    historical.add(doc)
            if not expected_sources or {doc.source.sha256 for doc in historical.documents} != expected_sources:
                raise _fail('PT-KBC-STALE', 'an original product source is unreadable; restore it before repair')
            original_scope = next((scope for scope in historical.active_scopes()
                                   if scope.scope_id == rev.selected_scope_id), None)
            if original_scope != selected:
                raise _fail('PT-KBC-STALE', 'the original product interpretation changed; the project is retained')
            index = historical
        bundle = self._bundle(index, ws, rev, base=body['base'], pair_id=body['pair_id'], older=body['older_sha'],
                              newer=body['newer_sha'])
        if product_only and {source.sha256 for source in bundle.sources} != expected_sources:
            raise _fail('PT-KBC-STALE', 'the original product source set changed; the project is retained')
        return ((bundle.context_key, bundle.model_dump_json().encode()),)

    # ------------------------------------------------------------------------------------------ explain, export

    def _project_bundles(self, project_dir: str) -> list[ContextBundle]:
        port = self.env.project(None, 'KB comparison')
        project_id = port.open_project(project_dir)
        try:
            rows = port.list_rows(project_id, 'kb-context')
            bundles = [ContextBundle.model_validate_json(body) for body in rows.values()]
        except ValidationError:
            raise _fail('PT-KBC-VERIFY', 'a stored advisory context failed validation') from None
        return sorted(bundles, key=lambda b: (b.base_revision, b.context_key))

    def explain(self, project_dir: str, cve: str | None, *, kev: ExploitationLookup | None = None) -> Outcome:
        """The stored context of a project. ``kev`` (the catalog in use, read now) sets each card's KEV state and adds
        ``kev_source``; the stored bundle is never changed (KB-integration-plan A-13)."""
        lookup = kev or NullExploitation()
        bundles = self._project_bundles(project_dir)
        if not bundles:
            return Outcome(4, 'unavailable', {'contract': 'kbcorrelation/1', 'cves': []}, TEXT_KB17)
        bundle = bundles[-1]
        wanted = normalise_cve(cve) if cve else None
        rows = []
        for card, profile, hypothesis in zip(bundle.context.cards, bundle.cwe_profiles, bundle.hypotheses,
                                             strict=True):
            if wanted is None or card.cve == wanted:
                fact = lookup.status(card.cve)
                rows.append({'cve': card.cve, 'card': _card_dict(card.model_copy(update={'kev': CARD_KEV[fact.state]})),
                             'kev_text': kev_text(fact),
                             'cwe_status': profile.status, 'cwe_withheld': withheld_reason(bundle, card, 'stated_cwe'),
                             'hypotheses': [h.model_dump(mode='json') for h in hypothesis.hypotheses],
                             'hypothesis_unknowns': list(hypothesis.unknowns)})
        result = {'contract': 'kbcorrelation/1', 'context_key': bundle.context_key, 'cves': rows,
                  'coverage': [c.model_dump(mode='json') for c in bundle.context.coverage],
                  'unknowns': list(bundle.context.unknowns), 'limitations': list(bundle.context.limitations),
                  'hooks': list(bundle.context.hooks), 'kev_source': kev_source_of(lookup).model_dump(mode='json')}
        if not rows:  # a withheld CVE gives no card: say what the context records about it instead
            first = (f'{wanted} is not part of this project\'s advisory context.' if wanted else
                     'The advisory context of this project has no CVE card.')
            about = [u for u in bundle.context.unknowns if wanted is None or re.search(rf'\b{wanted}\b', u)]
            return Outcome(4, 'unavailable', result, '\n'.join([first, *(f'Unknown: {u}' for u in about)]))
        lines = []
        for row in rows:
            card = row['card']
            lines.append(f'{row["cve"]}: {card["title"] or "no title"}')
            if card['stated_cwe']:
                lines.append(f'  {card["stated_cwe"]} {card["stated_by"]}')
            elif row['cwe_withheld']:
                lines.append(f'  CWE: {row["cwe_withheld"]} (see the unknowns below)')
            lines += [f'  Hypothesis {h["rule_id"]}: {"; ".join(h["expected_operations"])}' for h in row['hypotheses']]
            lines.append(f'  Applicability: {card["applicability"]}; {row["kev_text"]}')
        lines += [f'Unknown: {u}' for u in bundle.context.unknowns] + [f'Limit: {x}' for x in bundle.context.limitations]
        lines.append(kev_source_of(lookup).text)
        return Outcome(0, 'complete', result, '\n'.join(lines))

    def export(self, project_dir: str, target: str, *, overwrite: bool,
               kev: ExploitationLookup | None = None) -> Outcome:
        """JSON is the stored bundle byte for byte; Markdown applies ``kev`` (the catalog in use) when it is given."""
        path = Path(target)
        fmt = EXTENSIONS.get(path.suffix.lower())
        if fmt is None:
            raise _fail('PT-KBC-INPUT', 'the export file must end in .json or .md')
        if path.exists() and not overwrite:
            raise _fail('PT-KBC-INPUT', 'the export file already exists; pass --overwrite to replace it')
        bundles = self._project_bundles(project_dir)
        if not bundles:
            return Outcome(4, 'unavailable', {'contract': 'kbcorrelation/1', 'written': False}, TEXT_KB17)
        bundle = bundles[-1]
        data = to_json(bundle) if fmt == 'json' else to_markdown(bundle, self.env.escape, kev).encode('utf-8')
        try:
            atomic_write(path, data)
        except OSError:
            raise _fail('PT-KBC-STORAGE', 'the export file cannot be written') from None
        result = {'contract': 'kbcorrelation/1', 'written': True, 'format': fmt, 'file': path.name,
                  'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(), 'context_key': bundle.context_key}
        return Outcome(0, 'complete', result, f'Wrote {path.name} ({len(data)} bytes).')
