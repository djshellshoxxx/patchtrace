"""CSAF applicability on KB context cards (KBF-03 s5.3). SYNTHETIC, offline.

The CSAF facts come from the committed synthetic revisions, whose update token is renamed to a KB so that the index
ties them to a lead. A card restates what CSAF states about products tied to the two files; it is a vendor statement
about a product and never says that a changed function is the fix. Unknown stays unknown, and a bundle without such a
statement keeps its bytes and its key.
"""
from __future__ import annotations

import functools
import hashlib
import json
import re
from itertools import combinations, combinations_with_replacement
from pathlib import Path

import kbc_helpers as h
import pytest
from kbc_conflict_support import cvrf, doc, index_of
from kbc_k1_support import NOW, import_fixture, no_sockets  # noqa: F401
from kbc_k3_support import FixedClock, write_pair
from kbc_k4a_golden import banned_in

from patchtrace.intelligence.contracts import CweProfile, HypothesisSet
from patchtrace.kbcorrelation import index as index_module
from patchtrace.kbcorrelation import wiring
from patchtrace.kbcorrelation.context import APPLICABILITY, build_bundle
from patchtrace.kbcorrelation.contracts import Lead
from patchtrace.kbcorrelation.leads import _chip
from patchtrace.kbcorrelation.sources.importer import import_bytes
from patchtrace.kbcorrelation.sources.scope import files_scope
from patchtrace.kbcorrelation.store import WorkspaceStore
from patchtrace.sample import synthetic_pe

pytestmark = pytest.mark.usefixtures('no_sockets')
FIXTURES = Path(__file__).parent / 'fixtures' / 'csaf'
INV = '00000000-0000-4000-8000-0000000000d1'
CVE, KB, TRACKING = 'CVE-2099-10001', 'KB5041585', 'PT-SYNTH_CVE-2099-10001'
OLD_SHA = 'dc71b8420acc68418eaebfb8a4848cd2f63626125868e9977f017010c8d30215'  # PT-800 file hash in both revisions
NEW_SHA = '4af23bcb773054ad469c57363d50e2b53a6590bfba2286f16a06b4fb1440a168'  # PT-900 file hash in both revisions
UNTIED = {'older': 'e' * 64, 'newer': 'f' * 64}
PORT = wiring.IntelligenceAdvisory()


class FixedRules:
    """A ``RulesPort`` that interprets nothing, so the pinned bytes depend on ``kbcorrelation`` only."""
    rules_digest = '1' * 64
    lexicon_digest = '2' * 64

    def interpret(self, card, facts):
        return (CweProfile(cve=card.cve, lexicon_version='pinned', lexicon_digest=self.lexicon_digest, status='none'),
                HypothesisSet(cve=card.cve, rules_version='pinned', rules_digest=self.rules_digest,
                              unknowns=('The pinned test rules make no interpretation.',)))


def csaf_bytes(name='rev1', *, drop_cve=False, shas=(OLD_SHA, NEW_SHA), edit=None) -> bytes:
    """A synthetic revision that names ``KB``; ``drop_cve`` withdraws the CVE and ``shas`` are the tied files."""
    value = json.loads((FIXTURES / f'synthetic-advisory-{name}.json').read_text(encoding='utf-8'))
    if drop_cve:
        value['vulnerabilities'] = [v for v in value['vulnerabilities'] if v['cve'] != CVE]
    if edit:
        edit(value)
    text = json.dumps(value, indent=2).replace('PT5041585', KB)
    for fixture_sha, sha in zip((OLD_SHA, NEW_SHA), shas, strict=True):
        text = text.replace(fixture_sha, sha)
    return text.encode('utf-8')


def imported(raw: bytes):
    return import_bytes(raw, now=NOW, advisory=PORT)


REV1, REV2 = imported(csaf_bytes('rev1')), imported(csaf_bytes('rev2'))
GONE = imported(csaf_bytes('rev2', drop_cve=True))
MONTH = doc(cvrf([h.PRODUCT_CLIENT], cve=CVE, kb=KB))  # the same CVE and KB from CVRF, which gives the card


def build(index, *, older=OLD_SHA, newer=NEW_SHA, cves=(CVE,), lead=KB, scope=None, scope_id=None, rules=None, **more):
    return build_bundle(investigation_id=INV, base_revision=3, lead=Lead(kind='kb', value=lead, raw=lead), cves=cves,
                        index=index, rules=rules or wiring.IntelligenceRules(), now=NOW,
                        coverage=(index.coverage(scope, now=NOW),), scope_id=scope_id, pair_id='c' * 64,
                        older_sha=older, newer_sha=newer, scope=scope, **more)


def without_a_claim(case: str, **more):
    """Contexts about which no loaded CSAF document says anything for the two files."""
    if case == 'cvrf-only':
        return build(index_of(import_fixture('cvrf-2099-Feb.json')), cves=(h.CVE_A,), lead=h.KB_CLIENT,
                     rules=FixedRules(), **more)
    if case == 'csaf-untied-files':
        return build(index_of(REV1), **UNTIED, rules=FixedRules(), **more)
    if case == 'csaf-other-cve':
        return build(index_of(MONTH, GONE), rules=FixedRules(), **more)
    if case == 'withdrawn-untied-files':
        return build(index_of(MONTH, REV1, GONE), **UNTIED, rules=FixedRules(), **more)
    return build(index_of(REV1), newer=None, rules=FixedRules(), **more)


#: (key, SHA-256 of ``model_dump_json``) of ``without_a_claim`` as built at d7200a71, before a card restated CSAF.
STORED = {
    'cvrf-only': ('9df959f74598a6ff4f05df78f587601d3ed293795b9f9076e75ba70335bba183',
                  'b009be042bc0553fceeefb9895e75e1a6e91ec9a978ba28ee359531437b46f5b'),
    'csaf-untied-files': ('bd6a66090c0f757906cfffca9543a73814ca0cdb0dbf66840716cafeafadcb0c',
                          '105d15136d76f86f5fa20be8d520b5b217d7f40869db48bab2f54ef2e557055c'),
    'csaf-other-cve': ('fc5722063b6d039a33bcc673fd5e7c1978cd55e2352721c247dcb83bec9b01fc',
                       '3dc0d715a16733c5aca9598863b542d9543318e172aba3b9a5be268adf996a78'),
    'withdrawn-untied-files': ('2ac055e92ea595367a83738f4273c8bc00afbb9f489cd76185e591b435834031',
                               '5e5abcd0a66a7847e3020e63436c840c37aa4451e3a18e32e75c28effa55ba28'),
    'one-digest': ('bb11a0dc68d8116a7e28bd37e6c4a8dba6c5988ea59a7e359ad47ac6f4a3f47e',
                   'd0190448a0391192eb78e02ca465dc1f7b64d71d3a7f30235fd7bc8837b7614e')}
STATEMENT = ('; a vendor statement about products tied to the recorded SHA-256 of each file (a candidate mapping, not '
             'verified), not proof that any changed function is the fix; restated from CSAF ')
UNKNOWN_BOTH = 'unknown: older file unknown, newer file unknown' + STATEMENT
AFFECTED_FIXED = 'advisory-claim: older file affected, newer file fixed' + STATEMENT


def asking(older=OLD_SHA, newer=NEW_SHA, port=PORT.report_for):
    """The port bound to one pair as ``KbService`` binds it, over the documents of this module."""
    raws = {hashlib.sha256(raw).hexdigest(): raw for raw in RAWS}

    def ask(cve, documents, superseded):
        facts = [PORT.parse_csaf(raws[d.source.sha256], source_sha256=d.source.sha256) for d in documents]
        return port(cve, facts, older, newer, superseded=superseded)
    return ask


def tied(index, **options):
    return build(index, report_for=asking(), **options)


def card_text(bundle) -> str:
    card, = bundle.context.cards
    return card.applicability


def added(bundle, index, **options) -> list[str]:
    """The context unknowns that the CSAF statement added."""
    plain = build(index, **options).context.unknowns
    return [u for u in bundle.context.unknowns if u not in plain]


def other_month(name: str, status='Not affected'):
    """A CVRF month without a fix row that states ``status`` for the product of this exact name."""
    row = h.vulnerability(CVE, 'CVRF title', product_statuses={status: ['P-X']})
    return doc(h.cvrf_document([row], release_id='2099-Mar', products=({'product_id': 'P-X', 'name': name},)))


def newer_not_affected(value) -> None:
    """The product of the newer file is stated as not affected instead of fixed."""
    status = value['vulnerabilities'][0]['product_status']
    status['fixed'].remove('PT-901')
    status['known_not_affected'] = [*status.get('known_not_affected', []), 'PT-901']
    value['vulnerabilities'][0].setdefault('flags', []).append(
        {'label': 'component_not_present', 'product_ids': ['PT-901']})


def product_name(product_id: str) -> str:
    return next(s.display_name for s in REV1.scopes if s.source_product_ids[0].product_id == product_id)


def scope_of(document, product_id: str) -> str:
    return next(s.scope_id for s in document.scopes if s.source_product_ids[0].product_id == product_id)


RAWS = [csaf_bytes('rev1'), csaf_bytes('rev2'), csaf_bytes('rev2', drop_cve=True)]


# -------------------------------------------------------------------------------------- what changes, what does not

@pytest.mark.parametrize('asked', [False, True], ids=['no-port', 'port'])
@pytest.mark.parametrize('case', STORED)
def test_a_bundle_without_a_csaf_statement_keeps_its_stored_bytes_and_key(case, asked):
    pair = {'csaf-untied-files': UNTIED, 'withdrawn-untied-files': UNTIED, 'one-digest': {'newer': None}}.get(case, {})
    built = without_a_claim(case, **({'report_for': asking(**pair)} if asked else {}))
    assert card_text(built) == APPLICABILITY
    assert (built.context_key, hashlib.sha256(built.model_dump_json().encode()).hexdigest()) == STORED[case]


def test_a_statement_for_tied_files_is_restated_as_a_candidate_vendor_statement():
    index = index_of(REV1)
    plain, claimed = build(index), tied(index)
    assert card_text(claimed) == f'{AFFECTED_FIXED}{TRACKING} revision 1'
    assert claimed.context_key != plain.context_key and claimed.sources == plain.sources
    assert claimed.context.unknowns == plain.context.unknowns  # both sides are stated, so nothing new is unknown
    assert claimed.model_copy(update={'context_key': plain.context_key, 'context': plain.context}) == plain


def test_a_file_that_no_product_is_tied_to_stays_unknown():
    index = index_of(REV1)
    claimed = build(index, newer=UNTIED['newer'], report_for=asking(newer=UNTIED['newer']))
    assert card_text(claimed).startswith('advisory-claim: older file affected, newer file unknown;')
    assert added(claimed, index, newer=UNTIED['newer']) == [
        f'{CVE} (CSAF): newer file: no advisory product is tied to its SHA-256, so its applicability is unknown.']


# ------------------------------------------------------------------------------------------------ revisions

def test_the_current_revision_decides_and_the_older_one_is_labelled():
    claimed = tied(index_of(REV2, REV1))
    assert card_text(claimed) == f'{AFFECTED_FIXED}{TRACKING} revision 1 (superseded), {TRACKING} revision 2'
    assert claimed == tied(index_of(REV1, REV2))


def test_a_cve_that_the_current_revision_dropped_never_reads_as_affected_or_fixed():
    index = index_of(MONTH, REV1, GONE)
    claimed = tied(index)
    assert card_text(claimed) == f'{UNKNOWN_BOTH}{TRACKING} revision 1 (superseded)'
    lines = added(claimed, index)
    assert f'CSAF {TRACKING}: revision 2 no longer lists {CVE}; the statements of revision 1 are superseded and ' \
           'nothing replaces them.' in lines
    assert [x for x in lines if x.startswith(CVE)] == [
        f'{CVE} (CSAF): {side} file: applicability is unknown.' for side in ('older', 'newer')]
    assert not re.search(r'affected|fixed', ' '.join([card_text(claimed).split(STATEMENT)[0], *lines]))
    # The dropping revision is kept with the project; the replaced one is not, or every reader calls this context stale.
    assert {s.doc_id for s in claimed.sources} == {MONTH.doc_id, GONE.doc_id} <= index.active_ids()


@pytest.mark.parametrize('used', ['lists', 'drops'])
def test_of_two_files_of_one_revision_only_the_one_that_the_index_uses_speaks(used):
    """Equal date and number: the index lists one of them as replaced, so its statement is not current here either."""
    for salt in range(64):  # the index takes the larger document id; find a pair of files with the wanted order
        def reworded(value, salt=salt):
            value['document']['title'] = f'SYNTHETIC same revision, other bytes {salt}'
        raws = [csaf_bytes('rev1', edit=reworded), csaf_bytes('rev1', drop_cve=True, edit=reworded)]
        lists, drops = map(imported, raws)
        index = index_of(MONTH, lists, drops)
        if {'lists': lists, 'drops': drops}[used].doc_id in index.active_ids():
            break
    else:
        pytest.fail('no pair of synthetic files has the wanted order')
    RAWS.extend(raws)
    expected = {'lists': f'{AFFECTED_FIXED}{TRACKING} revision 1',
                'drops': f'{UNKNOWN_BOTH}{TRACKING} revision 1 (superseded)'}[used]
    assert card_text(tied(index)) == expected


def test_a_revision_that_states_another_status_than_the_superseded_one_is_not_settled():
    """The answer of SPEC-28 ``resolve``, which ``explain`` gives too: revisions that disagree have no winner."""
    raw = csaf_bytes('rev2', edit=newer_not_affected)
    RAWS.append(raw)
    changed = imported(raw)
    index = index_of(MONTH, REV1, changed)
    claimed = tied(index)
    assert 'newer file contradictory;' in card_text(claimed)
    assert added(claimed, index) == [f'{CVE} (CSAF): newer file: applicability is contradictory; a superseded revision '
                                     'stated another status for the same product.']
    # A superseded revision that the search did not select is not read at all.
    selected = files_scope([MONTH.doc_id, changed.doc_id])
    assert 'newer file not_affected;' in card_text(tied(index, scope=selected))
    assert tied(index, scope=selected) == tied(index_of(MONTH, changed), scope=selected)


def test_a_current_revision_outside_the_saved_search_is_not_restated_and_not_hidden():
    index, scope = index_of(MONTH, REV1, REV2), files_scope([MONTH.doc_id, REV1.doc_id])
    claimed = tied(index, scope=scope)
    assert card_text(claimed) == f'{UNKNOWN_BOTH}{TRACKING} revision 1 (superseded)'
    assert added(claimed, index, scope=scope) == [
        f'{CVE} (CSAF): {side} file: the current statement is outside the saved search ({TRACKING} revision 2) and was '
        'not used; repeat the search to include it.' for side in ('older', 'newer')]
    unselected = files_scope([MONTH.doc_id])  # the advisory was never part of this search
    assert tied(index, scope=unselected) == build(index, scope=unselected)


def test_a_dropping_revision_outside_the_saved_search_still_withdraws_the_statement():
    scope = files_scope([MONTH.doc_id, REV1.doc_id])
    claimed = tied(index_of(MONTH, REV1, GONE), scope=scope)
    assert card_text(claimed) == f'{UNKNOWN_BOTH}{TRACKING} revision 1 (superseded)'
    assert any('revision 2 no longer lists' in u for u in claimed.context.unknowns)


def test_an_unrelated_csaf_document_changes_nothing():
    other = json.loads(csaf_bytes('rev1'))
    other['document']['tracking']['id'] = 'PT-SYNTH-OTHER'
    other['vulnerabilities'] = [v for v in other['vulnerabilities'] if v['cve'] != CVE]
    raw = json.dumps(other).encode()
    RAWS.append(raw)
    scope = files_scope([REV1.doc_id])
    assert tied(index_of(REV1, imported(raw)), scope=scope) == tied(index_of(REV1), scope=scope)


# ------------------------------------------------------------------------------------------------ disputes, products

@pytest.mark.parametrize('product, side, text', [
    ('PT-801', 'older', 'older file contradictory, newer file fixed'),
    ('PT-901', 'newer', 'older file affected, newer file contradictory')])
def test_a_side_that_another_current_source_calls_not_affected_is_contradictory(product, side, text):
    against = other_month(product_name(product))
    index = index_of(MONTH, REV1, against)
    claimed = tied(index)
    assert text in card_text(claimed)
    assert added(claimed, index) == [
        f'{CVE} (CSAF): {side} file: applicability is contradictory; cvrf-month {against.doc_id} states the opposite '
        'for the same product, and neither statement is resolved.']
    assert against.doc_id in {s.doc_id for s in claimed.sources}


def test_a_negative_statement_against_a_fix_row_of_another_source_is_contradictory():
    raw = csaf_bytes('rev1', edit=newer_not_affected)
    RAWS.append(raw)
    month = doc(h.cvrf_document([h.vulnerability(CVE, 'CVRF title', remediations=[h.remediation(2, KB, ['P-X'])])],
                                release_id='2099-Mar',
                                products=({'product_id': 'P-X', 'name': product_name('PT-901')},)))
    alone, both = tied(index_of(MONTH, imported(raw))), tied(index_of(MONTH, imported(raw), month))
    assert 'newer file not_affected;' in card_text(alone)
    assert 'newer file contradictory;' in card_text(both)
    assert any(u.startswith('SOURCE_STATUS_CONFLICT:') for u in both.context.unknowns)


def test_a_negative_statement_against_an_affected_status_without_a_fix_row_is_contradictory():
    raw = csaf_bytes('rev1', edit=newer_not_affected)
    RAWS.append(raw)
    month = other_month(product_name('PT-901'), 'Known Affected')
    claimed = tied(index_of(MONTH, imported(raw), month))
    assert 'newer file contradictory;' in card_text(claimed) and month.doc_id in {s.doc_id for s in claimed.sources}


def fix_the_not_affected_product(value) -> None:
    """The document calls the product of the newer file not affected and lists the KB as its fix (NEG-08)."""
    newer_not_affected(value)
    fix = next(r for r in value['vulnerabilities'][0]['remediations'] if r['category'] == 'vendor_fix')
    fix['product_ids'].append('PT-901')


def without_the_fix_rows(value) -> None:
    del value['vulnerabilities'][0]['remediations']


def undated(value) -> None:
    """A date that Python cannot represent, so the index cannot order this revision and keeps it active."""
    value['document']['title'] = 'SYNTHETIC revision with an unreadable date'
    tracking = value['document']['tracking']
    for item in (tracking, *tracking['revision_history']):
        for name in ('current_release_date', 'initial_release_date', 'date'):
            if name in item:
                item[name] = '2016-12-31T23:59:60Z'


def month_that_disputes_its_own_fix():
    """A CVRF month that lists the KB as the fix of the newer file's product and calls the product not affected."""
    row = h.vulnerability(CVE, 'CVRF title', remediations=[h.remediation(2, KB, ['P-X'])],
                          product_statuses={'Not affected': ['P-X']})
    return doc(h.cvrf_document([row], release_id='2099-Mar',
                               products=({'product_id': 'P-X', 'name': product_name('PT-901')},)))


def loaded(*edits, **options):
    """A synthetic revision after ``edits``; its bytes are kept for the port."""
    def edit(value):
        for change in edits:
            change(value)
    raw = csaf_bytes('rev1', edit=edit, **options)
    RAWS.append(raw)
    return imported(raw)


# What one document can say about the product of one file: nothing, a fix row, "not affected", or both (NEG-08).
SAYINGS = ((), ('row',), ('na',), ('row', 'na'))
SIDES = {'older': 'PT-801', 'newer': 'PT-901'}


@functools.lru_cache(None)
def saying(where: str, side: str, statements: tuple = (), number: int = 0, *, status: str | None = None,
           sibling: bool = False, date: str | None = None):
    """A synthetic document that says ``statements`` about the product of ``side`` and nothing else about it.

    ``where`` is a CVRF month, another advisory, another revision of the statement's advisory, or the statement itself.
    All but the statement are undated unless a month has a ``date``, so documents of one group stay active together.
    ``status`` is what the statement calls the product; ``sibling`` adds a second product id with the same name that
    is "not affected"."""
    product_id, name = SIDES[side], product_name(SIDES[side])
    if where == 'month':
        fix = h.remediation(2, KB, ['P-Y', 'P-X'] if 'row' in statements else ['P-Y'])
        row = h.vulnerability(CVE, f'CVRF title {number}', remediations=[fix],
                              product_statuses={'Not affected': ['P-X']} if 'na' in statements else None)
        value = h.cvrf_document([row], release_id='2099-Mar', products=(
            {'product_id': 'P-X', 'name': name}, {'product_id': 'P-Y', 'name': 'Another product'}))
        value['document']['current_release_date'] = date
        if date is None:
            del value['document']['current_release_date']
        return doc(value)
    states = {status} - {None} | ({'known_not_affected'} if 'na' in statements else set())

    def edit(value) -> None:
        if where != 'statement':
            undated(value)
        value['document']['title'] = f'SYNTHETIC {where} {side} {statements} {number}'
        if where == 'other-advisory':
            value['document']['tracking']['id'] = 'PT-SYNTH-OTHER'
        vulnerability = value['vulnerabilities'][0]
        fix, listed = vulnerability['remediations'][0], vulnerability['product_status']
        fix['product_ids'] = [product_id] if 'row' in statements else ['PT-100-2']  # CSAF allows no empty list
        for ids in listed.values():
            if product_id in ids:
                ids.remove(product_id)
        for state in states:
            listed.setdefault(state, []).append(product_id)
        if sibling:
            value['product_tree']['full_product_names'].append({'name': name, 'product_id': 'PT-SIBLING'})
            listed.setdefault('known_not_affected', []).append('PT-SIBLING')
        if 'known_not_affected' in listed:
            vulnerability['flags'] = [{'label': 'component_not_present', 'product_ids': listed['known_not_affected']}]
    return loaded(edit, shas=(OLD_SHA, NEW_SHA) if where == 'statement' else ('c' * 64, 'd' * 64))


def test_a_document_that_lists_a_fix_and_not_affected_for_one_product_settles_nothing():
    """The index calls the row disputed (NEG-08); whether the vendor used one file or two must not matter."""
    both = loaded(fix_the_not_affected_product)
    index = index_of(MONTH, both)
    assert scope_of(both, 'PT-901') in {e.scope_id for e in index.lookup_cve(CVE, now=NOW).disputed}
    claimed = tied(index)
    assert 'older file affected, newer file contradictory;' in card_text(claimed)
    assert added(claimed, index) == [
        f'{CVE} (CSAF): newer file: applicability is contradictory; csaf {both.doc_id} lists both a fix and "not '
        'affected" for the same product, and neither statement is resolved.']


@pytest.mark.parametrize('lists, competes', [
    (REV1, loaded(undated, drop_cve=True)), (loaded(undated), loaded(drop_cve=True)),
    (REV1, loaded(undated, newer_not_affected, without_the_fix_rows))],
    ids=['undated-drops', 'undated-lists', 'undated-disagrees'])
def test_competing_active_revisions_of_one_advisory_settle_nothing(lists, competes):
    """No date orders them, so the index keeps both active and disputes the rows (REVISION_EDGE_CONFLICT)."""
    index = index_of(MONTH, lists, competes)
    assert {lists.doc_id, competes.doc_id} <= index.active_ids()
    claimed = tied(index)
    text, lines = card_text(claimed), added(claimed, index)
    assert 'older file contradictory, newer file contradictory;' in text and '(superseded)' not in text
    for side in ('older', 'newer'):
        assert any(x.startswith(f'{CVE} (CSAF): {side} file: applicability is contradictory; ') and competes.doc_id in x
                   and 'another active revision of the same advisory' in x for x in lines)
    assert not any('superseded' in x or 'nothing replaces' in x for x in lines)  # that would claim an order
    assert {lists.doc_id, competes.doc_id} <= {s.doc_id for s in claimed.sources}


def test_active_revisions_that_say_the_same_do_not_dispute_each_other():
    index = index_of(MONTH, REV1, loaded(undated))
    claimed = tied(index)
    assert card_text(claimed) == f'{AFFECTED_FIXED}{TRACKING} revision 1, {TRACKING} revision 1'
    assert added(claimed, index) == []


@pytest.mark.parametrize('documents', [
    (REV1,), (loaded(fix_the_not_affected_product),), (loaded(newer_not_affected), month_that_disputes_its_own_fix()),
    (REV1, month_that_disputes_its_own_fix()), (REV1, loaded(undated, without_the_fix_rows)),
    (REV1, loaded(undated, fix_the_not_affected_product)),
    (REV1, saying('month', 'newer', ('row',)), saying('month', 'newer')),
    (loaded(newer_not_affected), saying('month', 'newer', ('row',)), saying('month', 'newer'))],
    ids=['undisputed', 'one-document', 'another-document', 'another-document-against-a-fix', 'revision-without-the-row',
         'revision-that-disputes-it', 'snapshots-of-one-month', 'snapshots-of-one-month-against-a-negative'])
def test_a_card_never_settles_a_product_whose_row_the_index_disputes(documents):
    index = index_of(MONTH, *documents)
    disputed = {e.scope_id for e in index.lookup_cve(CVE, now=NOW).disputed}
    sides = re.search('older file (.*?), newer file (.*?);', card_text(tied(index))).groups()
    for product, side in zip(('PT-801', 'PT-901'), sides, strict=True):
        assert (scope_of(REV1, product) in disputed) == (side == 'contradictory')
    assert bool(disputed) == (len(documents) > 1 or documents[0] is not REV1)


def test_snapshots_of_one_month_that_disagree_on_the_fix_row_are_named():
    """REVISION_EDGE_CONFLICT outside the advisory of the statement: no document states the opposite, and no
    revision of the advisory competes, but the index does not present the fix of this product as current."""
    lists, lacks = saying('month', 'newer', ('row',)), saying('month', 'newer')
    index = index_of(REV1, lists, lacks)
    assert any(w.startswith('REVISION_EDGE_CONFLICT: 2099-Mar ') for w in index.lookup_cve(CVE, now=NOW).warnings)
    claimed = tied(index)
    assert 'older file affected, newer file contradictory;' in card_text(claimed)
    names = ', '.join(f'cvrf-month {doc_id}' for doc_id in sorted((lists.doc_id, lacks.doc_id)))
    assert added(claimed, index) == [
        f'{CVE} (CSAF): newer file: applicability is contradictory; the index disputes a fix row for the same '
        f'product (documents: {names}).']
    assert {lists.doc_id, lacks.doc_id} <= {s.doc_id for s in claimed.sources}
    revision = saying('own-revision', 'newer')  # a second dispute, with its own reason, does not hide the first one
    more = tied(index_of(REV1, lists, lacks, revision))
    assert any(names in x for x in more.context.unknowns) and any(revision.doc_id in x for x in more.context.unknowns)


def test_a_document_that_disputes_only_its_own_row_is_not_said_to_disagree_with_others():
    """One document lists the fix and calls the product not affected; the CSAF statement opposes neither."""
    alone = saying('month', 'newer', ('row', 'na'))
    index = index_of(MONTH, saying('statement', 'newer', (), status='under_investigation'), alone)
    claimed = build(index, report_for=ask_cached)
    assert 'newer file contradictory;' in card_text(claimed)
    assert [x for x in added(claimed, index) if 'newer file' in x] == [
        f'{CVE} (CSAF): newer file: applicability is contradictory; the index disputes a fix row for the same product '
        f'(documents: cvrf-month {alone.doc_id}).']


def test_a_disputed_row_always_leaves_a_document_in_the_answer():
    """Also when every document that takes part in the dispute makes a statement that opposes nothing."""
    row = saying('statement', 'newer', ('row',), status='under_investigation')
    negative = saying('other-advisory', 'newer', ('na',))
    index = index_of(row, negative)
    product = scope_of(REV1, 'PT-901')
    assert {e.scope_id for e in index.lookup_cve(CVE, now=NOW).disputed} >= {product}
    dispute = index.disputes(CVE, {(d.doc_id, product, 'under_investigation') for d in (row, negative)})
    assert dispute.rows == tuple(sorted((row.doc_id, negative.doc_id)))
    assert (dispute.opposing, dispute.both, dispute.competing) == ((), (), ())


def test_snapshots_of_one_month_stop_disputing_when_their_dates_order_them():
    old, new = saying('month', 'newer', date='2099-03-01'), saying('month', 'newer', ('row',), date='2099-03-20')
    index = index_of(REV1, old, new)
    assert old.doc_id not in index.active_ids()
    assert card_text(tied(index)) == f'{AFFECTED_FIXED}{TRACKING} revision 1' and added(tied(index), index) == []


def surroundings():
    """Every way in which up to two more active documents can speak about a product: one or two documents of one group,
    or one of each of two groups."""
    groups = ('month', 'other-advisory', 'own-revision')
    yield ()
    for where in groups:
        for size in (1, 2):
            for said in combinations_with_replacement(SAYINGS, size):
                yield tuple((where, statements, number) for number, statements in enumerate(said))
    for one, two in combinations(groups, 2):
        yield from (((one, first, 0), (two, second, 0)) for first in SAYINGS for second in SAYINGS)


@functools.lru_cache(None)
def facts_of(sha256: str):
    return PORT.parse_csaf(next(raw for raw in RAWS if hashlib.sha256(raw).hexdigest() == sha256), source_sha256=sha256)


def ask_cached(cve, documents, superseded):
    return PORT.report_for(cve, [facts_of(d.source.sha256) for d in documents], OLD_SHA, NEW_SHA, superseded=superseded)


@pytest.mark.parametrize('side', SIDES)
@pytest.mark.parametrize('own', ['no-row', 'row', 'not-affected-sibling'])
@pytest.mark.parametrize('status', ['known_affected', 'fixed', 'known_not_affected', 'under_investigation'])
def test_the_card_and_a_lookup_never_disagree_about_a_dispute(status, own, side):
    """Generated: statement kind x what else is loaded x side, with the lookup as the reference. A side is contradictory
    whenever a lookup disputes a fix row of its product, and reads as stated when nothing else is said about it."""
    statement = saying('statement', side, ('row',) if own == 'row' else (), status=status,
                       sibling=own == 'not-affected-sibling')
    stated = {'older': 'affected', 'newer': 'fixed', side: status.removeprefix('known_')}
    wrong, disputes, cases = [], 0, list(surroundings())
    for case in cases:
        others = [saying(where, side, statements, number) for where, statements, number in case]
        index = index_of(MONTH, statement, *others)
        assert index.active_ids() == {d.doc_id for d in index.documents}
        disputed = {e.scope_id for e in index.lookup_cve(CVE, now=NOW).disputed}
        disputes += scope_of(REV1, SIDES[side]) in disputed
        claimed = build(index, report_for=ask_cached)
        sides = re.search('older file (.*?), newer file (.*?);', card_text(claimed)).groups()
        for name, shown in zip(SIDES, sides, strict=True):
            if scope_of(REV1, SIDES[name]) in disputed:
                named = ' '.join(u for u in claimed.context.unknowns if f'{name} file: applicability is contradic' in u)
                right = shown == 'contradictory' and any(d.doc_id in named for d in (statement, *others))
            elif name != side or not any(statements or where == 'own-revision' for where, statements, _number in case):
                right = shown == stated[name]
            else:  # a status alone can still contradict the statement
                right = shown in (stated[name], 'contradictory', 'ambiguous')
            if not right:
                wrong.append((case, name, shown))
    assert wrong == []
    self_disputed = (status, own) == ('known_not_affected', 'row')  # NEG-08: every case, also with nothing else loaded
    assert disputes == len(cases) if self_disputed else 0 < disputes < len(cases)


def test_files_in_the_wrong_order_are_reported():
    """SPEC-28 reports an older file that is fixed while the newer one is affected; the card must not drop that."""
    index, pair = index_of(REV1), {'older': NEW_SHA, 'newer': OLD_SHA}
    claimed = build(index, **pair, report_for=asking(**pair))
    assert card_text(claimed).startswith('advisory-claim: older file fixed, newer file affected;')
    assert added(claimed, index, **pair) == [
        f'{CVE} (CSAF): the older file is stated as fixed and the newer file as affected; check the build order and the '
        'product mapping.']


def test_a_wrong_order_is_not_claimed_from_a_disputed_statement():
    index, pair = index_of(REV1, other_month(product_name('PT-901'))), {'older': NEW_SHA, 'newer': OLD_SHA}
    claimed = build(index, **pair, report_for=asking(**pair))
    assert 'older file contradictory, newer file affected;' in card_text(claimed)
    assert not any('build order' in x for x in added(claimed, index, **pair))


def test_the_number_of_index_scans_does_not_grow_with_the_products_of_an_advisory(monkeypatch):
    """One advisory can tie hundreds of products to a file, and an attach cannot be cancelled."""
    def more_products(value) -> None:
        newer_not_affected(value)
        extra = [{'category': 'product_version', 'name': f'10.0.{n}', 'product': {
            'product_id': f'PT-X{n}', 'name': f'Example extra {n} for x64-based Systems',
            'product_identification_helper': {'hashes': [{'filename': 'netstack.sys', 'file_hashes': [
                {'algorithm': 'sha256', 'value': NEW_SHA}]}]}}} for n in range(30)]
        value['product_tree']['branches'][0]['branches'].append(
            {'category': 'product_name', 'name': 'Example extra', 'branches': extra})
        vulnerability = value['vulnerabilities'][0]
        ids = [branch['product']['product_id'] for branch in extra]
        vulnerability['product_status']['known_not_affected'] += ids
        vulnerability['flags'][-1]['product_ids'] += ids
    scans = []
    heads = index_module._revision_heads
    monkeypatch.setattr(index_module, '_revision_heads', lambda *a, **k: scans.append(1) or heads(*a, **k))

    def count(document) -> int:
        index = index_of(MONTH, document)
        scans.clear()
        assert 'newer file not_affected;' in card_text(tied(index))
        return len(scans)
    assert count(loaded(more_products)) == count(loaded(newer_not_affected))


def test_a_statement_about_another_product_than_the_selected_one_says_so():
    month_scope, own = scope_of(MONTH, h.PRODUCT_CLIENT), scope_of(REV1, 'PT-801')
    index = index_of(MONTH, REV1)
    other = tied(index, scope_id=month_scope)
    assert card_text(other).startswith(AFFECTED_FIXED)
    assert added(other, index, scope_id=month_scope) == [
        f'{CVE} (CSAF): {side} file: the statement is not about the product you selected.'
        for side in ('older', 'newer')]
    selected = tied(index, scope_id=own)
    assert added(selected, index, scope_id=own) == [
        f'{CVE} (CSAF): newer file: the statement is not about the product you selected.']


# ------------------------------------------------------------------------------------------------ text

def test_the_text_claims_no_function_and_uses_no_banned_word():
    against = other_month(product_name('PT-801'))
    for index in (index_of(REV1), index_of(MONTH, REV1, GONE), index_of(MONTH, REV1, against)):
        claimed = tied(index)
        texts = [card_text(claimed), *added(claimed, index)]
        assert banned_in(texts) == []
        assert not re.search(r'\brva\b|0x[0-9a-f]+', ' '.join(texts), re.IGNORECASE)
        assert 'not proof that any changed function is the fix' in texts[0]


@pytest.mark.parametrize('tracking', ['T' * 1000, 'T\u202e\n\x07' + 'x' * 900], ids=['long', 'hostile'])
def test_advisory_text_is_cleaned_and_never_pushes_the_qualifier_out_of_the_leads_chip(tracking):
    def hostile(*args, **kwargs):
        report = PORT.report_for(*args, **kwargs)
        for side in ('older', 'newer'):
            for status in report['applicability'][side]['statuses']:
                status['tracking_id'] = tracking
        return report
    claimed = build(index_of(REV1), report_for=asking(port=hostile))
    for text in (card_text(claimed), *claimed.context.unknowns):
        assert len(text) <= 1000 and not re.search('[\u202e\n\x07]', text)
    chip = _chip('applicability', 'unknown', card_text(claimed))
    assert chip.state == 'unknown' and chip.text.startswith(AFFECTED_FIXED)


# ------------------------------------------------------------------------------------------------ service

def workspace(tmp_path, *names, fault=None):
    """A service over the synthetic revisions whose file hashes are those of the two synthetic PE files."""
    shas = tuple(hashlib.sha256(synthetic_pe(variant)).hexdigest() for variant in (0, 1))
    service = wiring.build_service(tmp_path / 'ws', clock=FixedClock(), fault=fault)
    add(service, *[csaf_bytes(name, shas=shas, drop_cve=drop) for name, drop in names])
    with WorkspaceStore(service.root) as ws:
        raw = json.dumps(cvrf([h.PRODUCT_CLIENT], cve=CVE, kb=KB)).encode()
        assert ws.add_document(import_bytes(raw, now=NOW), raw)
    old, new = write_pair(tmp_path)
    return service, service.search(KB).result['investigation_id'], str(old), str(new)


def add(service, *raws):
    with WorkspaceStore(service.root) as ws:
        for raw in raws:
            assert ws.add_document(imported(raw), raw)


def stop_before_row(point: str) -> None:
    if point == 'attach_before_row':
        raise RuntimeError('interrupted by the test')


@pytest.mark.parametrize('repair', [False, True], ids=['attach', 'repair'])
def test_attach_and_repair_store_the_same_statement_and_every_reader_shows_it(tmp_path, repair):
    service, found, old, new = workspace(tmp_path, ('rev1', False), fault=stop_before_row if repair else None)
    project = tmp_path / 'P'
    assert service.import_pair(found, old, new, str(project)).exit == (3 if repair else 0)
    if repair:
        service = wiring.build_service(service.root, clock=FixedClock())
        assert service.attach(str(project), found, repair_it=True).exit == 0
    text = f'{AFFECTED_FIXED}{TRACKING} revision 1'
    shown = service.explain(str(project), CVE)
    assert shown.result['cves'][0]['card']['applicability'] == text and f'  Applicability: {text}; ' in shown.text
    assert service.export(str(project), str(tmp_path / 'c.json'), overwrite=False).exit == 0
    stored = json.loads((tmp_path / 'c.json').read_text(encoding='utf-8'))
    assert stored['context']['cards'][0]['applicability'] == text


def test_a_repair_keeps_the_bytes_of_every_source_that_the_rebuilt_context_cites(tmp_path):
    """The context is rebuilt from the current index, so it can cite a document that the first attempt did not know."""
    service, found, old, new = workspace(tmp_path, ('rev1', False), fault=stop_before_row)
    project = tmp_path / 'P'
    assert service.import_pair(found, old, new, str(project)).exit == 3
    shas = tuple(hashlib.sha256(synthetic_pe(variant)).hexdigest() for variant in (0, 1))
    gone = csaf_bytes('rev2', shas=shas, drop_cve=True)
    add(service, gone)
    service = wiring.build_service(service.root, clock=FixedClock())
    assert service.attach(str(project), found, repair_it=True).exit == 0
    bundle, = service._project_bundles(str(project))
    assert card_text(bundle).startswith(UNKNOWN_BOTH)
    cited = {s.sha256 for s in bundle.sources}
    assert hashlib.sha256(gone).hexdigest() in cited
    assert cited <= {path.name.split('.')[0] for path in (project / 'kb' / 'sources').glob('*.json.gz')}


def test_a_withdrawn_cve_is_unknown_in_the_project_and_the_project_is_not_stale(tmp_path):
    from patchtrace.kbcorrelation.cli_leads import _elsewhere
    service, found, old, new = workspace(tmp_path, ('rev1', False), ('rev2', True))
    project = tmp_path / 'P'
    assert service.import_pair(found, old, new, str(project)).exit == 0
    shown = service.explain(str(project), CVE)
    assert shown.result['cves'][0]['card']['applicability'].startswith(UNKNOWN_BOTH)
    assert f'Unknown: CSAF {TRACKING}: revision 2 no longer lists {CVE}' in shown.text
    bundle, = service._project_bundles(str(project))
    assert _elsewhere(service, bundle)[2] == []


def test_a_later_dropping_revision_marks_the_stored_statement_as_replaced(tmp_path):
    from patchtrace.kbcorrelation.cli_leads import _elsewhere
    service, found, old, new = workspace(tmp_path, ('rev1', False))
    project = tmp_path / 'P'
    assert service.import_pair(found, old, new, str(project)).exit == 0
    before = service.explain(str(project), CVE).result
    add(service, csaf_bytes('rev2', drop_cve=True))
    bundle, = service._project_bundles(str(project))
    assert len(_elsewhere(service, bundle)[2]) == 1
    assert service.explain(str(project), CVE).result == before  # stored as recorded; never rewritten behind the user


def test_the_leads_pilot_accepts_the_key_of_a_context_with_a_statement(tmp_path):
    """The pilot recomputes a stored key; an input it cannot read back would withhold the whole context."""
    from patchtrace.enrichment.storage import EnrichmentStore
    from patchtrace.pilot.limits import Budget
    from patchtrace.pilot.sources.kb_context import capture
    from patchtrace.service import ProjectService
    service, found, old, new = workspace(tmp_path, ('rev1', False))
    project = tmp_path / 'P'
    assert service.import_pair(found, old, new, str(project)).exit == 0
    opened = ProjectService.open(project, maintenance=False)
    try:
        snapshot = capture(opened, EnrichmentStore(opened.store), budget=Budget.after(None))
    finally:
        opened.close()
    assert snapshot.warnings == () and not snapshot.unavailable
    card, = snapshot.bundles[0].context.cards
    assert card.applicability.startswith(AFFECTED_FIXED)


def test_a_cve_lead_that_is_longer_than_a_card_cve_still_attaches(tmp_path):
    service, _found, old, new = workspace(tmp_path, ('rev1', False))
    long_cve = 'CVE-2099-1234567890123456789'
    found = service.search(long_cve).result['investigation_id']
    assert service.import_pair(found, old, new, str(tmp_path / 'P')).exit == 0
