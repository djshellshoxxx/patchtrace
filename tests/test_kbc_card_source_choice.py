"""Which advisory card an investigation context may show when CVRF and CSAF differ (SPEC-31-B B4, SPEC-31-E E7).
SYNTHETIC data; offline."""
from __future__ import annotations

import ssl  # noqa: F401  # loaded before no_sockets replaces socket.socket

import kbc_helpers as h
import pytest
from kbc_conflict_support import bundle, csaf, cvrf, doc, index_of, scope_id, service_of
from kbc_k1_support import NOW, no_sockets  # noqa: F401
from test_kbc_cvrf import XML_VULN, xml_doc

from patchtrace.kbcorrelation.contracts import domain_id
from patchtrace.kbcorrelation.sources.importer import import_bytes

pytestmark = pytest.mark.usefixtures('no_sockets')
CLIENT, SERVER = h.PRODUCT_CLIENT, h.PRODUCT_SERVER
PREFIX = 'CARD_SOURCE_CONFLICT:'


def conflicts(items):
    return [w for w in items if w.startswith(PREFIX)]


def both_orders(*docs):
    return index_of(*docs), index_of(*reversed(docs))


def test_lookup_warns_when_the_source_kinds_state_different_cwes_and_keeps_both_cards():
    a, b = doc(cvrf([SERVER], cwe='CWE-79')), doc(csaf(fixed=[CLIENT], cwe='CWE-89'))
    results = []
    for index in both_orders(a, b):
        got = index.lookup_cve(h.CVE_A, now=NOW)
        assert [(c.source_kind, c.stated_cwe) for c in got.cards] == [('csaf', 'CWE-89'), ('cvrf', 'CWE-79')]
        warning, = conflicts(got.warnings)
        assert all(x in warning for x in (h.CVE_A, 'CWE-79', 'CWE-89', a.doc_id, b.doc_id)) and len(warning) <= 500
        assert conflicts(index.lookup_kb(h.KB_CLIENT, now=NOW).warnings) == [warning]
        results.append(got.warnings)
    assert results[0] == results[1]


def test_equal_or_one_sided_cwes_and_different_titles_are_no_cross_source_conflict():
    b = doc(csaf(fixed=[CLIENT], cwe='CWE-89', title='Another wording'))
    for cwe in ('CWE-89', None):
        got = index_of(doc(cvrf([CLIENT], cwe=cwe)), b).lookup_cve(h.CVE_A, now=NOW)
        assert not conflicts(got.warnings) and len(got.cards) == 2


def test_the_card_of_the_selected_product_wins_and_the_other_statement_stays_visible():
    a, b = doc(cvrf([SERVER], cwe='CWE-79')), doc(csaf(fixed=[CLIENT], cwe='CWE-89'))
    first, second = (bundle(index, scope_id=scope_id(b)) for index in both_orders(a, b))
    assert first == second
    card, = first.context.cards
    assert (card.source_kind, card.stated_cwe, card.title) == ('csaf', 'CWE-89', 'CSAF title')
    assert {r.doc_id for r in first.card_facts} == {b.doc_id}
    warning, = conflicts(first.context.unknowns)
    assert 'CWE-79' in warning and a.doc_id in warning and b.doc_id in warning
    assert {s.doc_id for s in first.sources} == {a.doc_id, b.doc_id}
    server = bundle(index_of(a, b), scope_id=scope_id(a, SERVER))
    assert [(c.source_kind, c.stated_cwe) for c in server.context.cards] == [('cvrf', 'CWE-79')]
    assert len(conflicts(server.context.unknowns)) == 1


@pytest.mark.parametrize('selected', [True, False])
def test_two_sources_that_both_state_the_fix_leave_no_metadata_winner(selected):
    a, b = doc(cvrf([CLIENT], cwe='CWE-79')), doc(csaf(fixed=[CLIENT], cwe='CWE-89'))
    first, second = (bundle(index, scope_id=scope_id(a) if selected else None) for index in both_orders(a, b))
    assert first == second
    card, = first.context.cards
    assert card.source_kind == 'cvrf' and card.stated_cwe is None and card.title == 'CVRF title'
    assert len(conflicts(first.context.unknowns)) == 1
    assert any('no CWE is shown' in u for u in first.context.unknowns)
    assert not any(r.field == 'stated_cwe' for r in first.card_facts)
    assert not any(c.basis.startswith('explicit-') for p in first.cwe_profiles for c in p.classifications)


def test_agreeing_sources_keep_the_cvrf_card_and_add_no_conflict_text():
    a, b = doc(cvrf([CLIENT], cwe='CWE-89')), doc(csaf(fixed=[CLIENT], cwe='CWE-89'))
    got = bundle(index_of(a, b), scope_id=scope_id(a))
    card, = got.context.cards
    assert (card.source_kind, card.stated_cwe) == ('cvrf', 'CWE-89')
    assert not any('CWE' in u for u in got.context.unknowns)


def test_a_card_from_a_source_without_a_fix_for_the_product_says_so():
    """The applicable month is XML, which has no JSON field locations, so the other source's card is the fallback."""
    xml = import_bytes(xml_doc(XML_VULN), now=NOW)
    cve = xml.edges[0].cve
    other = doc(csaf(fixed=[h.PRODUCT_SERVER_LEGACY], cve=cve, cwe='CWE-89'))
    selected = xml.edges[0].scope_id
    assert selected not in {e.scope_id for e in other.edges}
    got = bundle(index_of(xml, other), lead=cve, cves=(cve,), scope_id=selected)
    card, = got.context.cards
    assert card.source_kind == 'csaf'
    assert any(cve in u and 'states no fix for the selected product' in u for u in got.context.unknowns)


def test_component_hints_follow_the_same_card_and_cite_its_document(tmp_path):
    service, (a, b) = service_of(tmp_path, cvrf([SERVER], title='Flaw in serverpart.sys'),
                                 csaf(fixed=[CLIENT], title='Flaw in clientpart.sys', cwe='CWE-125'))
    found = service.search(h.CVE_A).result['investigation_id']
    hints = service.components(found, product=scope_id(b), files=()).result['hints']
    assert [(x['basename'], [r['doc_id'] for r in x['claim_refs']]) for x in hints] == [
        ('clientpart.sys', [b.doc_id])]
    hints = service.components(found, product=scope_id(a, SERVER), files=()).result['hints']
    assert [(x['basename'], [r['doc_id'] for r in x['claim_refs']]) for x in hints] == [
        ('serverpart.sys', [a.doc_id])]


def test_retained_version_three_context_keys_still_match_their_recorded_inputs():
    """The pilot recomputes a stored bundle's key; another key version would refuse every project made before."""
    got = bundle(index_of(doc(cvrf([CLIENT]))))
    assert got.context_key == domain_id('kbc.context', 3, {
        'inv': got.investigation_id, 'revision': 1, 'edge_set_digest': got.edge_set_digest,
        'advisory_sources': [s.model_dump(mode='json') for s in got.sources], 'rules_digest': got.rules_digest,
        'lexicon_digest': got.lexicon_digest, 'kev_snapshot_sha': None, 'older': None, 'newer': None,
        'scope_id': None, 'versions': {'contract': 'kbcorrelation/1', 'bundle': 1}})
