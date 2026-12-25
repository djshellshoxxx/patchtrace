"""Vendor-stated supersedence in search answers (SPEC-32 F02/A03, SPEC-31-B B6.2). SYNTHETIC data; offline."""
from __future__ import annotations

import json
import ssl  # noqa: F401  # loaded before no_sockets replaces socket.socket

import kbc_helpers as h
import pytest
from kbc_conflict_support import csaf, cvrf, doc, index_of, scope_id, service_of
from kbc_k1_support import NOW, no_sockets  # noqa: F401
from kbc_k3_support import Kb

pytestmark = pytest.mark.usefixtures('no_sockets')
CLIENT, ARM = h.PRODUCT_CLIENT, h.PRODUCT_ARM
JAN, FEB, MAR = 'KB5098001', 'KB5099001', 'KB5100001'
CYCLE = 'SUPERSEDENCE_CYCLE:'


def month(kb, name, supersedes=(), products=(CLIENT,), **options):
    return cvrf(products, kb=kb, month=name, supersedes=supersedes, **options)


def test_groups_carry_the_union_of_the_stated_older_updates():
    row = h.vulnerability(h.CVE_A, 't', remediations=[
        {**h.remediation(2, FEB, [CLIENT]), 'supersedes': [JAN]},
        {**h.remediation(2, FEB, [CLIENT]), 'supersedes': ['KB9999']}])
    value = cvrf()
    value['vulnerabilities'] = [row]
    group, = index_of(doc(value)).lookup_kb(FEB, now=NOW).groups
    assert len(group.refs) == 2 and group.supersedes == ('KB9999', JAN)


def test_a_kb_lookup_lists_the_updates_that_state_they_supersede_it():
    jan = doc(month(JAN, '2099-Jan'))
    feb = doc(month(FEB, '2099-Feb', [JAN], products=[CLIENT, ARM]))
    mar = doc(month(MAR, '2099-Mar', [JAN]))
    results = []
    for docs in ((jan, feb, mar), (mar, feb, jan)):
        index = index_of(*docs)
        got = index.lookup_kb(JAN, now=NOW)
        client, arm = scope_id(feb), scope_id(feb, ARM)
        assert [(s.kb, s.scope_id) for s in got.superseded_by] == sorted(
            [(FEB, client), (FEB, arm), (MAR, client)], key=lambda x: (x[0], x[1]))
        assert {r.doc_id for s in got.superseded_by for r in s.refs} == {feb.doc_id, mar.doc_id}
        assert [e.kb for e in got.edges] == [JAN] and got.status == 'found'
        only = index.lookup_kb(JAN, scope_id=client, now=NOW)
        assert {s.scope_id for s in only.superseded_by} == {client}
        results.append(got.superseded_by)
    assert results[0] == results[1]
    assert index.lookup_kb(MAR, now=NOW).superseded_by == () and index.lookup_cve(h.CVE_A, now=NOW).superseded_by == ()


def test_only_selected_current_fix_rows_state_supersedence():
    jan = doc(month(JAN, '2099-Jan'))
    old, new = doc(month(FEB, '2099-Feb', [JAN])), doc(month(FEB, '2099-Feb', [], released='2099-02-20'))
    assert index_of(jan, old, new).lookup_kb(JAN, now=NOW).superseded_by == ()
    from patchtrace.kbcorrelation.sources.scope import files_scope
    index = index_of(jan, old)
    assert index.lookup_kb(JAN, scope=files_scope([jan.doc_id]), now=NOW).superseded_by == ()
    assert len(index.lookup_kb(JAN, now=NOW).superseded_by) == 1


def test_a_kb_known_only_as_superseded_is_not_reported_as_a_fix():
    got = index_of(doc(month(FEB, '2099-Feb', [JAN]))).lookup_kb(JAN, now=NOW)
    assert (got.status, got.edges, [s.kb for s in got.superseded_by]) == ('not_observed', (), [FEB])


def test_a_supersedence_cycle_is_reported_once_and_orders_nothing():
    jan, feb = doc(month(JAN, '2099-Jan', [MAR])), doc(month(FEB, '2099-Feb', [JAN]))
    mar = doc(month(MAR, '2099-Mar', [FEB]))
    for docs in ((jan, feb, mar), (mar, jan, feb)):
        got = index_of(*docs).lookup_kb(JAN, now=NOW)
        warning, = [w for w in got.warnings if w.startswith(CYCLE)]
        assert f'{JAN}, {FEB}, {MAR}' in warning and [e.kb for e in got.edges] == [JAN]
    chain = index_of(feb, doc(month(JAN, '2099-Jan')))
    assert not any(w.startswith(CYCLE) for w in chain.lookup_kb(JAN, now=NOW).warnings)


def test_opposite_statements_for_different_products_are_no_cycle():
    a, b = doc(month(JAN, '2099-Jan', [FEB])), doc(month(FEB, '2099-Feb', [JAN], products=[ARM]))
    got = index_of(a, b).lookup_kb(JAN, now=NOW)
    assert not any(w.startswith(CYCLE) for w in got.warnings) and [s.scope_id for s in got.superseded_by] == [
        scope_id(b, ARM)]


def test_search_shows_supersedence_as_a_vendor_statement(tmp_path):
    service, (jan, feb) = service_of(tmp_path, month(JAN, '2099-Jan'), month(FEB, '2099-Feb', [JAN]))
    older, newer = service.search(JAN), service.search(FEB)
    assert older.result['superseded_by'] == [{
        'kb': FEB, 'scope_id': scope_id(feb), 'product': 'Example OS 24H2 x64',
        'refs': [{'doc_id': feb.doc_id, 'pointer': '/vulnerabilities/0/remediations/0'}]}]
    assert f'SUPERSEDED_BY: {FEB} (vendor-stated)  Example OS 24H2 x64' in older.text.splitlines()
    assert older.result['edges'][0]['supersedes'] == [] and newer.result['superseded_by'] == []
    assert newer.result['edges'][0]['supersedes'] == [JAN] and 'SUPERSEDED_BY' not in newer.text
    assert f'supersedes {JAN} (vendor-stated)' in newer.text
    assert (older.exit, older.status) == (0, 'complete') and older.warnings == [
        w for w in older.warnings if not w.startswith('SUPERSEDED')]


def test_a_superseded_only_kb_names_the_newer_update_beside_the_negative_answer(tmp_path):
    service, _docs = service_of(tmp_path, month(FEB, '2099-Feb', [JAN]))
    out = service.search(JAN)
    assert (out.exit, out.status, out.result['edges']) == (4, 'unavailable', [])
    assert [s['product'] for s in out.result['superseded_by']] == ['Example OS 24H2 x64']
    assert f'SUPERSEDED_BY: {FEB} (vendor-stated)' in out.text and 'no current fix row' in out.text
    assert 'No usable row for' not in out.text


def test_the_superseded_sentence_stays_true_beside_a_mention_or_an_older_fix_row(tmp_path):
    note = h.vulnerability(h.CVE_B, 'note', remediations=[h.remediation(5, f'Known issue {JAN}', [CLIENT])])
    mentioned, _ = service_of(tmp_path / 'mention', cvrf([CLIENT], kb=FEB, supersedes=[JAN], others=[note]))
    replaced, _ = service_of(tmp_path / 'older', cvrf([CLIENT], kb=JAN, released='2099-02-10'),
                             cvrf([CLIENT], kb=FEB, supersedes=[JAN]))
    first, second = mentioned.search(JAN), replaced.search(JAN)
    assert first.result['mention_only'] and 'Mentioned only:' in first.text
    assert any(w.startswith('SUPERSEDED:') for w in second.warnings)
    for out in (first, second):
        assert out.exit == 4 and f'{JAN} has no current fix row' in out.text
        assert 'only as an update' not in out.text and 'No usable row for' not in out.text


def test_csaf_rows_carry_no_invented_supersedence():
    group, = index_of(doc(csaf(fixed=[CLIENT]))).lookup_kb(h.KB_CLIENT, now=NOW).groups
    assert group.supersedes == ()


def test_cli_text_and_json_agree(tmp_path, capsys):
    kb = Kb(tmp_path, capsys)
    path = tmp_path / 'feb.json'
    path.write_text(json.dumps(month(FEB, '2099-Feb', [JAN])), encoding='utf-8')
    assert kb('index', 'import', str(path))[0] == 0
    code, value, _ = kb('search', FEB, '--offline')
    assert code == 0 and value['result']['edges'][0]['supersedes'] == [JAN]
    code, text, _ = kb('search', JAN, '--offline', as_json=False)
    assert code == 4 and f'SUPERSEDED_BY: {FEB} (vendor-stated)' in text
