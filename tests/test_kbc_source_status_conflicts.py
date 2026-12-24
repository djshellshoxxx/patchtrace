"""A vendor fix in one current document against "not affected" in another (SPEC-31-B B4). SYNTHETIC; offline."""
from __future__ import annotations

import json

import kbc_helpers as h
import pytest
from kbc_conflict_support import bundle, csaf, cvrf, doc, index_of, scope_id, service_of
from kbc_k1_support import NOW, no_sockets  # noqa: F401
from kbc_k3_support import write_pair

from patchtrace.kbcorrelation.cli_leads import _elsewhere
from patchtrace.kbcorrelation.sources.scope import files_scope
from patchtrace.kbcorrelation.store import WorkspaceStore

pytestmark = pytest.mark.usefixtures('no_sockets')
CLIENT, ARM = h.PRODUCT_CLIENT, h.PRODUCT_ARM
PREFIX = 'SOURCE_STATUS_CONFLICT:'
ABSENT = 'these documents do not list it'


def conflicts(warnings):
    return [w for w in warnings if w.startswith(PREFIX)]


@pytest.mark.parametrize('query', [h.KB_CLIENT, h.CVE_A])
def test_a_negative_status_in_another_document_disputes_the_fix_and_names_both(query):
    fix, negative = doc(cvrf([CLIENT])), doc(csaf(not_affected=[CLIENT]))
    results = []
    for docs in ((fix, negative), (negative, fix)):
        index = index_of(*docs)
        got = (index.lookup_kb if query.startswith('KB') else index.lookup_cve)(query, now=NOW)
        assert got.edges == () and got.groups == () and got.status == 'not_observed'
        row, = got.disputed
        assert (row.relation, row.ref.doc_id, row.scope_id) == ('disputed', fix.doc_id, scope_id(fix))
        assert len(row.conflict_ids) == 1
        warning, = conflicts(got.warnings)
        assert all(part in warning for part in (h.CVE_A, h.KB_CLIENT, fix.doc_id, negative.doc_id))
        assert len(warning) <= 500 and not any(word in warning.lower() for word in ('patched', 'vulnerable'))
        found, = got.status_conflicts
        assert found.edge_id == row.edge_id and found.fix.doc_id == fix.doc_id
        status, = found.statuses
        assert (status.doc_id, status.value, status.pointer) == (
            negative.doc_id, 'known_not_affected', '/vulnerabilities/0/product_status/known_not_affected/0')
        results.append((got.disputed, got.warnings, got.status_conflicts))
    assert results[0] == results[1]


def test_the_rule_is_symmetric_for_a_csaf_association_and_a_cvrf_negative():
    fix, negative = doc(csaf(fixed=[CLIENT])), doc(cvrf([], not_affected=[CLIENT]))
    assert [e.relation for e in fix.edges] == ['vendor-association'] and not negative.edges
    got = index_of(fix, negative).lookup_kb(h.KB_CLIENT, now=NOW)
    assert got.edges == () and [e.ref.doc_id for e in got.disputed] == [fix.doc_id]
    assert len(conflicts(got.warnings)) == 1 and got.status_conflicts[0].statuses[0].value == 'Not affected'


def test_only_the_contradicted_product_is_disputed():
    fix, negative = doc(cvrf([CLIENT, ARM])), doc(csaf(not_affected=[ARM]))
    index = index_of(fix, negative)
    got = index.lookup_kb(h.KB_CLIENT, now=NOW)
    assert [e.scope_id for e in got.edges] == [scope_id(fix)] and got.status == 'found'
    assert [e.scope_id for e in got.disputed] == [scope_id(fix, ARM)]
    client = index.lookup_kb(h.KB_CLIENT, scope_id=scope_id(fix), now=NOW)
    assert len(client.edges) == 1 and not client.disputed and not conflicts(client.warnings)
    assert client.status_conflicts == ()


def test_other_cve_other_scope_and_affected_status_are_no_conflict():
    fix = doc(cvrf([CLIENT]))
    for other in (csaf(not_affected=[h.PRODUCT_SERVER]), csaf(not_affected=[CLIENT], cve=h.CVE_B),
                  csaf(affected=[CLIENT])):
        got = index_of(fix, doc(other)).lookup_kb(h.KB_CLIENT, now=NOW)
        assert got.edges == fix.edges and not got.disputed and not conflicts(got.warnings)


def test_a_superseded_negative_or_a_superseded_fix_is_history_not_a_conflict():
    fix = doc(cvrf([CLIENT]))
    old = doc(csaf(not_affected=[CLIENT]))
    new = doc(csaf(affected=[CLIENT], version='2', released='2099-02-14T00:00:00Z'))
    index = index_of(fix, old, new)
    assert old.doc_id not in index.active_ids()
    got = index.lookup_kb(h.KB_CLIENT, now=NOW)
    assert got.edges == fix.edges and not got.disputed and not conflicts(got.warnings)
    withdrawn = doc(cvrf([], released='2099-02-14'))
    got = index_of(fix, withdrawn, old).lookup_kb(h.KB_CLIENT, now=NOW)
    assert not got.edges and not got.disputed and [e.edge_id for e in got.superseded] == [fix.edges[0].edge_id]


def test_mention_only_rows_and_in_document_disputes_keep_their_meaning():
    noted = h.vulnerability(h.CVE_B, 'note', remediations=[h.remediation(5, f'Known issue {h.KB_CLIENT}', [CLIENT])])
    inside = doc(cvrf([CLIENT], not_affected=[CLIENT], others=[noted]))
    negative = doc(csaf(not_affected=[CLIENT], cve=h.CVE_B))
    got = index_of(inside, negative).lookup_kb(h.KB_CLIENT, now=NOW)
    assert [e.cve for e in got.mention_only] == [h.CVE_B]
    assert got.disputed == tuple(e for e in inside.edges if e.cve == h.CVE_A) and got.status_conflicts == ()


def test_a_finite_scope_still_reports_the_loaded_counterevidence():
    """Same admission rule as competing revisions: only the whole index says what is current."""
    fix, negative = doc(cvrf([CLIENT])), doc(csaf(not_affected=[CLIENT]))
    index = index_of(fix, negative)
    only = files_scope([fix.doc_id])
    before = index_of(fix).edge_set_digest(only)
    got = index.lookup_kb(h.KB_CLIENT, scope=only, now=NOW)
    assert not got.edges and negative.doc_id in conflicts(got.warnings)[0]
    assert index.edge_set_digest(only) != before and index.edge_set_digest() != index_of(fix).edge_set_digest()


def test_many_contradicting_documents_give_one_bounded_line():
    fix = doc(cvrf([CLIENT]))
    negatives = [doc(csaf(not_affected=[CLIENT], tracking=f'PT-SYNTH-{n}')) for n in range(5)]
    got = index_of(fix, *negatives).lookup_kb(h.KB_CLIENT, now=NOW)
    warning, = conflicts(got.warnings)
    named = sorted(d.doc_id for d in negatives)
    assert len(warning) <= 500 and named[0] in warning and named[1] in warning and '3 more' in warning
    assert [s.doc_id for s in got.status_conflicts[0].statuses] == named


@pytest.mark.parametrize('lead', [h.KB_CLIENT, h.CVE_A])
def test_search_shows_the_disputed_row_and_never_calls_it_absent(tmp_path, lead):
    service, (fix, negative) = service_of(tmp_path, cvrf([CLIENT]), csaf(not_affected=[CLIENT]))
    out = service.search(lead)
    assert (out.exit, out.status, out.result['edges']) == (4, 'unavailable', [])
    row, = out.result['disputed']
    assert row['label'] == 'Fix and product status disagree' and row['ref']['doc_id'] == fix.doc_id
    assert row['contradicted_by'] == [{'doc_id': negative.doc_id, 'status': 'known_not_affected',
                                       'pointer': '/vulnerabilities/0/product_status/known_not_affected/0'}]
    assert fix.doc_id in out.text and negative.doc_id in out.text and 'Disputed:' in out.text
    assert ABSENT not in out.text and conflicts(out.warnings) and out.result['warnings'] == out.warnings


def test_search_for_one_product_shows_that_products_conflicts_only(tmp_path):
    service, (fix, _negative) = service_of(tmp_path, cvrf([CLIENT, ARM]), csaf(not_affected=[ARM]))
    clean = service.search(h.KB_CLIENT, product=scope_id(fix))
    held = service.search(h.KB_CLIENT, product=scope_id(fix, ARM))
    assert len(clean.result['edges']) == 1 and not clean.result['disputed'] and not conflicts(clean.warnings)
    assert 'Disputed:' not in clean.text
    assert not held.result['edges'] and len(held.result['disputed']) == 1 and len(conflicts(held.warnings)) == 1


@pytest.mark.parametrize('lead', [h.KB_CLIENT, h.CVE_A])
def test_other_products_only_is_said_of_a_cve_without_a_row_for_the_selected_product(tmp_path, lead):
    other_products, rows = 'for other products only', 'Rows for other products are left out of the leads for'
    values = cvrf([CLIENT, ARM]), csaf(not_affected=[ARM])
    service, (fix, _negative) = service_of(tmp_path / 'one', *values)
    held = service.search(lead, product=scope_id(fix, ARM))
    assert held.result['not_applicable'] and 'Disputed:' in held.text
    assert rows in held.text and other_products not in held.text
    service, (fix,) = service_of(tmp_path / 'fixed', values[0])  # a fix row for the selected product says the same
    fixed = service.search(lead, product=scope_id(fix))
    assert fixed.result['edges'] and rows in fixed.text and other_products not in fixed.text
    second = h.vulnerability(h.CVE_B, 'B', remediations=[h.remediation(2, h.KB_CLIENT, [CLIENT])])
    service, (fix, _negative) = service_of(tmp_path / 'two', cvrf([CLIENT, ARM], others=[second]), values[1])
    out = service.search(h.KB_CLIENT, product=scope_id(fix, ARM))
    assert h.CVE_B in {row['cve'] for row in out.result['not_applicable']}
    assert f'{h.KB_CLIENT} has a usable current fix row for {h.CVE_B} {other_products}' in out.text
    assert 'this CVE' not in out.text
    alone = service.search(h.CVE_B, product=scope_id(fix))
    assert alone.result['edges'] and other_products not in alone.text


def test_many_cves_for_other_products_only_are_named_in_order_and_counted(tmp_path):
    cves = [f'CVE-2099-3000{n}' for n in range(7)]
    rows = [h.vulnerability(cve, 'T', remediations=[h.remediation(2, h.KB_CLIENT, [CLIENT])]) for cve in reversed(cves)]
    service, (fix,) = service_of(tmp_path, cvrf([CLIENT, ARM], others=rows))
    out = service.search(h.KB_CLIENT, product=scope_id(fix, ARM))
    named = f'{", ".join(cves[:5])} and 2 more'
    assert f'{h.KB_CLIENT} has a usable current fix row for {named} for other products only.' in out.text


def test_the_disputed_sentence_stays_true_when_the_kb_is_also_mentioned(tmp_path):
    note = h.vulnerability(h.CVE_B, 'note', remediations=[h.remediation(5, f'Known issue {h.KB_CLIENT}', [CLIENT])])
    service, _docs = service_of(tmp_path, cvrf([CLIENT], others=[note]), csaf(not_affected=[CLIENT]))
    out = service.search(h.KB_CLIENT)
    assert 'Mentioned only:' in out.text and f'Every current fix row for {h.KB_CLIENT}' in out.text
    assert 'appears only' not in out.text + '\n'.join(out.warnings)


def test_a_row_disputed_inside_one_document_is_explained_from_that_document(tmp_path):
    service, (only,) = service_of(tmp_path, cvrf([CLIENT], not_affected=[CLIENT]))
    out = service.search(h.KB_CLIENT)
    row, = out.result['disputed']
    assert [(c['doc_id'], c['status']) for c in row['contradicted_by']] == [(only.doc_id, 'Not affected')]
    assert not conflicts(out.warnings) and 'Disputed:' in out.text and ABSENT not in out.text


@pytest.mark.parametrize('lead', [h.KB_CLIENT, h.CVE_A])
def test_context_states_the_conflict_and_retains_both_sources(lead):
    fix, negative = doc(cvrf([CLIENT])), doc(csaf(not_affected=[CLIENT]))
    index = index_of(fix, negative)
    cves = (h.CVE_A,) if lead == h.CVE_A else ()  # a KB lead passes only the CVEs of undisputed rows
    before = bundle(index_of(fix), lead=lead, cves=(h.CVE_A,), scope_id=scope_id(fix))
    after = bundle(index, lead=lead, cves=cves, scope_id=scope_id(fix))
    assert len(before.context.cards) == 1 and after.context.cards == ()
    text, = [u for u in after.context.unknowns if u.startswith(PREFIX)]
    assert fix.doc_id in text and negative.doc_id in text
    assert not any('has no advisory text' in u for u in after.context.unknowns)
    assert any(h.CVE_A in u and 'disputed' in u for u in after.context.unknowns if not u.startswith(PREFIX))
    assert {s.doc_id for s in after.sources} == {fix.doc_id, negative.doc_id}
    assert before.context_key != after.context_key and before.edge_set_digest != after.edge_set_digest


def test_attached_project_keeps_the_raw_bytes_of_the_contradicting_document(tmp_path):
    others = [h.vulnerability(h.CVE_B, 'B', remediations=[h.remediation(2, h.KB_CLIENT, [CLIENT])])]
    service, (fix, negative) = service_of(tmp_path, cvrf([CLIENT], others=others), csaf(not_affected=[CLIENT]))
    path = tmp_path / 'scope.json'
    path.write_text(json.dumps({'doc_ids': [fix.doc_id]}), encoding='utf-8')
    found = service.search(h.KB_CLIENT, scope_file=path)
    assert [e['cve'] for e in found.result['edges']] == [h.CVE_B] and len(found.result['disputed']) == 1
    old, new = write_pair(tmp_path)
    project = tmp_path / 'P'
    assert service.import_pair(found.result['investigation_id'], str(old), str(new), str(project)).exit == 0
    stored = {p.name.split('.')[0] for p in (project / 'kb/sources').glob('*.gz')}
    assert stored == {fix.source.sha256, negative.source.sha256}
    explained = service.explain(str(project), None)
    assert [c['cve'] for c in explained.result['cves']] == [h.CVE_B]
    assert negative.doc_id in conflicts(explained.result['unknowns'])[0] and negative.doc_id in explained.text


@pytest.mark.parametrize('lead', [h.KB_CLIENT, h.CVE_A])
def test_explain_shows_the_conflict_when_the_context_has_no_card(tmp_path, lead):
    service, (fix, negative) = service_of(tmp_path, cvrf([CLIENT]), csaf(not_affected=[CLIENT]))
    found = service.search(lead, product=scope_id(fix)).result['investigation_id']
    old, new = write_pair(tmp_path)
    assert service.import_pair(found, str(old), str(new), str(tmp_path / 'P')).exit == 0
    for wanted in (None, h.CVE_A):
        out = service.explain(str(tmp_path / 'P'), wanted)
        assert (out.exit, out.status, out.result['cves']) == (4, 'unavailable', [])
        assert 'None is' not in out.text and fix.doc_id in out.text and negative.doc_id in out.text
        line, = [x for x in out.text.splitlines() if x.startswith(f'Unknown: {PREFIX}')]
        assert h.CVE_A in line
    other = service.explain(str(tmp_path / 'P'), h.CVE_B).text
    assert other == f"{h.CVE_B} is not part of this project's advisory context."


@pytest.mark.parametrize('fix_only', [True, False], ids=['fix-only', 'both'])
def test_leads_list_no_unrelated_cve_of_a_document_kept_as_counterevidence_only(tmp_path, fix_only):
    """The contradicting month is loaded but was not selected: its bytes are kept, its other rows are not the scope."""
    def fixes(cve, kb, product):
        return h.vulnerability(cve, 'Other', remediations=[h.remediation(2, kb, [product])])
    fix = cvrf([CLIENT], others=[fixes(h.CVE_B, h.KB_CLIENT, CLIENT), fixes('CVE-2099-20008', 'KB5099776', ARM)])
    unrelated = fixes('CVE-2099-29999', 'KB5099777', h.PRODUCT_SERVER)
    negative = cvrf([], not_affected=[CLIENT], month='2099-Mar', released='2099-03-13', others=[unrelated])
    service, docs = service_of(tmp_path, fix, negative)
    path = tmp_path / 'scope.json'
    path.write_text(json.dumps({'doc_ids': [d.doc_id for d in docs[:1 if fix_only else 2]]}), encoding='utf-8')
    found = service.search(h.KB_CLIENT, scope_file=path, product=scope_id(docs[0])).result['investigation_id']
    old, new = write_pair(tmp_path)
    assert service.import_pair(found, str(old), str(new), str(tmp_path / 'P')).exit == 0
    kept = service._project_bundles(str(tmp_path / 'P'))[-1]
    assert {s.doc_id for s in kept.sources} == {d.doc_id for d in docs}
    elsewhere, _mentions, _replaced = _elsewhere(service, kept)
    assert [row.cve for row in elsewhere] == ['CVE-2099-20008'] + ([] if fix_only else ['CVE-2099-29999'])


def test_a_disputed_kb_lead_still_names_its_own_kb_but_no_fixed_build(tmp_path):
    value = cvrf([CLIENT])
    value['vulnerabilities'][0]['remediations'][0]['fixed_build'] = '10.0.26100.1000'
    service, (fix, _negative) = service_of(tmp_path, value, csaf(not_affected=[CLIENT]))
    named = {}
    for lead in (h.KB_CLIENT, h.CVE_A):
        found = service.search(lead, product=scope_id(fix)).result['investigation_id']
        with WorkspaceStore(service.root) as store:
            rev = store.current_revision(found)
            named[lead] = service._lead_kbs(store.load_index(service.env.advisory), rev)
    assert fix.edges[0].fixed_build and named == {h.KB_CLIENT: {h.KB_CLIENT: None}, h.CVE_A: {}}
