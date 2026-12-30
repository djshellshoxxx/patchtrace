"""A product that a search lists can be selected when every row for it is withheld (SPEC-31-F F2, SPEC-31-B B6.1).
SYNTHETIC data; offline."""
from __future__ import annotations

import ssl  # noqa: F401  # loaded before no_sockets replaces socket.socket

import kbc_helpers as h
import pytest
from kbc_conflict_support import Clock, csaf, cvrf, doc, scope_id, service_of
from kbc_k1_support import json_bytes, no_sockets  # noqa: F401
from kbc_k3_support import Kb

from patchtrace.kbcorrelation.store import KbcStoreError, WorkspaceStore

pytestmark = pytest.mark.usefixtures('no_sockets')
CLIENT, ARM = h.PRODUCT_CLIENT, h.PRODUCT_ARM
OTHER_KB = 'KB5099602'
NOTE = h.vulnerability(h.CVE_B, 'note', remediations=[h.remediation(5, f'Known issue {h.KB_CLIENT}', [CLIENT, ARM])])

#: name -> (documents, what the text of a selected product must say). No row of any lead below is a current fix.
WITHHELD = {
    'status-conflict': ((cvrf([CLIENT, ARM]), csaf(not_affected=[CLIENT, ARM])), 'SOURCE_STATUS_CONFLICT:'),
    'equal-dates': ((cvrf([CLIENT, ARM]), cvrf([CLIENT, ARM], kb=OTHER_KB)), 'REVISION_ORDER_UNKNOWN:'),
    'undated': ((cvrf([CLIENT, ARM]), cvrf([CLIENT, ARM], kb=OTHER_KB, released=None)), 'REVISION_ORDER_UNKNOWN:'),
    'in-document': ((cvrf([CLIENT, ARM], not_affected=[CLIENT, ARM]),), 'Disputed:'),
}


def revision_of(service, investigation):
    with WorkspaceStore(service.root, clock=Clock()) as store:
        return store.current_revision(investigation)


@pytest.mark.parametrize('lead', [h.KB_CLIENT, h.CVE_A])
@pytest.mark.parametrize('name', WITHHELD)
def test_a_listed_product_with_only_disputed_rows_can_be_selected(tmp_path, name, lead):
    values, said = WITHHELD[name]
    service, docs = service_of(tmp_path, *values)
    first = service.search(lead)
    assert (first.exit, first.result['edges'], first.result['next']) == (4, [], 'kb.next.choose_product')
    product = scope_id(docs[0], ARM)
    investigation = first.result['investigation_id']
    for out in (service.search(lead, product=product),
                service.search(lead, investigation=investigation, product=product)):
        assert (out.exit, out.status, out.result['state']) == (4, 'unavailable', 'PRODUCT_SELECTED')
        assert out.result['edges'] == [] and {row['scope_id'] for row in out.result['disputed']} == {product}
        assert said in out.text and 'Disputed:' in out.text
    assert revision_of(service, investigation).selected_scope_id == product


@pytest.mark.parametrize('lead', [h.KB_CLIENT, h.CVE_A])
@pytest.mark.parametrize('name', WITHHELD)
def test_components_accept_a_product_with_only_disputed_rows(tmp_path, name, lead):
    service, docs = service_of(tmp_path, *WITHHELD[name][0])
    investigation = service.search(lead).result['investigation_id']
    out = service.components(investigation, product=scope_id(docs[0], ARM), files=['clfs.sys'])
    assert (out.exit, out.result['state']) == (0, 'COMPONENTS_READY')
    assert [x['basename'] for x in out.result['hints']] == ['clfs.sys']
    assert revision_of(service, investigation).selected_scope_id == scope_id(docs[0], ARM)


def test_a_product_that_is_only_mentioned_or_superseded_can_be_selected(tmp_path):
    """Both are listed under "products" with a request to choose one, so choosing one must work."""
    old = cvrf([CLIENT, ARM], kb=OTHER_KB, others=[NOTE])
    new = cvrf([CLIENT, ARM], kb='KB5099603', released='2099-02-20', others=[NOTE])
    service, docs = service_of(tmp_path, old, new)
    for lead, field in ((h.KB_CLIENT, 'mention_only'), (OTHER_KB, None)):
        out = service.search(lead, product=scope_id(docs[1], ARM))
        assert (out.exit, out.result['state'], out.result['edges']) == (4, 'PRODUCT_SELECTED', [])
        assert field is None or [row['scope_id'] for row in out.result[field]] == [scope_id(docs[1], ARM)]


def test_a_contradiction_imported_later_keeps_the_saved_product(tmp_path):
    fix, negative = cvrf([CLIENT, ARM]), csaf(not_affected=[CLIENT, ARM])
    service, (first,) = service_of(tmp_path, fix)
    product = scope_id(first, ARM)
    investigation = service.search(h.KB_CLIENT, product=product).result['investigation_id']
    before = revision_of(service, investigation)
    assert (before.state, before.selected_scope_id) == ('PRODUCT_SELECTED', product)
    with WorkspaceStore(service.root, clock=Clock()) as store:
        assert store.add_document(doc(negative), json_bytes(negative))
    out = service.search(h.KB_CLIENT, investigation=investigation, product=product)
    after = revision_of(service, investigation)
    assert (after.state, after.selected_scope_id, after.revision) == ('PRODUCT_SELECTED', product, before.revision + 2)
    assert doc(negative).doc_id in out.text and first.doc_id in out.text


@pytest.mark.parametrize('name', WITHHELD)
def test_a_refused_product_changes_nothing_in_the_saved_investigation(tmp_path, name):
    service, docs = service_of(tmp_path, *WITHHELD[name][0])
    product = scope_id(docs[0], ARM)
    investigation = service.search(h.KB_CLIENT, product=product).result['investigation_id']
    before = revision_of(service, investigation)
    assert before.selected_scope_id == product
    for refused in (lambda: service.search(h.KB_CLIENT, investigation=investigation, product='e' * 64),
                    lambda: service.components(investigation, product='e' * 64, files=())):
        with pytest.raises(KbcStoreError) as caught:
            refused()
        assert caught.value.code == 'PT-KBC-INPUT' and revision_of(service, investigation) == before


def test_the_cli_follows_its_own_request_to_choose_a_product(tmp_path, capsys):
    kb = Kb(tmp_path, capsys)
    for name, value in (('fix', cvrf([CLIENT, ARM])), ('negative', csaf(not_affected=[CLIENT, ARM]))):
        path = tmp_path / f'{name}.json'
        path.write_bytes(json_bytes(value))
        assert kb('index', 'import', str(path))[0] == 0
    code, text, _ = kb('search', h.KB_CLIENT, '--offline', as_json=False)
    assert code == 4 and 'Choose the product' in text
    product = scope_id(doc(cvrf([CLIENT, ARM])), ARM)
    code, text, _ = kb('search', h.KB_CLIENT, '--offline', '--product', product, as_json=False)
    assert code == 4 and 'SOURCE_STATUS_CONFLICT:' in text and 'Disputed:' in text
