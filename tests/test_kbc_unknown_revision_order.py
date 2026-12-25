"""Revisions whose order cannot be read are stated as such, never taken for the oldest (SPEC-31-B B4, issue #105
BUG-KBC-6). SYNTHETIC data; offline."""
from __future__ import annotations

import ssl  # noqa: F401  # loaded before no_sockets replaces socket.socket

import kbc_helpers as h
import pytest
from kbc_conflict_support import csaf, cvrf, doc, index_of, scope_id, service_of
from kbc_k1_support import NOW, no_sockets  # noqa: F401

from patchtrace.kbcorrelation.sources.scope import build_coverage
from patchtrace.kbcorrelation.store import WorkspaceStore
from patchtrace.kbcorrelation.workflow import Event

pytestmark = pytest.mark.usefixtures('no_sockets')
CLIENT = h.PRODUCT_CLIENT
OLD, NEW = 'KB5099601', 'KB5099602'
UNKNOWN, EDGE = 'REVISION_ORDER_UNKNOWN:', 'REVISION_EDGE_CONFLICT:'
LEAP = '2099-02-13T23:59:60Z'  # RFC 3339 allows a leap second, so CSAF validation does; datetime cannot hold it


def having(prefix, warnings):
    return [w for w in warnings if w.startswith(prefix)]


@pytest.mark.parametrize('released', ['2099-13-45', '2099-02-13T25:61:61Z', None])
def test_a_revision_without_a_readable_date_does_not_lose_to_an_older_one(released):
    dated, undated = doc(cvrf([CLIENT], kb=OLD)), doc(cvrf([CLIENT], kb=NEW, released=released))
    assert undated.source.current_release_date is None
    results = []
    for docs in ((dated, undated), (undated, dated)):
        index = index_of(*docs)
        assert index.active_ids() == {dated.doc_id, undated.doc_id}
        got = index.lookup_cve(h.CVE_A, now=NOW)
        assert got.edges == () and got.superseded == () and {e.kb for e in got.disputed} == {OLD, NEW}
        note, = having(UNKNOWN, got.warnings)
        assert '2099-Feb' in note and len(note) <= 500
        assert len(having(EDGE, got.warnings)) == 2 and not having('SUPERSEDED', got.warnings)
        results.append((got.disputed, got.warnings, index.edge_set_digest()))
    assert results[0] == results[1]


def test_rows_that_every_unordered_revision_states_stay_current():
    dated = doc(cvrf([CLIENT], kb=NEW))
    undated = doc(cvrf([CLIENT], kb=NEW, released=None))
    got = index_of(dated, undated).lookup_kb(NEW, now=NOW)
    assert got.status == 'found' and len(got.edges) == 2 and len(got.groups) == 1 and not got.disputed
    assert len(having(UNKNOWN, got.warnings)) == 1


def test_a_revision_that_a_dated_one_replaces_stays_superseded():
    first, second = doc(cvrf([CLIENT], kb=OLD)), doc(cvrf([CLIENT], kb=NEW, released='2099-02-20'))
    undated = doc(cvrf([CLIENT], kb=NEW, title='Undated', released=None))
    index = index_of(first, undated, second)
    assert index.active_ids() == {second.doc_id, undated.doc_id}
    got = index.lookup_cve(h.CVE_A, now=NOW)
    assert {e.kb for e in got.edges} == {NEW} and [e.kb for e in got.superseded] == [OLD]


def test_equal_dates_without_a_revision_number_are_not_ordered_by_digest():
    a, b = doc(cvrf([CLIENT], kb=OLD)), doc(cvrf([CLIENT], kb=NEW))
    got = index_of(a, b).lookup_cve(h.CVE_A, now=NOW)
    assert not got.edges and {e.kb for e in got.disputed} == {OLD, NEW} and having(UNKNOWN, got.warnings)


def test_one_undated_document_needs_no_order():
    only = doc(cvrf([CLIENT], kb=NEW, released=None))
    got = index_of(only).lookup_kb(NEW, now=NOW)
    assert got.edges == only.edges and not having(UNKNOWN, got.warnings)
    other = doc(cvrf([CLIENT], kb=OLD, month='2099-Mar', released='2099-03-13'))
    assert not having(UNKNOWN, index_of(only, other).lookup_cve(h.CVE_A, now=NOW).warnings)


def test_the_csaf_revision_number_orders_documents_whose_date_cannot():
    first = doc(csaf(fixed=[CLIENT], kb=OLD, version='1'))
    second = doc(csaf(fixed=[CLIENT], kb=NEW, version='2', released=LEAP))
    assert second.source.current_release_date is None and second.revision == '2'
    index = index_of(second, first)
    assert index.active_ids() == {second.doc_id}
    got = index.lookup_cve(h.CVE_A, now=NOW)
    assert [e.kb for e in got.edges] == [NEW] and [e.kb for e in got.superseded] == [OLD]
    assert not having(UNKNOWN, got.warnings)


def test_csaf_snapshots_with_one_number_and_no_date_dispute_what_they_do_not_share():
    first = doc(csaf(fixed=[CLIENT], kb=OLD))
    second = doc(csaf(fixed=[CLIENT], kb=NEW, released=LEAP))
    index = index_of(first, second)
    assert index.active_ids() == {first.doc_id, second.doc_id}
    got = index.lookup_kb(OLD, now=NOW)
    assert not got.edges and [e.ref.doc_id for e in got.disputed] == [first.doc_id]
    assert 'PT-SYNTH-CONFLICT' in having(UNKNOWN, got.warnings)[0] and OLD in having(EDGE, got.warnings)[0]
    row, = got.disputed
    unrelated = doc(csaf(fixed=[CLIENT], kb=OLD, tracking='PT-SYNTH-OTHER'))
    again = index_of(first, second, unrelated).lookup_kb(OLD, now=NOW)
    assert [e.ref.doc_id for e in again.edges] == [unrelated.doc_id]
    assert [e.conflict_ids for e in again.disputed] == [row.conflict_ids]


def test_the_timeline_marks_undated_entries_instead_of_putting_them_first():
    old, new = doc(cvrf([CLIENT], kb=OLD)), doc(cvrf([CLIENT], kb=NEW, released='2099-02-20'))
    undated = doc(cvrf([CLIENT], kb=NEW, title='Undated', released=None))
    line = index_of(undated, new, old).timeline(h.CVE_A, scope_id(old))
    assert [(t.doc_id, t.date_known) for t in line] == [
        (old.doc_id, True), (new.doc_id, True), (undated.doc_id, False)]


def test_search_text_states_the_unknown_order(tmp_path):
    service, _docs = service_of(tmp_path, cvrf([CLIENT], kb=OLD), cvrf([CLIENT], kb=NEW, released='2099-13-45'))
    out = service.search(NEW)
    assert (out.exit, out.result['edges']) == (4, []) and [d['kb'] for d in out.result['disputed']] == [NEW]
    assert having(UNKNOWN, out.warnings) and having(UNKNOWN, out.text.splitlines())
    assert out.result['disputed'][0]['label'] == 'Revisions disagree'
    assert 'No usable row for' not in out.text


def test_equal_csaf_revisions_keep_one_head_and_say_that_it_is_not_an_order():
    first, second = doc(csaf(fixed=[CLIENT], kb=NEW)), doc(csaf(fixed=[CLIENT], kb=NEW, title='Same revision'))
    for docs in ((first, second), (second, first)):
        index = index_of(*docs)
        assert index.active_ids() == {max(first.doc_id, second.doc_id)}
        note, = having(UNKNOWN, index.lookup_kb(NEW, now=NOW).warnings)
        assert 'PT-SYNTH-CONFLICT' in note and 'same date and revision number' in note and len(note) <= 500
    assert not having(UNKNOWN, index_of(first).lookup_kb(NEW, now=NOW).warnings)


@pytest.mark.parametrize('version', ['1', '2'])
def test_a_receipt_saved_before_this_rule_still_opens(tmp_path, version):
    """The old accounting took the dated document as the one inspected CSAF revision; the receipt records its id."""
    service, (dated, _undated) = service_of(tmp_path, csaf(fixed=[CLIENT], kb=NEW),
                                            csaf(fixed=[CLIENT], kb=NEW, version=version, released=LEAP))
    investigation = service.search(NEW).result['investigation_id']
    with WorkspaceStore(service.root) as store:
        index = store.load_index(service.env.advisory)
        recorded = build_coverage(source_kind='csaf', scope=index.cached_scope(), requested=(dated.doc_id,),
                                  inspected=(dated.doc_id,), watermark=dated.source.current_release_date,
                                  retrieved_at=NOW)
        assert index.coverage(recorded.scope, now=NOW).requested_ids == recorded.requested_ids
        store.put_coverage(recorded)
        rev = store.current_revision(investigation)
        store.apply(rev, Event('search_done', rev.revision, outcome='METADATA_READY', scope_ids=rev.scope_ids,
                               coverage_ids=(recorded.coverage_id,)))
    assert service.products(investigation).exit == 0
