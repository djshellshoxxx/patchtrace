"""``IntelligenceAdvisory.report_for``: what CSAF states about the products tied to two files (KBF-03 s5.2).

SYNTHETIC, offline. The facts come from the port's own ``parse_csaf`` over committed fixtures. Unknown stays unknown,
a superseded or withdrawn statement is never current, and every status points into its document.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest
from kbc_k4a_golden import all_text, banned_in

from patchtrace.intelligence.contracts import ApplicabilityReport
from patchtrace.kbcorrelation.ports import AdvisoryPort
from patchtrace.kbcorrelation.store import KbcStoreError
from patchtrace.kbcorrelation.wiring import IntelligenceAdvisory

FIXTURES = Path(__file__).parent / 'fixtures'
CVE = 'CVE-2099-10001'
OLD_SHA = 'dc71b8420acc68418eaebfb8a4848cd2f63626125868e9977f017010c8d30215'  # PT-800 file hash in rev1/rev2
NEW_SHA = '4af23bcb773054ad469c57363d50e2b53a6590bfba2286f16a06b4fb1440a168'  # PT-900 file hash in rev1/rev2
PORT = IntelligenceAdvisory()
NOTHING = {'applicability': None, 'withdrawn': []}


def raw_doc(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding='utf-8'))


def parsed(value: dict) -> dict:
    raw = json.dumps(value).encode()
    return PORT.parse_csaf(raw, source_sha256=hashlib.sha256(raw).hexdigest())


REV1_DOC, REV2_DOC = raw_doc('csaf/synthetic-advisory-rev1.json'), raw_doc('csaf/synthetic-advisory-rev2.json')
GONE_DOC = {**REV2_DOC, 'vulnerabilities': [v for v in REV2_DOC['vulnerabilities'] if v['cve'] != CVE]}
REV1, REV2, GONE = parsed(REV1_DOC), parsed(REV2_DOC), parsed(GONE_DOC)
KB_ONLY = parsed(raw_doc('kbcorrelation/csaf-kb-valid.json'))
RAW = {REV1['source_id']: REV1_DOC, REV2['source_id']: REV2_DOC}


def pointer_value(value, pointer: str):
    for token in pointer.split('/')[1:]:
        value = value[int(token)] if isinstance(value, list) else value[token]
    return value


def sides(report: dict) -> list[dict]:
    return [report['applicability'][name] for name in ('older', 'newer')]


def test_the_production_port_satisfies_the_protocol():
    assert isinstance(PORT, AdvisoryPort)


def test_tied_files_restate_the_vendor_status_through_candidate_mappings():
    report = PORT.report_for(CVE, [REV1], OLD_SHA, NEW_SHA)
    ApplicabilityReport.model_validate_json(json.dumps(report['applicability'], allow_nan=False))  # plain JSON data
    assert [s['resolution'] for s in sides(report)] == ['affected', 'fixed'] and report['withdrawn'] == []
    for side in sides(report):
        assert side['identity']['facts_state'] == 'record-only'
        assert {m['status'] for m in side['mappings']} == {'candidate'}  # a recorded hash is never "verified"


def test_every_status_points_into_its_document():
    report = PORT.report_for(CVE, [REV1, REV2], OLD_SHA, NEW_SHA)
    statuses = [s for side in sides(report) for s in side['statuses']]
    assert {s['source_id'] for s in statuses} == set(RAW)
    assert all(pointer_value(RAW[s['source_id']], s['pointer']) == s['product_id'] for s in statuses)


@pytest.mark.parametrize('facts', [[], [REV1], [KB_ONLY, REV2]], ids=['none', 'one', 'two'])
def test_a_cve_that_no_document_lists_gives_no_statement(facts):
    assert PORT.report_for('CVE-2099-19999', facts, OLD_SHA, NEW_SHA) == NOTHING


@pytest.mark.parametrize('pair', [(None, NEW_SHA), (OLD_SHA, None)], ids=['older', 'newer'])
def test_a_file_without_a_digest_gives_no_statement(pair):
    assert PORT.report_for(CVE, [REV1], *pair) == NOTHING


def test_untied_files_abstain():
    report = PORT.report_for(CVE, [REV1], 'e' * 64, 'f' * 64)
    assert [(s['resolution'], s['mappings'], s['statuses']) for s in sides(report)] == [('unknown', [], [])] * 2


def test_a_revision_that_dropped_the_cve_leaves_only_superseded_statements():
    report = PORT.report_for(CVE, [REV1, GONE], OLD_SHA, NEW_SHA)
    assert [s['resolution'] for s in sides(report)] == ['unknown', 'unknown']
    assert {s['superseded'] for side in sides(report) for s in side['statuses']} == {True}
    note, = report['withdrawn']
    assert f'revision 2 no longer lists {CVE}' in note and 'revision 1 are superseded' in note


def test_the_current_revision_decides():
    report = PORT.report_for(CVE, [REV1, REV2], OLD_SHA, NEW_SHA)
    assert [s['resolution'] for s in sides(report)] == ['affected', 'fixed'] and report['withdrawn'] == []
    assert report['applicability']['superseded_sources'] == [REV1['source_id']]


def test_a_document_that_the_caller_lists_as_replaced_does_not_speak():
    report = PORT.report_for(CVE, [REV1], OLD_SHA, NEW_SHA, superseded=[REV1['source_id']])
    assert [s['resolution'] for s in sides(report)] == ['unknown', 'unknown']
    assert report['applicability']['superseded_sources'] == [REV1['source_id']]


def test_the_caller_s_list_of_replaced_documents_decides_alone():
    """An index that cannot order two revisions lists neither as replaced; the report must not claim an order either."""
    both = PORT.report_for(CVE, [REV1, REV2], OLD_SHA, NEW_SHA, superseded=[])
    assert both['applicability']['superseded_sources'] == []
    kept = PORT.report_for(CVE, [REV1, GONE], OLD_SHA, NEW_SHA, superseded=[])
    assert [s['resolution'] for s in sides(kept)] == ['affected', 'fixed'] and kept['withdrawn'] == []


def test_order_and_repetition_do_not_change_the_report():
    expected = PORT.report_for(CVE, [REV1, REV2, GONE, KB_ONLY], OLD_SHA, NEW_SHA)
    assert PORT.report_for(CVE, [KB_ONLY, GONE, REV2, copy.deepcopy(REV1), REV1], OLD_SHA, NEW_SHA) == expected


def test_the_caller_s_facts_are_not_changed():
    given = copy.deepcopy(REV1)
    PORT.report_for(CVE, [given], OLD_SHA, NEW_SHA)
    assert given == REV1 and len(given['vulnerabilities']) > 1


def test_nothing_names_a_function():
    text = all_text(PORT.report_for(CVE, [REV1, GONE], OLD_SHA, NEW_SHA))
    assert banned_in(text) == [] and not any('function' in t for t in text)


@pytest.mark.parametrize('facts, older', [([{'source_id': 'x'}], OLD_SHA), (['not a mapping'], OLD_SHA),
                                          ([{**REV1, 'products': 3}], OLD_SHA), ([REV1], 'not-a-digest')])
def test_malformed_input_is_a_typed_refusal(facts, older):
    with pytest.raises(KbcStoreError) as info:
        PORT.report_for(CVE, facts, older, NEW_SHA)
    assert info.value.code == 'PT-KBC-SOURCE'
