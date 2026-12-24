"""SPEC-07 section 8: a CVE that NVD marks as rejected is no context, and `correlate` is `complete` only when every
requested CVE has current data. Variants of the captured NVD and MSRC responses are synthetic; nothing uses a socket."""
from __future__ import annotations

import json

import pytest
from test_enrichment_cve import CVE_ID, MSRC, NEW, NVD, OLD, WHEN, edited, names, pid, scenario, snap

from patchtrace.enrichment import cve
from patchtrace.enrichment.contracts import CveSnapshot, EnrichmentError

OTHER = 'CVE-2024-99999'
# The two boilerplate openings of a withdrawn record's text, with words that also name functions.
REJECT_TEXTS = ('** REJECT ** DO NOT USE THIS CANDIDATE NUMBER. Reason: the TcpReceive report was a duplicate.',
                'Rejected reason: This CVE ID was rejected or withdrawn by its CVE Numbering Authority (TcpReceive).')


def nvd_cve(fn) -> bytes:
    return edited(NVD, lambda d: fn(d['vulnerabilities'][0]['cve']))


def rejected(text: str | None = None, status: str | None = 'Rejected') -> bytes:
    def change(record):
        record['vulnStatus'] = status
        if status is None:
            del record['vulnStatus']
        if text is not None:
            record['descriptions'] = [{'lang': 'en', 'value': text}]
            for key in ('affected', 'metrics', 'weaknesses', 'configurations', 'references'):
                record.pop(key, None)
    return nvd_cve(change)


def released(snapshot: CveSnapshot) -> CveSnapshot:
    """The same data as the released build stored it: normalization version 1, no record status."""
    return CveSnapshot.model_validate(dict(snapshot) | {
        'normalization_version': 1, 'record_status': (),
        'snapshot_id': cve._snapshot_id(snapshot.cve_id, 1, snapshot.response_digests)})


def contextual(*snapshots, **options):
    sets, ranking = scenario()
    result = cve.contextual_rank(ranking, sets, [], snapshots, ['tcpip.sys'], names(), **options)
    return ranking, result


def assert_base_order(ranking, result):
    assert [(e.pairing_id, e.context_score, e.adjustment, e.contributions) for e in result.entries] == [
        (e.pairing_id, e.score, 0, ()) for e in ranking.entries]


# --- normalization ------------------------------------------------------------------------------------------------

def test_the_nvd_record_status_is_kept_with_its_source():
    s = snap()
    assert [(v.source, v.value) for v in s.record_status] == [('nvd', 'Analyzed')]
    assert not cve.is_rejected(s) and not cve.record_status_unknown(s)
    assert CveSnapshot.model_validate_json(s.model_dump_json()) == s
    gone = snap(nvd=rejected())
    assert [(v.source, v.value) for v in gone.record_status] == [('nvd', 'Rejected')] and cve.is_rejected(gone)


def test_an_answer_without_a_status_is_unknown_not_current():
    for status in (None, '', ' '):
        s = snap(nvd=rejected(status=status))
        assert s.record_status == () and cve.record_status_unknown(s) and not cve.is_rejected(s)
    with pytest.raises(EnrichmentError):
        snap(nvd=rejected(status=['Rejected']), msrc=None)
    # MSRC publishes no record status, so a snapshot without NVD data makes no claim about NVD.
    assert not cve.record_status_unknown(snap(nvd=None))


@pytest.mark.parametrize('text', REJECT_TEXTS)
def test_a_stored_snapshot_without_a_status_is_rejected_by_its_own_nvd_text(text):
    stored = released(snap(nvd=rejected(text), msrc=None))
    assert stored.record_status == () and cve.is_rejected(stored)
    moved = stored.model_copy(update={'descriptions': tuple(
        d.model_copy(update={'source': 'msrc'}) for d in stored.descriptions)})
    assert not cve.is_rejected(moved)  # only the NVD record speaks for NVD


def test_a_snapshot_without_a_status_is_written_as_the_released_build_wrote_it():
    """The field is absent, not empty: a snapshot file without a status still loads in the released build."""
    doc = snap(nvd=None).model_dump(mode='json')
    assert 'record_status' not in doc
    assert 'record_status' in snap().model_dump(mode='json')


def test_released_snapshots_stay_readable_and_keep_their_identity():
    stored = released(snap())
    text = stored.model_dump_json()
    assert 'record_status' not in json.loads(text)
    loaded, = cve.parse_snapshots(text.encode())
    assert loaded == stored and loaded.snapshot_id != snap().snapshot_id
    assert cve.record_status_unknown(loaded)


# --- contextual ranking ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize('text', [None, *REJECT_TEXTS])
@pytest.mark.parametrize('msrc', [None, MSRC], ids=['nvd', 'nvd+msrc'])
def test_a_rejected_cve_moves_no_function(text, msrc):
    ranking, result = contextual(snap(nvd=rejected(text), msrc=msrc))
    assert_base_order(ranking, result)
    assert result.status == 'partial'


def test_a_function_that_would_have_matched_says_why_it_got_nothing():
    _, result = contextual(snap(nvd=rejected()))
    by = {e.pairing_id: e for e in result.entries}
    assert any(CVE_ID in b and 'rejected' in b for b in by[pid('beta')].blocked)  # name and CWE-191 would match
    assert by[pid('alpha')].blocked == ()  # no match either way


def test_another_cve_still_counts_next_to_a_rejected_one():
    other = cve.normalize(OTHER, {'msrc': edited(MSRC, lambda d: d.update(cveNumber=OTHER))}, WHEN)
    _, both = contextual(snap(nvd=rejected()), other)
    beta = next(e for e in both.entries if e.pairing_id == pid('beta'))
    assert beta.adjustment and all(OTHER in c.context_field and CVE_ID not in c.context_field
                                   for c in beta.contributions)
    assert both.status == 'partial'


def test_a_stored_snapshot_without_a_status_is_used_but_not_reported_as_complete():
    _, current = contextual(snap())
    _, stored = contextual(released(snap()))
    assert current.status == 'complete' and stored.status == 'partial'
    assert [e.adjustment for e in stored.entries] == [e.adjustment for e in current.entries]


# --- merging --------------------------------------------------------------------------------------------------------

def test_a_merge_keeps_the_nvd_status():
    old = cve.normalize(CVE_ID, {'msrc': MSRC}, OLD)
    new = cve.normalize(CVE_ID, {'nvd': rejected()}, NEW)
    (merged,), ignored = cve.select_latest([old, new])
    assert ignored == () and cve.is_rejected(merged)
    assert merged == cve.normalize(CVE_ID, {'nvd': rejected(), 'msrc': MSRC}, OLD)


def test_a_merge_with_a_released_snapshot_does_not_claim_the_newer_normalization():
    old = released(cve.normalize(CVE_ID, {'nvd': NVD}, OLD))
    new = cve.normalize(CVE_ID, {'msrc': MSRC}, NEW)
    (merged,), _ = cve.select_latest([old, new])
    assert merged.normalization_version == 1 and cve.record_status_unknown(merged)
    assert cve.parse_snapshots(merged.model_dump_json().encode()) == [merged]  # a saved file loads again


# --- products -------------------------------------------------------------------------------------------------------

def cpe(product: str, vulnerable=True, version: str = '1.0') -> dict:
    row = {'criteria': f'cpe:2.3:a:vendor:{product}:{version}:*:*:*:*:*:*:*', 'matchCriteriaId': 'x'}
    return row if vulnerable is None else row | {'vulnerable': vulnerable}


def products(*nodes) -> list[str]:
    def change(record):
        record['affected'] = []
        record['configurations'] = [{'operator': 'AND', 'nodes': [
            {'operator': 'OR', 'negate': False, 'cpeMatch': rows} for rows in nodes]}]
    return [p.value for p in snap(nvd=nvd_cve(change), msrc=None).products]


def test_a_platform_that_nvd_marks_not_vulnerable_is_no_affected_product():
    assert products([cpe('thirdpartyagent')], [cpe('tcpip', vulnerable=False)]) == ['thirdpartyagent']
    # A missing or malformed flag is read as before: only an explicit false says "not vulnerable".
    assert products([cpe('agent', vulnerable=None), cpe('tcpip', vulnerable='false')]) == ['agent', 'tcpip']
    # A product listed both ways is affected in the row that says so.
    assert products([cpe('tcpip')], [cpe('tcpip', vulnerable=False)]) == ['tcpip']


def test_repeated_products_do_not_use_up_the_list_limit():
    rows = [cpe('edge', version=f'{n}.0') for n in range(cve.MAX_LIST)]
    assert products([*rows, cpe('tcpip')]) == ['edge', 'tcpip']
    many = products([cpe(f'product{n:03}') for n in range(cve.MAX_LIST + 5)])
    assert len(many) == cve.MAX_LIST  # distinct values are still bounded
