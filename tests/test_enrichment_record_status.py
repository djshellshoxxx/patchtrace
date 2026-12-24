"""SPEC-07 section 8: a CVE that NVD marks as rejected is no context, and `correlate` is `complete` only when every
requested CVE has current data. Variants of the captured NVD and MSRC responses are synthetic; nothing uses a socket."""
from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest
from test_enrichment_cve import CVE_ID, MSRC, NEW, NVD, OLD, WHEN, edited, names, pid, scenario, snap

from patchtrace import cli
from patchtrace.enrichment import cve, intelligence
from patchtrace.enrichment.contracts import CveSnapshot, EnrichmentError
from patchtrace.service import ProjectService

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


def test_a_snapshot_without_nvd_data_is_unknown_too():
    """MSRC publishes no record status: with only its data, nobody has seen whether NVD rejected the CVE."""
    for s in (snap(nvd=None), released(snap(nvd=None))):
        assert cve.record_status_unknown(s) and not cve.is_rejected(s)
        line, = cve.record_status_warnings([s])
        assert CVE_ID in line and 'no usable NVD data' in line and 'unknown whether the CVE was rejected' in line
    line, = cve.record_status_warnings([released(snap())])
    assert 'status is not recorded' in line and 'no usable NVD data' not in line
    assert cve.record_status_warnings([snap()]) == []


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
    for only_msrc in (snap(nvd=None), released(snap(nvd=None))):
        _, unseen = contextual(only_msrc)
        assert unseen.status == 'partial' and any(e.adjustment for e in unseen.entries)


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


# --- correlate ------------------------------------------------------------------------------------------------------

@pytest.fixture
def project(tmp_path):
    service = ProjectService.sample(tmp_path / 'case')
    root = service.root
    service.close()
    return root


@pytest.fixture
def correlate(project, capsys):
    def run(*argv, cves=(CVE_ID,)):
        code = cli.main(['correlate', str(project), *(a for c in cves for a in ('--cve', c)), '--json', '--dry-run',
                         *argv])
        return code, json.loads(capsys.readouterr().out)
    return run


def saved(path, *snapshots):
    path.write_text(json.dumps([s.model_dump(mode='json') for s in snapshots]), encoding='utf-8')
    return str(path)


def now() -> str:
    return datetime.now(UTC).isoformat()


def fetching(monkeypatch, bodies: dict[tuple[str, str], bytes | EnrichmentError]):
    """`fetch_all` answers from ``bodies``; the plan and the consent are still checked by the real code."""
    def fake(plan, consent, **_kw):
        plan = tuple(plan)
        intelligence._validate(plan, consent, None)
        responses, failures = {}, {}
        for request in plan:
            body = bodies[(request.cve_id, request.provider)]
            if isinstance(body, EnrichmentError):
                failures[(request.cve_id, request.provider)] = body
            else:
                responses.setdefault(request.cve_id, {})[request.provider] = intelligence.RawResponse(
                    request.provider, request.cve_id, body, 'x', request.url, now())
        return responses, failures
    monkeypatch.setattr(intelligence, 'fetch_all', fake)
    return lambda providers: ('--fetch', '--providers', providers, '--consent-providers', providers)


EMPTY = json.dumps({'totalResults': 0, 'vulnerabilities': []}).encode()
NOT_FOUND = EnrichmentError('PT-ENRICH-PROVIDER', 'provider returned HTTP 404')


def test_correlate_says_that_a_cve_is_rejected(correlate, tmp_path):
    path = saved(tmp_path / 's.json', cve.normalize(CVE_ID, {'nvd': rejected(), 'msrc': MSRC}, now()))
    code, doc = correlate('--snapshot', path)
    assert (code, doc['status'], doc['result']['status']) == (0, 'partial', 'partial')
    assert any(CVE_ID in w and 'rejected' in w and 'no context points' in w for w in doc['warnings'])


def test_correlate_says_when_the_record_status_is_unknown(correlate, tmp_path):
    current = cve.normalize(CVE_ID, {'nvd': NVD}, now())
    code, doc = correlate('--snapshot', saved(tmp_path / 'old.json', released(current)))
    assert (code, doc['status']) == (0, 'partial')
    assert any(CVE_ID in w and 'status is not recorded' in w for w in doc['warnings'])
    code, doc = correlate('--snapshot', saved(tmp_path / 'new.json', current))
    assert (code, doc['status']) == (0, 'complete')
    assert not any('rejected' in w or 'not recorded' in w for w in doc['warnings'])


def test_correlate_does_not_call_msrc_data_alone_complete(correlate, monkeypatch, tmp_path):
    """NVD may have rejected the CVE: whether it failed, was not asked or is not in the file, the result says so."""
    fetch = fetching(monkeypatch, {(CVE_ID, 'nvd'): NOT_FOUND, (CVE_ID, 'msrc'): MSRC})
    target = tmp_path / 'saved.json'
    code, doc = correlate(*fetch('msrc,nvd'), '--save-snapshot', str(target))
    assert (code, doc['status']) == (0, 'partial')
    for argv in (('--snapshot', str(target)), fetch('msrc')):
        code, doc = correlate(*argv)
        assert (code, doc['status'], doc['result']['status']) == (0, 'partial', 'partial')
        assert any(CVE_ID in w and 'no usable NVD data' in w for w in doc['warnings'])


def test_correlate_is_partial_when_a_requested_cve_has_no_data(correlate, tmp_path):
    path = saved(tmp_path / 's.json', cve.normalize(CVE_ID, {'nvd': NVD}, now()))
    code, doc = correlate('--snapshot', path, cves=(CVE_ID, OTHER))
    assert (code, doc['status']) == (0, 'partial')
    assert doc['result']['missing_cves'] == [OTHER]
    code, doc = correlate('--snapshot', path)
    assert (code, doc['status'], doc['result']['missing_cves']) == (0, 'complete', [])


@pytest.mark.parametrize('providers', ['nvd', 'msrc,nvd'])
def test_one_cve_unknown_to_nvd_keeps_the_other_cves(correlate, monkeypatch, tmp_path, providers):
    fetch = fetching(monkeypatch, {(CVE_ID, 'nvd'): NVD, (CVE_ID, 'msrc'): MSRC,
                                   (OTHER, 'nvd'): EMPTY, (OTHER, 'msrc'): NOT_FOUND})
    target = tmp_path / 'saved.json'
    code, doc = correlate(*fetch(providers), '--save-snapshot', str(target), cves=(CVE_ID, OTHER))
    assert (code, doc['status']) == (0, 'partial')
    assert doc['result']['missing_cves'] == [OTHER]
    assert [s.cve_id for s in cve.parse_snapshots(target.read_bytes())] == [CVE_ID]
    assert any(OTHER in w and 'nvd' in w and 'PT-ENRICH-PROVIDER' in w and '0 records' in w for w in doc['warnings'])
    # Nothing was left to normalize for the second CVE, so no warning may say so.
    assert not any(OTHER in w and 'remaining provider' in w for w in doc['warnings'])


def test_the_error_names_the_cve_when_nothing_could_be_used(correlate, monkeypatch, tmp_path):
    fetch = fetching(monkeypatch, {(CVE_ID, 'nvd'): EMPTY, (OTHER, 'nvd'): EMPTY})
    target = tmp_path / 'saved.json'
    code, doc = correlate(*fetch('nvd'), '--save-snapshot', str(target), cves=(CVE_ID, OTHER))
    assert (code, doc['status'], doc['result']) == (3, 'failed', None)
    assert CVE_ID in doc['error'] and '0 records' in doc['error'] and not target.exists()


def test_the_error_names_every_request_that_failed(correlate, monkeypatch):
    late = EnrichmentError('PT-ENRICH-NETWORK', 'overall fetch deadline exceeded', recoverable=True)
    fetch = fetching(monkeypatch, {(CVE_ID, 'nvd'): NOT_FOUND, (OTHER, 'nvd'): late})
    code, doc = correlate(*fetch('nvd'), cves=(CVE_ID, OTHER))
    assert (code, doc['status'], doc['result']) == (3, 'failed', None)
    first, second = doc['error'].index(CVE_ID), doc['error'].index(OTHER)
    assert first < doc['error'].index('nvd failed (PT-ENRICH-PROVIDER): provider returned HTTP 404') < second
    assert second < doc['error'].index('nvd failed (PT-ENRICH-NETWORK): overall fetch deadline exceeded')
    fetch = fetching(monkeypatch, {(CVE_ID, 'nvd'): EMPTY, (CVE_ID, 'msrc'): late})
    _, doc = correlate(*fetch('msrc,nvd'))
    assert '0 records' in doc['error'] and 'overall fetch deadline exceeded' in doc['error']
    fetch = fetching(monkeypatch, {(CVE_ID, 'nvd'): EMPTY, (CVE_ID, 'msrc'): MSRC.replace(b'38063', b'11111')})
    _, doc = correlate(*fetch('msrc,nvd'))
    assert '0 records' in doc['error'] and 'MSRC response is for a different CVE' in doc['error']


@pytest.mark.parametrize('answer', [EMPTY, NOT_FOUND], ids=['no-record', 'http-404'])
def test_a_failed_fetch_keeps_a_snapshot_loaded_from_a_file(correlate, monkeypatch, tmp_path, answer):
    fetch = fetching(monkeypatch, {(CVE_ID, 'nvd'): answer})
    path = saved(tmp_path / 's.json', cve.normalize(CVE_ID, {'nvd': NVD}, now()))
    code, doc = correlate(*fetch('nvd'), '--snapshot', path)
    assert (code, doc['status']) == (0, 'partial') and len(doc['result']['snapshot_ids']) == 1
    assert any(CVE_ID in w and 'nvd' in w and 'PT-ENRICH-PROVIDER' in w for w in doc['warnings'])


def test_a_cancelled_normalization_still_cancels(correlate, monkeypatch):
    fetch = fetching(monkeypatch, {(CVE_ID, 'nvd'): NVD})

    def cancelled(*_a, **_k):
        raise EnrichmentError('PT-ENRICH-CANCEL', 'cancelled')
    monkeypatch.setattr(cve, 'normalize', cancelled)
    code, doc = correlate(*fetch('nvd'))
    assert (code, doc['status']) == (5, 'cancelled')
