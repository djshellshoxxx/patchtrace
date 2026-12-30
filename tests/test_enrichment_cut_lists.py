"""SPEC-07 section 8: a provider list that was cut to its cap is recorded, and said wherever the list is used.
Variants of the captured NVD response are synthetic; nothing uses a socket."""
from __future__ import annotations

from test_enrichment_cve import CVE_ID, MSRC, NEW, NVD, OLD, edited, snap
from test_enrichment_record_status import contextual, correlate, project, saved  # noqa: F401, F811 - fixtures

from patchtrace.enrichment import cve
from patchtrace.enrichment.contracts import CveSnapshot
from patchtrace.pilot.sources.snapshot import snapshot_limitations


def many(products: int = 0, references: int = 0, cwes: int = 0) -> bytes:
    def change(doc):
        record = doc['vulnerabilities'][0]['cve']
        if products:
            record.pop('affected', None)
            record['configurations'] = [{'nodes': [{'cpeMatch': [
                {'vulnerable': True, 'criteria': f'cpe:2.3:o:vendor:product{n:03}:1:*'} for n in range(products)]}]}]
        if references:
            record['references'] = [{'url': f'https://example.invalid/{n:03}'} for n in range(references)]
        if cwes:
            record['weaknesses'] = [{'description': [{'lang': 'en', 'value': f'CWE-{100 + n}'} for n in range(cwes)]}]
    return edited(NVD, change)


def cuts(snapshot: CveSnapshot) -> list[tuple[str, str]]:
    return [(c.source, c.value) for c in snapshot.cut_lists]


def test_a_cut_list_is_recorded_with_its_provider():
    s = snap(nvd=many(products=65, references=70, cwes=65))
    assert cuts(s) == [('nvd', 'advisories'), ('nvd', 'cwes'), ('nvd', 'products')]
    assert len([p for p in s.products if p.source == 'nvd']) == cve.MAX_LIST
    assert cve.parse_snapshots(s.model_dump_json().encode()) == [s]


def test_a_list_that_fits_keeps_the_released_bytes():
    full = snap(nvd=many(products=cve.MAX_LIST))
    assert full.cut_lists == () and 'cut_lists' not in full.model_dump(mode='json')
    assert cve.list_cut_warnings([full, snap()]) == []


def test_a_merge_keeps_the_cuts_of_the_data_it_takes():
    cut = cve.normalize(CVE_ID, {'nvd': many(products=65)}, OLD)
    other = cve.normalize(CVE_ID, {'msrc': MSRC}, NEW)
    (merged,), _ = cve.select_latest([cut, other])
    assert cuts(merged) == [('nvd', 'products')]
    newer = cve.normalize(CVE_ID, {'nvd': NVD}, NEW)
    (replaced,), _ = cve.select_latest([cut, newer, other])
    assert replaced.cut_lists == ()


def test_the_cut_is_said_and_makes_the_context_partial():
    s = snap(nvd=many(products=65, references=65))
    (line,) = cve.list_cut_warnings([s])
    assert line == (f'{CVE_ID}: cut to 64 values per provider: nvd references, nvd products; a value that is not in '
                    'the record, such as a matching product, may still be in the provider data')
    assert contextual(snap())[1].status == 'complete'
    assert contextual(s)[1].status == 'partial'


def test_a_full_list_of_the_former_normalization_may_have_been_cut():
    s = snap(nvd=many(products=cve.MAX_LIST))
    former = s.model_copy(update={'normalization_version': 2})
    (line,) = cve.list_cut_warnings([former])
    assert line.startswith(f'{CVE_ID}: full at 64 values, so possibly cut: nvd products;')
    assert contextual(former)[1].status == 'partial'


def test_the_pilot_source_says_that_the_cwe_list_was_cut():
    s = snap(nvd=many(cwes=65))
    assert any('nvd cwes' in line and 'cut' in line for line in snapshot_limitations(s))
    assert not any('cut' in line for line in snapshot_limitations(snap(nvd=many(products=65))))


def test_correlate_names_the_cut_lists(correlate, tmp_path):  # noqa: F811
    fresh = snap(nvd=many(products=65)).model_copy(update={'retrieved_at': '2099-01-01T00:00:00+00:00'})
    code, out = correlate('--snapshot', saved(tmp_path / 's.json', fresh))
    assert code == 0 and out['status'] == 'partial'
    assert any('cut to 64 values per provider: nvd products' in w for w in out['warnings'])
