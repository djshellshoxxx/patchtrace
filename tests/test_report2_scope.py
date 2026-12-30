"""What a report leaves out is stated in its readable part, and a large project still gets a report (A-11, A-12).

Hermetic: synthetic projects of a few hundred pairs; the caps are lowered instead of building 10,000 pairs."""
from __future__ import annotations

import html
import json
import re

import pytest
from test_report2_support import _report

from patchtrace import reports
from patchtrace.report2 import scope, text
from patchtrace.report2.contracts import Truncated
from patchtrace.report2.export_vm import ExportViewModel
from patchtrace.report2.inputs import SectionInputs
from patchtrace.report2.sections import collect
from patchtrace.reports import ExportError, export_project
from patchtrace.sample import create_sample, synthetic_pe
from patchtrace.secondary.evidence import assess_reports
from patchtrace.service import ProjectService

VERSIONS = [1, 2]


@pytest.fixture(autouse=True)
def no_artifact(tmp_path_factory, monkeypatch):
    monkeypatch.setattr('patchtrace.calibration.artifact.BUNDLED_DIR', tmp_path_factory.mktemp('nocal'))


@pytest.fixture(scope='module')
def large(tmp_path_factory):
    """120 changed pairs, one of them corrected, one reviewed and one with a note."""
    base = tmp_path_factory.mktemp('large')
    (base / 'o.dll').write_bytes(synthetic_pe(0))
    (base / 'n.dll').write_bytes(synthetic_pe(1))
    with ProjectService.create(base / 'o.dll', base / 'n.dll', 'large', base / 'p') as service:
        sides = {a.side: a.sha256 for a in service.project.artifacts}

        def pair(n: int) -> dict:
            row = {'name': f'F{n}', 'fullname': f'F{n}', 'address': f'{0x180001000 + n * 16:x}', 'code': f'int f(){{ return {n}; }}',
                   'calling': [], 'called': [], 'sig': ''}
            return {'old': row, 'new': row | {'code': row['code'] + ' // new'}, 'diff': '', 'diff_type': ['code'], 'ratio': .5,
                    'match_types': ['x']}
        (base / 'r.json').write_text(json.dumps({
            'old_meta': {'SHA256': sides['older']}, 'new_meta': {'SHA256': sides['newer']},
            'functions': {'added': [], 'deleted': [], 'modified': [pair(n) for n in range(120)]}}), encoding='utf-8')
        service.import_diff(base / 'r.json')
        last = sorted(service.project.matches, key=lambda m: m.id)[-3:]
        service.annotate(last[0].id, 'look here')
        service.review_match(last[1].id, 'accepted')
        service.correct_match(last[2].id, [last[2].older[0].id], [last[2].newer[0].id], 'modified', 'checked')
        yield service.project.model_copy(deep=True)


def evidence(entries: list[tuple[str, str]]) -> SectionInputs:
    assessment = assess_reports((_report('bindiff', '8', entries),))

    class Port:
        def assessment(self):
            return assessment

        def is_stale(self):
            return False
    return collect(evidence=Port())


def report(project, tmp_path, fmt='json', version=2, **options) -> str:
    out = tmp_path / f'r.{fmt}'
    out.unlink(missing_ok=True)
    export_project(project, fmt, out, report_version=version, **options)
    return out.read_text(encoding='utf-8')


def readable(project, tmp_path, fmt: str, **options) -> str:
    """The part a person reads: everything before the JSON appendix, without markup."""
    written = report(project, tmp_path, fmt, **options)
    body = written.split('Appendix: report JSON')[0]
    return html.unescape(re.sub(r'<[^>]+>', ' ', body)) if fmt == 'html' else re.sub(r'\\(.)', r'\1', body)


# --- selection -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('version', VERSIONS)
def test_a_bookmark_on_exported_evidence_stays_with_a_selected_finding(tmp_path, version):
    with create_sample(tmp_path / 'p') as service:
        run = service.project.interpretations[0]
        finding = run.findings[0]
        cited = [i for h in (finding.hypothesis, *finding.alternatives) for i in h.supporting + h.contradicting]
        spare = next(e for e in run.context.evidence if e.id not in cited)
        service.annotate(cited[0], 'on cited evidence', kind='bookmark')
        service.annotate(spare.id, 'on evidence nobody cites', kind='bookmark')
        data = json.loads(report(service.project, tmp_path, version=version, finding_ids=[finding.id]))
        everything = json.loads(report(service.project, tmp_path, version=version))
    exported = {e['id'] for r in data['interpretations'] for e in r['context']['evidence']}
    assert cited[0] in exported and spare.id not in exported
    assert [a['text'] for a in data['annotations'] if a['kind'] == 'bookmark'] == ['on cited evidence']
    assert len([a for a in everything['annotations'] if a['kind'] == 'bookmark']) == 2


def test_engine_evidence_follows_the_selection_before_its_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(text, 'MAX_EVIDENCE_ROWS', 1)
    with create_sample(tmp_path / 'p') as service:
        project = service.project
        finding = project.interpretations[0].findings[0]
        ids = sorted(m.id for m in project.matches)
        # Every other match is contested, so the cap alone would keep one of them and drop the selected match.
        sections = evidence([(i, 'agreement' if i in finding.match_ids else 'disagreement') for i in ids])
        data = json.loads(report(project, tmp_path, finding_ids=[finding.id], sections=sections))
        full = json.loads(report(project, tmp_path, sections=evidence([(i, 'agreement') for i in ids[:1]])))
    assert [r['match_id'] for r in data['engine_evidence']['rows']] == finding.match_ids == [m['id'] for m in data['matches']]
    assert data['truncated'] == []
    (note,) = [u for u in data['unknowns'] if u.startswith('Selected findings only')]
    assert note == (f'Selected findings only: 1 of 1 findings and 1 of {len(ids)} matches are in this report. '
                    f'{len(ids) - 1} engine evidence rows about other matches are left out.')
    assert not [u for u in full['unknowns'] if 'Selected findings' in u]


def test_sections_that_ignore_the_selection_are_named(tmp_path):
    from test_report2_support import synergy_sections
    with create_sample(tmp_path / 'p') as service:
        project = service.project
        finding = project.interpretations[0].findings[0]
        ids = sorted(m.id for m in project.matches)
        body = readable(project, tmp_path, 'md', finding_ids=[finding.id], sections=synergy_sections(ids[0], ids[1]))
    assert 'Build facts, advisories and leads are not limited to the selection.' in body


# --- visible truncation ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize('fmt', ['md', 'html'])
def test_cut_engine_evidence_is_stated_and_contested_rows_come_first(large, tmp_path, monkeypatch, fmt):
    monkeypatch.setattr(text, 'MAX_EVIDENCE_ROWS', 50)
    ids = sorted(m.id for m in large.matches)
    contested = set(ids[-30:])
    sections = evidence([(i, 'disagreement' if i in contested else 'agreement') for i in ids])
    data = json.loads(report(large, tmp_path, sections=sections))
    rows = data['engine_evidence']['rows']
    assert len(rows) == 50 and contested <= {r['match_id'] for r in rows}
    assert [r['match_id'] for r in rows] == sorted(r['match_id'] for r in rows)
    assert data['truncated'] == [{'section': 'engine_evidence', 'omitted_count': 70}]
    body = readable(large, tmp_path, fmt, sections=sections)
    front, section = body.split('Orientation and provenance')[0], body.split('Engine evidence')[-1]
    assert 'Engine evidence: 70 of 120 rows are left out.' in front
    assert '70 of 120 rows are left out.' in section
    assert 'Rows shown by verdict: contested 30 of 30, corroborated 20 of 90.' in section


def test_a_section_below_its_cap_reads_as_before(large, tmp_path):
    ids = sorted(m.id for m in large.matches)
    data = json.loads(report(large, tmp_path, sections=evidence([(i, 'agreement') for i in reversed(ids)])))
    assert data['truncated'] == [] and [r['match_id'] for r in data['engine_evidence']['rows']] == ids
    assert not [line for line in data['engine_evidence']['limitations'] if 'left out' in line]
    assert 'left out' not in readable(large, tmp_path, 'md')


@pytest.mark.parametrize('key', ['build_facts', 'advisories'])
def test_the_other_caps_are_stated_too(tmp_path, key):
    from test_report2_support import hostile_project, synergy_sections
    project, a, b = hostile_project()
    sections = synergy_sections(a, b)
    kept = len(getattr(sections, key))
    sections = SectionInputs(**{key: getattr(sections, key)}, truncated=(Truncated(section=key, omitted_count=7),))
    label = {'build_facts': 'Build facts', 'advisories': 'Advisories'}[key]
    for fmt in ('md', 'html'):
        body = readable(project, tmp_path, fmt, sections=sections)
        assert f'{label}: 7 of {7 + kept} rows are left out.' in body.split('Orientation and provenance')[0]
        assert f'7 of {7 + kept} rows are left out.' in body.split('Orientation and provenance')[1]


# --- the match cap and the report size -------------------------------------------------------------------------------

def test_the_match_cap_keeps_what_the_analyst_touched_first(large, tmp_path, monkeypatch):
    monkeypatch.setattr(text, 'MAX_MATCHES', 6)
    ids = sorted(m.id for m in large.matches)
    contested = [i for i in ids if i in {m.id for m in large.matches if m.category == 'modified'}][:2]
    sections = evidence([(i, 'disagreement' if i in contested else 'agreement') for i in ids])
    data = json.loads(report(large, tmp_path, sections=sections))
    kept = [m['id'] for m in data['matches']]
    touched = {m.id for m in large.matches if m.manual or m.review != 'unreviewed'} | {a.target_id for a in large.annotations}
    assert len(kept) == 6 and kept == sorted(kept)
    assert (touched & set(ids)) | set(contested) <= set(kept)
    assert {r['match_id'] for r in data['engine_evidence']['rows']} == set(kept)
    omitted = {t['section']: t['omitted_count'] for t in data['truncated']}
    assert omitted == {'matches': len(ids) - 6, 'engine_evidence': len(ids) - 6}
    body = readable(large, tmp_path, 'md', sections=sections)
    assert f'Matches: {len(ids) - 6} of {len(ids)} rows are left out.' in body.split('Orientation and provenance')[0]
    assert ('Kept first: corrected matches, then reviewed or annotated ones, matches a finding cites, contested ones, '
            'other changed ones and unchanged ones.') in body


@pytest.mark.parametrize('fmt', ['json', 'md', 'html'])
def test_a_project_above_the_size_limit_still_gets_a_report(large, tmp_path, monkeypatch, fmt):
    whole = len(report(large, tmp_path).encode())
    monkeypatch.setattr(reports, 'MAX_REPORT_BYTES', whole // 2)
    with pytest.raises(ExportError, match=r'^PT-EXPORT: report exceeds 20 MiB') as refused:
        report(large, tmp_path, fmt, version=1)
    assert 'Report v2' in str(refused.value) and '--report-version 2' in str(refused.value)
    written = report(large, tmp_path, fmt)  # the step the refusal names
    assert len(written.encode()) <= whole // 2
    data = json.loads(report(large, tmp_path))
    (cut,) = data['truncated']
    assert cut['section'] == 'matches' and cut['omitted_count'] + len(data['matches']) == len(large.matches)
    assert len(data['matches']) > 30  # the list is shortened to fit, not thrown away
    if fmt != 'json':
        assert 'left out' in written.split('Orientation and provenance')[0]


# Number of callers of the function at place `i` of `n`, in the order in which matches are kept.
SIZES = {
    'heavy-first': lambda i, n: 60 if i < n // 3 else 0, 'heavy-last': lambda i, n: 60 if i > n // 2 else 0,
    'one-giant': lambda i, n: 4000 if i == 3 else 1, 'giant-last': lambda i, n: 4000 if i == n - 1 else 1,
    'falling': lambda i, n: 6000 // (i + 1) ** 2, 'even': lambda i, n: 5}


@pytest.mark.parametrize('share', [.9, .5, .2, .06])
@pytest.mark.parametrize('sizes', SIZES)
@pytest.mark.parametrize('ranked', [False, True], ids=['plain', 'evidence'])
def test_a_few_rounds_find_the_number_of_matches_that_fit(large, tmp_path, monkeypatch, sizes, share, ranked):
    """The average size of a match says little when the first ones are large: it took many rounds."""
    project = large.model_copy(deep=True)
    ids = [m.id for m in project.matches]
    verdicts = [(i, 'disagreement' if n % 7 == 0 else 'agreement') for n, i in enumerate(ids)]
    sections = evidence(verdicts) if ranked else SectionInputs()
    monkeypatch.setattr(text, 'MAX_EVIDENCE_ROWS', 50)
    order = scope.match_order(project, reports._snapshot(project, False, True, None), sections)
    for match in project.matches:
        for function in match.older + match.newer:
            number = SIZES[sizes](order.index(match.id), len(order))
            function.callers = [f'FUN_{0x180000000 + n * 64:x}' for n in range(number)]
    whole = report(project, tmp_path, sections=sections)
    limit = int(len(whole.encode()) * share)
    rounds, cut = [], scope.cut
    monkeypatch.setattr(scope, 'cut', lambda *args: rounds.append(len(args[2])) or cut(*args))
    monkeypatch.setattr(reports, 'MAX_REPORT_BYTES', limit)
    try:
        written = report(project, tmp_path, sections=sections)
    except ExportError:
        written = None  # not even a report without matches fits
    assert len(rounds) <= 3 and rounds == sorted(rounds, reverse=True), rounds
    if written is None:
        assert rounds[-1] == 0
        return
    kept = {m['id'] for m in json.loads(written)['matches']}
    assert len(written.encode()) <= limit and kept == set(order[:len(kept)])
    # Nothing is thrown away without need: the next match would not fit, up to a small reserve.
    following = next(m for m in json.loads(whole)['matches'] if m['id'] == order[len(kept)])
    reserve = 1024 + limit // 200 + (50 * 700 if ranked else 0)
    assert len(written.encode()) + len(json.dumps(following, indent=2)) * 1.5 + reserve > limit


def test_the_appendix_goes_before_a_match_does(large, tmp_path, monkeypatch):
    size = {fmt: len(report(large, tmp_path, fmt).encode()) for fmt in ('json', 'md', 'html')}
    monkeypatch.setattr(reports, 'MAX_REPORT_BYTES', size['json'] + 1000)
    for fmt in ('md', 'html'):
        assert size[fmt] > size['json'] + 1000
        written = report(large, tmp_path, fmt)
        assert len(written.encode()) <= size['json'] + 1000
        text_only = html.unescape(written) if fmt == 'html' else written
        assert 'The JSON appendix is left out, because this report would exceed 20 MiB with it.' in text_only
        assert '"schema_version"' not in text_only
        assert len(re.findall(r'<h3>|^### ', written, re.M)) == len(large.matches)  # every match is still there
    assert json.loads(report(large, tmp_path))['truncated'] == []


@pytest.mark.parametrize('version', VERSIONS)
def test_the_refusal_with_code_names_a_step_that_works(large, tmp_path, monkeypatch, version):
    monkeypatch.setattr(reports, 'MAX_REPORT_BYTES', len(report(large, tmp_path).encode()) * 9 // 10)
    with pytest.raises(ExportError, match=r'^PT-EXPORT(-SIZE)?: report exceeds 20 MiB; .*without function code') as refused:
        report(large, tmp_path, version=version, include_code=True)
    assert 'findings' not in str(refused.value)  # this project has none to select
    assert report(large, tmp_path, include_code=False)


def test_an_unticked_evidence_section_brings_no_rows_back(large, tmp_path):
    ids = sorted(m.id for m in large.matches)
    vm = ExportViewModel(large, evidence([(i, 'agreement') for i in ids]))
    vm.set_contract(1)
    vm.set_section_checked('engine_evidence', False)
    data = json.loads(report(large, tmp_path, **{k: v for k, v in vm.export_kwargs().items() if k != 'report_version'}))
    assert 'engine_evidence' not in data and vm.sections_for_export().evidence_rows == ()
