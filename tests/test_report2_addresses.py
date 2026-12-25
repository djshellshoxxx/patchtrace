"""The `urls` choice and the redaction rules reach every readable string of report/2 (SPEC-50 amendments A-7 to A-9).

Until path redaction stopped eating web addresses, no address of the snapshot survived, so nobody saw that `defanged` and
`removed` were applied to the advisory address field only. Hermetic, on the synthetic sample project."""
from __future__ import annotations

import html
import json
import re

import pytest

from patchtrace.path_redaction import MARKER
from patchtrace.report2.contracts import Advisory, Engine, EngineEvidence, EvidenceRow, Lead
from patchtrace.report2.inputs import RedactionProfile, SectionInputs
from patchtrace.reports import export_project
from patchtrace.sample import create_sample

ADDRESS = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-1234'
DEFANGED = 'hxxps://msrc[.]microsoft[.]com/update-guide/vulnerability/CVE-2024-1234'
SHOWN = {'text': ADDRESS, 'defanged': DEFANGED, 'removed': '[URL REMOVED]'}


@pytest.fixture(autouse=True)
def no_artifact(tmp_path_factory, monkeypatch):
    monkeypatch.setattr('patchtrace.calibration.artifact.BUNDLED_DIR', tmp_path_factory.mktemp('nocal'))


@pytest.fixture
def project(tmp_path):
    with create_sample(tmp_path / 'p') as service:
        run = service.project.interpretations[0]
        run.findings[0].summary = f'The guard matches {ADDRESS}.'
        run.endpoint = 'https://llm.zorblatt.internal/v1'
        match = next(m for m in service.project.matches if m.older and m.newer)
        match.newer[0].assembly = f'NOP ; {ADDRESS}'
        service.annotate(match.id, f'see ({ADDRESS}), then ftp://files.example.com/a.zip')
        yield service.project


def report(project, tmp_path, fmt='json', **options) -> str:
    out = tmp_path / f'r.{fmt}'
    export_project(project, fmt, out, report_version=2, **options)
    return out.read_text(encoding='utf-8')


def sections(match_id: str) -> SectionInputs:
    row = EvidenceRow(match_id=match_id, verdict='single-engine', tier='low', channels=[], supporting_engines=['ghidriff'],
                      contradicting_engines=[], missing_engines=[], explanation=rf'read from C:\Users\Zorblatt Ltd\r.json; {ADDRESS}')
    advisory = Advisory(kind='cve', id='CVE-2024-1234', url_text='https://bob:pw@example.com/a',
                        text='Copy the file to C:\\Windows\\Temp. password: hunter2 is the default')
    lead = Lead(lead_id='lead-1', kind='static', channels=['text'], statement='seen in /home/Zorblatt/x.c')
    return SectionInputs(engine_evidence=EngineEvidence(engines=[Engine(name='ghidriff', version='1')], rows=[row],
                                                        limitations=[r'imported from \\srv\Zorblatt\x']),
                         advisories=(advisory,), leads=(lead,), unknowns=(r'build_facts: cannot read D:\Zorblatt\a.exe',))


@pytest.mark.parametrize('mode', SHOWN)
def test_the_choice_covers_findings_and_notes_but_not_code_and_evidence(project, tmp_path, mode):
    data = json.loads(report(project, tmp_path, include_code=True, redaction=RedactionProfile('custom', mode)))
    finding = data['interpretations'][0]['findings'][0]
    assert finding['summary'] == f'The guard matches {SHOWN[mode]}.'
    note = next(a['text'] for a in data['annotations'] if a['text'].startswith('see ('))
    second = {'text': 'ftp://files.example.com/a.zip', 'defanged': 'ftp://files[.]example[.]com/a[.]zip', 'removed': '[URL REMOVED]'}
    assert note == f'see ({SHOWN[mode]}), then {second[mode]}'
    assert any(f['assembly'] == f'NOP ; {ADDRESS}' for m in data['matches'] for f in m['newer'])
    for fmt in ('md', 'html'):
        written = report(project, tmp_path, fmt, include_code=True, redaction=RedactionProfile('custom', mode))
        rows = html.unescape(re.sub(r'<[^>]+>', '|', written)) if fmt == 'html' else written
        assert re.search(r'Local paths\W+removed, except in code and evidence text', rows)
        assert bool(re.search(rf'Web addresses\W+{mode}, except in code and evidence text', rows)) is (mode != 'text')


def test_a_share_report_shows_no_live_address_and_no_provider_host(project, tmp_path):
    for fmt in ('json', 'md', 'html'):
        written = report(project, tmp_path, fmt, redaction=RedactionProfile.share())
        assert ('words after a path without quotes are removed with it, up to the end of the line; words of a '
                'relative path can remain' in written) is (fmt != 'json')
        local = report(project, tmp_path, fmt)
        assert ('without quotes the end of a path is estimated, so words of a sentence can be lost and words of '
                'a name can remain; relative paths without a leading dot stay' in local) is (fmt != 'json')
        assert 'up to the end of the line' not in local
        assert 'https:' not in written and 'zorblatt' not in written.casefold() and ', except in' not in written
    data = json.loads(report(project, tmp_path, redaction=RedactionProfile.share()))
    assert data['interpretations'][0]['findings'][0]['summary'] == f'The guard matches {DEFANGED}.'
    assert data['interpretations'][0]['endpoint'] == '[URL REMOVED]'


@pytest.mark.parametrize('profile', [RedactionProfile(), RedactionProfile.share()], ids=['local', 'share'])
def test_the_optional_sections_are_redacted_like_the_rest(project, tmp_path, profile):
    data = json.loads(report(project, tmp_path, sections=sections(project.matches[0].id), redaction=profile))
    for key in ('engine_evidence', 'leads', 'unknowns'):
        assert 'Zorblatt' not in json.dumps(data[key]) and MARKER in json.dumps(data[key]), key
    after = '' if profile.name == 'share' else f'; {SHOWN[profile.urls]}'  # share: the rest of the line goes too
    assert data['engine_evidence']['rows'][0]['explanation'] == f'read from {MARKER}{after}'
    (advisory,) = data['advisories']
    assert advisory['url_text'] == '[CREDENTIAL URL REDACTED]'
    assert advisory['text'] == 'Copy the file to C:\\Windows\\Temp. [REDACTED] is the default'  # vendor text keeps its paths
    assert ('removed, except in advisory text' in report(project, tmp_path, 'md', sections=sections(project.matches[0].id), redaction=profile))
    counted = data['redaction']['rules_applied']
    assert counted['credential'] >= 1 and counted['credential-url'] == 1 and counted['path'] >= 4
