"""A report without analyst notes holds no analyst free text at all (SPEC-50 section 3, amendment A-6).

The analyst writes free text in four places: notes and bookmarks, a finding's conclusion, and the reason of a manual
correction. The reason is stored twice, as an annotation and as `FunctionMatch.reason`; the second copy used to reach a
report that said `notes: false`. Hermetic, on the synthetic sample project."""
from __future__ import annotations

import json

import pytest

from patchtrace import cli
from patchtrace.report2.inputs import RedactionProfile
from patchtrace.reports import WITHHELD_REASON
from patchtrace.sample import create_sample
from patchtrace.service import ProjectService

WRITTEN = {'reason': 'ZQREASON client Zorblatt asked for this pairing', 'note': 'ZQNOTE call Zorblatt first',
           'bookmark': 'ZQBOOKMARK Zorblatt evidence', 'conclusion': 'ZQCONCLUSION Zorblatt is affected'}
SHARE = {'report_version': 2, 'redaction': RedactionProfile.share()}
WITHOUT_NOTES = {'v1': {'include_notes': False}, 'v2': {'include_notes': False, 'report_version': 2},
                 'v1-code': {'include_notes': False, 'include_code': True},
                 'v2-code': {'include_notes': False, 'include_code': True, 'report_version': 2},
                 'share': SHARE, 'share-asked-for-notes': {'include_notes': True, 'include_code': True, **SHARE}}


@pytest.fixture(autouse=True)
def no_artifact(tmp_path_factory, monkeypatch):
    monkeypatch.setattr('patchtrace.calibration.artifact.BUNDLED_DIR', tmp_path_factory.mktemp('nocal'))


def annotated(service) -> ProjectService:
    """All four kinds of analyst text on one project; the correction is applied first, because it makes others stale."""
    match = next(m for m in service.project.matches if m.older and m.newer)
    service.correct_match(match.id, [match.older[0].id], [match.newer[0].id], 'modified', WRITTEN['reason'])
    service.annotate(match.id, WRITTEN['note'])
    service.annotate(match.id, WRITTEN['bookmark'], kind='bookmark')
    service.review_finding(service.project.interpretations[0].findings[0].id, 'accepted', WRITTEN['conclusion'])
    return service


def exported(service, tmp_path, fmt: str, **options) -> str:
    out = tmp_path / f'r.{fmt}'
    service.export_report(fmt, out, **options)
    return out.read_text(encoding='utf-8')


@pytest.mark.parametrize('fmt', ['json', 'md', 'html'])
@pytest.mark.parametrize('options', WITHOUT_NOTES.values(), ids=WITHOUT_NOTES)
def test_a_report_without_notes_holds_no_analyst_text(tmp_path, fmt, options):
    with annotated(create_sample(tmp_path / 'p')) as service:
        written = exported(service, tmp_path, fmt, **options)
        with_notes = exported(service, tmp_path, fmt, report_version=options.get('report_version', 1))
    assert [kind for kind, text in WRITTEN.items() if text.split()[0] in written] == []
    assert 'Zorblatt' not in written
    assert [kind for kind, text in WRITTEN.items() if text.split()[0] not in with_notes] == []  # not a vacuous scan


@pytest.mark.parametrize('version', [1, 2])
def test_a_withheld_reason_is_stated_and_the_correction_stays_visible(tmp_path, version):
    with annotated(create_sample(tmp_path / 'p')) as service:
        data = json.loads(exported(service, tmp_path, 'json', include_notes=False, report_version=version))
    (match,) = [m for m in data['matches'] if m['manual']]
    assert match['reason'] == WITHHELD_REASON == 'analyst correction (reason withheld)'
    assert (match['quality'], match['match_types'], match['category']) == ('analyst override', ['manual'], 'modified')


def test_the_reason_of_a_match_that_is_no_correction_stays(tmp_path):
    """An import's abstention note (A-32) is tool text, not analyst text."""
    with create_sample(tmp_path / 'p') as service:
        service.project.matches[0].reason = 'more than one newer function has this address'
        service.save()
        data = json.loads(exported(service, tmp_path, 'json', include_notes=False))
    assert {m['reason'] for m in data['matches'] if not m['manual']} >= {'more than one newer function has this address'}


def test_a_correction_that_was_imported_is_withheld_as_well(tmp_path, capsys):
    annotated(create_sample(tmp_path / 'p')).close()
    create_sample(tmp_path / 'fresh').close()
    document = tmp_path / 'corrections.json'
    assert cli.main(['corrections', 'export', str(tmp_path / 'p'), '--out', str(document)]) == 0
    assert cli.main(['corrections', 'import', str(tmp_path / 'fresh'), str(document)]) == 0
    capsys.readouterr()
    with ProjectService.open(tmp_path / 'fresh') as service:
        assert [m.reason for m in service.project.matches if m.manual] == [WRITTEN['reason']]
        written = exported(service, tmp_path, 'json', **SHARE)
    assert 'Zorblatt' not in written and WITHHELD_REASON in written
