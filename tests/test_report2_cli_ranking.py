"""`patchtrace export` writes the stored change ranking that the desktop writes, or says why there is none (A-13)."""
from __future__ import annotations

import hashlib
import json

import pytest

from patchtrace import cli
from patchtrace.enrichment import pipeline
from patchtrace.enrichment.profiles import DEFAULT_PROFILE, profile_digest
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.reports import export_project
from patchtrace.sample import create_sample
from patchtrace.service import ProjectService

GENERIC = 'Change ranking not included: no current ranking was supplied to this export.'
VOLATILE = ('generated_at', 'created', 'content_digest')


@pytest.fixture(autouse=True)
def no_artifact(tmp_path_factory, monkeypatch):
    monkeypatch.setattr('patchtrace.calibration.artifact.BUNDLED_DIR', tmp_path_factory.mktemp('nocal'))


@pytest.fixture
def root(tmp_path):
    create_sample(tmp_path / 'p').close()
    return tmp_path / 'p'


@pytest.fixture
def ranked(root, capsys):
    assert cli.main(['rank', str(root)]) == 0
    capsys.readouterr()
    return root


def export(capsys, root, tmp_path, version: int, *extra) -> tuple[dict, list[str], str]:
    """(report, warnings of the envelope, text printed without --json)."""
    out = tmp_path / 'cli.json'
    argv = ['export', str(root), '--report-version', str(version), '--out', str(out), *extra]
    assert cli.main([*argv, '--json']) == 0
    warnings = json.loads(capsys.readouterr().out)['warnings']
    assert cli.main(argv) == 0
    printed = capsys.readouterr()
    return json.loads(out.read_text(encoding='utf-8')), warnings, printed.out + printed.err


def ranking_lines(report: dict) -> list[str]:
    return [u for u in report.get('unknowns', []) if 'ranking' in u.lower()]


@pytest.mark.parametrize('version', [1, 2])
def test_the_current_ranking_is_exported_like_the_desktop_does(ranked, tmp_path, capsys, version):
    report, warnings, _ = export(capsys, ranked, tmp_path, version)
    with ProjectService.open(ranked) as service:
        result, _sets, _reason = pipeline.load_default(EnrichmentStore(service.store), service.project)
        desktop = {'ranking': result.model_dump(mode='json'), 'stale': False,
                   'profile': {'name': DEFAULT_PROFILE.name, 'digest': profile_digest(DEFAULT_PROFILE)}}
        export_project(service.project, 'json', tmp_path / 'gui.json', enrichment=desktop, report_version=version)
    expected = json.loads((tmp_path / 'gui.json').read_text(encoding='utf-8'))
    assert report['change_ranking'] == expected['change_ranking'] and report['change_ranking']['entries']
    assert warnings == [] and ranking_lines(report) == []
    if version == 2:
        assert 'change_ranking' in report['sections_present']


@pytest.mark.parametrize('version', [1, 2])
def test_a_stale_ranking_is_not_exported_and_the_reason_is_given(ranked, tmp_path, capsys, version):
    with ProjectService.open(ranked) as service:
        match = next(m for m in service.project.matches if m.older and m.newer)
        service.correct_match(match.id, [match.older[0].id], [match.newer[0].id], 'modified', 'checked')
    report, warnings, printed = export(capsys, ranked, tmp_path, version)
    reason = 'change_ranking: Stored ranking is stale (project changed). Rank changes again.'
    assert report['change_ranking'] is None and warnings == [reason] and reason in printed
    assert ranking_lines(report) == ([GENERIC, reason] if version == 2 else [])


def test_a_ranking_of_another_profile_is_named_not_exported(root, tmp_path, capsys):
    assert cli.main(['rank', str(root), '--disable', 'BND']) == 0
    capsys.readouterr()
    report, warnings, _ = export(capsys, root, tmp_path, 2)
    assert report['change_ranking'] is None
    assert warnings == ['change_ranking: the stored rankings use other settings than the default profile; none is exported.']
    assert ranking_lines(report) == [GENERIC, *warnings]


def test_an_unreadable_ranking_does_not_stop_the_export(ranked, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(pipeline, 'load_default', lambda *_a: (_ for _ in ()).throw(ValueError('C:/Users/Qmary/x')))
    report, warnings, _ = export(capsys, ranked, tmp_path, 2)
    assert report['change_ranking'] is None and 'Qmary' not in json.dumps(report)
    assert warnings == ['change_ranking: the stored ranking could not be read (ValueError); it is left out.']


def state(root) -> dict:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*') if p.is_file() and p.name != '.patchtrace.lock'}


@pytest.mark.parametrize('version', [1, 2])
def test_the_export_writes_nothing_to_the_project(root, tmp_path, capsys, version):
    with ProjectService.open(root) as service:
        assert not service.store.connection.execute("SELECT 1 FROM sqlite_master WHERE name LIKE 'enrichment%'").fetchone()
    before = state(root)
    report, warnings, _ = export(capsys, root, tmp_path, version)
    assert state(root) == before  # no enrichment table appears
    assert report['change_ranking'] is None and warnings == []
    assert ranking_lines(report) == ([GENERIC] if version == 2 else [])
    assert cli.main(['rank', str(root)]) == 0
    capsys.readouterr()
    before = state(root)
    export(capsys, root, tmp_path, version)
    assert state(root) == before


def test_the_ranking_follows_the_selected_finding(ranked, tmp_path, capsys):
    with ProjectService.open(ranked) as service:
        finding = service.project.interpretations[0].findings[0]
    report, _, _ = export(capsys, ranked, tmp_path, 2, '--finding', finding.id)
    assert [e['match_id'] for e in report['change_ranking']['entries']] == finding.match_ids
