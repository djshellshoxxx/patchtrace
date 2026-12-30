"""A CVE that the current revision of an advisory no longer lists is unknown, not affected or fixed (KBF-03 spec s5,
KBB-03, audit C-03 on the explain path).

Written red against the pre-fix builder, which dropped the documents that do not list the CVE before it computed
supersession. Real import -> store -> explain path over SYNTHETIC fixtures; the older revision stays visible as
superseded evidence."""
from __future__ import annotations

import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

from patchtrace import cli
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.intelligence.contracts import ArtifactIdentity, IntelligenceReport
from patchtrace.intelligence.csaf.identity import project_identities
from patchtrace.intelligence.explain import build_report
from patchtrace.intelligence.storage import AdvisoryStore
from patchtrace.pilot.sources.advisory import context_from_report
from patchtrace.service import ProjectService

FIXTURES = Path(__file__).parent / 'fixtures' / 'csaf'
CVE, OTHER = 'CVE-2099-10001', 'CVE-2099-10002'
REV1 = (FIXTURES / 'synthetic-advisory-rev1.json').read_bytes()
REV2 = (FIXTURES / 'synthetic-advisory-rev2.json').read_bytes()
VEX = (FIXTURES / 'synthetic-vex.json').read_bytes()


def edited(raw: bytes, *, drop: str | None = None, **tracking) -> bytes:
    """A variant of a fixture without the CVE ``drop`` and with other ``document.tracking`` values."""
    doc = json.loads(raw)
    doc['vulnerabilities'] = [v for v in doc['vulnerabilities'] if v['cve'] != drop]
    doc['document']['tracking'].update(tracking)
    return json.dumps(doc).encode()


WITHDRAWN = edited(REV2, drop=CVE)  # revision 2 of the same tracking id, released later, without the CVE


@pytest.fixture
def project(tmp_path):
    with ProjectService.sample(tmp_path / 'case') as service:
        yield service, AdvisoryStore(service.root, EnrichmentStore(service.store), service.project.id,
                                     service.project.revision)


def add(store: AdvisoryStore, *documents: bytes) -> None:
    for day, raw in enumerate(documents, start=1):
        store.add(raw, origin='local-import', uri=None, file_name='advisory.json',
                  retrieved_at=f'2099-03-0{day}T00:00:00Z')


def identities(service):
    return project_identities(service.project.artifacts, service.root)


def sides(report: IntelligenceReport) -> tuple[str, str]:
    return report.applicability.older.resolution, report.applicability.newer.resolution


def check_withdrawn(report: IntelligenceReport) -> None:
    """Unknown on both sides, with the older revision still shown and every statement of it marked superseded."""
    sha1 = hashlib.sha256(REV1).hexdigest()
    assert sides(report) == ('unknown', 'unknown')
    assert {report.applicability.older.assessment, report.applicability.newer.assessment} == {'unknown'}
    assert any(f'no longer lists {CVE}' in line and 'superseded' in line for line in report.limitations)
    assert [(s.source.sha256, s.superseded) for s in report.sources] == [(sha1, True)]
    assert report.facts[0].source_id == sha1 and report.applicability.superseded_sources == (sha1,)
    shown = (*report.applicability.older.statuses, *report.applicability.newer.statuses)
    assert {e.status for e in shown} == {'known_affected', 'fixed'} and all(e.superseded for e in shown)


def test_a_newer_revision_without_the_cve_supersedes_the_older_claim(project):
    service, store = project
    add(store, REV1)
    before = build_report(CVE, store.advisories()[0], *identities(service))
    assert sides(before) == ('affected', 'fixed')
    add(store, WITHDRAWN)
    advisories, warnings = store.advisories()
    report = build_report(CVE, advisories, *identities(service))
    assert warnings == [] and len(advisories) == 2
    check_withdrawn(report)
    assert any('revision 2 no longer lists' in line for line in report.limitations)  # the current revision is named
    assert build_report(CVE, list(reversed(advisories)), *identities(service)) == report


def test_the_stored_flag_is_enough_when_only_the_listing_documents_are_given(project):
    service, store = project
    add(store, REV1, WITHDRAWN)
    listing, _ = store.for_cve(CVE)
    assert [a.superseded for a in listing] == [True]
    check_withdrawn(build_report(CVE, listing, *identities(service)))


def test_a_stale_stored_flag_does_not_revive_the_older_claim(project):
    service, store = project
    add(store, REV1, WITHDRAWN)
    stale = [dataclasses.replace(a, superseded=False) for a in store.advisories()[0]]
    check_withdrawn(build_report(CVE, stale, *identities(service)))


def test_the_cwe_guidance_of_a_withdrawn_entry_is_called_out(project):
    service, store = project
    line = f'no current stored document lists {CVE}; its CWE profile, hypotheses and anchors come from superseded ' \
           'revisions only'
    add(store, REV1)
    assert line not in build_report(CVE, store.advisories()[0], *identities(service)).limitations
    add(store, WITHDRAWN)
    report = build_report(CVE, store.advisories()[0], *identities(service))
    assert line in report.limitations
    (note,) = [u for u in report.unknowns if f'no longer lists {CVE}' in u]
    assert note.startswith('PT-SYNTH_CVE-2099-10001 revision 1: ') and 'superseded evidence' in note


def test_a_cve_the_current_revision_still_lists_keeps_its_status(project):
    service, store = project
    add(store, REV1, WITHDRAWN)
    older, newer = (ArtifactIdentity(side=side, sha256=digit * 64, asserted_product_ids=(pid,),
                                     facts_state='verified-bytes')
                    for side, digit, pid in (('older', 'e', 'PT-200-1'), ('newer', 'f', 'PT-200-2')))
    report = build_report(OTHER, store.advisories()[0], older, newer)
    assert sides(report) == ('affected', 'fixed') and [s.superseded for s in report.sources] == [True, False]
    assert not any('no longer lists' in line for line in (*report.limitations, *report.unknowns))


def test_a_later_revision_that_lists_the_cve_again_is_current(project):
    service, store = project
    again = edited(REV1, version='3', current_release_date='2099-03-01T08:00:00.000Z', revision_history=[
        {'number': str(n), 'date': date, 'summary': 'Synthetic revision.'}
        for n, date in ((1, '2099-01-10T08:00:00.000Z'), (2, '2099-02-14T08:00:00.000Z'),
                        (3, '2099-03-01T08:00:00.000Z'))])
    add(store, REV1, WITHDRAWN, again)
    report = build_report(CVE, store.advisories()[0], *identities(service))
    assert sides(report) == ('affected', 'fixed')
    assert [(s.source.revision, s.superseded) for s in report.sources] == [('1', True), ('3', False)]


def test_a_document_of_another_advisory_without_the_cve_changes_nothing(project):
    service, store = project
    add(store, REV1)
    alone = build_report(CVE, store.advisories()[0], *identities(service))
    add(store, edited(REV2, drop=CVE, id='PT-SYNTH-OTHER'))
    advisories, _ = store.advisories()
    assert len(advisories) == 2 and build_report(CVE, advisories, *identities(service)) == alone


def test_a_current_vex_statement_is_not_superseded_by_the_withdrawal(project):
    service, store = project
    add(store, REV1, WITHDRAWN, VEX)
    report = build_report(CVE, store.advisories()[0], *identities(service))
    current = [s.source.tracking_id for s in report.sources if not s.superseded]
    assert current == ['PT-SYNTH-VEX_CVE-2099-10001']
    statuses = (*report.applicability.older.statuses, *report.applicability.newer.statuses)
    assert {e.superseded for e in statuses if e.tracking_id == 'PT-SYNTH_CVE-2099-10001'} == {True}
    assert {e.superseded for e in statuses if e.tracking_id == 'PT-SYNTH-VEX_CVE-2099-10001'} <= {False}
    assert not any('no current stored document lists' in line for line in report.limitations)


def test_the_leads_gate_does_not_apply_a_withdrawn_cve(project):
    service, store = project
    add(store, REV1)
    assert context_from_report(build_report(CVE, store.advisories()[0], *identities(service))).gate == 'applies'
    add(store, WITHDRAWN)
    assert context_from_report(build_report(CVE, store.advisories()[0], *identities(service))).gate == 'unverified'


def test_explain_command_reports_unknown_and_exports_the_superseded_evidence(project, tmp_path, capsys):
    service, store = project
    add(store, REV1, WITHDRAWN)
    root, export = service.root, tmp_path / 'report.md'
    service.close()
    argv = ['intelligence', 'explain', str(root), '--cve', CVE]
    assert cli.main([*argv, '--json', '--export', str(export)]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc['status'] == 'complete' and doc['warnings'] == []
    report = IntelligenceReport.model_validate_json(json.dumps(doc['result']['report']))
    check_withdrawn(report)
    assert any('revision 2 no longer lists' in line for line in report.limitations)
    text = export.read_text(encoding='utf-8')
    assert 'no longer lists' in text and 'superseded' in text
    assert cli.main(argv) == 0
    out = capsys.readouterr().out
    assert out.count('resolution: unknown') == 2 and '1 stored source(s), 0 current' in out
    assert 'resolution: affected' not in out and 'resolution: fixed' not in out


def test_explain_command_has_no_result_for_a_cve_that_no_document_lists(project, capsys):
    service, store = project
    add(store, WITHDRAWN)
    root = service.root
    service.close()
    assert cli.main(['intelligence', 'explain', str(root), '--cve', CVE]) == 4
    assert f'no stored advisory lists {CVE}' in capsys.readouterr().out
