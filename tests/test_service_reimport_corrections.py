"""A new result replaces every relation: the manual corrections and reviews on them are saved first, never applied.

docs/specs/manual-corrections-exchange.md section 9. Evidence class: hermetic, on the synthetic sample project; no
analysis engine runs.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from patchtrace import cli
from patchtrace import corrections_exchange as exchange
from patchtrace.persistence import ProjectStore
from patchtrace.sample import sample_diff
from patchtrace.service import ProjectService

NOTE = 'the analyst compared both bodies'


def state(project):
    return (sorted((m.category, m.reason, tuple(f.address for f in m.older), tuple(f.address for f in m.newer))
                   for m in project.matches if m.manual),
            sorted((m.review, tuple(f.address for f in m.older), tuple(f.address for f in m.newer))
                   for m in project.matches if m.review != 'unreviewed'))


def files(root):
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob('*')
            if p.is_file() and p.name not in {'.patchtrace.lock', 'project.sqlite3'}}


def stored(root):
    with ProjectStore(root) as store:
        return store.snapshot_sha256(), store.load(recover_interrupted=False)


@pytest.fixture
def corrected(tmp_path):
    """The sample project with one manual relation and one accepted relation, and its own result as a file."""
    with ProjectService.sample(tmp_path / 'project') as service:
        read = next(m for m in service.project.matches if m.older and m.older[0].name == 'read_item')
        service.correct_match(read.id, [read.older[0].id], [read.newer[0].id], 'unchanged', NOTE)
        other = next(m for m in service.project.matches if m.older and m.older[0].name == 'get_version')
        service.review_match(other.id, 'accepted')
        raw = tmp_path / 'result.json'
        raw.write_text(json.dumps(sample_diff(service.project)), encoding='utf-8')
        yield service, raw


def test_the_state_a_new_result_would_replace_is_known_in_advance(corrected):
    service, _ = corrected
    before = service.project.model_copy(deep=True)
    at_risk = service.superseded_by_import()
    assert (at_risk.corrections, at_risk.reviewed_matches, at_risk.path, at_risk.sha256) == (1, 1, None, None)
    assert service.project == before


def test_a_reimport_saves_the_corrections_and_reviews_and_applies_none(corrected):
    service, raw = corrected
    service.review_match(next(m.id for m in service.project.matches if m.manual), 'needs-review')
    before = state(service.project)
    saved = service.import_diff(raw)
    run = service.project.runs[-1]
    assert (saved.corrections, saved.reviewed_matches) == (1, 2)  # one relation is corrected and reviewed
    assert saved.path == f'runs/{run.id}/superseded-corrections.json'
    path = service.root / saved.path
    assert hashlib.sha256(path.read_bytes()).hexdigest() == saved.sha256
    assert state(service.project) == ([], [])  # preserved, not carried forward
    assert service.superseded_by_import() is None
    document = exchange.read_document(path)
    assert document.contract == 'corrections-exchange/1' and [c.note for c in document.corrections] == [NOTE]
    plan = exchange.plan_import(service, document)
    assert exchange.commit(service, plan) is True
    assert state(service.project) == before
    assert path.stat().st_mode & 0o222 == 0
    assert not list(path.parent.glob('.*'))


def test_the_saved_document_travels_with_a_backup(corrected, tmp_path):
    service, raw = corrected
    saved = service.import_diff(raw)
    copy = service.backup(tmp_path / 'copy')
    assert (copy / saved.path).read_bytes() == (service.root / saved.path).read_bytes()


def test_apply_analysis_reports_the_saved_document_too(corrected):
    from patchtrace.models import AnalysisRun
    service, raw = corrected
    saved = service.apply_analysis(raw, AnalysisRun(status='completed', backend='synthetic', backend_version='1'))
    assert (service.root / saved.path).is_file()


def test_nothing_is_written_when_no_relation_carries_analyst_state(tmp_path):
    with ProjectService.sample(tmp_path / 'project') as service:
        raw = tmp_path / 'result.json'
        raw.write_text(json.dumps(sample_diff(service.project)), encoding='utf-8')
        assert service.superseded_by_import() is None
        assert service.import_diff(raw) is None
        assert not list(service.root.rglob('superseded-corrections.json'))


def test_a_finding_review_stays_in_the_project_and_is_not_counted_as_dropped(corrected):
    service, raw = corrected
    finding = service.project.interpretations[0].findings[0]
    service.review_finding(finding.id, 'accepted', 'checked')
    saved = service.import_diff(raw)
    kept = service.project.interpretations[0].findings[0]
    assert (kept.id, kept.review, kept.analyst_conclusion) == (finding.id, 'accepted', 'checked')
    assert exchange.read_document(service.root / saved.path).review.findings == []


def test_a_project_too_large_to_export_still_keeps_its_corrections(corrected, monkeypatch):
    """`corrections export` bounds the whole snapshot at 16 MiB; a larger project must not lose its corrections or
    become impossible to compare again, so only the document itself is bounded here."""
    service, raw = corrected

    def too_large(_project):
        raise exchange.ExchangeError('PT-CORR-LIMIT', 'the project snapshot exceeds 16 MiB')
    monkeypatch.setattr(exchange, '_project_bytes', too_large)
    assert len(exchange.read_document(service.root / service.import_diff(raw).path).corrections) == 1


@pytest.mark.parametrize('failure', ['write', 'publish', 'foreign-file', 'contract-bound'])
def test_state_that_cannot_be_saved_refuses_the_new_result_and_loses_neither(corrected, monkeypatch, failure):
    service, raw = corrected
    prepared = service.prepare_import(raw)
    name = 'superseded-corrections.json'
    target = service.root / 'runs' / prepared.run.id / name
    before, digest = service.project.model_copy(deep=True), service.store.snapshot_sha256()
    with monkeypatch.context() as patch:
        code = 'PT-STORAGE'
        if failure == 'write':
            patch.setattr('patchtrace.service.os.fsync', lambda _fd: (_ for _ in ()).throw(OSError(28, 'No space')))
        elif failure == 'publish':
            patch.setattr('patchtrace.service.os.link', lambda *_a: (_ for _ in ()).throw(OSError(1, 'refused')))
        elif failure == 'foreign-file':
            target.write_bytes(b'not ours')
        else:
            code = 'PT-CORR-LIMIT'
            patch.setattr(exchange, 'MAX_DOCUMENT_BYTES', 64)
        with pytest.raises(ValueError, match=code) as refused:
            service.apply_import(prepared)
    assert 'current corrections and reviews' in str(refused.value)
    assert service.project == before and service.store.snapshot_sha256() == digest
    assert (service.root / prepared.run.raw_path).read_bytes() == raw.read_bytes()
    assert not list(target.parent.glob('.*'))
    if failure == 'foreign-file':
        assert target.read_bytes() == b'not ours'
        target.unlink()
    assert not target.exists()
    assert (service.root / service.apply_import(prepared).path).is_file()  # the prepared result can still be applied


@pytest.mark.parametrize('kind', [ValueError, KeyboardInterrupt])
def test_a_result_that_is_not_committed_leaves_no_document_behind(corrected, monkeypatch, kind):
    service, raw = corrected
    before, tree = service.project.model_copy(deep=True), files(service.root)
    prepared = service.prepare_import(raw)

    def refuse(_store, _project, **_options):
        assert (service.root / 'runs' / prepared.run.id / 'superseded-corrections.json').is_file()  # saved first
        raise kind('PT-STORAGE: project save failed; prior snapshot retained')
    with monkeypatch.context() as patch:
        patch.setattr(ProjectStore, 'save', refuse)
        with pytest.raises(kind):
            service.apply_import(prepared)
    assert service.project == before
    service.discard_import(prepared)
    assert files(service.root) == tree


@pytest.mark.parametrize('reload', ['works', 'fails'])
def test_a_failure_after_the_commit_keeps_the_document(corrected, monkeypatch, reload):
    service, raw = corrected
    root, real_save, real_load = service.root, ProjectStore.save, ProjectStore.load
    prepared = service.prepare_import(raw)

    def committed_then_fail(store, project, **options):
        real_save(store, project, **options)
        raise RuntimeError('deferred maintenance failed')

    def load(store, **options):
        if reload == 'fails':
            raise ValueError('PT-STORAGE: project snapshot cannot be read')
        return real_load(store, **options)
    with monkeypatch.context() as patch:
        patch.setattr(ProjectStore, 'save', committed_then_fail)
        patch.setattr(ProjectStore, 'load', load)
        with pytest.raises(RuntimeError, match='deferred maintenance'):
            service.apply_import(prepared)
    path = root / 'runs' / prepared.run.id / 'superseded-corrections.json'
    assert len(exchange.read_document(path).corrections) == 1
    service.close()
    assert [run.id for run in stored(root)[1].runs][-1] == prepared.run.id and path.is_file()


def test_import_json_names_the_count_and_the_saved_document(corrected, capsys):
    service, raw = corrected
    root = service.root
    service.close()
    assert cli.main(['project', 'import-json', str(root), str(raw), '--json']) == 0
    document = json.loads(capsys.readouterr().out)
    saved = document['result']['superseded_corrections']
    assert (saved['corrections'], saved['reviewed_matches']) == (1, 1)
    assert saved['path'] == f'runs/{document["result"]["run_id"]}/superseded-corrections.json'
    assert hashlib.sha256((root / saved['path']).read_bytes()).hexdigest() == saved['sha256']
    [warning] = document['warnings']
    assert '1 manual correction(s) and 1 reviewed relation(s)' in warning and saved['path'] in warning
    assert 'patchtrace corrections import' in warning
    assert cli.main(['corrections', 'import', str(root), str(root / saved['path']), '--json']) == 0
    imported = json.loads(capsys.readouterr().out)['result']
    assert imported['corrections']['new'] == 1 and imported['review']['matches']['new'] == 1
    assert cli.main(['project', 'import-json', str(root), str(raw)]) == 0
    printed = capsys.readouterr()
    assert printed.err.startswith('warning: 1 manual correction(s) and 1 reviewed relation(s)')
    assert 'superseded-corrections.json' in printed.err


def test_import_json_without_analyst_state_says_nothing_new(tmp_path, capsys):
    with ProjectService.sample(tmp_path / 'project') as service:
        root, raw = Path(service.root), tmp_path / 'result.json'
        raw.write_text(json.dumps(sample_diff(service.project)), encoding='utf-8')
    assert cli.main(['project', 'import-json', str(root), str(raw), '--json']) == 0
    document = json.loads(capsys.readouterr().out)
    assert document['warnings'] == [] and 'superseded_corrections' not in document['result']
