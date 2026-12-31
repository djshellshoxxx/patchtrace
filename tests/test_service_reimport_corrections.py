"""A new result replaces every relation: the manual corrections and reviews on them are saved first, never applied.

docs/specs/manual-corrections-exchange.md section 9. Evidence class: hermetic, on the synthetic sample project; no
analysis engine runs.
"""
from __future__ import annotations

import copy
import hashlib
import json
import shutil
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


def grouped(project, address='180001000'):
    """The sample result with `read_item` matched to two newer functions: normalization abstains on that group and
    creates its three relations as `needs-review` itself (SPEC-31 A-32)."""
    raw = sample_diff(project)
    first = raw['functions']['modified'][0]
    first['old']['address'] = address
    second = copy.deepcopy(first)
    second['new'] |= {'name': 'read_item_fast', 'fullname': 'read_item_fast', 'address': '180001900'}
    raw['functions']['modified'].append(second)
    return raw


@pytest.fixture
def abstained(tmp_path):
    """A project whose current result has a one-to-many group and that no analyst has touched."""
    def write(raw):
        path = tmp_path / 'grouped.json'
        path.write_text(json.dumps(raw), encoding='utf-8')
        return path
    with ProjectService.sample(tmp_path / 'project') as service:
        service.import_diff(write(grouped(service.project)))
        assert sorted(m.review for m in service.project.matches if m.category == 'ambiguous') == ['needs-review'] * 3
        yield service, write


def row(service, name, side='older'):
    return next(m for m in service.project.matches if any(f.name == name for f in getattr(m, side)))


def test_the_marks_normalization_sets_on_a_one_to_many_group_are_not_analyst_reviews(abstained, capsys):
    service, write = abstained
    assert service.superseded_by_import() is None
    raw = write(grouped(service.project))
    assert service.import_diff(raw) is None
    root = service.root
    service.close()
    assert cli.main(['project', 'import-json', str(root), str(raw), '--json']) == 0
    document = json.loads(capsys.readouterr().out)
    assert document['warnings'] == [] and 'superseded_corrections' not in document['result']
    assert not list(root.rglob('superseded-corrections.json'))


def test_a_correction_is_restored_although_the_new_result_no_longer_has_the_group(abstained, capsys):
    service, write = abstained
    version = row(service, 'get_version')
    service.correct_match(version.id, [version.older[0].id], [version.newer[0].id], 'unchanged', NOTE)
    before = state(service.project)[0]
    saved = service.import_diff(write(sample_diff(service.project)))
    assert (saved.corrections, saved.reviewed_matches) == (1, 0)
    root = service.root
    service.close()
    assert cli.main(['corrections', 'import', str(root), str(root / saved.path), '--json']) == 0, capsys.readouterr()
    assert state(stored(root)[1]) == (before, [])


def test_a_group_the_contract_cannot_hold_does_not_refuse_a_new_result(abstained):
    """Nothing of the analyst's is on the relations, so there is nothing to save and nothing to refuse."""
    service, write = abstained
    raw = write(grouped(service.project, address='0' * 78 + '180001000'))
    assert service.import_diff(raw) is None
    assert any(len(f.address) > 64 for m in service.project.matches for f in m.older)
    assert service.import_diff(raw) is None


def test_reviews_the_analyst_set_on_a_group_and_elsewhere_still_count(abstained):
    service, write = abstained
    service.review_match(row(service, 'read_item').id, 'accepted')
    service.review_match(row(service, 'read_item_fast', 'newer').id, 'rejected')
    service.review_match(row(service, 'get_version').id, 'needs-review')
    mine = [m for m in service.project.matches if m.review != 'unreviewed'
            and m.id != row(service, 'read_item', 'newer').id]
    assert service.superseded_by_import().reviewed_matches == len(mine) == 3
    saved = service.import_diff(write(grouped(service.project)))
    document = exchange.read_document(service.root / saved.path)
    assert sorted(m.status for m in document.review.matches) == ['accepted', 'needs-review', 'rejected']
    assert exchange.commit(service, exchange.plan_import(service, document)) is True
    assert row(service, 'read_item').review == 'accepted'
    assert row(service, 'read_item_fast', 'newer').review == 'rejected'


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


@pytest.mark.parametrize('marked', ['reviewed', 'corrected'])
def test_a_refusal_names_the_relation_and_what_unblocks_it(tmp_path, marked):
    with ProjectService.sample(tmp_path / 'project') as service:
        result = sample_diff(service.project)
        result['functions']['deleted'][0] |= {'address': '0' * 78 + '180001400', 'fullname': 'dump\u202e\n' + 'x' * 500}
        raw = tmp_path / 'result.json'
        raw.write_text(json.dumps(result), encoding='utf-8')
        service.import_diff(raw)
        dump = next(m for m in service.project.matches if m.category == 'removed')
        if marked == 'reviewed':
            service.review_match(dump.id, 'accepted')
        else:
            service.correct_match(dump.id, [dump.older[0].id], [], 'unmatched', NOTE)
        with pytest.raises(ValueError, match='PT-CORR-LIMIT') as refused:
            service.import_diff(raw)
        text = str(refused.value)
        assert dump.id in text and 'dump\\u202e\\x0ax' in text and text.isprintable() and len(text) < 600
        assert 'undo the correction' in text and 'set the review back to unreviewed' in text
        if marked == 'reviewed':
            service.review_match(dump.id, 'unreviewed')
        else:
            [record] = [a for a in service.project.annotations if a.kind == 'match-override' and not a.stale]
            service.restore_match_override(record.id)
        assert service.import_diff(raw) is None


@pytest.mark.parametrize('alone', [True, False], ids=['only-function', 'one-of-two'])
def test_the_advice_unblocks_an_older_correction_of_a_function_the_document_cannot_hold(tmp_path, alone):
    """An address over 64 characters stays with its function, so repeating the correction does not help, and undo
    reaches only the latest correction. What the refusal says must still lead out of it."""
    with ProjectService.sample(tmp_path / 'project') as service:
        result = sample_diff(service.project)
        long = '0' * 78 + '180001400'
        function = result['functions']['deleted'][0] if alone else result['functions']['modified'][0]['old']
        function['address'] = long
        raw = tmp_path / 'result.json'
        raw.write_text(json.dumps(result), encoding='utf-8')
        service.import_diff(raw)
        name = function['name']

        def correct(name, category='unchanged'):
            match = row(service, name)
            service.correct_match(match.id, [f.id for f in match.older], [f.id for f in match.newer], category, NOTE)

        def refused():
            with pytest.raises(ValueError, match='PT-CORR-LIMIT') as error:
                service.import_diff(raw)
            assert row(service, name).id in str(error.value)
            return str(error.value)
        category = 'removed' if alone else 'modified'
        correct(name, category)
        correct('get_version')
        advice = refused()
        assert 'undo the correction if it is the latest and replaced no earlier one' in advice
        assert 'correct the relation again with other functions than the one that does not fit' in advice
        assert 'or correct the relation again)' not in advice
        correct(name, category)  # the same functions again: the former advice, and the reason it is gone
        assert refused() == advice
        [record] = [a for a in service.project.annotations if a.kind == 'match-override' and not a.stale]
        service.restore_match_override(record.id)  # the latest one, but it replaced an earlier correction
        assert refused() == advice
        match, other = row(service, name), row(service, 'get_version') if alone else row(service, name)
        older = [f.id for f in other.older if f.address != long]
        service.correct_match(match.id, older, [f.id for f in other.newer], 'unchanged' if older else 'unmatched', NOTE)
        assert (row(service, name).category, row(service, name).manual) == ('unmatched', False)
        saved = service.import_diff(raw)
        document = exchange.read_document(service.root / saved.path)
        assert [c.note for c in document.corrections] == [NOTE] * saved.corrections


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


def large_result(project, code_bytes, extra=6):
    """The sample result with `extra` more function pairs and one body of `code_bytes`."""
    raw = sample_diff(project)
    version = raw['functions']['modified'][1]
    for number in range(extra):
        pair = copy.deepcopy(version)
        for side, base in (('old', 0x180010000), ('new', 0x180020000)):
            pair[side] |= {'name': f'extra_{number}', 'fullname': f'extra_{number}', 'address': f'{base + 16 * number:x}'}
        raw['functions']['modified'].append(pair)
    raw['functions']['added'][0]['code'] = 'x' * code_bytes
    return raw


@pytest.fixture
def analysed(tmp_path):
    """A closed project of a given size: two corrected relations, six accepted ones, and a new result as a file."""
    def make(code_bytes):
        raw = tmp_path / 'result.json'
        with ProjectService.sample(tmp_path / 'project') as service:
            raw.write_text(json.dumps(large_result(service.project, 0)), encoding='utf-8')
            service.import_diff(raw)
            for name in ('read_item', 'get_version'):
                match = row(service, name)
                service.correct_match(match.id, [match.older[0].id], [match.newer[0].id], 'unchanged', NOTE)
            for number in range(6):
                service.review_match(row(service, f'extra_{number}').id, 'accepted')
            raw.write_text(json.dumps(large_result(service.project, code_bytes)), encoding='utf-8')
            return service.root, raw, state(service.project)
    return make


def import_in_parts(root, path, tmp_path, capsys):
    """What the warning advises: edited copies with fewer entries, corrections before reviews."""
    whole = json.loads(path.read_text(encoding='ascii'))
    reviews = whole['review'].pop('matches')
    parts = [{**whole, 'review': {'findings': [], 'matches': []}},
             {**whole, 'corrections': [], 'review': {'findings': [], 'matches': reviews}}]
    for number, part in enumerate(parts):
        edited = tmp_path / f'part-{number}.json'
        edited.write_text(json.dumps(part), encoding='ascii')
        assert cli.main(['corrections', 'import', str(root), str(edited)]) == 0, capsys.readouterr()


def test_the_warning_of_a_mid_size_project_says_the_file_has_to_be_imported_in_parts(analysed, tmp_path, capsys):
    """9 MiB of project text leave 64 MiB of planning work for 7 entries; the file has 8 (section 4)."""
    root, raw, before = analysed(9 * 1024 * 1024)
    assert cli.main(['project', 'import-json', str(root), str(raw), '--json']) == 0
    envelope = json.loads(capsys.readouterr().out)
    [warning], path = envelope['warnings'], root / envelope['result']['superseded_corrections']['path']
    assert cli.main(['corrections', 'import', str(root), str(path)]) == 2  # what the warning is about
    assert 'PT-CORR-LIMIT' in capsys.readouterr().err
    assert 'cannot apply that file as it stands' in warning and f'PROJECT/{envelope["result"]["run_id"]}' not in warning
    assert 'at most 7 entries' in warning and 'the file has 8' in warning
    assert 'corrections before reviews' in warning and 'saved in runs/' in warning
    assert 'repeat by hand an entry that is refused alone' in warning
    import_in_parts(root, path, tmp_path, capsys)
    assert state(stored(root)[1]) == before


def test_the_warning_of_a_project_over_the_snapshot_bound_says_that_no_import_is_accepted(analysed, tmp_path, capsys):
    root, raw, _ = analysed(17 * 1024 * 1024)
    assert cli.main(['project', 'import-json', str(root), str(raw), '--json']) == 0
    envelope = json.loads(capsys.readouterr().out)
    [warning], path = envelope['warnings'], root / envelope['result']['superseded_corrections']['path']
    assert 'does not accept a project snapshot over 16 MiB' in warning and 'by hand' in warning
    assert 'saved in runs/' in warning and 'at most' not in warning and 'PROJECT/' not in warning
    one = json.loads(path.read_text(encoding='ascii')) | {'review': None}
    one['corrections'] = one['corrections'][:1]
    edited = tmp_path / 'one.json'
    edited.write_text(json.dumps({k: v for k, v in one.items() if v is not None}), encoding='ascii')
    for document in (path, edited):  # not even one entry
        assert cli.main(['corrections', 'import', str(root), str(document)]) == 2
        assert 'PT-CORR-LIMIT' in capsys.readouterr().err
    match = next(m for m in stored(root)[1].matches if m.older and m.older[0].name == 'extra_0')
    assert cli.main(['review', 'match', str(root), '--match', match.id, '--status', 'accepted']) == 0  # by hand


def test_the_printed_command_names_the_way_out_when_the_import_is_refused_for_growth(analysed, tmp_path, monkeypatch,
                                                                                    capsys):
    """The capacity is an upper bound: applied corrections make the project larger. A file with exactly that many
    entries gets the command, so the warning also has to say what a refusal of that command calls for."""
    root, raw, before = analysed(1024)
    probe = tmp_path / 'probe'
    shutil.copytree(root, probe)
    assert cli.main(['project', 'import-json', str(probe), str(raw)]) == 0
    monkeypatch.setattr(exchange, 'MAX_IMPORT_WORK_BYTES', 8 * len(exchange._project_bytes(stored(probe)[1])) + 256)
    capsys.readouterr()
    assert cli.main(['project', 'import-json', str(root), str(raw), '--json']) == 0
    envelope = json.loads(capsys.readouterr().out)
    [warning], saved = envelope['warnings'], envelope['result']['superseded_corrections']['path']
    assert exchange.import_capacity(stored(root)[1]) == 8
    assert warning.endswith(f'patchtrace corrections import PROJECT PROJECT/{saved}')
    assert cli.main(['corrections', 'import', str(root), str(root / saved)]) == 2
    assert 'PT-CORR-LIMIT' in capsys.readouterr().err
    assert 'if that is refused with PT-CORR-LIMIT, import edited copies with fewer entries each' in warning
    import_in_parts(root, root / saved, tmp_path, capsys)
    assert state(stored(root)[1]) == before


def test_the_warning_says_what_to_do_with_a_single_entry_that_is_refused(tmp_path, capsys):
    """A correction keeps the relation it replaces, function bodies included. Just under 16 MiB even one entry
    does not fit, and one entry cannot be split: the warning names the way out that is left."""
    source, body = tmp_path / 'result.json', 'y' * 200_000
    with ProjectService.sample(tmp_path / 'project') as service:
        for size in (0, 15 * 1024 * 1024):
            raw = large_result(service.project, size)
            raw['functions']['modified'][0]['old']['code'], raw['functions']['modified'][0]['new']['code'] = (
                body, body + 'z')
            source.write_text(json.dumps(raw), encoding='utf-8')
            if not size:
                service.import_diff(source)
                match = row(service, 'read_item')
                service.correct_match(match.id, [match.older[0].id], [match.newer[0].id], 'unchanged', NOTE)
        root = service.root
    assert cli.main(['project', 'import-json', str(root), str(source), '--json']) == 0
    envelope = json.loads(capsys.readouterr().out)
    [warning], saved = envelope['warnings'], envelope['result']['superseded_corrections']
    assert (saved['corrections'], saved['reviewed_matches']) == (1, 0)
    assert exchange.import_capacity(stored(root)[1]) > 1  # the number of entries is not the cause
    assert cli.main(['corrections', 'import', str(root), str(root / saved['path'])]) == 2
    assert 'PT-CORR-LIMIT' in capsys.readouterr().err
    assert 'repeat by hand an entry that is refused alone' in warning
    assert warning.endswith(f'patchtrace corrections import PROJECT PROJECT/{saved["path"]}')
    with ProjectService.open(root) as service:  # by hand it still works
        match = row(service, 'read_item')
        service.correct_match(match.id, [match.older[0].id], [match.newer[0].id], 'unchanged', NOTE)
        assert row(service, 'read_item').manual


@pytest.mark.parametrize('spare', [0, 1])
def test_the_stated_capacity_is_the_one_an_import_applies(corrected, monkeypatch, spare):
    """The warning and the refusal share one rule: at the exact bound the file is accepted, one byte over it is not."""
    service, _ = corrected
    document = exchange.build_superseded(service.project)
    entries = len(document.corrections) + len(document.review.matches)
    work = entries * len(exchange._project_bytes(service.project))
    monkeypatch.setattr(exchange, 'MAX_IMPORT_WORK_BYTES', work - spare)
    assert exchange.import_capacity(service.project) == entries - spare
    if spare:
        with pytest.raises(exchange.ExchangeError, match='bounded planning work'):
            exchange.plan_import(service, document)
    else:
        assert not exchange.plan_import(service, document).writes


def test_import_json_without_analyst_state_says_nothing_new(tmp_path, capsys):
    with ProjectService.sample(tmp_path / 'project') as service:
        root, raw = Path(service.root), tmp_path / 'result.json'
        raw.write_text(json.dumps(sample_diff(service.project)), encoding='utf-8')
    assert cli.main(['project', 'import-json', str(root), str(raw), '--json']) == 0
    document = json.loads(capsys.readouterr().out)
    assert document['warnings'] == [] and 'superseded_corrections' not in document['result']


def test_the_saved_reviews_do_not_replace_a_review_of_the_new_result(corrected):
    service, raw = corrected
    document = exchange.read_document(service.root / service.import_diff(raw).path)
    service.review_match(row(service, 'get_version').id, 'rejected')  # reviewed again, on the new result
    before = service.project.model_copy(deep=True)
    with pytest.raises(exchange.ExchangeError, match="PT-CORR-CONFLICT.*get_version.*'rejected'.*'accepted'"):
        exchange.plan_import(service, document)
    assert service.project == before
    plan = exchange.plan_import(service, document, replace_reviews=True)
    assert exchange.commit(service, plan) and row(service, 'get_version').review == 'accepted'


def test_a_mark_of_normalization_is_not_a_conflict(abstained):
    service, _ = abstained
    group = next(m for m in service.project.matches if m.category == 'ambiguous')
    service.review_match(group.id, 'accepted')
    document = exchange.build_document(service.project, include_review=True)
    service.review_match(group.id, 'needs-review')  # as normalization leaves it
    plan = exchange.plan_import(service, document)
    assert plan.matches.new == 1 and [c['replaces'] for c in plan.review_changes] == [False]


@pytest.mark.parametrize('replace', [False, True])
@pytest.mark.parametrize('decision', ['accepted', 'rejected'])
def test_a_mark_of_normalization_in_the_document_is_no_statement_of_an_analyst(abstained, decision, replace):
    service, _ = abstained
    document = exchange.build_document(service.project, include_review=True)  # nobody has reviewed anything
    assert {entry.status for entry in document.review.matches} == {'needs-review'}
    group = next(m for m in service.project.matches if m.category == 'ambiguous')
    service.review_match(group.id, decision)
    plan = exchange.plan_import(service, document, replace_reviews=replace)
    assert not plan.writes and plan.review_changes == []
    kept = next(m for m in plan.candidate.matches if m.id == group.id)
    [warning] = plan.warnings
    name = (group.older + group.newer)[0].name
    assert kept.review == decision and name in warning and f'{decision!r} was kept' in warning
    assert not exchange.commit(service, plan)


def test_a_decision_in_the_document_still_differs_from_another_decision_on_such_a_row(abstained):
    service, _ = abstained
    group = next(m for m in service.project.matches if m.category == 'ambiguous')
    service.review_match(group.id, 'rejected')
    document = exchange.build_document(service.project, include_review=True)
    service.review_match(group.id, 'accepted')
    with pytest.raises(exchange.ExchangeError, match='PT-CORR-CONFLICT'):
        exchange.plan_import(service, document)
