"""Stored Diaphora rows that the current run cannot use are named, never reported as absent (SPEC-DA-01, DIA-1).

`diaphora show` said "No Diaphora result stored." for a damaged row, for a row in a format that this version does not
read, and for a result that belongs to an earlier analysis run. The unified run left the source out without a word."""
from __future__ import annotations

import hashlib
import json

import pytest
from test_diaphora_cli import builds, jdia, pair, result_file, run  # noqa: F401
from test_nway_series import import_pair
from test_unified_diaphora_adapter import dm, dset
from test_unified_diaphora_wire import NON_DIAPHORA, inproc, project, store_set  # noqa: F401

from patchtrace.diaphora.contracts import KIND
from patchtrace.diaphora.service import not_current_notes, read_stored, stored_sets
from patchtrace.enrichment.storage import EnrichmentStore, Guard
from patchtrace.service import ProjectService
from patchtrace.unified import pipeline

NOTHING = 'No Diaphora result stored.'
EARLIER = 'A Diaphora result is stored, but it belongs to an earlier analysis run. Import it again to use it with the ' \
          'current run.'
IMPORT = ('--user-attest-pair',)


def edit_rows(service, change) -> None:
    """Rewrite each stored body; `change` returns (body text, whether the row hash follows)."""
    db = service.store.connection if hasattr(service.store, 'connection') else service.store._db
    for row_id, body in db.execute('SELECT id, body FROM enrichment_entries WHERE kind=?', (KIND,)).fetchall():
        text, rehash = change(body)
        db.execute('UPDATE enrichment_entries SET body=? WHERE id=?', (text, row_id))
        if rehash:
            db.execute('UPDATE enrichment_entries SET body_sha256=? WHERE id=?',
                       (hashlib.sha256(text.encode()).hexdigest(), row_id))
    db.commit()


def damaged(body):
    return body.replace('fn', 'fm'), False


def invalid(body):
    return json.dumps({**json.loads(body), 'trust': 'nobody'}), True


def other_format(body):
    return json.dumps({**json.loads(body), 'contract': 'diaphora/0'}), True


UNREADABLE = [(damaged, 'damaged', 'is damaged'), (invalid, 'damaged', 'is damaged'),
              (other_format, 'unknown-contract', 'has a format that this version does not read')]

# Bodies that are no JSON text at all. One such row stopped `diaphora show` and the unified run.
_BAD_BYTE = "UPDATE enrichment_entries SET body=CAST(X'7B22FF227D' AS TEXT) WHERE kind=?"
_BAD_HASH = "UPDATE enrichment_entries SET body_sha256=CAST(X'FF' AS TEXT) WHERE kind=?"
NO_JSON = {'blob': b'abc', 'text': 'xxx', 'nested': '[' * 200_000 + ']' * 200_000, 'long-number': '9' * 5000,
           'empty': '', 'bad-byte': _BAD_BYTE, 'bad-byte-in-hash': _BAD_HASH}


def break_rows(service, body) -> None:
    db = service.store.connection if hasattr(service.store, 'connection') else service.store._db
    if body in (_BAD_BYTE, _BAD_HASH):
        db.execute(body, (KIND,))
    else:
        data = body if isinstance(body, bytes) else body.encode()
        db.execute('UPDATE enrichment_entries SET body=?, body_sha256=? WHERE kind=?',
                   (body, hashlib.sha256(data).hexdigest(), KIND))
    db.commit()


@pytest.mark.parametrize('body', NO_JSON.values(), ids=NO_JSON)
def test_a_body_that_is_no_json_text_is_a_damaged_row(project, body):  # noqa: F811
    store_set(project, matches=[dm(0, 0x1000, 0x1080)])
    break_rows(project, body)
    keep = store_set(project, matches=[dm(0, 0x1200, 0x1280)], result='f' * 64)
    found = read_stored(project)
    assert [m for _entry, m in found.current] == [keep] and [s.reason for s in found.skipped] == ['damaged']
    report = pipeline.run_unified(project, inproc())
    assert report.status == 'ok' and 'diaphora' in report.sources and 'diaphora-row-skipped:1' in report.limitations


def test_the_command_names_a_row_that_is_no_json_text(pair, tmp_path, capsys):  # noqa: F811
    imported(pair, tmp_path, capsys)
    with ProjectService.open(pair) as service:
        [(entry, _set)] = stored_sets(service)
        break_rows(service, b'abc')
    code, out, err = run(['diaphora', 'show', pair], capsys)
    assert code == 3 and NOTHING not in out and entry.id[:12] in err and 'is damaged' in err


def imported(pair, tmp_path, capsys):  # noqa: F811
    path = result_file(tmp_path)
    assert jdia(['import', pair, '--diff', path, *IMPORT], capsys)[0] == 0
    return path


@pytest.mark.parametrize(('change', 'reason', 'words'), UNREADABLE, ids=['damaged', 'invalid', 'other-format'])
def test_a_row_that_cannot_be_read_is_named_and_the_answer_is_partial(pair, tmp_path, capsys, change, reason,  # noqa: F811
                                                                      words):
    path = imported(pair, tmp_path, capsys)
    with ProjectService.open(pair) as service:
        [(entry, _set)] = stored_sets(service)
        edit_rows(service, change)
        assert stored_sets(service) == [] and [(s.entry_id, s.reason) for s in read_stored(service).skipped] == [
            (entry.id, reason)]
    code, out, err = run(['diaphora', 'show', pair], capsys)
    assert code == 3 and NOTHING not in out and entry.id[:12] in err and words in err
    code, doc, _ = jdia(['show', pair], capsys)
    assert code == 3 and doc['status'] == 'partial' and doc['result']['sets'] == []
    assert doc['result']['skipped'] == [{'entry': entry.id, 'reason': reason}]
    assert jdia(['import', pair, '--diff', path, *IMPORT], capsys)[0] == 0  # the advice of the warning works
    code, doc, _ = jdia(['show', pair], capsys)
    assert (code, doc['status'], doc['warnings']) == (0, 'complete', []) and 'skipped' not in doc['result']


def test_a_result_of_an_earlier_run_is_named_until_it_is_imported_again(pair, tmp_path, capsys):  # noqa: F811
    path = imported(pair, tmp_path, capsys)
    import_pair(pair, [(('f', 0x180001000, 'v0'), ('f', 0x180001010, 'v1'), 0.75)])
    code, out, _ = run(['diaphora', 'show', pair], capsys)
    assert code == 4 and out.strip() == EARLIER
    code, doc, _ = jdia(['show', pair], capsys)
    assert code == 4 and doc['status'] == 'complete' and [s['reason'] for s in doc['result']['skipped']] == ['other-run']
    assert jdia(['import', pair, '--diff', path, *IMPORT], capsys)[0] == 0
    code, out, _ = run(['diaphora', 'show', pair], capsys)
    assert code == 0 and EARLIER not in out


def test_only_a_project_without_a_row_has_no_result(pair, capsys):  # noqa: F811
    code, out, err = run(['diaphora', 'show', pair], capsys)
    assert (code, out.strip(), err) == (4, NOTHING, '')


def test_a_result_without_a_completed_run_is_not_called_missing(pair, tmp_path, capsys):  # noqa: F811
    imported(pair, tmp_path, capsys)
    with ProjectService.open(pair) as service:
        service.project = service.project.model_copy(deep=True)
        service.project.runs.clear()
        found = read_stored(service)
        assert found.current == [] and [s.reason for s in found.skipped] == ['no-run']
        assert 'no completed analysis run' in not_current_notes(found.skipped)[0]


def test_a_readable_result_next_to_a_damaged_one_is_shown(project):  # noqa: F811
    keep = store_set(project, matches=[dm(0, 0x1000, 0x1080)])
    store_set(project, matches=[dm(0, 0x1200, 0x1280)], result='f' * 64)
    edit_rows(project, lambda body: (body, False) if keep.result_sha256 in body else other_format(body))
    found = read_stored(project)
    assert [m for _entry, m in found.current] == [keep] and [s.reason for s in found.skipped] == ['unknown-contract']


def store_for_run(service, run_id: str):
    sides = {a.side: a.sha256 for a in service.project.artifacts}
    match_set = dset(older=sides['older'], newer=sides['newer'], matches=[dm(0, 0x1000, 0x1080)])
    guard = Guard(service.project.id, run_id, 'a' * 64, match_set.result_sha256)
    EnrichmentStore(service.store).publish(KIND, guard, guard, service.project.revision, 'complete',
                                           match_set.model_dump(mode='json'), match_set.entry_id)


def test_the_unified_run_names_a_set_of_an_earlier_run(project):  # noqa: F811
    plain = pipeline.make_plan(project)
    store_for_run(project, 'an-earlier-run')
    report = pipeline.run_unified(project, inproc())
    assert report.result_id == plain.result_id and report.status == 'ok' and report.result_status == 'complete'
    assert 'diaphora-not-current:1' in report.limitations and EARLIER in report.warnings
    loaded = pipeline.load_current(project, pipeline.make_plan(project))
    assert 'diaphora-not-current:1' in loaded.manifest.limitations and loaded.state == 'current'
    again = pipeline.run_unified(project, inproc(sources=NON_DIAPHORA))
    assert not any(x.startswith('diaphora') for x in (*again.warnings,))


def test_the_unified_run_names_a_damaged_set_and_uses_the_other_sources(project):  # noqa: F811
    store_set(project, matches=[dm(0, 0x1000, 0x1080, older_name='read_item', newer_name='read_item')])
    edit_rows(project, lambda body: (body.replace('read_item', 'read_itom'), False))
    report = pipeline.run_unified(project, inproc())
    assert report.status == 'ok' and 'ghidriff' in report.sources and 'diaphora' not in report.sources
    assert 'diaphora-row-skipped:1' in report.limitations and any('is damaged' in w for w in report.warnings)


def test_a_set_without_an_id_does_not_stop_the_unified_run(project):  # noqa: F811
    store_set(project, matches=[dm(0, 0x1000, 0x1080, older_name='read_item', newer_name='read_item')])
    project.store.connection.execute("UPDATE enrichment_entries SET id='' WHERE kind=?", (KIND,))
    project.store.connection.commit()
    report = pipeline.run_unified(project, inproc())
    assert report.status == 'ok' and 'ghidriff' in report.sources and 'diaphora' not in report.sources
    assert 'diaphora-row-skipped:1' in report.limitations
    assert any('(no id)' in w and 'is damaged' in w for w in report.warnings)


def test_a_reused_result_still_names_the_unused_row(project):  # noqa: F811
    """The rows that a run could not use are no input of the result, so a result from before the row is reused."""
    first = pipeline.run_unified(project, inproc())
    assert not any(x.startswith('diaphora') for x in first.limitations)
    store_for_run(project, 'an-earlier-run')
    second = pipeline.run_unified(project, inproc())
    assert second.status == 'cached' and second.result_id == first.result_id
    assert 'diaphora-not-current:1' in second.limitations and EARLIER in second.warnings


def test_a_row_that_is_written_again_belongs_to_the_run_that_wrote_it(project):  # noqa: F811
    """The guard names the run of the body. An update of the same id kept the guard of the body it replaced."""
    rows, body = EnrichmentStore(project.store), {'contract': 'x', 'n': 1}
    first, second = Guard('p', 'run-1', 'a' * 64, 'b' * 64), Guard('p', 'run-2', 'c' * 64, 'd' * 64)
    rows.publish(KIND, first, first, 1, 'complete', body, 'one-id')
    rows.publish(KIND, second, second, 2, 'complete', {**body, 'n': 2}, 'one-id')
    [entry] = rows.entries(KIND, second)
    assert (entry.guard, entry.stale, entry.body['n']) == (second, False, 2)
    assert rows.entries(KIND, first)[0].stale


@pytest.mark.parametrize('column', ['id', 'project_id', 'run_id', 'created', 'project_revision'])
def test_a_bad_byte_in_any_column_is_a_damaged_row(pair, tmp_path, capsys, column):  # noqa: F811
    imported(pair, tmp_path, capsys)
    with ProjectService.open(pair) as service:
        service.store.connection.execute(
            f"UPDATE enrichment_entries SET {column}=CAST(X'41FF42' AS TEXT) WHERE kind=?", (KIND,))
        service.store.connection.commit()
    code, out, err = run(['diaphora', 'show', pair], capsys)
    assert code == 3 and 'is damaged' in err and 'OperationalError' not in err and NOTHING not in out
