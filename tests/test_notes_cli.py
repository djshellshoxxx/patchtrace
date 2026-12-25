"""`patchtrace project import-json` and `patchtrace corrections` say how many notes and bookmarks keep and lose their
function match (manual-corrections-exchange.md s.10). Evidence class: hermetic, on the synthetic sample project."""
from __future__ import annotations

import json

import pytest
from note_support import NOTE, drop_get_version, match_of, move_newer_get_version, result_file

from patchtrace import cli
from patchtrace.service import ProjectService

GONE = {'moved': move_newer_get_version, 'dropped': drop_get_version}


@pytest.fixture
def service(tmp_path):
    with ProjectService.sample(tmp_path / 'project') as opened:
        opened.annotate(match_of(opened.project, 'get_version').id, NOTE)
        yield opened


@pytest.mark.parametrize('gone', [None, *GONE])
def test_import_json_states_the_number_of_notes(service, tmp_path, capsys, gone):
    raw = result_file(service, tmp_path, GONE.get(gone, lambda raw: None))
    root = service.root
    service.close()
    assert cli.main(['project', 'import-json', str(root), str(raw), '--json']) == 0
    document = json.loads(capsys.readouterr().out)
    lost = int(gone is not None)
    assert document['result']['notes'] == {'on_replaced_matches': 2, 'on_the_same_pair': 2 - lost,
                                           'without_a_current_function': lost, 'with_a_function_again': 0}
    said = [text for text in document['warnings'] if 'note' in text]
    assert len(said) == lost and all(text.startswith('1 of 2 analyst note(s) or bookmark(s)') for text in said)
    assert cli.main(['project', 'import-json', str(root), str(raw)]) == 0
    shown = capsys.readouterr()
    assert f'notes on the replaced matches: {2 - lost}' in shown.out  # the lost one was on none of them any more


def test_a_correction_import_says_that_a_note_lost_its_function(tmp_path, capsys):
    source, target = tmp_path / 'source', tmp_path / 'project'
    with ProjectService.sample(source) as service:
        read, version = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
        service.correct_match(read.id, [read.older[0].id], [version.newer[0].id], 'modified', 'checked')
    document = tmp_path / 'corrections.json'
    assert cli.main(['corrections', 'export', str(source), '--out', str(document)]) == 0
    with ProjectService.sample(target) as service:
        service.annotate(match_of(service.project, 'get_version').id, NOTE)
    capsys.readouterr()
    assert cli.main(['corrections', 'import', str(target), str(document), '--dry-run', '--json']) == 0
    [planned] = json.loads(capsys.readouterr().out)['warnings']
    assert planned.startswith('1 analyst note(s) or bookmark(s) would have no current function')
    assert cli.main(['corrections', 'import', str(target), str(document), '--json']) == 0
    warnings = json.loads(capsys.readouterr().out)['warnings']
    assert [text for text in warnings if text.startswith('1 analyst note(s) or bookmark(s)')]
    assert cli.main(['corrections', 'undo', str(target), '--json']) == 0
    assert json.loads(capsys.readouterr().out)['warnings'] == []


def test_a_note_whose_pair_comes_back_is_counted_as_such(service, tmp_path, capsys):
    service.import_diff(result_file(service, tmp_path, drop_get_version))
    raw, root = result_file(service, tmp_path), service.root
    service.close()
    assert cli.main(['project', 'import-json', str(root), str(raw), '--json']) == 0
    document = json.loads(capsys.readouterr().out)
    assert document['warnings'] == [] and document['result']['notes'] == {
        'on_replaced_matches': 1, 'on_the_same_pair': 1, 'without_a_current_function': 0, 'with_a_function_again': 1}


def test_an_exchange_of_the_sides_takes_no_note_off_its_match(service, tmp_path, capsys):
    service.import_diff(result_file(service, tmp_path))
    before, root = service.note_places(), service.root
    assert len(before.attached) == 2
    service.close()
    assert cli.main(['project', 'swap', str(root), '--confirm', '--json']) == 0
    assert json.loads(capsys.readouterr().out)['warnings'] == []
    with ProjectService.open(root) as opened:
        assert [p.match_id for p in opened.note_places().places] == [p.match_id for p in before.places]
