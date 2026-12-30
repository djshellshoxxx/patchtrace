"""A saved note, bookmark or finding keeps its function when its match is replaced (manual-corrections-exchange.md s.10):
what the report and the search say. Evidence class: hermetic, on the synthetic sample project; no analysis engine runs."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from note_support import (
    NOTE,
    drop_get_version,
    interpret_again,
    match_of,
    move_newer_get_version,
    result_file,
)

from patchtrace import cli
from patchtrace.note_functions import changed_text
from patchtrace.service import ProjectService

GONE = {'moved': move_newer_get_version, 'dropped': drop_get_version}


@pytest.fixture
def service(tmp_path):
    with ProjectService.sample(tmp_path / 'project') as opened:
        opened.annotate(match_of(opened.project, 'get_version').id, NOTE)
        yield opened


def report(service, tmp_path, form='json', **options):
    path = tmp_path / f'report.{form}'
    service.export_report(form, path, **options)
    text = path.read_text(encoding='utf-8')
    return json.loads(text) if form == 'json' else text


def the_note(document):
    [note] = [a for a in document['annotations'] if a['text'] == NOTE]
    return note


@pytest.mark.parametrize('version', [1, 2])
def test_the_report_names_the_function_and_the_match_that_holds_the_same_pair(service, tmp_path, version):
    before = match_of(service.project, 'get_version')
    service.import_diff(result_file(service, tmp_path))
    document = report(service, tmp_path, report_version=version)
    note = the_note(document)
    assert note['target_id'] == before.id  # what was stored stays as it was
    recorded = note['recorded_functions']
    assert [(f['name'], f['address']) for f in recorded['older']['functions']] == [('get_version', '180001600')]
    assert [(f['name'], f['address']) for f in recorded['newer']['functions']] == [('get_version', '180001700')]
    assert recorded['run_id'] == before.run_id and recorded['match_id'] == before.id
    assert {recorded['older']['sha256'], recorded['newer']['sha256']} == {a.sha256 for a in service.project.artifacts}
    assert note['current_match_id'] == match_of(service.project, 'get_version').id != before.id
    assert note['current_match_id'] in {m['id'] for m in document['matches']}


@pytest.mark.parametrize('gone', GONE)
@pytest.mark.parametrize('version', [1, 2])
def test_the_report_counts_the_notes_without_a_current_function(service, tmp_path, gone, version):
    service.import_diff(result_file(service, tmp_path, GONE[gone]))
    document = report(service, tmp_path, report_version=version)
    note = the_note(document)
    assert note['current_match_id'] is None
    assert note['recorded_functions']['newer']['functions'][0]['address'] == '180001700'
    [said] = [text for text in document['limitations'] if 'no current function' in text]
    assert said.startswith('2 analyst note(s) or bookmark(s)') and '1 on the same function pair' in said
    assert '1 without a current function' in said
    for form in ('md', 'html'):
        text = report(service, tmp_path, form, report_version=version)
        assert 'Analyst notes on replaced or unrecorded function pairs' in text
    assert not any('no current function' in text for text in
                   report(service, tmp_path, report_version=version, include_notes=False)['limitations'])


@pytest.mark.parametrize('version', [1, 2])
def test_the_report_says_that_older_and_newer_were_exchanged_since(service, tmp_path, version):
    service.import_diff(result_file(service, tmp_path))
    assert 'sides_exchanged' not in the_note(report(service, tmp_path, report_version=version))
    service.swap_orientation()
    document = report(service, tmp_path, report_version=version)
    note = the_note(document)
    assert note['placement'] == 'carried' and note['sides_exchanged'] is True
    assert note['recorded_functions']['older']['sha256'] == next(
        a['sha256'] for a in document['artifacts'] if a['side'] == 'newer')
    assert document['interpretations'][0]['findings'][0]['recorded_functions'][0]['sides_exchanged'] is True
    for form in ('md', 'html'):
        text = report(service, tmp_path, form, report_version=version)
        shown = text[:text.index('Evidence and provenance' if version == 1 else 'Appendix')]
        assert shown.count('before older and newer were exchanged') == 3  # two notes and the finding


def test_the_report_names_the_side_of_one_function_as_it_was_recorded(service, tmp_path):
    """Corrected first, then exchanged: the function is on the older side now, in the recorded pair on the
    newer."""
    read, version = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
    service.annotate(version.newer[0].id, 'about one function')
    service.correct_match(read.id, [read.older[0].id], [version.newer[0].id], 'modified', 'checked')
    service.swap_orientation()
    [note] = [a for a in report(service, tmp_path)['annotations'] if a['text'] == 'about one function']
    assert note['placement'] == 'changed' and note['recorded_function']['side'] == 'newer'
    assert ('newer function get_version of older: get_version @ 180001600; newer: get_version @ 180001700, '
            'before older and newer were exchanged') in report(service, tmp_path, 'md').replace('\\', '')


def test_a_report_of_a_project_nothing_was_replaced_in_says_nothing_about_it(service, tmp_path):
    document = report(service, tmp_path)
    assert set(the_note(document)) == {'schema_version', 'id', 'target_id', 'kind', 'text', 'created', 'stale'}
    assert 'Analyst notes on replaced' not in report(service, tmp_path, 'md')


def test_the_report_names_the_functions_of_a_finding_of_an_earlier_result(service, tmp_path):
    service.import_diff(result_file(service, tmp_path))
    [finding] = report(service, tmp_path)['interpretations'][0]['findings']
    [recorded] = finding['recorded_functions']
    assert recorded['match_id'] == finding['match_ids'][0]
    assert [(f['name'], f['address']) for f in recorded['older']['functions']] == [('read_item', '180001000')]
    assert recorded['current_match_id'] == match_of(service.project, 'read_item').id
    assert 'Written about: older: read_item @ 180001000; newer: read_item @ 180001080' in report(
        service, tmp_path, 'md').replace('\\', '')


@pytest.mark.parametrize('query', ['OBSERVATION', 'get_version'])
def test_the_search_finds_the_note_with_its_function(service, tmp_path, capsys, query):
    service.import_diff(result_file(service, tmp_path, drop_get_version))
    root = service.root
    service.close()
    assert cli.main(['search', str(root), '--query', query, '--cache-dir', str(tmp_path / 'cache'), '--json']) == 0
    out = capsys.readouterr().out
    assert 'KEY OBSERVATION' in out and '180001700' in out


def hits(service, tmp_path, capsys, query):
    """What `patchtrace search` finds; the project is closed for it and opened again."""
    root = service.root
    service.close()
    code = cli.main(['search', str(root), '--query', query, '--kind', 'note', '--cache-dir', str(tmp_path / 'cache'),
                     '--json'])
    result = json.loads(capsys.readouterr().out)['result']
    assert code == (0 if result and result['hits'] else 4)
    return json.dumps(result['hits'] if result else [])


@pytest.mark.parametrize('query', ['get_version', '180001600', '180001700'])
def test_the_search_finds_a_carried_note_by_its_function_too(service, tmp_path, capsys, query):
    """The names and addresses are those of the new result, so the desktop does not repeat them."""
    service.annotate(match_of(service.project, 'get_version').id, 'this is the fix')
    service.import_diff(result_file(service, tmp_path))
    found = hits(service, tmp_path, capsys, query)
    assert 'this is the fix' in found and 'carried from an earlier result' in found


def test_the_search_does_not_say_earlier_result_after_two_corrections_of_one(service, tmp_path, capsys):
    added = match_of(service.project, 'report_invalid_index', 'newer')
    version = match_of(service.project, 'get_version')
    service.annotate(added.id, 'this new check is the fix')
    service.correct_match(version.id, [version.older[0].id], [added.newer[0].id], 'modified', 'first idea')
    service.correct_match(version.id, [version.older[0].id], [version.newer[0].id], 'modified', 'no, back')
    found = hits(service, tmp_path, capsys, 'check')
    assert 'this new check is the fix' in found and 'earlier result' not in found
    assert 'on the same function pair of this result' in found


@pytest.mark.parametrize('replaced', [False, True])
def test_the_search_finds_a_bookmark_whose_pair_is_not_known_by_its_function(service, tmp_path, capsys, replaced):
    read, version = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
    service.correct_match(read.id, [read.older[0].id], [version.newer[0].id], 'modified', 'checked')
    evidence = next(e for e in interpret_again(service, 'read_item').evidence if e.side == 'older')
    service.annotate(evidence.id, 'either finding', 'bookmark')
    if replaced:
        service.import_diff(result_file(service, tmp_path))
    found = hits(service, tmp_path, capsys, '180001000')
    assert 'either finding' in found and 'function pair not recorded' in found


def test_the_search_ties_a_carried_note_to_the_match_of_the_same_pair(service, tmp_path, capsys):
    service.import_diff(result_file(service, tmp_path))
    root = service.root
    service.close()
    assert cli.main(['search', str(root), '--query', 'OBSERVATION', '--cache-dir', str(tmp_path / 'cache'),
                     '--json']) == 0
    [hit] = json.loads(capsys.readouterr().out)['result']['hits']
    assert {c['name'] for c in hit['expansion']['counterparts']} == {'get_version'}


def test_the_search_ties_a_carried_note_to_its_match_after_an_exchange(service, tmp_path, capsys):
    service.import_diff(result_file(service, tmp_path))
    service.swap_orientation()
    root = service.root
    service.close()
    for query, names in (('OBSERVATION', [{'get_version'}]), ('exchanged', [{'get_version'}, {'read_item'}])):
        assert cli.main(['search', str(root), '--query', query, '--cache-dir', str(tmp_path / 'cache'),
                         '--json']) == 0
        hits = json.loads(capsys.readouterr().out)['result']['hits']
        found = [{c['name'] for c in hit['expansion']['counterparts']} for hit in hits]
        assert sorted(found, key=sorted) == names


def test_the_exact_preview_is_what_is_written(service, tmp_path):
    from patchtrace.reports import export_project
    service.import_diff(result_file(service, tmp_path, drop_get_version))
    export_project(service.project, 'md', tmp_path / 'preview.md')
    service.export_report('md', tmp_path / 'written.md')
    assert Path(tmp_path / 'preview.md').read_bytes() == Path(tmp_path / 'written.md').read_bytes()


def test_a_report_of_one_finding_has_the_notes_on_its_functions_only(service, tmp_path):
    """A stale finding names matches of the earlier result; the notes on them belong to it, wherever they are now."""
    run = service.project.interpretations[0]
    finding = run.findings[0]
    service.annotate(finding.match_ids[0], 'on its match')
    service.annotate(run.context.evidence[0].id, 'on its evidence', 'bookmark')
    for replaced in (False, True):
        if replaced:
            service.import_diff(result_file(service, tmp_path, drop_get_version))
        document = report(service, tmp_path, finding_ids=[finding.id])
        texts = {a['text'] for a in document['annotations']}
        assert {'on its match', 'on its evidence'} <= texts and NOTE not in texts
    assert {a.get('placement') for a in document['annotations']} == {'carried'}


def test_the_report_names_the_function_of_a_bookmark_whose_pair_is_not_known(service, tmp_path):
    read, version = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
    service.correct_match(read.id, [read.older[0].id], [version.newer[0].id], 'modified', 'checked')
    evidence = next(e for e in interpret_again(service, 'read_item').evidence if e.side == 'older')
    service.annotate(evidence.id, 'either finding', 'bookmark')  # as `review note` does: which finding is not said
    service.import_diff(result_file(service, tmp_path))
    [note] = [a for a in report(service, tmp_path)['annotations'] if a['text'] == 'either finding']
    assert (note['placement'], note['current_match_id'], note['recorded_functions']) == ('detached', None, None)
    assert note['recorded_function'] == {'side': 'older', 'name': 'read_item', 'address': '180001000'}
    assert 'function read_item @ 180001000; its pair is not recorded | no current function' in report(
        service, tmp_path, 'md').replace('\\', '')


@pytest.mark.parametrize('version', [1, 2])
@pytest.mark.parametrize('kind', ['note', 'bookmark'])  # `review note` saves a note
def test_the_report_does_not_say_that_a_note_on_shared_evidence_is_about_an_earlier_state(
        service, tmp_path, version, kind):
    """An earlier and the current finding hold the evidence, and which of the two was meant is not stored."""
    read, get = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
    service.correct_match(read.id, [read.older[0].id], [get.newer[0].id], 'modified', 'checked')
    evidence = next(e for e in interpret_again(service, 'read_item').evidence if e.side == 'older')

    def said():
        document = report(service, tmp_path, report_version=version)
        return ([text for text in document['limitations'] if 'are about an earlier state' in text],
                [text for text in document['limitations'] if 'is not recorded which function pair' in text])
    [earlier], unknown = said()
    assert earlier.startswith('2 analyst note(s) or bookmark(s)') and not unknown  # NOTE and the sample's own note
    service.annotate(evidence.id, 'either finding', kind)
    for exchanged in (False, True):  # an exchange of the sides leaves every match and its functions as they are
        if exchanged:
            service.swap_orientation()
        assert said() == ([earlier], ['For 1 analyst note(s) or bookmark(s) in this report it is not recorded which '
                                      'function pair they are about: an earlier interpretation has the same evidence.'])
        for form in ('md', 'html'):
            text = report(service, tmp_path, form, report_version=version).replace('\\', '')
            assert 'Analyst notes on replaced or unrecorded function pairs' in text
            assert 'it is not recorded whether that was changed' in text
    service.import_diff(result_file(service, tmp_path))
    [earlier], unknown = said()
    assert earlier.startswith('3 analyst note(s) or bookmark(s)') and not unknown


def test_a_note_that_can_only_come_from_earlier_interpretations_is_about_an_earlier_state(service, tmp_path):
    """Two interpretations hold the evidence, each for a recorded pair, and the match holds a third one now."""
    read, get = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
    service.correct_match(read.id, [read.older[0].id], [get.newer[0].id], 'modified', 'first')
    evidence = next(e for e in interpret_again(service, 'read_item').evidence if e.side == 'older')
    third = match_of(service.project, 'report_invalid_index', 'newer')
    service.correct_match(read.id, [read.older[0].id], [third.newer[0].id], 'modified', 'second')

    def said():
        limitations = report(service, tmp_path)['limitations']
        assert not any('is not recorded which function pair' in text for text in limitations)
        return next(text for text in limitations if 'are about an earlier state' in text).split()[0]
    before = int(said())
    service.annotate(evidence.id, 'one of two earlier pairs', 'bookmark')
    assert int(said()) == before + 1
    [place] = [p for p in service.note_places().places if p.note.text == 'one of two earlier pairs']
    assert place.pair is None and changed_text(place) == 'written about another function pair than this match holds now'
    [row] = [line for line in report(service, tmp_path, 'md').splitlines() if 'one of two earlier pairs' in line
             and 'its pair is not recorded' in line]
    assert 'which holds another pair now' in row


@pytest.mark.parametrize('version', [1, 2])
def test_a_report_of_one_finding_has_the_note_that_can_be_about_its_pair(service, tmp_path, version):
    first = service.project.interpretations[0].findings[0]
    read, get = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
    service.correct_match(get.id, [read.older[0].id], [get.newer[0].id], 'modified', 'checked')
    context = interpret_again(service, 'read_item', findings=True)
    second = service.project.interpretations[-1].findings[0]
    evidence = next(e for e in context.evidence if e.side == 'older')
    service.annotate(evidence.id, 'either finding', 'bookmark')
    for replaced in (False, True):
        if replaced:
            service.import_diff(result_file(service, tmp_path))
        for finding in (first, second):
            document = report(service, tmp_path, finding_ids=[finding.id], report_version=version)
            assert 'either finding' in {a['text'] for a in document['annotations']}, (replaced, finding.id)
    other = interpret_again(service, 'get_version', findings=True)
    [finding] = [f for run in service.project.interpretations if run.context.id == other.id for f in run.findings]
    document = report(service, tmp_path, finding_ids=[finding.id], report_version=version)
    assert 'either finding' not in {a['text'] for a in document['annotations']}


def test_a_report_of_one_finding_has_the_bookmarks_on_the_evidence_of_its_match(service, tmp_path):
    """Like the notes on that match, whichever finding a bookmark was made in; not those on another match."""
    finding = service.project.interpretations[0].findings[0]
    again, other = interpret_again(service, 'read_item', findings=True), interpret_again(service, 'get_version')
    mine = {e.function_id for e in again.evidence}
    service.annotate(again.evidence[0].id, 'in another finding about the match', 'bookmark')
    service.annotate(next(e.id for e in other.evidence if e.function_id not in mine), 'on another match', 'bookmark')
    document = report(service, tmp_path, finding_ids=[finding.id])
    [note] = [a for a in document['annotations'] if a['text'].startswith(('in another', 'on another'))]
    assert note['text'] == 'in another finding about the match'
    assert not {'placement', 'recorded_functions'} & set(note)
    assert not any(a['text'].startswith(('in another', 'on another')) for a in
                   report(service, tmp_path, finding_ids=[finding.id], include_notes=False)['annotations'])
