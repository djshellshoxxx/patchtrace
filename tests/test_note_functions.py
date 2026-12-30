"""Which function pair a saved note, bookmark or finding was written about, and where it is after the matches were
replaced (docs/specs/manual-corrections-exchange.md s.10). Evidence class: hermetic, on the synthetic sample project."""
from __future__ import annotations

import json
import sqlite3

import pytest
from note_support import (
    NEWER,
    NOTE,
    OLDER,
    drop_get_version,
    exchange_sides,
    interpret_again,
    match_of,
    move_newer_get_version,
    old_release_invalidate,
    result_file,
)

from patchtrace import note_functions
from patchtrace.evidence import build_context
from patchtrace.models import AnalystAnnotation, InterpretationRun
from patchtrace.note_functions import finding_pairs, is_record, note_places, recorded_text
from patchtrace.service import ProjectService


@pytest.fixture
def service(tmp_path):
    with ProjectService.sample(tmp_path / 'project') as opened:
        opened.annotate(match_of(opened.project, 'get_version').id, NOTE)
        yield opened


def place(service, text=NOTE):
    [found] = [p for p in service.note_places().places if p.note.text == text]
    return found


def named(side):
    return [(f.name, f.address) for f in side.functions]


def rename_newer_get_version(raw):
    raw['functions']['modified'][1]['new']['name'] = 'renamed'
    raw['functions']['modified'][1]['new']['fullname'] = 'renamed'


# ---- a new result ------------------------------------------------------------------------------------------------

def test_a_current_note_needs_no_record_and_the_first_replacement_writes_one(service, tmp_path):
    assert not any(is_record(a) for a in service.project.annotations) and place(service).status == 'current'
    before = match_of(service.project, 'get_version')
    service.import_diff(result_file(service, tmp_path))
    found = place(service)
    assert named(found.pair.older) == [OLDER] and named(found.pair.newer) == [NEWER]
    assert (found.pair.match_id, found.pair.run_id) == (before.id, before.run_id)
    assert {found.pair.older.sha256, found.pair.newer.sha256} == {a.sha256 for a in service.project.artifacts}
    records = [a for a in service.project.annotations if is_record(a)]
    service.import_diff(result_file(service, tmp_path))
    assert [a for a in service.project.annotations if is_record(a)] == records  # recorded once, never rewritten
    assert place(service).pair == found.pair


def test_the_exact_pair_of_the_new_result_shows_the_note(service, tmp_path):
    service.import_diff(result_file(service, tmp_path))
    found = place(service)
    assert found.status == 'carried' and found.match_id == match_of(service.project, 'get_version').id
    assert found.note.stale and found in service.note_places().on(found.match_id)


def test_a_new_name_at_the_same_two_addresses_is_the_same_pair_and_says_the_recorded_name(service, tmp_path):
    service.import_diff(result_file(service, tmp_path, rename_newer_get_version))
    found = place(service)
    assert found.status == 'carried' and found.match_id == match_of(service.project, 'renamed', 'newer').id
    assert recorded_text(found, service.project) == (
        'recorded for older: get_version @ 180001600; newer: get_version @ 180001700')


@pytest.mark.parametrize('change', [move_newer_get_version, drop_get_version], ids=['another-pair', 'no-pair'])
def test_the_same_names_at_another_address_never_get_the_note(service, tmp_path, change):
    service.import_diff(result_file(service, tmp_path, change))
    found = place(service)
    assert found.status == 'detached' and found.match_id is None
    assert named(found.pair.older) == [OLDER] and named(found.pair.newer) == [NEWER]
    service.import_diff(result_file(service, tmp_path))  # the pair is back
    assert place(service).status == 'carried'


def test_a_pair_that_two_matches_hold_is_not_guessed(service, tmp_path):
    service.import_diff(result_file(service, tmp_path))
    project = service.project.model_copy(deep=True)
    match = match_of(project, 'get_version')
    twin = match.model_copy(deep=True, update={'id': 'twin'})
    project.matches.append(twin)
    [found] = [p for p in note_places(project).places if p.note.text == NOTE]
    assert found.status == 'detached'


def test_an_address_that_is_not_recorded_matches_nothing(service, tmp_path):
    project = service.project.model_copy(deep=True)
    match_of(project, 'get_version').newer[0].address = None
    note_functions.record_functions(project)
    for note in project.annotations:
        note.stale = True
    for number, match in enumerate(project.matches):
        match.id = f'new-{number}'
    [found] = [p for p in note_places(project).places if p.note.text == NOTE]
    assert found.status == 'detached' and 'get_version @ address unknown' in recorded_text(found, project)


# ---- corrections, undo and orientation ---------------------------------------------------------------------------

def take_newer_get_version(service):
    read, version = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
    service.correct_match(read.id, [read.older[0].id], [version.newer[0].id], 'modified', 'checked')
    return version.id


def test_a_neighbouring_correction_leaves_the_note_with_its_recorded_functions(service):
    gone = take_newer_get_version(service)
    assert gone not in {m.id for m in service.project.matches}
    found = place(service)
    assert found.status == 'detached' and named(found.pair.older) == [OLDER] and named(found.pair.newer) == [NEWER]
    override = next(a for a in service.project.annotations if a.kind == 'match-override')
    service.restore_match_override(override.id)
    assert place(service).status == 'current' and place(service).match_id == gone


def test_a_note_on_the_corrected_match_stays_there_and_says_what_it_was_written_about(service):
    version, read = match_of(service.project, 'get_version'), match_of(service.project, 'read_item')
    service.correct_match(version.id, [version.older[0].id], [read.newer[0].id], 'modified', 'checked')
    found = place(service)
    assert (found.status, found.match_id) == ('changed', version.id)
    assert recorded_text(found, service.project) == (
        'recorded for older: get_version @ 180001600; newer: get_version @ 180001700')


def test_an_exchange_of_the_sides_keeps_the_note_on_its_functions(service, tmp_path):
    match = match_of(service.project, 'read_item')
    service.annotate(match.id, 'on read_item')
    service.swap_orientation()
    found = place(service, 'on read_item')
    assert (found.status, found.match_id) == ('current', match.id)
    assert recorded_text(found, service.project).startswith('recorded for older: read_item @ 180001000')


def test_an_exchange_of_the_sides_keeps_a_carried_note_on_its_match(service, tmp_path):
    """The match keeps its ID and both functions; only which file is called older changes."""
    function = match_of(service.project, 'get_version').newer[0]
    service.annotate(function.id, 'about one function')
    service.import_diff(result_file(service, tmp_path))
    before = service.note_places()
    assert {p.status for p in before.places} == {'carried'}
    service.swap_orientation()
    after = service.note_places()
    assert [(p.note.id, p.status, p.match_id) for p in after.places] == [
        (p.note.id, p.status, p.match_id) for p in before.places]
    assert recorded_text(place(service), service.project) == (
        'recorded for older: get_version @ 180001600; newer: get_version @ 180001700, '
        'before older and newer were exchanged')
    assert place(service, 'about one function').side == 'older'  # the side its file has now
    [(_pair, current)] = finding_pairs(service.project)[finding_of(service)[1].id]
    assert current == match_of(service.project, 'read_item').id
    service.swap_orientation()
    assert recorded_text(place(service), service.project) == ''


def test_a_result_after_an_exchange_gets_the_note_when_each_function_is_in_its_own_file(service, tmp_path):
    exchanged = result_file(service, tmp_path, exchange_sides, 'exchanged.json')
    service.swap_orientation()
    service.import_diff(result_file(service, tmp_path))  # the same two addresses, each in the other file
    assert place(service).status == 'detached'
    service.import_diff(exchanged)
    found = place(service)
    assert (found.status, found.match_id) == ('carried', match_of(service.project, 'get_version').id)


def test_an_exchange_says_so_when_both_sides_read_the_same(service, tmp_path):
    def same_address(raw):
        raw['functions']['modified'][1]['new']['address'] = '180001600'
    service.import_diff(result_file(service, tmp_path, same_address, 'same.json'))
    service.annotate(match_of(service.project, 'get_version').id, 'the newer one returns 2')
    service.import_diff(result_file(service, tmp_path, same_address, 'same.json'))
    service.swap_orientation()
    assert 'before older and newer were exchanged' in recorded_text(
        place(service, 'the newer one returns 2'), service.project)


def test_a_note_on_one_function_names_it(service, tmp_path):
    function = match_of(service.project, 'get_version').newer[0]
    service.annotate(function.id, 'about one function')
    assert place(service, 'about one function').match_id == match_of(service.project, 'get_version').id
    service.import_diff(result_file(service, tmp_path))
    found = place(service, 'about one function')
    assert (found.status, found.side, found.function.name) == ('carried', 'newer', 'get_version')


def test_a_note_on_something_that_is_not_a_function_is_not_touched(service, tmp_path):
    finding = service.project.interpretations[0].findings[0]
    service.annotate(finding.id, 'on the finding')
    service.annotate(service.project.artifacts[0].id, 'on the file')
    service.import_diff(result_file(service, tmp_path, drop_get_version))
    for text in ('on the finding', 'on the file'):
        assert place(service, text).status == 'other'
    assert [p.note.text for p in service.note_places().detached] == [NOTE]


# ---- findings and evidence ---------------------------------------------------------------------------------------

def finding_of(service, index=0):
    run = service.project.interpretations[index]
    return run.context, run.findings[0]


def test_a_finding_and_a_bookmark_on_its_evidence_keep_their_functions(service, tmp_path):
    context, finding = finding_of(service)
    evidence = context.evidence[0]
    service.annotate(evidence.id, 'Evidence bookmarked by analyst', 'bookmark')
    assert finding_pairs(service.project) == {}  # current: its matches are in the project
    service.import_diff(result_file(service, tmp_path))
    [(pair, current)] = finding_pairs(service.project)[finding.id]
    assert pair.match_id == finding.match_ids[0] and current == match_of(service.project, 'read_item').id
    marked = place(service, 'Evidence bookmarked by analyst')
    assert (marked.status, marked.side, marked.function.name) == ('carried', evidence.side, 'read_item')


def test_a_bookmark_on_evidence_of_an_earlier_result_keeps_its_function(service, tmp_path):
    service.import_diff(result_file(service, tmp_path))
    service.annotate(finding_of(service)[0].evidence[0].id, 'late bookmark', 'bookmark')
    assert not place(service, 'late bookmark').note.stale
    assert place(service, 'late bookmark').status == 'carried'


def test_an_interpretation_that_comes_after_the_replacement_keeps_its_functions(service, tmp_path):
    context = build_context(service.project, [match_of(service.project, 'get_version').id])
    service.import_diff(result_file(service, tmp_path))
    finding = service.project.interpretations[0].findings[0].model_copy(deep=True, update={
        'id': 'late', 'context_id': context.id, 'match_ids': context.match_ids})
    finding.hypothesis = finding.hypothesis.model_copy(update={'id': 'late-h', 'supporting': [], 'contradicting': []})
    finding.alternatives = []
    service.add_interpretation(InterpretationRun(context=context, provider='test', model='test', status='completed',
                                                 findings=[finding]))
    [(pair, _current)] = finding_pairs(service.project)['late']
    assert named(pair.newer) == [NEWER]


def swap_the_newer_functions(raw):
    """read_item 180001000 with get_version 180001700, and the other two with each other."""
    first, second = raw['functions']['modified']
    first['new'], second['new'] = second['new'], first['new']


BOOKMARK = 'on the older code of read_item'
READ_ITEM = ([('read_item', '180001000')], [('read_item', '180001080')])
CORRECTED = ([('read_item', '180001000')], [('get_version', '180001700')])


def evidence_of(context, side='older'):
    return next(item.id for item in context.evidence if item.side == side)


def pair_named(found):
    return named(found.pair.older), named(found.pair.newer)


def correct_read_item(service):
    read, version = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
    service.correct_match(read.id, [read.older[0].id], [version.newer[0].id], 'modified', 'checked')


def test_a_later_interpretation_does_not_change_what_a_bookmark_is_about(service, tmp_path):
    """The evidence of the corrected match has the same ID: it is the same function, side and text."""
    evidence = evidence_of(finding_of(service)[0])
    service.annotate(evidence, BOOKMARK, 'bookmark')
    correct_read_item(service)
    for _ in range(2):
        found = place(service, BOOKMARK)
        assert found.status == 'changed' and pair_named(found) == READ_ITEM
        assert evidence in {item.id for item in interpret_again(service, 'read_item').evidence}
    service.import_diff(result_file(service, tmp_path, swap_the_newer_functions, 'swapped.json'))
    found = place(service, BOOKMARK)
    assert (found.status, found.function.name) == ('detached', 'read_item') and pair_named(found) == READ_ITEM
    service.import_diff(result_file(service, tmp_path))
    assert place(service, BOOKMARK).match_id == match_of(service.project, 'read_item').id


def test_a_bookmark_on_the_evidence_of_the_corrected_match_is_about_that_one(service, tmp_path):
    correct_read_item(service)
    context = interpret_again(service, 'read_item')
    service.annotate(evidence_of(context), BOOKMARK, 'bookmark', context_id=context.id)
    assert place(service, BOOKMARK).status == 'current'
    service.import_diff(result_file(service, tmp_path, swap_the_newer_functions, 'swapped.json'))
    assert place(service, BOOKMARK).status == 'carried' and pair_named(place(service, BOOKMARK)) == CORRECTED


@pytest.mark.parametrize('interpreted_first', [False, True])
def test_a_bookmark_on_the_evidence_of_a_stale_finding_is_about_its_pair(service, interpreted_first):
    context = finding_of(service)[0]
    correct_read_item(service)
    if interpreted_first:
        interpret_again(service, 'read_item')
    service.annotate(evidence_of(context), BOOKMARK, 'bookmark', context_id=context.id)
    assert service.project.annotations[-1].text == BOOKMARK  # callers name the last one as the saved one
    interpret_again(service, 'read_item')
    found = place(service, BOOKMARK)
    assert found.status == 'changed' and pair_named(found) == READ_ITEM


def test_a_bookmark_that_two_earlier_pairs_could_be_meant_by_names_neither(service, tmp_path):
    correct_read_item(service)
    evidence = evidence_of(interpret_again(service, 'read_item'))
    service.import_diff(result_file(service, tmp_path))
    service.annotate(evidence, BOOKMARK, 'bookmark')  # as `review note` does: which finding is not said
    found = place(service, BOOKMARK)
    assert found.status == 'detached' and found.pair is None


def test_a_bookmark_that_the_current_and_an_earlier_pair_could_be_meant_by_names_neither(service, tmp_path):
    """`review note` does not say which finding: the current interpretation is no better guess than the stale one."""
    correct_read_item(service)
    service.annotate(evidence_of(interpret_again(service, 'read_item')), BOOKMARK, 'bookmark')
    found = place(service, BOOKMARK)
    assert found.pair is None and found.status == 'changed'
    assert found.match_id == match_of(service.project, 'read_item').id  # the match of the function of the evidence
    for change, name in ((lambda raw: None, 'same.json'), (swap_the_newer_functions, 'swapped.json')):
        service.import_diff(result_file(service, tmp_path, change, name))
        found = place(service, BOOKMARK)
        assert (found.status, found.pair) == ('detached', None)
        assert (found.function.name, found.function.address) == ('read_item', '180001000')  # this much is certain


def test_an_interpretation_that_comes_late_does_not_change_what_a_bookmark_is_about(service, tmp_path):
    """It was started before the correction and holds the same evidence, but the bookmark was made without it."""
    version = match_of(service.project, 'get_version')
    late = InterpretationRun(context=build_context(service.project, [version.id]), provider='test', model='test',
                             status='completed')
    read = match_of(service.project, 'read_item')
    service.correct_match(version.id, [version.older[0].id], [read.newer[0].id], 'modified', 'checked')
    evidence = evidence_of(interpret_again(service, 'get_version'))
    assert evidence == evidence_of(late.context)
    service.annotate(evidence, BOOKMARK, 'bookmark')
    was = place(service, BOOKMARK)
    assert was.status == 'current' and was.pair is None
    service.add_interpretation(late)
    now = place(service, BOOKMARK)
    assert (now.status, now.match_id) == ('current', was.match_id)
    assert pair_named(now) == ([OLDER], [(f.name, f.address) for f in match_of(service.project, 'get_version').newer])
    service.import_diff(result_file(service, tmp_path))
    assert pair_named(place(service, BOOKMARK)) == pair_named(now)


def test_the_same_pair_on_two_rows_is_one_pair(service, tmp_path):
    """Both earlier interpretations are about get_version and get_version, on matches with different IDs."""
    read, version = match_of(service.project, 'read_item'), match_of(service.project, 'get_version')
    evidence = evidence_of(interpret_again(service, 'get_version'))
    service.correct_match(read.id, [version.older[0].id], [version.newer[0].id], 'modified', 'on the other row')
    assert evidence == evidence_of(interpret_again(service, 'get_version'))
    service.annotate(evidence, 'while the second is current', 'bookmark')
    service.correct_match(read.id, [read.older[0].id], [read.newer[0].id], 'modified', 'back')
    service.annotate(evidence, 'while both are stale', 'bookmark')
    for text in ('while the second is current', 'while both are stale'):
        assert pair_named(place(service, text)) == ([OLDER], [NEWER])


# ---- other releases ----------------------------------------------------------------------------------------------

def test_the_stored_snapshot_has_nothing_an_older_release_would_refuse(service, tmp_path):
    """The v1 models forbid unknown fields, and an older release accepts any target of a stale annotation."""
    service.import_diff(result_file(service, tmp_path))
    payload = json.loads(service.store.connection.execute('SELECT payload FROM current_snapshot').fetchone()[0])
    records = [a for a in payload['annotations'] if a['kind'] == 'validation']
    assert len(records) == 3  # two notes and the context of the finding
    for record in records:
        assert set(record) == {'schema_version', 'id', 'target_id', 'kind', 'text', 'created', 'stale'}
        assert record['stale'] is True and json.loads(record['text'])['action'] == 'record-functions'
    assert set(payload) == {'schema_version', 'id', 'name', 'created', 'revision', 'artifacts', 'runs', 'matches',
                            'interpretations', 'annotations', 'sample'}


@pytest.fixture
def old_project(tmp_path, monkeypatch):
    """A project in which an older release replaced the matches: stale notes, and nothing recorded."""
    root = tmp_path / 'old'
    with monkeypatch.context() as old, ProjectService.sample(root) as service:
        old.setattr(ProjectService, '_invalidate', staticmethod(old_release_invalidate))
        service.annotate(match_of(service.project, 'get_version').id, NOTE)
        service.review_match(match_of(service.project, 'read_item').id, 'accepted')
        service.import_diff(result_file(service, tmp_path, drop_get_version))
        service.annotate(match_of(service.project, 'read_item').id, 'second')
        service.import_diff(result_file(service, tmp_path))
        assert not any(is_record(a) for a in service.project.annotations)
    return root


def history_reads(service, monkeypatch):
    reads = []
    monkeypatch.setattr(note_functions, '_Snapshot', lambda payload: reads.append(payload) or 1 / 0)
    return reads


def test_the_functions_of_an_old_project_come_back_from_its_history(old_project, monkeypatch):
    with ProjectService.open(old_project) as service:
        stored = service.store.snapshot_sha256()
        assert place(service).status == 'carried' and named(place(service).pair.newer) == [NEWER]
        assert named(place(service, 'second').pair.newer) == [('read_item', '180001080')]
        assert finding_pairs(service.project)[finding_of(service)[1].id]
        assert service.store.snapshot_sha256() == stored  # opening writes nothing
        service.annotate(match_of(service.project, 'get_version').id, 'third')  # the next commit stores what was found
        assert service.project.annotations[-1].text == 'third'
    reads = history_reads(service, monkeypatch)
    with ProjectService.open(old_project) as service:
        assert place(service).status == 'carried' and reads == []


def test_a_history_that_lost_the_match_says_that_the_function_is_not_recorded(old_project, monkeypatch):
    connection = sqlite3.connect(old_project / 'project.sqlite3')
    newest = connection.execute('SELECT MAX(sequence) FROM history').fetchone()
    connection.execute('DELETE FROM history WHERE sequence < ?', newest)
    connection.commit()
    connection.close()
    with ProjectService.open(old_project) as service:
        found = place(service)
        assert found.status == 'detached' and found.pair is None
        assert recorded_text(found, service.project) == 'function not recorded'
        service.review_match(match_of(service.project, 'read_item').id, 'accepted')
    reads = history_reads(service, monkeypatch)
    with ProjectService.open(old_project) as service:
        assert place(service).pair is None and reads == []  # looked for once


def test_a_damaged_history_row_is_not_believed(old_project):
    connection = sqlite3.connect(old_project / 'project.sqlite3')
    connection.execute("UPDATE history SET payload=replace(payload,'180001700','180001799')")
    connection.commit()
    connection.close()
    with ProjectService.open(old_project) as service:
        assert place(service).pair is None


def test_a_note_time_that_does_not_fit_the_history_is_still_found(old_project):
    """The clock was set back between two notes: the revision has to be found by looking."""
    connection = sqlite3.connect(old_project / 'project.sqlite3')
    connection.execute("UPDATE history SET created='2020-01-01T00:00:00+00:00'")
    connection.commit()
    connection.close()
    with ProjectService.open(old_project) as service:
        assert named(place(service).pair.newer) == [NEWER]


def test_recovery_reads_a_bounded_part_of_the_history(old_project, monkeypatch):
    monkeypatch.setattr(note_functions, 'MAX_RECOVERY_BYTES', 10)
    with ProjectService.open(old_project) as service:
        assert place(service).pair is None
        assert not any(is_record(a) for a in service.project.annotations)  # not looked for: the next open tries again


@pytest.mark.parametrize('text', ['{"action": "record-functions"', '{"action": "record-functions"}',
                                  '{"action": "record-functions", "pairs": 1}',
                                  '{"action": "record-functions", "pairs": [{"match_id": 1}]}',
                                  '{"action": "record-functions", "pairs": [[]]}'])
def test_a_record_that_cannot_be_read_is_no_record(service, tmp_path, text):
    service.import_diff(result_file(service, tmp_path, drop_get_version))
    project = service.project.model_copy(deep=True)
    note = place(service).note
    project.annotations = [a for a in project.annotations if a.target_id != note.id] + [
        AnalystAnnotation(target_id=note.id, kind='validation', text=text, stale=True)]
    [found] = [p for p in note_places(project).places if p.note.id == note.id]
    assert found.status == 'detached' and found.pair is None


@pytest.fixture
def old_release(monkeypatch):
    """Everything until `undo` is written as an older release writes it: no records at all."""
    monkeypatch.setattr(ProjectService, '_invalidate', staticmethod(old_release_invalidate))
    monkeypatch.setattr('patchtrace.service.recover_functions', lambda *_: None)
    monkeypatch.setattr('patchtrace.service.record_evidence', lambda *_: None, raising=False)
    return monkeypatch


def test_a_selection_that_was_interpreted_twice_does_not_stop_the_recovery(old_release, tmp_path):
    """Both interpretations have one context ID: the provider failed the first time."""
    with ProjectService.sample(tmp_path / 'old') as service:
        service.annotate(match_of(service.project, 'get_version').id, NOTE)
        assert interpret_again(service, 'get_version').id == interpret_again(service, 'get_version').id
        service.import_diff(result_file(service, tmp_path))
        assert not any(is_record(a) for a in service.project.annotations)
    old_release.undo()
    with ProjectService.open(tmp_path / 'old') as service:
        assert place(service).status == 'carried' and named(place(service).pair.newer) == [NEWER]
        targets = [a.target_id for a in service.project.annotations if is_record(a)]
        assert len(targets) == len(set(targets)) == 4  # two notes, two contexts


def test_a_selection_that_was_interpreted_twice_has_one_record(service, tmp_path):
    interpret_again(service, 'get_version')
    interpret_again(service, 'get_version')
    service.import_diff(result_file(service, tmp_path))
    targets = [a.target_id for a in service.project.annotations if is_record(a)]
    assert len(targets) == len(set(targets)) == 4


def test_what_was_recovered_before_an_error_is_kept(old_project, monkeypatch):
    """The first note is in revision 1; the snapshot of the second one cannot be read."""
    read, original = [], note_functions._History.snapshot

    def failing(self, revision):
        if read:
            raise sqlite3.DatabaseError('database disk image is malformed')
        read.append(revision)
        return original(self, revision)
    monkeypatch.setattr(note_functions._History, 'snapshot', failing)
    with ProjectService.open(old_project) as service:
        assert named(place(service).pair.newer) == [NEWER]
        assert place(service, 'second').pair is None
        assert not any(is_record(a) and a.target_id == place(service, 'second').note.id
                       for a in service.project.annotations)  # not looked for: the next open tries again


def test_the_pair_of_an_old_bookmark_on_evidence_is_the_one_of_its_own_time(old_release, tmp_path):
    with ProjectService.sample(tmp_path / 'old') as service:
        context = finding_of(service)[0]
        service.annotate(evidence_of(context), BOOKMARK, 'bookmark')
        correct_read_item(service)
        service.annotate(evidence_of(context), 'late, on the stale evidence', 'bookmark')
        interpret_again(service, 'read_item')
        service.annotate(evidence_of(context), 'on the corrected match', 'bookmark')
        service.import_diff(result_file(service, tmp_path, swap_the_newer_functions, 'swapped.json'))
    old_release.undo()
    with ProjectService.open(tmp_path / 'old') as service:
        assert pair_named(place(service, BOOKMARK)) == READ_ITEM
        assert pair_named(place(service, 'late, on the stale evidence')) == READ_ITEM
        # Made while both interpretations were there: which one was selected is not stored.
        assert place(service, 'on the corrected match').pair is None
        assert not service.note_places().on(match_of(service.project, 'read_item').id)


@pytest.mark.parametrize('replaced_by', ['old', 'new'])
def test_an_old_bookmark_on_a_stale_finding_does_not_get_the_pair_of_a_later_one(old_release, tmp_path, replaced_by):
    """The older release did not store in which of the two findings the evidence was selected."""
    with ProjectService.sample(tmp_path / 'old') as service:
        context = finding_of(service)[0]
        correct_read_item(service)
        interpret_again(service, 'read_item')
        service.annotate(evidence_of(context), BOOKMARK, 'bookmark')
        same = result_file(service, tmp_path)
        swapped = result_file(service, tmp_path, swap_the_newer_functions, 'swapped.json')
        if replaced_by == 'old':
            service.import_diff(swapped)
    old_release.undo()
    with ProjectService.open(tmp_path / 'old') as service:
        if replaced_by == 'new':
            found = place(service, BOOKMARK)
            assert (found.status, found.pair, found.function.name) == ('changed', None, 'read_item')
            service.import_diff(swapped)
        for result in (None, same):  # neither the pair of the later interpretation nor the one of the first
            if result is not None:
                service.import_diff(result)
            found = place(service, BOOKMARK)
            assert (found.status, found.pair, found.match_id) == ('detached', None, None)
            assert (found.function.name, found.function.address) == ('read_item', '180001000')


def test_an_old_bookmark_that_both_interpretations_agree_on_keeps_its_pair(old_release, tmp_path):
    with ProjectService.sample(tmp_path / 'old') as service:
        context = finding_of(service)[0]
        correct_read_item(service)
        override = next(a for a in service.project.annotations if a.kind == 'match-override')
        service.restore_match_override(override.id)
        interpret_again(service, 'read_item')
        service.annotate(evidence_of(context), BOOKMARK, 'bookmark')
    old_release.undo()
    with ProjectService.open(tmp_path / 'old') as service:
        assert place(service, BOOKMARK).status == 'current'
        service.import_diff(result_file(service, tmp_path))
        assert place(service, BOOKMARK).status == 'carried' and pair_named(place(service, BOOKMARK)) == READ_ITEM


def test_an_old_bookmark_gets_no_pair_when_that_of_one_interpretation_is_lost(old_release, tmp_path):
    """The recorded pair of the other interpretation would be a guess."""
    with ProjectService.sample(tmp_path / 'old') as service:
        first = service.project.revision
        correct_read_item(service)
        interpret_again(service, 'read_item')
        service.annotate(evidence_of(finding_of(service)[0]), BOOKMARK, 'bookmark')
        service.import_diff(result_file(service, tmp_path))
        service.store.connection.execute("UPDATE history SET sha256='0' WHERE revision=?", (first,))
        service.store.connection.commit()
    old_release.undo()
    with ProjectService.open(tmp_path / 'old') as service:
        lost, held = [note_functions._records(service.project).get(run.context.id)
                      for run in service.project.interpretations]
        assert not lost and held
        found = place(service, BOOKMARK)
        assert (found.status, found.pair, found.function.name) == ('detached', None, 'read_item')


def test_a_bookmark_older_than_every_interpretation_of_its_evidence_is_about_one_of_them(service, tmp_path):
    """The clock was set back in between: the times prove nothing, so all interpretations are asked."""
    evidence = evidence_of(interpret_again(service, 'get_version'))
    service.annotate(evidence, BOOKMARK, 'bookmark')
    for run in service.project.interpretations:
        run.created = '2999-01-01T00:00:00+00:00'
    service.import_diff(result_file(service, tmp_path))
    found = place(service, BOOKMARK)
    assert found.status == 'carried' and pair_named(found) == ([OLDER], [NEWER])


def test_an_old_bookmark_waits_for_the_snapshot_of_its_interpretation(old_release, tmp_path):
    """The snapshot of the interpretation was over the limit: nothing is stored about the late bookmark."""
    with ProjectService.sample(tmp_path / 'old') as service:
        context = finding_of(service)[0]
        correct_read_item(service)
        service.annotate(evidence_of(context), BOOKMARK, 'bookmark')
        service.import_diff(result_file(service, tmp_path))
    old_release.undo()
    original = note_functions._History.snapshot

    def limited(self, revision):
        self.exhausted = self.exhausted or revision == context.revision
        return None if revision == context.revision else original(self, revision)
    with old_release.context() as patched:
        patched.setattr(note_functions._History, 'snapshot', limited)
        with ProjectService.open(tmp_path / 'old') as service:
            assert place(service, BOOKMARK).pair is None
            service.annotate(match_of(service.project, 'get_version').id, NOTE)  # stores what was recovered
    with ProjectService.open(tmp_path / 'old') as service:
        assert pair_named(place(service, BOOKMARK)) == READ_ITEM


def test_a_report_row_of_a_function_whose_pair_is_lost_does_not_contradict_itself(old_project, tmp_path):
    with ProjectService.open(old_project) as service:
        function = match_of(service.project, 'get_version').newer[0]
        service.annotate(function.id, 'about one function')
        project = service.project.model_copy(deep=True)
    old_release_invalidate(project)
    [found] = [p for p in note_places(project).places if p.note.text == 'about one function']
    fields = note_functions.report_fields(found, project)
    [row] = note_functions.report_rows([found.note.model_dump() | fields])
    assert row[2] == 'function get_version; its pair is not recorded'
    assert row[3] == f'on match {found.match_id}; it is not recorded whether that was changed'


def test_an_export_and_a_backup_of_an_old_project_keep_what_the_window_shows(old_project, tmp_path):
    from patchtrace.reports import export_project
    with ProjectService.open(old_project) as service:
        export_project(service.project, 'json', tmp_path / 'preview.json')
        service.export_report('json', tmp_path / 'written.json')
        assert (tmp_path / 'preview.json').read_bytes() == (tmp_path / 'written.json').read_bytes()
        service.backup(tmp_path / 'copy')
        assert place(service).status == 'carried'
    with ProjectService.open(tmp_path / 'copy') as service:
        assert place(service).status == 'carried'


def test_the_desktop_backup_and_export_dialog_of_an_old_project_keep_what_the_window_shows(old_project, tmp_path):
    from patchtrace import export_job
    with ProjectService.open(old_project) as service:
        service.prepare_backup(tmp_path / 'copy')()
        assert place(service).status == 'carried'
        service._commit_uncertain = True  # the dialog then shows the stored project
        shown, _ = export_job.opened_snapshot(service)
        assert [p.status for p in note_places(shown).places if p.note.text == NOTE] == ['carried']
