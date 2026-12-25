"""The desktop shows a saved note on the same function pair of a new result, and lists every other one with its recorded
function (docs/specs/ui.md, "Notes whose function match was replaced"; manual-corrections-exchange.md s.10).

Evidence class: offscreen Qt on the synthetic sample; the comparison backend is a stub that publishes a result file."""
from __future__ import annotations

import json

import pytest
from note_support import (
    NOTE,
    drop_get_version,
    interpret_again,
    match_of,
    move_newer_get_version,
    old_release_invalidate,
    result_file,
)
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDialog, QFileDialog, QMessageBox
from qt_support import join_gui_threads, main_window, settings  # noqa: F401
from test_ui_superseded import Flow

from patchtrace.sample import sample_diff
from patchtrace.service import ProjectService


@pytest.fixture
def window(main_window, monkeypatch):  # noqa: F811
    select(main_window, 'get_version')
    save_note(main_window, NOTE)
    main_window.dialogs = []
    monkeypatch.setattr('patchtrace.ui_notes.show_text',
                        lambda _window, title, text: main_window.dialogs.append((title, text)))
    return main_window


def select(window, name, side='older'):
    wanted = match_of(window.project, name, side).id
    row = next(n for n in range(window.navigator.count())
               if window.navigator.item(n).data(Qt.ItemDataRole.UserRole) == wanted)
    window.navigator.setCurrentRow(row)
    window.note_target.setCurrentIndex(0)
    window.show_match_annotations()
    return window.finding_detail.toPlainText()


def save_note(window, text):
    window.notes.setPlainText(text)
    window.save_note()


def shown_on(window, text=NOTE):
    found = []
    for row in range(window.navigator.count()):
        window.navigator.setCurrentRow(row)
        window.show_match_annotations()
        if text in window.finding_detail.toPlainText():
            found.append(window.current_match().older[0].name if window.current_match().older else None)
    return found


def flow_with(kind, window, qtbot, monkeypatch, tmp_path, change):
    """`change` edits the sample's result for the import and for the stub comparison alike."""
    flow = Flow(kind, window, qtbot, monkeypatch, tmp_path)

    def changed(project):
        raw = json.loads(json.dumps(sample_diff(project)))
        change(raw)
        return raw
    flow.source.write_text(json.dumps(changed(window.project)), encoding='utf-8')
    monkeypatch.setattr('test_ui_superseded.sample_diff', changed)
    return flow


@pytest.fixture(params=['import', 'analysis'])
def kind(request):
    return request.param


def test_a_note_is_shown_on_the_same_pair_of_the_new_result(kind, window, qtbot, monkeypatch, tmp_path):
    flow = flow_with(kind, window, qtbot, monkeypatch, tmp_path, lambda raw: None)
    earlier = match_of(window.project, 'get_version').run_id
    flow.start()
    assert not flow.errors and shown_on(window) == ['get_version']
    text = select(window, 'get_version')
    [line] = [line for line in text.splitlines() if NOTE in line]
    assert 'carried from an earlier result' in line and f'run {earlier[:8]}' in line and '[stale]' in line
    assert not window.detached_notes_button.isEnabled()
    log = window.logs.toPlainText()
    assert '2 analyst note(s) or bookmark(s) were on the replaced function matches' in log
    assert '2 are shown on the same function pair of the new result' in log and '0 have no current function' in log


@pytest.mark.parametrize('change', [move_newer_get_version, drop_get_version], ids=['another-pair', 'no-pair'])
def test_a_note_without_its_pair_is_listed_once_with_the_recorded_function(kind, window, qtbot, monkeypatch, tmp_path,
                                                                           change):
    flow = flow_with(kind, window, qtbot, monkeypatch, tmp_path, change)
    earlier = match_of(window.project, 'get_version')
    flow.start()
    assert not flow.errors and shown_on(window) == []  # never on the pair that only has the same names
    log = window.logs.toPlainText()
    assert '1 are shown on the same function pair' in log and '1 have no current function' in log
    assert window.detached_notes_button.isEnabled() and '(1)' in window.detached_notes_button.text()
    window.detached_notes_button.click()
    [(title, text)] = window.dialogs
    assert 'without a current function' in title and text.count(NOTE) == 1
    assert 'older: get_version @ 180001600' in text and 'newer: get_version @ 180001700' in text
    assert earlier.run_id in text and all(a.sha256 in text for a in window.project.artifacts)


def test_the_question_states_the_number_of_notes(window, qtbot, monkeypatch, tmp_path):
    match = match_of(window.project, 'read_item')
    window.service.correct_match(match.id, [match.older[0].id], [match.newer[0].id], 'unchanged', 'checked')
    window.refresh()
    flow = Flow('import', window, qtbot, monkeypatch, tmp_path)
    flow.answer = QMessageBox.StandardButton.No
    flow.start()
    [box] = flow.asked
    assert 'Saved notes and bookmarks on function matches: 2' in box.text()
    assert 'same function pair' in box.text()


def test_a_correction_of_a_neighbour_says_that_a_note_lost_its_function(window, monkeypatch):
    read, version = match_of(window.project, 'read_item'), match_of(window.project, 'get_version')

    class Choice:
        def __init__(self, *_):
            from PySide6.QtWidgets import QComboBox, QLineEdit
            self.category, self.reason = QComboBox(), QLineEdit('checked')
            self.category.addItem('modified')

        def exec(self):
            return QDialog.DialogCode.Accepted

        def selected(self, side):
            return [read.older[0].id] if side == 'older' else [version.newer[0].id]
    monkeypatch.setattr('patchtrace.ui.CorrectMatchDialog', Choice)
    select(window, 'read_item')
    window.correct_match()
    assert '1 analyst note(s) or bookmark(s) have no current function after this change' in window.logs.toPlainText()
    assert shown_on(window) == [] and window.detached_notes_button.isEnabled()
    window.undo_match_correction()
    assert shown_on(window) == ['get_version'] and not window.detached_notes_button.isEnabled()


def test_a_note_on_the_corrected_match_itself_names_the_pair_it_was_written_about(window):
    match, other = match_of(window.project, 'get_version'), match_of(window.project, 'read_item')
    window.service.correct_match(match.id, [match.older[0].id], [other.newer[0].id], 'modified', 'checked')
    window.refresh()
    [line] = [line for line in select(window, 'get_version').splitlines() if NOTE in line]
    assert 'recorded for older: get_version @ 180001600; newer: get_version @ 180001700' in line


def test_a_note_of_this_result_is_not_said_to_come_from_an_earlier_one(window):
    """Two corrections in one result: the remainder is a new match that holds the same function alone again."""
    service = window.service
    added, version = match_of(window.project, 'report_invalid_index', 'newer'), match_of(window.project, 'get_version')
    service.annotate(added.id, 'KEY: this new check is the fix')
    service.correct_match(version.id, [version.older[0].id], [added.newer[0].id], 'modified', 'first idea')
    service.correct_match(version.id, [version.older[0].id], [version.newer[0].id], 'modified', 'no, back')
    window.refresh()
    assert match_of(window.project, 'report_invalid_index', 'newer').id != added.id
    [line] = [line for line in select(window, 'report_invalid_index', 'newer').splitlines()
              if 'KEY' in line]
    assert 'earlier result' not in line and 'run ' not in line
    assert ('written on the same function pair of this result, before a match was corrected or a correction '
            'undone') in line


def test_a_bookmark_whose_pair_is_not_known_names_its_function(window, qtbot, monkeypatch, tmp_path):
    service = window.service
    read, version = match_of(window.project, 'read_item'), match_of(window.project, 'get_version')
    service.correct_match(read.id, [read.older[0].id], [version.newer[0].id], 'modified', 'checked')
    evidence = next(e for e in interpret_again(service, 'read_item').evidence if e.side == 'older')
    service.annotate(evidence.id, 'either finding', 'bookmark')  # as `review note` does: which finding is not said
    window.refresh()
    [line] = [line for line in select(window, 'read_item').splitlines() if 'either finding' in line]
    assert '(about older function read_item @ 180001000; function pair not recorded)' in line
    Flow('import', window, qtbot, monkeypatch, tmp_path).start()
    window.detached_notes_button.click()
    [(_title, text)] = window.dialogs[-1:]
    entry = text[text.index('bookmark · written'):]
    assert 'Function pair not recorded.\nabout function read_item @ 180001000' in entry


def test_a_bookmark_on_evidence_is_shown_on_the_match_of_its_function(window, qtbot, monkeypatch, tmp_path):
    window.findings_list.setCurrentRow(0)
    window.evidence_list.setCurrentRow(1)
    side = window._evidence[window.evidence_list.currentItem().data(Qt.ItemDataRole.UserRole)].side
    window.bookmark_evidence()
    flow = Flow('import', window, qtbot, monkeypatch, tmp_path)
    assert f'about {side} function read_item' in select(window, 'read_item')
    flow.start()
    text = select(window, 'read_item')
    assert 'Evidence bookmarked by analyst' in text and f'about {side} function read_item' in text


def test_an_exchange_of_the_sides_keeps_a_carried_note_on_its_match(window, qtbot, monkeypatch, tmp_path):
    service = window.service
    service.annotate(match_of(service.project, 'get_version').newer[0].id, 'about its newer function')
    Flow('import', window, qtbot, monkeypatch, tmp_path).start()
    assert shown_on(window) == ['get_version']
    shown = match_of(window.project, 'get_version').id
    monkeypatch.setattr(QMessageBox, 'question', lambda *_: QMessageBox.StandardButton.Yes)
    window.swap_orientation()
    assert match_of(window.project, 'get_version').id == shown and shown_on(window) == ['get_version']
    assert not window.detached_notes_button.isEnabled()
    lines = select(window, 'get_version').splitlines()
    [line] = [line for line in lines if NOTE in line]
    assert ('recorded for older: get_version @ 180001600; newer: get_version @ 180001700, '
            'before older and newer were exchanged') in line
    [line] = [line for line in lines if 'about its newer function' in line]
    assert 'about older function get_version' in line
    window.findings_list.setCurrentRow(0)
    assert ('older: read_item @ 180001000; newer: read_item @ 180001080, before older and newer were '
            'exchanged (this pair is in the current result)') in window.finding_detail.toPlainText()


def test_a_bookmark_on_a_stale_finding_is_about_the_pair_of_that_finding(window, monkeypatch):
    """The corrected match was interpreted again; the older function has the same evidence in both
    findings."""
    monkeypatch.setattr('patchtrace.ui.text_dialog', lambda *_: None)  # stale evidence opens in a window
    read, version = match_of(window.project, 'read_item'), match_of(window.project, 'get_version')
    window.service.correct_match(read.id, [read.older[0].id], [version.newer[0].id], 'modified', 'checked')
    interpret_again(window.service, 'read_item', findings=True)
    window.refresh()
    for row, expected in ((0, True), (1, False)):
        window.findings_list.setCurrentRow(row)
        assert window._finding.stale == expected
        older = next(n for n in range(window.evidence_list.count()) if window._evidence[
            window.evidence_list.item(n).data(Qt.ItemDataRole.UserRole)].side == 'older')
        window.evidence_list.setCurrentRow(older)
        window.bookmark_evidence()
    text = select(window, 'read_item')
    lines = [line for line in text.splitlines() if 'Evidence bookmarked by analyst' in line]
    assert len(lines) == 2
    assert 'recorded for older: read_item @ 180001000; newer: read_item @ 180001080' in lines[0]
    assert 'about older function read_item' in lines[1] and 'recorded for' not in lines[1]


def test_a_stale_finding_names_the_functions_it_was_written_about(window, qtbot, monkeypatch, tmp_path):
    flow = Flow('import', window, qtbot, monkeypatch, tmp_path)
    flow.start()
    window.findings_list.setCurrentRow(0)
    detail = window.finding_detail.toPlainText()
    assert 'STALE' in detail
    assert 'older: read_item @ 180001000; newer: read_item @ 180001080' in detail


def test_a_project_of_an_older_release_gets_its_functions_back_from_the_history(main_window, tmp_path, monkeypatch):  # noqa: F811
    root = tmp_path / 'old'
    with monkeypatch.context() as old:
        old.setattr(ProjectService, '_invalidate', lambda _self, candidate: old_release_invalidate(candidate))
        with ProjectService.sample(root) as service:
            service.annotate(match_of(service.project, 'get_version').id, NOTE)
            service.import_diff(result_file(service, tmp_path, drop_get_version))
    main_window.set_service(ProjectService.open(root))
    shown = []
    monkeypatch.setattr('patchtrace.ui_notes.show_text', lambda _window, _title, text: shown.append(text))
    main_window.detached_notes_button.click()
    assert NOTE in shown[0] and 'older: get_version @ 180001600; newer: get_version @ 180001700' in shown[0]


def test_an_uncertain_commit_does_not_claim_where_the_notes_are(window, qtbot, monkeypatch, tmp_path):
    from test_ui_superseded import fail_after_commit
    flow = Flow('import', window, qtbot, monkeypatch, tmp_path)
    fail_after_commit(window, monkeypatch, reload=False)
    flow.start()
    log = window.logs.toPlainText()
    assert 'It is not known whether the new result was applied' in log
    assert '2 analyst note(s) or bookmark(s) stay in the project either way' in log
    assert 'are shown on the same function pair' not in log


def test_the_file_chooser_is_not_needed_to_count(window, monkeypatch):
    """Counting reads memory only: asking for the places changes neither the project nor its stored snapshot."""
    monkeypatch.setattr(QFileDialog, 'getOpenFileName', lambda *args: ('', ''))
    before, digest = window.project.model_copy(deep=True), window.service.store.snapshot_sha256()
    assert len(window.service.note_places().attached) == 2
    assert window.project == before and window.service.store.snapshot_sha256() == digest
