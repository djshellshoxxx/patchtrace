"""Unsaved analyst text survives refresh, search and selection, stays with its target, and never crosses projects."""
from __future__ import annotations

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox
from qt_support import join_gui_threads, main_window, settings  # noqa: F401

from patchtrace.evidence import build_context
from patchtrace.models import Finding, Hypothesis, InterpretationRun
from patchtrace.service import ProjectService


@pytest.fixture
def window(main_window):  # noqa: F811
    main_window.findings_list.setCurrentRow(0)
    assert main_window._finding is not None
    return main_window


def add_second_finding(window):
    """A second finding of the same project, as a later interpretation run would add it."""
    context = build_context(window.project, [window.current_match().id])
    finding = Finding(id='second-finding', context_id=context.id, match_ids=context.match_ids, summary='Second',
                      fix_purpose='none', category='unknown', hypothesis=Hypothesis(explanation='none'))
    window.service.add_interpretation(InterpretationRun(context=context, provider='test', model='test',
                                                        status='completed', findings=[finding]))
    window.refresh()


def row_of(items, target_id):
    return next(row for row in range(items.count()) if items.item(row).data(Qt.ItemDataRole.UserRole) == target_id)


def draft_review(window, text='my long typed conclusion', status='needs-review'):
    window.finding_review.setCurrentText(status)
    window.conclusion.setPlainText(text)


def shown_review(window):
    return window.finding_review.currentText(), window.conclusion.toPlainText()


# ---- conclusion and review status --------------------------------------------------------------------------------

@pytest.mark.parametrize('action', ['save_note', 'search', 'refresh', 'review_match'])
def test_unsaved_review_survives_a_findings_refresh(window, action):
    draft_review(window)
    if action == 'save_note':
        window.note_target.setCurrentIndex(0)
        window.notes.setPlainText('side note')
        window.save_note()
        assert window.project.annotations[-1].text == 'side note'
    elif action == 'search':
        window.finding_search.setText(window._finding.summary[:4])
    elif action == 'refresh':
        window.refresh()
    else:
        window.match_review.setCurrentText('accepted')
        window.refresh_findings()
    assert shown_review(window) == ('needs-review', 'my long typed conclusion')
    assert window._finding.analyst_conclusion == '' and window._finding.review == 'unreviewed'  # still unsaved


def test_unsaved_review_returns_after_its_finding_was_filtered_out(window):
    draft_review(window)
    window.finding_search.setText('no finding has this text')
    assert window._finding is None and window.conclusion.toPlainText() == ''
    window.finding_search.clear()
    window.findings_list.setCurrentRow(0)
    assert shown_review(window) == ('needs-review', 'my long typed conclusion')


def test_each_finding_keeps_its_own_unsaved_review(window):
    add_second_finding(window)
    first, second = window.findings_list.currentRow(), row_of(window.findings_list, 'second-finding')
    draft_review(window, 'about the first')
    window.findings_list.setCurrentRow(second)
    assert shown_review(window) == ('unreviewed', '')
    draft_review(window, 'about the second', 'rejected')
    window.findings_list.setCurrentRow(first)
    assert shown_review(window) == ('needs-review', 'about the first')
    window.findings_list.setCurrentRow(second)
    assert shown_review(window) == ('rejected', 'about the second')


def test_refresh_keeps_the_cursor_and_undo_history_of_the_text_being_typed(window):
    window.conclusion.insertPlainText('typed')
    cursor = window.conclusion.textCursor()
    cursor.setPosition(2)
    window.conclusion.setTextCursor(cursor)
    window.refresh()
    assert window.conclusion.textCursor().position() == 2
    assert window.conclusion.document().isUndoAvailable()


def test_saved_review_replaces_the_draft_and_is_shown_after_refresh(window):
    draft_review(window)
    window.review_finding()
    assert window._finding.review == 'needs-review'
    assert window._finding.analyst_conclusion == 'my long typed conclusion'
    window.service.review_finding(window._finding.id, 'accepted', 'changed by another feature')
    window.refresh()
    assert shown_review(window) == ('accepted', 'changed by another feature')


def test_reverting_to_the_saved_value_leaves_no_draft(window):
    draft_review(window)
    draft_review(window, '', 'unreviewed')
    window.service.review_finding(window._finding.id, 'accepted', 'saved elsewhere')
    window.refresh()
    assert shown_review(window) == ('accepted', 'saved elsewhere')


@pytest.mark.parametrize('answer', [QMessageBox.StandardButton.No, QMessageBox.StandardButton.Yes])
def test_a_draft_never_silently_replaces_a_review_saved_after_it_was_started(window, monkeypatch, answer):
    draft_review(window)
    window.service.review_finding(window._finding.id, 'accepted', 'saved elsewhere')
    window.refresh()
    assert shown_review(window) == ('needs-review', 'my long typed conclusion')
    asked = []
    monkeypatch.setattr(QMessageBox, 'exec', lambda box: asked.append(box) or answer)
    window.review_finding()
    assert len(asked) == 1 and 'saved elsewhere' in asked[0].text()
    assert asked[0].textFormat() == Qt.TextFormat.PlainText
    assert asked[0].defaultButton() is asked[0].button(QMessageBox.StandardButton.No)
    kept = answer == QMessageBox.StandardButton.No
    assert window._finding.analyst_conclusion == ('saved elsewhere' if kept else 'my long typed conclusion')
    assert shown_review(window) == ('needs-review', 'my long typed conclusion')


def test_an_ordinary_save_asks_nothing(window, monkeypatch):
    monkeypatch.setattr(QMessageBox, 'exec', lambda _box: pytest.fail('unexpected question'))
    draft_review(window)
    window.review_finding()
    draft_review(window, 'second thoughts')
    window.review_finding()
    assert window._finding.analyst_conclusion == 'second thoughts'


# ---- notes -------------------------------------------------------------------------------------------------------

def test_note_draft_stays_with_the_match_it_was_typed_for(window):
    window.navigator.setCurrentRow(0)
    first = window.current_match().id
    window.notes.setPlainText('note about the first match')
    window.navigator.setCurrentRow(1)
    assert window.notes.toPlainText() == ''
    window.notes.setPlainText('note about the second match')
    window.save_note()
    assert window.project.annotations[-1].target_id == window.current_match().id != first
    assert window.notes.toPlainText() == ''
    window.navigator.setCurrentRow(0)
    assert window.notes.toPlainText() == 'note about the first match'
    window.save_note()
    assert (window.project.annotations[-1].target_id, window.project.annotations[-1].text) == (
        first, 'note about the first match')
    window.navigator.setCurrentRow(1)
    window.navigator.setCurrentRow(0)
    assert window.notes.toPlainText() == ''


def test_note_draft_follows_the_note_target_choice(window):
    window.note_target.setCurrentIndex(1)
    window.notes.setPlainText('about the finding')
    window.note_target.setCurrentIndex(0)
    assert window.notes.toPlainText() == ''
    window.note_target.setCurrentIndex(1)
    assert window.notes.toPlainText() == 'about the finding'


def test_note_draft_survives_refresh_and_navigator_search(window):
    window.navigator.setCurrentRow(1)
    window.notes.setPlainText('half a thought')
    window.refresh()
    assert window.notes.toPlainText() == 'half a thought'
    window.search.setText('no function has this name')
    assert window.current_match() is None and window.notes.toPlainText() == ''
    assert not window.notes.isEnabled()  # there is nothing the text could belong to
    window.search.clear()
    window.navigator.setCurrentRow(1)
    assert window.notes.toPlainText() == 'half a thought' and window.notes.isEnabled()


def test_the_note_editor_says_what_it_needs(window):
    window.search.setText('no function has this name')
    window.note_target.setCurrentIndex(0)
    assert not window.notes.isEnabled() and window.project is not None
    assert 'Needs a selected match or finding as the note target, and no running job.' in window.notes.toolTip()


def test_note_draft_of_a_replaced_match_is_reported_not_lost_or_retargeted(window):
    window.navigator.setCurrentRow(1)
    old = window.current_match()
    window.notes.setPlainText('note typed while the comparison ran')
    replaced = [match.model_copy(update={'id': f'new-{index}'}) for index, match in enumerate(window.project.matches)]
    window.service.project = window.project.model_copy(update={'matches': replaced})
    window.refresh()
    assert window.current_match().id != old.id and window.notes.toPlainText() == ''
    assert window.logs.toPlainText().count('note typed while the comparison ran') == 1
    window.refresh()
    assert window.logs.toPlainText().count('note typed while the comparison ran') == 1


def replace_matches(window, prefix):
    replaced = [match.model_copy(update={'id': f'{prefix}-{index}'})
                for index, match in enumerate(window.project.matches)]
    window.service.project = window.project.model_copy(update={'matches': replaced})
    window.refresh()


def test_a_replaced_note_longer_than_the_log_is_kept_whole(window):
    text = '\n'.join(f'line {number}' for number in range(5000))
    window.note_target.setCurrentIndex(0)
    window.notes.setPlainText(text)
    replace_matches(window, 'new')
    assert text in window.logs.toPlainText()


def test_a_replaced_note_returns_to_the_log_after_later_output_pushed_it_out(window):
    window.note_target.setCurrentIndex(0)
    window.notes.setPlainText('first\nsecond')
    replace_matches(window, 'new')
    for number in range(2100):
        window.logs.appendPlainText(f'backend output {number}')
    assert 'first' not in window.logs.toPlainText()
    window.refresh()
    window.refresh()
    assert window.logs.toPlainText().count('was not saved:\nfirst\nsecond') == 1


# ---- projects ----------------------------------------------------------------------------------------------------

def test_drafts_never_cross_projects_and_return_with_their_own(window, tmp_path):
    window.note_target.setCurrentIndex(0)
    match_id, root = window.current_match().id, window.service.root
    window.notes.setPlainText('note about project A')
    draft_review(window, 'conclusion about project A')
    window.set_service(ProjectService.sample(tmp_path / 'second'))
    assert window.notes.toPlainText() == ''
    window.findings_list.setCurrentRow(0)
    assert shown_review(window) == ('unreviewed', '') and window.notes.toPlainText() == ''
    before = len(window.project.annotations)
    window.save_note()
    assert len(window.project.annotations) == before
    window.set_service(ProjectService.open(root))
    window.findings_list.setCurrentRow(0)
    assert shown_review(window) == ('needs-review', 'conclusion about project A')
    window.navigator.setCurrentRow(row_of(window.navigator, match_id))
    window.note_target.setCurrentIndex(0)
    assert window.notes.toPlainText() == 'note about project A'


def test_drafts_do_not_cross_into_a_backup_copy_which_has_the_same_project_id(window, monkeypatch, tmp_path):
    monkeypatch.setattr(QMessageBox, 'exec', lambda _box: pytest.fail('unexpected question'))
    match_id, original = window.current_match().id, window.service.root
    draft_review(window, 'conclusion for the original', 'rejected')
    window.note_target.setCurrentIndex(0)
    window.notes.setPlainText('note for the original')

    def select():
        window.findings_list.setCurrentRow(0)
        window.navigator.setCurrentRow(row_of(window.navigator, match_id))
        window.note_target.setCurrentIndex(0)

    project_id, copy = window.project.id, window.service.backup(tmp_path / 'copy')
    window.set_service(ProjectService.open(copy))
    select()
    assert window.project.id == project_id and window.service.root != original
    assert shown_review(window) == ('unreviewed', '') and window.notes.toPlainText() == ''
    notes = len(window.project.annotations)
    window.review_finding()
    window.save_note()
    assert window._finding.analyst_conclusion == '' and len(window.project.annotations) == notes
    window.set_service(ProjectService.open(original))
    select()
    assert shown_review(window) == ('rejected', 'conclusion for the original')
    assert window.notes.toPlainText() == 'note for the original'


def test_a_note_replaced_in_the_original_is_not_reported_in_its_backup_copy(window, tmp_path):
    window.navigator.setCurrentRow(1)
    window.notes.setPlainText('note for the original')
    window.set_service(ProjectService.open(window.service.backup(tmp_path / 'copy')))
    replaced = [match.model_copy(update={'id': f'new-{index}'}) for index, match in enumerate(window.project.matches)]
    window.service.project = window.project.model_copy(update={'matches': replaced})
    window.refresh()
    assert 'note for the original' not in window.logs.toPlainText()


def test_a_window_without_a_project_still_refreshes(window):
    window.note_target.setCurrentIndex(1)
    service, window.service = window.service, None
    service.close()
    window.update_controls()
    window.refresh()
    assert window.notes.toPlainText() == '' and not window.notes.isEnabled()


def test_failed_adoption_keeps_the_drafts_of_the_project_that_stays_open(window, monkeypatch, tmp_path):
    window.note_target.setCurrentIndex(0)
    window.notes.setPlainText('note about project A')
    draft_review(window)
    candidate = ProjectService.sample(tmp_path / 'candidate')
    actual = window.refresh_recent

    def fail_for_candidate():
        actual()
        if window.service is candidate:
            raise RuntimeError('incoming view failed')

    monkeypatch.setattr(window, 'refresh_recent', fail_for_candidate)
    with pytest.raises(RuntimeError, match='incoming view failed'):
        window.set_service(candidate)
    window.findings_list.setCurrentRow(0)
    assert shown_review(window) == ('needs-review', 'my long typed conclusion')
    window.note_target.setCurrentIndex(0)
    assert window.notes.toPlainText() == 'note about project A'


def test_drafts_are_memory_only(window, settings):  # noqa: F811
    draft_review(window, 'secret-draft-text')
    window.notes.setPlainText('secret-draft-text')
    root = window.service.root
    window.close()
    settings.sync()
    assert all('secret-draft-text' not in str(settings.value(key)) for key in settings.allKeys())
    assert not [path for path in root.rglob('*') if path.is_file() and b'secret-draft-text' in path.read_bytes()]
