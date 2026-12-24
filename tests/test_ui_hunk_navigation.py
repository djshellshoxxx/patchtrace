"""Previous/Next diff never dead-ends on a function without text differences (SPEC-26 Acceptance C)."""
from __future__ import annotations

import pytest
from PySide6.QtCore import Qt
from qt_support import join_gui_threads, main_window, settings  # noqa: F401

NONE_HERE = 'no text differences in this view'


@pytest.fixture
def window(main_window):  # noqa: F811
    """Three visible matches; the middle one shows the same text on both sides."""
    changed = [m for m in main_window.project.matches if m.older and m.newer][:2]
    assert len(changed) == 2
    same = changed[0].older[0]
    middle = changed[0].model_copy(update={'id': 'same-text', 'older': [same], 'newer': [
        same.model_copy(update={'id': 'same-newer', 'artifact_id': changed[0].newer[0].artifact_id})]})
    main_window.service.project = main_window.project.model_copy(
        update={'matches': [changed[0], middle, changed[1]]})
    main_window.refresh()
    main_window.navigator.setCurrentRow(1)
    assert main_window.current_match().id == 'same-text' and main_window._hunks == []
    return main_window


def click(qtbot, button):
    qtbot.mouseClick(button, Qt.MouseButton.LeftButton)


def test_a_view_without_differences_says_so(window):
    assert NONE_HERE in window.match_label.text()
    window.navigator.setCurrentRow(0)
    assert window._hunks and NONE_HERE not in window.match_label.text()


@pytest.mark.parametrize('button, row', [('previous_diff', 0), ('next_diff', 2)])
def test_buttons_leave_a_function_without_differences(window, qtbot, button, row):
    click(qtbot, getattr(window, button))
    assert window.navigator.currentRow() == row and window._hunks


def test_buttons_can_step_through_a_function_without_differences(window, qtbot):
    window.navigator.setCurrentRow(0)
    for _hunk in window._hunks:
        click(qtbot, window.next_diff)
    assert window.current_match().id == 'same-text'
    click(qtbot, window.next_diff)
    assert window.navigator.currentRow() == 2


@pytest.mark.parametrize('button', ['previous_diff', 'next_diff'])
def test_the_last_visible_function_without_differences_reports_the_end(window, qtbot, button):
    window.service.project = window.project.model_copy(update={'matches': [window.project.matches[1]]})
    window.refresh()
    click(qtbot, getattr(window, button))
    assert window.statusBar().currentMessage() == 'No further changed functions in the current filtered list.'


@pytest.mark.parametrize('button', ['previous_diff', 'next_diff'])
def test_a_raw_view_explains_why_there_is_nothing_to_step_through(window, qtbot, button):
    window.mode.setCurrentIndex(3)
    assert NONE_HERE not in window.match_label.text()  # bytes can differ; only text hunks are absent
    click(qtbot, getattr(window, button))
    assert window.statusBar().currentMessage().startswith('Raw byte views have no text hunks')
    assert window.current_match().id == 'same-text'


def test_buttons_are_disabled_without_a_match(window):
    window.search.setText('no function has this name')
    assert not window.previous_diff.isEnabled() and not window.next_diff.isEnabled()
