"""Typing in the function navigator's search rebuilds the list once, after a pause (docs/specs/ui.md, "Workspace
controls"). Every other change of the field applies at once. Offscreen Qt on the synthetic sample."""
from __future__ import annotations

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QToolButton
from qt_support import join_gui_threads, main_window, settings  # noqa: F401

from patchtrace.service import ProjectService

SETTLED_MS = 400  # well past the pause


@pytest.fixture
def window(main_window):  # noqa: F811
    main_window.rebuilds = []
    main_window.navigator.model().modelReset.connect(lambda: main_window.rebuilds.append(1))
    main_window.rebuilds.clear()
    assert main_window.navigator.count() == 4
    return main_window


def names(window):
    return [window.navigator.item(row).text().split(' ')[0] for row in range(window.navigator.count())]


def test_typing_rebuilds_the_list_once_after_a_pause(window, qtbot):
    qtbot.keyClicks(window.search, 'read_item')
    assert window.search.text() == 'read_item' and window.rebuilds == [] and window.navigator.count() == 4
    qtbot.waitUntil(lambda: window.navigator.count() == 1, timeout=5000)
    qtbot.wait(SETTLED_MS)
    assert window.rebuilds == [1] and names(window) == ['read_item']
    assert window.current_match().older[0].name == 'read_item'


def test_enter_applies_typed_text_at_once(window, qtbot):
    qtbot.keyClicks(window.search, 'read')
    qtbot.keyClick(window.search, Qt.Key.Key_Return)
    assert names(window) == ['read_item'] and window.rebuilds == [1]
    qtbot.keyClick(window.search, Qt.Key.Key_Return)  # nothing is pending any more
    qtbot.wait(SETTLED_MS)
    assert window.rebuilds == [1]


def test_text_set_by_the_program_and_the_clear_button_apply_at_once(window, qtbot):
    window.search.setText('read_item')
    assert window.navigator.count() == 1
    window.search.clear()
    assert window.navigator.count() == 4
    qtbot.keyClicks(window.search, 'read')
    window.search.setText('no function has this name')  # overtakes the typed text that is still pending
    assert window.navigator.count() == 0 and window.rebuilds == [1, 1, 1]
    window.search.findChild(QToolButton).click()
    assert window.search.text() == '' and window.navigator.count() == 4
    qtbot.wait(SETTLED_MS)
    assert window.rebuilds == [1, 1, 1, 1]
    qtbot.keyClicks(window.search, 'read')
    assert window.rebuilds == [1, 1, 1, 1]  # typing after the clear button is typing again


def test_another_filter_applies_the_pending_text_too(window, qtbot):
    qtbot.keyClicks(window.search, 'read')
    window.finding_match_filter.setChecked(True)
    assert names(window) == ['read_item']
    qtbot.wait(SETTLED_MS)
    assert window.rebuilds == [1]


def test_going_to_a_match_sees_the_list_without_the_filter_being_edited(window, qtbot):
    window.search.setText('r')
    target = next(m.id for m in window.project.matches if m.older and m.older[0].name == 'get_version')
    window.search.setText('read_item')
    window.search.selectAll()
    qtbot.keyClick(window.search, Qt.Key.Key_Delete)  # the field is empty, the list still filtered
    assert window.search.text() == '' and window.navigator.count() == 1
    assert window.panels.port.select_match(target, clear_filters=True)
    qtbot.wait(SETTLED_MS)
    assert window.current_match().id == target and window.navigator.count() == 4


def test_typing_keeps_the_note_draft_with_its_match(window, qtbot):
    window.navigator.setCurrentRow(3)
    drafted = window.current_match().id
    window.notes.setPlainText('belongs to one match')
    qtbot.keyClicks(window.search, 'read_item')
    assert window.current_match().id == drafted and window.notes.toPlainText() == 'belongs to one match'
    qtbot.waitUntil(lambda: window.navigator.count() == 1, timeout=5000)
    assert window.current_match().id != drafted and window.notes.toPlainText() == ''
    window.search.clear()
    window.navigator.setCurrentRow(3)
    assert window.current_match().id == drafted and window.notes.toPlainText() == 'belongs to one match'


def test_a_pending_rebuild_never_reaches_another_project(window, qtbot, tmp_path):
    qtbot.keyClicks(window.search, 'read')
    window.set_service(ProjectService.sample(tmp_path / 'other'))
    assert names(window) == ['read_item']  # adoption already applied the text to the new project
    count = len(window.rebuilds)
    window.navigator.clearSelection()
    qtbot.wait(SETTLED_MS)
    assert len(window.rebuilds) == count


def test_a_pending_rebuild_does_not_run_after_close(window, qtbot):
    qtbot.keyClicks(window.search, 'read')
    window.close()
    assert window.service is None
    qtbot.wait(SETTLED_MS)
    assert window.rebuilds == [] and window.navigator.count() == 4
