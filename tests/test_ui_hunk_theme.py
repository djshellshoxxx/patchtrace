"""The code panes tint changed rows with the active theme, and follow a theme change (GUI plan 8.6)."""
from __future__ import annotations

import pytest
from PySide6.QtGui import QPalette
from PySide6.QtWidgets import QApplication
from qt_support import join_gui_threads, main_window, settings  # noqa: F401
from test_gui_theme_variants import HC_WHITE, LIGHT, FakePrefs

from patchtrace.gui.qt.codediff import clear_selections, hunk_background
from patchtrace.gui.qt.theme import DARK, system_tokens
from patchtrace.gui.theme_math import TEXT_CONTRAST, contrast_ratio

LIGHT_TOKENS = system_tokens(LIGHT)


@pytest.fixture
def window(main_window):  # noqa: F811
    """The sample window over a simulated light platform palette; it starts in the default dark variant."""
    controller = main_window.panels.theme_controller
    main_window.prefs = controller._prefs = FakePrefs(LIGHT)
    main_window.prefs.on_change(controller.refresh)
    changed = next(row for row, match in enumerate(main_window.project.matches) if match.older and match.newer)
    main_window.navigator.setCurrentRow(changed)
    assert main_window._hunks
    return main_window


def tints(window):
    return {item.format.background().color().name() for view in window.views.values()
            for item in view.extraSelections()}


def rows(window):
    return [[(item.cursor.selectionStart(), item.cursor.selectionEnd()) for item in view.extraSelections()]
            for view in window.views.values()]


def expected(window, tokens):
    return {hunk_background(operation, tokens) for _start, _length, operation in window._hunks}


def test_a_theme_change_repaints_the_shown_hunks(window):
    before, dark = rows(window), tints(window)
    assert dark == expected(window, DARK)
    window.panels.theme_controller.set_variant('system')
    assert tints(window) == expected(window, LIGHT_TOKENS) and rows(window) == before
    window.panels.theme_controller.set_variant('dark')
    assert tints(window) == dark and rows(window) == before


def test_text_on_the_tints_is_readable_in_a_light_theme(window):
    window.panels.theme_controller.set_variant('system')
    window.render_match()  # a new render uses the active theme too
    assert tints(window) == expected(window, LIGHT_TOKENS)
    text = LIGHT.color(QPalette.ColorRole.WindowText).name()
    assert min(contrast_ratio(text, tint) for tint in tints(window)) >= TEXT_CONTRAST


def test_repainting_keeps_the_place_in_the_code(window):
    last = len(window._hunks) - 1
    window.hunk_list.setCurrentIndex(last)
    window.select_hunk(last)
    place = [view.textCursor().position() for view in window.views.values()]
    window.panels.theme_controller.set_variant('system')
    assert window._hunk_index == last
    assert [view.textCursor().position() for view in window.views.values()] == place


def test_high_contrast_marks_hunks_by_underline_not_colour(window):
    window.prefs.change(pal=HC_WHITE, contrast=True)
    items = [item for view in window.views.values() for item in view.extraSelections()]
    assert items and all(item.format.fontUnderline() for item in items)
    window.prefs.change(pal=LIGHT, contrast=False)
    items = [item for view in window.views.values() for item in view.extraSelections()]
    assert items and not any(item.format.fontUnderline() for item in items)


def test_cleared_panes_stay_clear_after_a_theme_change(window):
    window.search.setText('no function has this name')
    assert tints(window) == set()
    window.panels.theme_controller.set_variant('system')
    assert tints(window) == set()
    for view in window.views.values():
        clear_selections(view)


def test_the_paired_raw_span_follows_the_theme(window, qtbot):
    window.mode.setCurrentIndex(3)
    qtbot.waitUntil(lambda: window._current_inspection() is not None, timeout=10000)
    window.raw_alignment.toggle.setChecked(True)
    qtbot.waitUntil(lambda: window.raw_alignment.result is not None, timeout=10000)
    assert window.raw_alignment.result.spans
    window.panels.theme_controller.set_variant('system')
    assert tints(window) == {LIGHT_TOKENS.hunk_replace}
    window.raw_alignment.select_span(0)
    assert tints(window) == {LIGHT_TOKENS.hunk_replace}


def test_differing_raw_lines_follow_the_theme(window, qtbot):
    window.mode.setCurrentIndex(3)
    qtbot.waitUntil(lambda: window._raw_sides.get('older') is not None, timeout=10000)
    assert tints(window) == {DARK.hunk_replace}
    window.panels.theme_controller.set_variant('system')
    assert tints(window) == {LIGHT_TOKENS.hunk_replace}
    window._raw_sides = {}
    window.mode.setCurrentIndex(4)
    qtbot.waitUntil(lambda: window._raw_sides.get('older') is not None, timeout=10000)
    QApplication.processEvents()
    assert tints(window) == {LIGHT_TOKENS.hunk_replace}
