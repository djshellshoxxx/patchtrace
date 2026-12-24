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


def show_pair(window, mode, *bodies):
    """Show one match whose functions agree in name and address on both sides; ``bodies`` holds one
    (older, newer) pair of record fields for each function."""
    match = window.current_match()
    base, other = match.older[0], match.newer[0].artifact_id
    pairs = [(base.model_copy(update={'id': f'o{index}', **older}),
              base.model_copy(update={'id': f'n{index}', 'artifact_id': other, **newer}))
             for index, (older, newer) in enumerate(bodies)]
    match = match.model_copy(update={'older': [pair[0] for pair in pairs], 'newer': [pair[1] for pair in pairs]})
    window.service.project = window.project.model_copy(update={'matches': [match]})
    window.mode.setCurrentIndex(mode)
    window.refresh()
    assert window._hunks == []
    return window.match_label.text()


CHANGED = {'code': 'int f(){return 0;}', 'assembly': 'mov eax, 0'}, {'code': 'int f(){return 1;}',
                                                                    'assembly': 'mov eax, 1'}


@pytest.mark.parametrize('mode, field, kind', [(0, 'code', 'decompiled code'), (1, 'assembly', 'assembly')])
@pytest.mark.parametrize('empty', [None, ''])
def test_missing_text_on_both_sides_is_not_reported_as_equal(window, mode, field, kind, empty):
    older, newer = ({**side, field: empty} for side in CHANGED)
    label = show_pair(window, mode, (older, newer))
    assert label.endswith(f' · {kind} unavailable; nothing to compare') and 'no text differences' not in label


def test_partly_missing_text_limits_the_claim_to_the_functions_that_have_it(window):
    older, newer = ({**side, 'assembly': None} for side in CHANGED)
    label = show_pair(window, 1, (older, newer), ({'assembly': 'ret'}, {'assembly': 'ret'}))
    assert label.endswith(' · assembly unavailable for some functions; no differences in the rest')
    assert NONE_HERE not in label


def test_a_cut_view_claims_nothing_about_the_part_after_the_cut(window):
    shown = 'x = 1;\n' * 40_000
    label = show_pair(window, 0, ({'code': shown + 'old();'}, {'code': shown + 'new();'}))
    assert label.endswith(' · no differences in the shown part (view truncated)') and NONE_HERE not in label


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
