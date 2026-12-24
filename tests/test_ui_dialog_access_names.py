"""SPEC-45 R-N1, R-N2 and R-N7 for the desktop dialogs: every focusable control has a name of its own. Names are
read as in test_gui_a11y_window: the explicit name, a button's text, or the label that has the control as buddy."""
from __future__ import annotations

from collections import Counter

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractButton,
    QAbstractItemView,
    QAbstractSpinBox,
    QComboBox,
    QDialog,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QTabBar,
    QWidget,
)
from qt_support import join_gui_threads, main_window, settings  # noqa: F401

from patchtrace import ui
from patchtrace.evidence import build_context

CONTROLS = (QAbstractButton, QAbstractItemView, QAbstractSpinBox, QComboBox, QLineEdit, QPlainTextEdit)


def text_dialog(window, monkeypatch):
    shown = []
    monkeypatch.setattr(QDialog, 'exec', lambda dialog: shown.append(dialog))
    ui.text_dialog(window, 'Stale evidence', 'text')
    return shown[0]


DIALOGS = {
    'new_project': lambda window, _patch: ui.NewProjectDialog(window),
    'acquire': lambda window, _patch: ui.AcquisitionDialog(window),
    'correct': lambda window, _patch: ui.CorrectMatchDialog(window.project, window.current_match(), window),
    'context': lambda window, _patch: ui.ContextDialog(
        build_context(window.project, [window.current_match().id]), window.settings, window),
    'export': lambda window, _patch: ui.ExportDialog(window.project, window.service.root, [], window),
    'setup': lambda window, _patch: ui.SetupDialog(window.settings, window, window.profile_directory),
    'text': text_dialog,
}


@pytest.fixture(params=DIALOGS)
def dialog(request, main_window, monkeypatch):  # noqa: F811
    shown = DIALOGS[request.param](main_window, monkeypatch)
    yield shown
    shown.close()


def is_part_of_a_control(widget: QWidget) -> bool:
    """Qt's own children (a combo box's popup, a spin box's line edit, a tab bar's scroll arrows)."""
    parent = widget.parent()
    while parent is not None and not isinstance(parent, QDialog):
        if isinstance(parent, (QComboBox, QAbstractSpinBox, QTabBar, QLineEdit, QAbstractItemView)):
            return True
        parent = parent.parent()
    return False


def controls(dialog: QDialog) -> list[QWidget]:
    return [widget for widget in dialog.findChildren(QWidget) if isinstance(widget, CONTROLS)
            and widget.focusPolicy() != Qt.FocusPolicy.NoFocus and not is_part_of_a_control(widget)]


def name(widget: QWidget, buddies: dict[QWidget, str]) -> str:
    text = widget.text() if isinstance(widget, QAbstractButton) else ''
    return (widget.accessibleName() or text or buddies.get(widget, '')).strip()


def test_every_focusable_control_of_a_dialog_has_a_name(dialog):
    buddies = {label.buddy(): label.text() for label in dialog.findChildren(QLabel) if label.buddy() is not None}
    found = controls(dialog)
    assert found
    unnamed = [f'{type(widget).__name__}#{widget.objectName()}' for widget in found if not name(widget, buddies)]
    assert not unnamed, sorted(unnamed)


def test_the_controls_of_a_dialog_have_distinct_names(dialog):
    buddies = {label.buddy(): label.text() for label in dialog.findChildren(QLabel) if label.buddy() is not None}
    names = Counter(name(widget, buddies) for widget in controls(dialog))
    assert not {text: count for text, count in names.items() if count > 1}


def test_a_browse_button_names_what_it_chooses(dialog):
    buttons = [widget for widget in controls(dialog) if isinstance(widget, QAbstractButton)
               and widget.text().startswith('Browse')]
    assert all(button.accessibleName().startswith('Browse for the ') for button in buttons)
    assert all(button.objectName().endswith('browse') for button in buttons)  # the ids stay


def test_the_symbol_choice_reads_as_text(main_window):  # noqa: F811
    setup = ui.SetupDialog(main_window.settings, main_window, main_window.profile_directory)
    symbols = setup.symbols
    for button in (symbols.off, symbols.local, symbols.online):  # speech input needs the visible label in the name
        assert button.accessibleName() == button.text()
    assert symbols.folder_list.accessibleName() == 'Local PDB folders'
    assert [w.objectName() for w in (symbols.off, symbols.local, symbols.online, symbols.folder_list)] == [
        'setup.symbol_off', 'setup.symbol_local', 'setup.symbol_downloads', 'setup.symbol_dirs']
    setup.close()


def test_the_profile_rows_name_their_detector(main_window):  # noqa: F811
    setup = ui.SetupDialog(main_window.settings, main_window, main_window.profile_directory)
    for detector, spin in setup.profiles.weights.items():
        assert spin.accessibleName() == f'{detector} weight'
        assert setup.profiles.enabled[detector].accessibleName() == f'{detector} enabled'  # R-N2: not eight "enabled"
    setup.close()
