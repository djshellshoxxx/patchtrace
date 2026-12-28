"""SPEC-01a: explicit timeout edits cannot silently save a different budget."""
from __future__ import annotations

import pytest
from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import QDialog, QDialogButtonBox

from patchtrace import ui
from patchtrace.ui_timeout import ERROR


@pytest.fixture
def dialog(qtbot, tmp_path, monkeypatch):
    # This slice must never inspect or launch local backend installations.
    monkeypatch.setattr(ui.SetupDialog, 'discover_existing', lambda self: None)
    settings = QSettings(str(tmp_path / 'setup.ini'), QSettings.Format.IniFormat)
    settings.setValue('backend/timeout', 4567)
    view = ui.SetupDialog(settings, profile_directory=tmp_path / 'profiles')
    qtbot.addWidget(view)
    view.show()
    return view, settings


@pytest.mark.parametrize('text', ['', '0', '9', '-1', '86401', '100000', '12.5', '1e3', 'abc', '１２'])
def test_invalid_entry_survives_focus_change_and_blocks_save_and_diagnosis(dialog, qtbot, monkeypatch, text):
    view, settings = dialog
    view.timeout.setFocus()
    view.timeout.setText(text)
    view.check.setFocus()  # unlike QSpinBox, preserve the invalid input on blur
    calls = []
    monkeypatch.setattr(ui, 'diagnose', lambda *_: calls.append('diagnosed'))
    qtbot.mouseClick(view.check, Qt.MouseButton.LeftButton)
    assert view.worker is None and not calls
    assert view.timeout.text() == text
    assert view.timeout_choice.error.text() == ERROR
    buttons = view.findChild(QDialogButtonBox)
    qtbot.mouseClick(buttons.button(QDialogButtonBox.StandardButton.Ok), Qt.MouseButton.LeftButton)
    assert view.isVisible() and view.result() != QDialog.DialogCode.Accepted
    assert settings.value('backend/timeout', type=int) == 4567
    assert view.timeout.hasFocus()


@pytest.mark.parametrize('seconds', [10, 3600, 7200, 14400, 86400])
def test_valid_budget_reaches_config_and_save(dialog, seconds):
    view, settings = dialog
    view.timeout.setText(str(seconds))
    assert view.config().timeout_seconds == seconds
    assert view.timeout_choice.error.text() == ''
    view.accept()
    assert view.result() == QDialog.DialogCode.Accepted
    # MainWindow owns persistence; simply choosing/accepting here cannot write.
    assert settings.value('backend/timeout', type=int) == 4567


def test_presets_are_keyboard_accessible_and_custom_retains_text(dialog, qtbot):
    view, settings = dialog
    presets = view.timeout_choice.presets
    assert presets.currentText() == 'Custom'
    assert view.timeout.value() == 4567
    presets.setFocus()
    qtbot.keyClick(presets, Qt.Key.Key_Down)
    assert view.timeout.value() == 3600
    qtbot.keyClick(presets, Qt.Key.Key_Down)
    assert view.timeout.value() == 7200
    qtbot.keyClick(presets, Qt.Key.Key_Down)
    assert view.timeout.value() == 14400
    presets.setCurrentIndex(0)
    presets.activated.emit(0)
    assert view.timeout.value() == 14400
    view.timeout.setText('12345')
    assert presets.currentText() == 'Custom'
    view.timeout.setText('0')
    presets.setCurrentIndex(1)
    presets.activated.emit(1)
    assert view.timeout.value() == 3600 and view.timeout_choice.error.text() == ''
    assert presets.accessibleName() and presets.accessibleDescription()
    view.reject()
    assert settings.value('backend/timeout', type=int) == 4567


def test_save_invalid_timeout_from_profiles_returns_to_visible_error(dialog):
    view, settings = dialog
    view.timeout.setText('')
    view.tabs.setCurrentWidget(view.profiles)
    view.accept()
    assert view.tabs.currentIndex() == 0
    assert view.timeout.hasFocus()
    assert view.isVisible() and view.timeout_choice.error.text() == ERROR
    assert settings.value('backend/timeout', type=int) == 4567


def automatic_dialog(qtbot, tmp_path, monkeypatch, stored=None):
    monkeypatch.setattr(ui.SetupDialog, 'discover_existing', lambda self: None)
    settings = QSettings(str(tmp_path / 'fresh.ini'), QSettings.Format.IniFormat)
    if stored is not None:
        settings.setValue('backend/timeout', stored)
    view = ui.SetupDialog(settings, profile_directory=tmp_path / 'profiles')
    qtbot.addWidget(view)
    view.show()
    return view, settings


@pytest.mark.parametrize('stored', [None, '-5', 'huge', 9, 86401])
def test_without_a_usable_saved_timeout_the_dialog_is_automatic(qtbot, tmp_path, monkeypatch, stored):
    view, _ = automatic_dialog(qtbot, tmp_path, monkeypatch, stored)
    assert view.timeout_choice.presets.currentText() == 'Automatic'
    assert view.timeout_choice.seconds() is None and view.config().timeout_seconds is None
    assert view.timeout.text() == '' and view.timeout.placeholderText() == 'Automatic'
    assert view.timeout_choice.error.text() == '' and view.timeout_choice.validate()
    view.accept()
    assert view.result() == QDialog.DialogCode.Accepted


def test_a_typed_limit_leaves_automatic_and_clearing_it_is_an_error(qtbot, tmp_path, monkeypatch):
    view, _ = automatic_dialog(qtbot, tmp_path, monkeypatch)
    view.timeout.setFocus()
    qtbot.keyClicks(view.timeout, '7200')
    assert view.timeout_choice.seconds() == 7200 == view.config().timeout_seconds
    assert view.timeout_choice.presets.currentText() == '2 hours (7200 seconds)'
    view.timeout.setText('')
    assert view.timeout_choice.error.text() == ERROR and view.timeout.placeholderText() == ''
    view.accept()
    assert view.isVisible()


def test_automatic_can_be_chosen_again(dialog):
    view, _ = dialog
    presets = view.timeout_choice.presets
    presets.setCurrentIndex(presets.findText('Automatic'))
    presets.activated.emit(presets.currentIndex())
    assert view.timeout_choice.seconds() is None and view.timeout_choice.error.text() == ''
    assert presets.currentText() == 'Automatic' and view.timeout.text() == ''  # no old number beside Automatic
    view.accept()
    assert view.result() == QDialog.DialogCode.Accepted


@pytest.mark.parametrize(('stored', 'notch'), [(None, 120), (None, -120), (14400, 120), (14400, -120)])
def test_scrolling_over_the_presets_changes_nothing(qtbot, tmp_path, monkeypatch, stored, notch):
    from PySide6.QtCore import QPoint, QPointF
    from PySide6.QtGui import QWheelEvent
    from PySide6.QtWidgets import QApplication
    view, _ = automatic_dialog(qtbot, tmp_path, monkeypatch, stored)
    presets, spot = view.timeout_choice.presets, QPointF(5, 5)
    QApplication.sendEvent(presets, QWheelEvent(
        spot, presets.mapToGlobal(spot), QPoint(0, notch), QPoint(0, notch), Qt.MouseButton.NoButton,
        Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False))
    assert view.timeout_choice.seconds() == stored


def test_a_screen_reader_hears_that_the_empty_field_is_automatic(qtbot, tmp_path, monkeypatch):
    view, _ = automatic_dialog(qtbot, tmp_path, monkeypatch)
    assert view.timeout.accessibleName() == 'Comparison timeout in seconds, automatic'
    view.timeout.setText('600')
    assert view.timeout.accessibleName() == 'Comparison timeout in seconds'


def test_custom_after_automatic_asks_for_a_limit_and_otherwise_stays_selected(qtbot, tmp_path, monkeypatch):
    view, _ = automatic_dialog(qtbot, tmp_path, monkeypatch)
    presets = view.timeout_choice.presets

    def custom():
        presets.setCurrentIndex(0)
        presets.activated.emit(0)

    custom()
    assert view.timeout_choice.error.text() == ERROR and view.focusWidget() is view.timeout
    assert not view.timeout_choice.validate()
    view.timeout.setText('3600')
    assert presets.currentText() == '1 hour (3600 seconds)'
    custom()
    assert presets.currentText() == 'Custom' and view.timeout_choice.seconds() == 3600


@pytest.mark.parametrize(('stored', 'chosen', 'saved'), [
    (None, None, None),  # Save setup without touching the timeout must not store 3600
    (None, 600, 600), (4567, 4567, 4567), (4567, None, None)])
def test_setup_saves_only_a_chosen_timeout(qtbot, tmp_path, monkeypatch, stored, chosen, saved):
    monkeypatch.setattr(ui.SetupDialog, 'discover_existing', lambda self: None)
    settings = QSettings(str(tmp_path / 'main.ini'), QSettings.Format.IniFormat)
    if stored is not None:
        settings.setValue('backend/timeout', stored)
    view = ui.MainWindow(ui.ProjectService.sample(tmp_path / 'case'), settings)
    qtbot.addWidget(view)
    assert view.backend_config().timeout_seconds == stored

    def accept(dialog):
        if chosen is None:
            presets = dialog.timeout_choice.presets
            presets.activated.emit(presets.findText('Automatic'))
        elif chosen != stored:
            dialog.timeout.setText(str(chosen))
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(ui.SetupDialog, 'exec', accept)
    view.setup()
    assert settings.contains('backend/timeout') is (saved is not None)
    assert view.backend_config().timeout_seconds == saved


def test_the_desktop_leaves_the_limit_of_a_bundle_in_force(qtbot, tmp_path, monkeypatch):
    from dataclasses import replace

    from patchtrace.backend import effective_timeout
    settings = QSettings(str(tmp_path / 'bundle.ini'), QSettings.Format.IniFormat)
    monkeypatch.setattr(ui, 'bundle_config', lambda config: replace(config, bundle=True, bundle_timeout_seconds=14400))
    view = ui.MainWindow(ui.ProjectService.sample(tmp_path / 'case'), settings)
    qtbot.addWidget(view)
    assert effective_timeout(view.backend_config()) == 14400
    settings.setValue('backend/timeout', 3600)
    assert effective_timeout(view.backend_config()) == 3600


def test_automatic_survives_fallback_scope_timeout_and_preserves_unrelated_fallbacks(qtbot, tmp_path, monkeypatch):
    from dataclasses import replace
    from pathlib import Path

    from patchtrace.backend import effective_timeout

    monkeypatch.setattr(ui.SetupDialog, 'discover_existing', lambda self: None)
    monkeypatch.setattr(ui, 'bundle_config', lambda config: replace(config, bundle=True, bundle_timeout_seconds=14400))
    user_dir, sys_dir = tmp_path / 'user_cfg', tmp_path / 'sys_cfg'
    user_dir.mkdir()
    sys_dir.mkdir()
    org, app = f'PatchTraceTest_{tmp_path.name}', 'TimeoutFallback'
    prior_user = str(Path(QSettings(QSettings.Format.IniFormat, QSettings.Scope.UserScope, org, app).fileName()).parents[1])
    prior_sys = str(Path(QSettings(QSettings.Format.IniFormat, QSettings.Scope.SystemScope, org, app).fileName()).parents[1])
    QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.UserScope, str(user_dir))
    QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.SystemScope, str(sys_dir))
    try:
        system_cfg = QSettings(QSettings.Format.IniFormat, QSettings.Scope.SystemScope, org, app)
        system_cfg.setValue('backend/timeout', 7200)
        system_cfg.setValue('desktop/unrelated_fallback', 'kept')
        system_cfg.sync()

        settings = QSettings(QSettings.Format.IniFormat, QSettings.Scope.UserScope, org, app)
        settings.setValue('backend/timeout', 3600)
        settings.sync()
        view = ui.MainWindow(ui.ProjectService.sample(tmp_path / 'case'), settings)
        qtbot.addWidget(view)
        assert effective_timeout(view.backend_config()) == 3600

        # Cancel keeps primary 3600 intact.
        monkeypatch.setattr(ui.SetupDialog, 'exec', lambda _dialog: QDialog.DialogCode.Rejected)
        view.setup()
        assert effective_timeout(view.backend_config()) == 3600

        # Choosing Automatic must shadow the SystemScope 7200 fallback so the 14400 bundle limit applies.
        def choose_automatic(dialog):
            presets = dialog.timeout_choice.presets
            presets.activated.emit(presets.findText('Automatic'))
            return QDialog.DialogCode.Accepted

        monkeypatch.setattr(ui.SetupDialog, 'exec', choose_automatic)
        view.setup()
        settings.sync()
        assert ui.saved_timeout(settings) is None
        assert effective_timeout(view.backend_config()) == 14400
        assert settings.value('desktop/unrelated_fallback') == 'kept'

        # Reopening Setup shows Automatic, not the SystemScope 7200 fallback.
        reopened = ui.SetupDialog(settings, profile_directory=tmp_path / 'profiles')
        qtbot.addWidget(reopened)
        assert reopened.timeout_choice.presets.currentText() == 'Automatic'
        assert reopened.timeout_choice.seconds() is None

        # Explicit numeric choice still overrides both bundle policy and SystemScope fallback.
        def choose_explicit(dialog):
            dialog.timeout.setText('3600')
            return QDialog.DialogCode.Accepted

        monkeypatch.setattr(ui.SetupDialog, 'exec', choose_explicit)
        view.setup()
        assert ui.saved_timeout(settings) == 3600
        assert effective_timeout(view.backend_config()) == 3600
    finally:
        QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.UserScope, prior_user)
        QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.SystemScope, prior_sys)
