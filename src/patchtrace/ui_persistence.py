"""GUI write boundary: ask before stored work is replaced; report success only after persistence completes."""
from __future__ import annotations

from collections.abc import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox

from .tooltips import apply_tooltip


def confirm_replacing(window, title: str, text: str) -> bool:
    """A plain-text Yes/No question; No is the default."""
    choices = QMessageBox.StandardButton
    box = QMessageBox(QMessageBox.Icon.Question, title, text, choices.Yes | choices.No, window)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setDefaultButton(choices.No)
    apply_tooltip(box.button(choices.Yes), 'confirm.yes')
    apply_tooltip(box.button(choices.No), 'confirm.no')
    return box.exec() == choices.Yes


def commit_and_report(window, writer: Callable[[], None], success_message: str = '') -> bool:
    """Commit a state change or display its error; never claim success after a failed write."""
    try:
        writer()
    except Exception as exc:
        window.show_error(str(exc))
        return False
    if success_message:
        window.statusBar().showMessage(success_message)
    return True
