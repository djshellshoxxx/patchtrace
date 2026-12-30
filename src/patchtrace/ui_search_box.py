"""Search field whose owner rebuilds an expensive list: typing asks for one rebuild after a pause, every other change
asks at once (docs/specs/ui.md, "Workspace controls")."""
from __future__ import annotations

from PySide6.QtCore import QTimer, Signal
from PySide6.QtWidgets import QLineEdit

SETTLE_MS = 150  # the pause of the evidence and Unified searches


class SearchBox(QLineEdit):
    apply_requested = Signal()  # rebuild the list for the current text now

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setClearButtonEnabled(True)
        self._typed: str | None = None
        self._pending = QTimer(self)
        self._pending.setSingleShot(True)
        self._pending.setInterval(SETTLE_MS)
        self._pending.timeout.connect(self.apply_requested.emit)
        # Qt emits textEdited only for an edit by the user, and before its textChanged. The clear button emits it
        # afterwards, so the texts are compared: a leftover '' never marks the next change as typed.
        self.textEdited.connect(self._edited)
        self.textChanged.connect(self._changed)
        self.returnPressed.connect(self._apply_pending)

    def _edited(self, text: str) -> None:
        self._typed = text

    def _changed(self, text: str) -> None:
        typed, self._typed = self._typed == text, None
        if typed:
            self._pending.start()
        else:
            self.apply_requested.emit()

    def _apply_pending(self) -> None:
        if self._pending.isActive():
            self.apply_requested.emit()

    def clear(self) -> None:
        """Also applies an edit that emptied the field but is still pending: the caller expects the full list."""
        super().clear()
        self._apply_pending()

    def settle(self) -> None:
        """The owner rebuilt the list, or is closing: nothing is pending any more."""
        self._pending.stop()
