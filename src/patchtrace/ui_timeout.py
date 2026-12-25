"""Explicit whole-comparison timeout editing; no execution or settings writes."""
from __future__ import annotations

import re

from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLineEdit, QWidget

from .gui.qt.labels import PlainLabel
from .tooltips import apply_tooltip

ERROR = 'Enter a whole number from 10 to 86400 seconds.'
AUTOMATIC = 'Automatic'
NAME = 'Comparison timeout in seconds'


class TimeoutEdit(QLineEdit):
    """Keep rejected input visible instead of QSpinBox's focus-out correction."""

    def value(self) -> int:
        text = self.text().strip()
        if not re.fullmatch(r'[0-9]{1,5}', text) or not 10 <= int(text) <= 86400:
            raise ValueError(ERROR)
        return int(text)

    def setValue(self, value: int) -> None:
        self.setText(str(value))


class Presets(QComboBox):
    def wheelEvent(self, event) -> None:
        event.ignore()  # scrolling the dialog must not change what Save setup stores


class TimeoutChoice:
    """``seconds=None`` is the automatic choice: no limit saved, so the bundle policy or the default applies."""

    def __init__(self, form, seconds: int | None):
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        self.edit = TimeoutEdit()
        self.automatic = seconds is None
        if seconds is not None:
            self.edit.setValue(seconds)
        self.presets = Presets()
        for label, value in [('Custom', None), ('1 hour (3600 seconds)', 3600),
                             ('2 hours (7200 seconds)', 7200), ('4 hours (14400 seconds)', 14400),
                             (AUTOMATIC, AUTOMATIC)]:
            self.presets.addItem(label, value)
        self.presets.setAccessibleName('Comparison timeout preset')
        apply_tooltip(self.presets, 'setup.timeout_preset')
        apply_tooltip(self.edit, 'setup.timeout')
        layout.addWidget(self.edit)
        layout.addWidget(self.presets)
        form.addRow('Comparison timeout (seconds)', row)
        self.error = PlainLabel('')
        self.error.setWordWrap(True)
        self.error.setObjectName('setup.timeout_error')
        self.error.setAccessibleName('Comparison timeout validation')
        form.addRow(self.error)
        self.note = PlainLabel('Whole comparison budget, not a per-function timeout. '
                               'A longer budget is not a performance fix.')
        self.note.setWordWrap(True)
        form.addRow(self.note)
        self.automatic_note = PlainLabel('Automatic uses the limit of a bundled runtime, or 3600 seconds without one.')
        self.automatic_note.setWordWrap(True)
        form.addRow(self.automatic_note)
        self.presets.activated.connect(self._choose)
        self.edit.textChanged.connect(self._edited)
        self._show()

    def seconds(self) -> int | None:
        """The chosen limit, or None for automatic. Raises ValueError for an invalid entry."""
        return None if self.automatic else self.edit.value()

    def _choose(self, index: int) -> None:
        choice = self.presets.itemData(index)
        if choice == AUTOMATIC:
            self.edit.clear()
            self.automatic = True
            self._show()
        elif choice is not None:
            self.edit.setValue(choice)
        elif self.automatic:  # Custom keeps an entry; after Automatic there is none, so ask for one.
            self._edited()
            self.edit.setFocus()

    def _edited(self, _text: str = '') -> None:
        self.automatic = False
        self._show()

    def _show(self) -> None:
        try:
            choice = AUTOMATIC if self.automatic else self.edit.value()
        except ValueError:
            choice = None
        self.edit.setPlaceholderText(AUTOMATIC if self.automatic else '')
        self.edit.setAccessibleName(f'{NAME}, automatic' if self.automatic else NAME)  # placeholders are not announced
        self.presets.setCurrentIndex(max(0, self.presets.findData(choice)))
        self.error.setText('' if choice is not None else ERROR)

    def validate(self) -> bool:
        try:
            self.seconds()
        except ValueError:
            self.error.setText(ERROR)
            self.edit.setFocus()
            self.edit.selectAll()
            return False
        return True
