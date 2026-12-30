"""Report v2 controls of the Export dialog (SPEC-50 section 8): contract, profile and section choices bound to the
Qt-free `report2.export_vm.ExportViewModel`, which owns every rule.

Kept out of `ui.py` (the GUI-framework seam budget): the dialog calls `attach` once and asks for `export_kwargs`.
The widgets are set as attributes of the dialog (`vm`, `contract`, `profile`, `sections_list`, `hint`) so the dialog's
existing tooltip and test surface stays the same.
"""
from __future__ import annotations

from collections.abc import Callable
from itertools import pairwise
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, Qt, QTimer
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QWidget,
)

from . import export_job, reports
from .gc_pause import gc_paused
from .gui.qt.labels import PlainLabel
from .report2 import export_vm
from .tooltips import apply_tooltips

FIRST_ROW = 2   # directly after the Format and Destination rows
DEBOUNCE_MS = 150
POLL_MS = 30
SECTIONS_CHANNEL = 'export.sections'
READING = 'Reading stored results…'


def attach(dialog: QDialog, form: QFormLayout, project, sections, refresh: Callable[[], None]) -> None:
    """Add the report v2 rows to `form` and bind them to a new view-model stored as `dialog.vm`. `refresh` re-renders
    the preview after every choice; it runs once more at the end of the dialog's own constructor."""
    dialog.pending = sections if isinstance(sections, PendingSections) else None
    dialog.vm = export_vm.ExportViewModel(project, None if dialog.pending else sections)
    dialog.contract, dialog.profile = QComboBox(), QComboBox()
    dialog.contract.addItems(export_vm.CONTRACTS)
    dialog.profile.addItems(export_vm.PROFILES)
    dialog.sections_list = QListWidget()
    dialog.sections_list.setMaximumHeight(150)
    dialog.hint = PlainLabel(wrap=True)   # wraps, never elides: the hint and the warning are read in full
    for name, widget in (('contract', dialog.contract), ('profile', dialog.profile),
                         ('sections', dialog.sections_list)):
        widget.setAccessibleName(export_vm.ACCESSIBLE_NAMES[name])
    for offset, (label, widget) in enumerate((('&Contract', dialog.contract), ('&Profile', dialog.profile),
                                              ('&Sections', dialog.sections_list))):
        form.insertRow(FIRST_ROW + offset, label, widget)
    form.insertRow(FIRST_ROW + 3, dialog.hint)
    apply_tooltips(dialog, {'contract': 'export.contract', 'profile': 'export.profile',
                            'sections_list': 'export.sections'})

    def choose(setter, index):
        show(dialog, setter(index))
        refresh()

    def toggle(item):
        dialog.vm.set_section_checked(item.data(Qt.ItemDataRole.UserRole),
                                      item.checkState() == Qt.CheckState.Checked)
        refresh()

    dialog.contract.currentIndexChanged.connect(lambda index: choose(dialog.vm.set_contract, index))
    dialog.profile.currentIndexChanged.connect(lambda index: choose(dialog.vm.set_profile, index))
    dialog.sections_list.itemChanged.connect(toggle)
    dialog.preview_state = Preview(dialog)
    show(dialog)


def show(dialog: QDialog, notice: str | None = None) -> None:
    """Reflect the view-model in the widgets (signals blocked) and in the code and notes checkboxes; the local-profile
    warning shows once per dialog and only for report v2."""
    widgets = (dialog.contract, dialog.profile, dialog.sections_list)
    for widget in widgets:
        widget.blockSignals(True)
    dialog.contract.setCurrentIndex(dialog.vm.contract_index)
    dialog.profile.setCurrentIndex(dialog.vm.profile_index)
    dialog.sections_list.clear()
    if waits_for_sections(dialog):
        dialog.pending.start(dialog)
    waiting = waits_for_sections(dialog)
    if waiting:   # no count before there is one to state
        item = QListWidgetItem(READING)
        item.setFlags(item.flags() & ~(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable))
        dialog.sections_list.addItem(item)
    for row in () if waiting else dialog.vm.section_rows():
        item = QListWidgetItem(f'{row.label} ({row.count})' if row.enabled else f'{row.label}: {row.reason}')
        item.setData(Qt.ItemDataRole.UserRole, row.key)
        item.setFlags((item.flags() | Qt.ItemFlag.ItemIsUserCheckable) if row.enabled
                      else item.flags() & ~(Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsUserCheckable))
        item.setCheckState(Qt.CheckState.Checked if row.checked else Qt.CheckState.Unchecked)
        dialog.sections_list.addItem(item)
    for widget in widgets:
        widget.blockSignals(False)
    sharing = bool(dialog.vm.profile_index)
    for name in ('code', 'notes'):    # the dialog's own checkboxes exist once its constructor has finished
        checkbox = getattr(dialog, name, None)
        if checkbox is not None:
            checkbox.setEnabled(not sharing)
    warning = dialog.vm.take_local_warning() if dialog.vm.report_version == 2 else None
    dialog.hint.setText(' '.join(filter(None, (notice, dialog.vm.profile_hint() or warning))))
    _configure_keyboard(dialog)


class _FocusedButtonDefaults(QObject):
    """Keep Qt's Enter/Space handling, but never leave a default action behind in an export field."""

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802
        if isinstance(watched, QDialogButtonBox) and event.type() == QEvent.Type.ShowToParent:
            # QDialogButtonBox assigns its first AcceptRole button as default in showEvent,
            # even with autoDefault disabled. ShowToParent follows that native initialization.
            for button in watched.buttons():
                button.setDefault(button.hasFocus())
        elif isinstance(watched, QPushButton):
            if event.type() == QEvent.Type.FocusIn:
                watched.setDefault(True)
            elif event.type() == QEvent.Type.FocusOut:
                watched.setDefault(False)
        return super().eventFilter(watched, event)


def _configure_keyboard(dialog: QDialog) -> None:
    """Run once, on the constructor's final show() call after the legacy controls and buttons exist."""
    if not hasattr(dialog, 'buttons') or hasattr(dialog, '_export_keyboard'):
        return
    browse = dialog.findChild(QPushButton, 'export.browse')
    write = dialog.buttons.button(QDialogButtonBox.StandardButton.Ok)
    cancel = dialog.buttons.button(QDialogButtonBox.StandardButton.Cancel)
    dialog._export_keyboard = _FocusedButtonDefaults(dialog)
    dialog.buttons.installEventFilter(dialog._export_keyboard)
    for button in (browse, write, cancel):
        button.setAutoDefault(False)
        button.setDefault(False)
        button.installEventFilter(dialog._export_keyboard)
    controls = (dialog.format, dialog.destination, browse, dialog.contract, dialog.profile,
                dialog.sections_list, dialog.code, dialog.notes, dialog.selection, dialog.preview, write, cancel)
    for before, after in pairwise(controls):
        QWidget.setTabOrder(before, after)


def waits_for_sections(dialog: QDialog) -> bool:
    """Whether the chosen report needs sections that have not arrived. Report v1 has none."""
    return dialog.pending is not None and dialog.vm.report_version == 2


class PendingSections:
    """The report v2 sections of a dialog, read when it first shows report v2: the store rows on the owner thread and
    the files behind them on a worker. A dialog that stays with report v1 reads nothing. A panel can store a result
    while the dialog is open; the rows are then taken again, so rows and files are of one state."""

    def __init__(self, service, tasks, log: Callable[[str], None]):
        self.service, self.tasks, self.log, self.started = service, tasks, log, False

    def start(self, dialog: QDialog) -> None:
        if self.started:
            return
        self.started = True
        if self._read(dialog):
            dialog.finished.connect(lambda _result: self.tasks.cancel(SECTIONS_CHANNEL))
        else:
            dialog.pending = None

    def _read(self, dialog: QDialog) -> bool:
        """False when the store rows cannot be read: report v2 is then bare."""
        from .report2 import adapters
        try:
            rows, finish = adapters.stored_rows(self.service), adapters.capture_from_service(self.service)
        except Exception as exc:  # noqa: BLE001 - the dialog still works and report v1 is unaffected
            self.log(f'Export sections unavailable: {type(exc).__name__}')
            return False

        def work(token, _report):
            with gc_paused():
                return finish(token)

        def unchanged() -> bool:
            try:
                return adapters.stored_rows(self.service) == rows
            except Exception:  # noqa: BLE001 - `_read` names what is wrong
                return False

        def done(sections):
            if unchanged():
                arrived(dialog, sections)
            elif not self._read(dialog):
                arrived(dialog, None)

        def failed(failure):
            self.log(f'Export sections unavailable: {failure.exception_class}')
            arrived(dialog, None)

        self.tasks.submit(SECTIONS_CHANNEL, work, done, failed)
        return True


def arrived(dialog: QDialog, sections) -> None:
    dialog.pending = None
    dialog.vm.set_sections(sections)
    hint = dialog.hint.text()   # the warning is shown once per dialog: the rows that arrive must not take it away
    show(dialog)
    dialog.hint.setText(hint)
    dialog.preview_state.request()


class Preview(QObject):
    """One build per dialog state, off the GUI thread: debounced, superseded results dropped, capped on screen.

    Write stays disabled until the shown text is the current state's build; `accept` writes those bytes."""

    def __init__(self, dialog: QDialog):
        super().__init__(dialog)
        self.dialog = dialog
        self.builds = export_job.LatestBuild()
        self.wanted = self.built = None  # state key of the dialog; (state key, RenderedReport | None)
        self.debounce, self.poll = QTimer(self), QTimer(self)
        self.debounce.setSingleShot(True)
        self.debounce.setInterval(DEBOUNCE_MS)
        self.debounce.timeout.connect(self._submit)
        self.poll.setInterval(POLL_MS)
        self.poll.timeout.connect(self._collect)
        dialog.finished.connect(self.stop)

    @property
    def settled(self) -> bool:
        return self.wanted is not None and self.built is not None and self.built[0] == self.wanted

    def key(self) -> tuple:
        dialog = self.dialog
        return (dialog.format.currentText(), dialog.code.isChecked(), dialog.notes.isChecked(),
                dialog.selection.isChecked(), dialog.vm.contract_index, dialog.vm.profile_index,
                tuple(row.key for row in dialog.vm.section_rows() if row.checked))

    def build(self) -> Callable[[], reports.RenderedReport]:
        """The render of the current state, bound to plain values so that no widget leaves this thread."""
        dialog = self.dialog
        if self.settled and self.built[1] is not None:
            rendered = self.built[1]
            return lambda: rendered
        project, format, options = dialog.project, dialog.format.currentText(), dialog.options()
        return lambda: reports.render_report(project, format, **options)

    def request(self) -> None:
        waiting = waits_for_sections(self.dialog)   # there is nothing to build until the sections have arrived
        key = None if waiting else self.key()
        if key is not None and key == self.wanted:
            return
        self.wanted, self.built = key, None
        self.dialog.buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(False)
        self.dialog.preview.clear()
        self.dialog.preview.setPlaceholderText('Building preview…')
        self.dialog.error.clear()
        self.builds.cancel()
        if waiting:
            self.debounce.stop()
            self.poll.stop()
        else:
            self.debounce.start()

    def stop(self, *_) -> None:
        self.debounce.stop()
        self.poll.stop()
        self.builds.cancel()

    def _submit(self) -> None:
        try:
            self.builds.submit(self.wanted, self.build())
        except Exception as exc:  # noqa: BLE001 - shown like any other refusal
            self._show(None, str(exc))
            return
        self.poll.start()

    def _collect(self) -> None:
        done = self.builds.poll()
        if done is None:   # `request` cancels, so a finished build is always the wanted state's
            return
        self.poll.stop()
        self._show(done[1], done[2])

    def _show(self, rendered: reports.RenderedReport | None, error: str) -> None:
        self.built = (self.wanted, rendered)
        self.dialog.preview.setPlaceholderText('')
        if rendered is None:
            self.dialog.error.setText(error)
            return
        self.dialog.preview.setPlainText(export_vm.cap_preview(rendered.content))
        self.dialog.buttons.button(QDialogButtonBox.StandardButton.Ok).setEnabled(True)


def export_report(window, dialog_class: type[QDialog]) -> None:
    """The Export action: review in the dialog, then write the reviewed build as a cancellable window job."""
    selected = [item.data(Qt.ItemDataRole.UserRole) for item in window.findings_list.selectedItems()]
    opened = window._guard(lambda: export_job.opened_snapshot(window.service))
    if opened is None:
        return
    project, snapshot = opened
    dialog = dialog_class(project, window.service.root, selected, window,
                          PendingSections(window.service, window.panels.tasks, window.logs.appendPlainText),
                          window._enrichment_export())
    accepted = dialog.exec() == QDialog.DialogCode.Accepted
    dialog.deleteLater()
    if not accepted:
        return
    output = Path(dialog.destination.text())
    write = window._guard(lambda: export_job.prepare_write(
        window.service, project, snapshot, output, dialog.preview_state.build()))
    if write is None:
        return

    def done(manifest):
        if manifest is None:
            window.job_label.setText('Cancelled · report not written')
            window.logs.appendPlainText('Export cancelled; the destination was not changed.')
        else:
            window.statusBar().showMessage(f'Report written: {output}')
            window.logs.appendPlainText(f'Export: {output}')
    window.start_job('Writing report', write, done)
