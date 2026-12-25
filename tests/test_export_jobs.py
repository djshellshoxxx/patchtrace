"""Export preview and report write run off the GUI thread (SPEC-50 section 8)."""
from __future__ import annotations

import os
import threading

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QDialog, QDialogButtonBox

from patchtrace import export_job, reports
from patchtrace.report2 import export_vm
from patchtrace.service import ProjectService
from patchtrace.ui import ExportDialog, MainWindow


@pytest.fixture
def service(tmp_path):
    with ProjectService.sample(tmp_path / 'sample') as current:
        yield current


@pytest.fixture
def window(qtbot, tmp_path, monkeypatch):
    service = ProjectService.sample(tmp_path / 'sample')
    view = MainWindow(service, QSettings(str(tmp_path / 'ui.ini'), QSettings.Format.IniFormat))
    qtbot.addWidget(view)
    view.errors = []
    monkeypatch.setattr(view, 'show_error', view.errors.append)
    view.show()
    yield view
    if view.worker:
        view.cancel_job()
        qtbot.waitUntil(lambda: view.worker is None, timeout=10000)
    view.close()


@pytest.fixture
def renders(monkeypatch):
    """Every report render: (thread is the GUI thread, format)."""
    calls = []
    real = reports.render_report

    def counted(project, format, *args, **kwargs):
        calls.append((threading.current_thread() is threading.main_thread(), format))
        return real(project, format, *args, **kwargs)

    monkeypatch.setattr(reports, 'render_report', counted)
    return calls


def ok(dialog):
    return dialog.buttons.button(QDialogButtonBox.StandardButton.Ok)


def settle(qtbot, dialog):
    qtbot.waitUntil(lambda: dialog.preview_state.settled, timeout=10000)


def make(qtbot, service, **kwargs):
    dialog = ExportDialog(service.project, service.root, [], None, **kwargs)
    qtbot.addWidget(dialog)
    return dialog


def test_one_build_per_state_off_the_gui_thread(qtbot, service, renders):
    dialog = make(qtbot, service)
    assert not ok(dialog).isEnabled() and dialog.preview.toPlainText() == ''
    settle(qtbot, dialog)
    assert renders == [(False, 'md')] and ok(dialog).isEnabled() and 'PatchTrace report' in dialog.preview.toPlainText()
    dialog.notes.setChecked(False)
    dialog.code.setChecked(True)
    dialog.format.setCurrentText('json')   # three changes within the debounce: one build of the last state
    assert not ok(dialog).isEnabled()
    settle(qtbot, dialog)
    assert renders[1:] == [(False, 'json')]
    dialog.refresh_preview()
    qtbot.wait(300)
    assert len(renders) == 2


def test_a_stale_build_is_discarded(qtbot, service, monkeypatch):
    release, real = threading.Event(), reports.render_report

    def slow(project, format, *args, **kwargs):
        if format == 'md':
            release.wait(10)
        return real(project, format, *args, **kwargs)

    monkeypatch.setattr(reports, 'render_report', slow)
    dialog = make(qtbot, service)
    qtbot.wait(300)
    dialog.format.setCurrentText('json')
    qtbot.wait(300)
    release.set()
    settle(qtbot, dialog)
    assert dialog.preview.toPlainText().startswith('{')


def test_preview_is_capped_with_the_note_and_the_file_is_complete(qtbot, service, monkeypatch, tmp_path):
    monkeypatch.setattr(export_vm, 'PREVIEW_LIMIT', 100)
    dialog = make(qtbot, service)
    settle(qtbot, dialog)
    shown = dialog.preview.toPlainText()
    assert shown.endswith(f'\n\n{export_vm.PREVIEW_NOTE}\n') and len(shown) < 200
    built = dialog.preview_state.build()()
    assert len(built.content) > 1000


def test_build_refusal_is_shown_and_write_stays_disabled(qtbot, service, monkeypatch):
    monkeypatch.setattr(reports, 'MAX_REPORT_BYTES', 10)
    dialog = make(qtbot, service)
    settle(qtbot, dialog)
    assert dialog.error.text().startswith('PT-EXPORT') and not ok(dialog).isEnabled()
    assert dialog.preview.toPlainText() == ''


def test_closing_the_dialog_while_a_build_runs_is_safe(qtbot, service, monkeypatch):
    release, finished, real = threading.Event(), threading.Event(), reports.render_report

    def slow(*args, **kwargs):
        release.wait(10)
        try:
            return real(*args, **kwargs)
        finally:
            finished.set()

    monkeypatch.setattr(reports, 'render_report', slow)
    dialog = ExportDialog(service.project, service.root, [], None)
    qtbot.wait(300)
    dialog.reject()
    dialog.deleteLater()
    qtbot.wait(50)
    release.set()
    assert finished.wait(10)
    qtbot.wait(100)


def test_the_written_file_is_the_previewed_build(qtbot, window, tmp_path, monkeypatch, renders):
    out, seen = tmp_path / 'out.json', {}

    def accept(dialog):
        dialog.destination.setText(str(out))
        dialog.format.setCurrentText('json')
        dialog.contract.setCurrentIndex(1)   # report v2 carries generated_at: a second render would differ
        settle(qtbot, dialog)
        seen['text'], seen['renders'] = dialog.preview.toPlainText(), len(renders)
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(ExportDialog, 'exec', accept)
    window.export_report()
    qtbot.waitUntil(lambda: window.worker is None, timeout=10000)
    assert not window.errors and out.read_text(encoding='utf-8') == seen['text']
    assert len(renders) == seen['renders'] == 1
    assert f'Export: {out}' in window.logs.toPlainText()


def test_the_window_export_is_a_cancellable_job_and_its_preview_has_the_ranking(qtbot, window, tmp_path, monkeypatch):
    out, release, seen = tmp_path / 'out.md', threading.Event(), []
    monkeypatch.setattr(window, '_enrichment_export', lambda: {'ranking': None, 'stale': False})
    real = export_job.prepare_write

    def held(*args):
        write = real(*args)
        return lambda cancel, event: release.wait(10) and write(cancel, event)

    def accept(dialog):
        seen.append(dialog.enrichment)
        dialog.destination.setText(str(out))
        return QDialog.DialogCode.Accepted   # accepted before the preview: the job builds it

    monkeypatch.setattr(export_job, 'prepare_write', held)
    monkeypatch.setattr(ExportDialog, 'exec', accept)
    monkeypatch.setattr(reports, '_ranking_section', lambda *args: None)
    window.export_report()
    assert window.worker and window.cancel_action.isEnabled() and not window.export_action.isEnabled()
    window.cancel_job()
    release.set()
    qtbot.waitUntil(lambda: window.worker is None, timeout=10000)
    assert seen == [{'ranking': None, 'stale': False}] and not out.exists() and not window.errors
    assert window.job_label.text() == 'Cancelled · report not written'


def test_a_project_changed_while_the_dialog_was_open_is_stated_and_not_written(qtbot, window, tmp_path, monkeypatch):
    out = tmp_path / 'out.md'

    def accept(dialog):
        dialog.destination.setText(str(out))
        settle(qtbot, dialog)
        window.service.annotate(window.project.matches[0].id, 'added after the preview')
        return QDialog.DialogCode.Accepted

    monkeypatch.setattr(ExportDialog, 'exec', accept)
    window.export_report()
    assert window.worker is None and not out.exists()
    assert 'changed while the export dialog was open; nothing was written' in window.errors[0]


def test_cancelled_write_leaves_the_previous_file_and_no_staging_file(service, tmp_path):
    out = tmp_path / 'report.md'
    out.write_bytes(b'previous')
    write = export_job.prepare_write(service, service.project, service.store.snapshot_sha256(), out,
                                     lambda: reports.render_report(service.project, 'md'))
    cancel = threading.Event()
    cancel.set()
    assert write(cancel) is None
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == ['report.md'] and out.read_bytes() == b'previous'


def test_cancel_after_staging_leaves_no_partial_file(service, tmp_path):
    out = tmp_path / 'report.md'
    out.write_bytes(b'previous')
    built = reports.render_report(service.project, 'md')
    with pytest.raises(reports.ExportCancelled):
        reports.write_report(service.project, out, built, project_root=service.root, cancelled=lambda: True)
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == ['report.md'] and out.read_bytes() == b'previous'
