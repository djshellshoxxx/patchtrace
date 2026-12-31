"""Export preview and report write run off the GUI thread (SPEC-50 section 8)."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QDialog, QDialogButtonBox
from qt_support import stop_export_previews

from patchtrace import export_job, persistence, reports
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
        try:
            release.wait(10)
            return real(*args, **kwargs)
        finally:
            finished.set()   # also when the closed dialog stops the build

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


def prepared(service, out):
    return export_job.prepare_write(service, service.project, service.store.snapshot_sha256(), out,
                                    lambda: reports.render_report(service.project, 'md'))


def on_worker(write):
    """The manifest or the exception of the write task, run on a thread of its own."""
    result = []

    def work():
        try:
            result.append(write(threading.Event()))
        except Exception as exc:
            result.append(exc)

    thread = threading.Thread(target=work)
    thread.start()
    thread.join(30)
    return result[0]


def test_the_owner_does_not_load_the_project_for_a_write(service, tmp_path, monkeypatch):
    parses, real, out = [], persistence.strict_json, tmp_path / 'report.md'

    def counted(payload):
        parses.append(threading.current_thread() is threading.main_thread())
        return real(payload)

    monkeypatch.setattr(persistence, 'strict_json', counted)
    write = prepared(service, out)
    assert parses == []
    assert on_worker(write).sha256 == hashlib.sha256(out.read_bytes()).hexdigest()
    assert parses == [False]


@pytest.mark.parametrize('what', ['payload', 'artifact'])
def test_a_project_that_no_longer_loads_writes_no_report(service, tmp_path, what):
    out = tmp_path / 'report.md'
    out.write_bytes(b'previous')
    if what == 'payload':
        service.store.connection.execute("UPDATE current_snapshot SET payload=replace(payload, 'sample', 'simple')")
        service.store.connection.commit()
    else:
        path = service.root / service.project.artifacts[0].relative_path
        path.chmod(0o600)
        path.unlink()
    failure = on_worker(prepared(service, out))
    assert ('snapshot hash failed' if what == 'payload' else 'immutable input is missing') in str(failure)
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == ['report.md'] and out.read_bytes() == b'previous'


def test_an_edit_before_the_job_reads_the_project_writes_no_report(service, tmp_path):
    write = prepared(service, tmp_path / 'report.md')
    service.annotate(service.project.matches[0].id, 'edited before the job began')
    failure = on_worker(write)
    assert isinstance(failure, reports.ExportError) and str(failure) == export_job.CHANGED
    assert not (tmp_path / 'report.md').exists()


@pytest.mark.parametrize('where', ['artifact', 'database', 'root'])
def test_a_protected_destination_is_refused_before_the_job_starts(service, where):
    out = {'artifact': service.root / service.project.artifacts[0].relative_path,
           'database': service.root / 'project.sqlite3', 'root': service.root / 'report.md'}[where]
    with pytest.raises(reports.ExportError, match='choose exports/ or a destination outside the project'):
        prepared(service, out)


def test_cancel_after_staging_leaves_no_partial_file(service, tmp_path):
    out = tmp_path / 'report.md'
    out.write_bytes(b'previous')
    built = reports.render_report(service.project, 'md')
    with pytest.raises(reports.ExportCancelled):
        reports.write_report(service.project, out, built, project_root=service.root, cancelled=lambda: True)
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == ['report.md'] and out.read_bytes() == b'previous'


EXIT_WHILE_BUILDING = '''
import threading, time
from pydantic import BaseModel, field_validator
from patchtrace import export_job

inside = threading.Event()


class Slow(BaseModel):
    value: int

    @field_validator('value')
    @classmethod
    def busy(cls, value):
        inside.set()
        end = time.monotonic() + 1
        while time.monotonic() < end:
            pass
        return value


builds = export_job.LatestBuild()
builds.submit('k', lambda: Slow(value=1))
assert inside.wait(10)
'''


def test_the_process_can_exit_while_a_build_is_inside_a_validator(tmp_path):
    """A thread killed at interpreter shutdown unwinds through pydantic-core's Rust frames and aborts."""
    env = {**os.environ, 'PYTHONPATH': str(Path(export_job.__file__).parents[1])}
    done = subprocess.run([sys.executable, '-c', EXIT_WHILE_BUILDING], env=env, cwd=tmp_path, capture_output=True,
                          text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def preview_threads():
    return [thread for thread in threading.enumerate() if thread.name == 'patchtrace-export-preview']


@pytest.fixture
def endless(monkeypatch):
    """A Markdown render that stays in Python code until something stops it."""
    entered, give_up, real = threading.Event(), threading.Event(), reports.render_report

    def render(project, format, *args, **kwargs):
        if format == 'md':
            entered.set()
            while not give_up.is_set():
                sum(range(100))
        return real(project, format, *args, **kwargs)

    monkeypatch.setattr(reports, 'render_report', render)
    yield entered
    give_up.set()


@pytest.mark.parametrize('leave', [lambda dialog: dialog.reject(),
                                   lambda dialog: dialog.format.setCurrentText('json')])
def test_a_build_nobody_waits_for_is_stopped(qtbot, service, endless, leave):
    dialog = make(qtbot, service)
    qtbot.waitUntil(endless.is_set, timeout=10000)
    leave(dialog)
    qtbot.waitUntil(lambda: not [t for t in preview_threads() if t.is_alive()] or dialog.preview_state.settled,
                    timeout=3000)


def test_a_build_that_finished_before_a_change_is_not_shown(qtbot, service):
    dialog = make(qtbot, service)
    state = dialog.preview_state
    state.poll.setInterval(60000)
    qtbot.waitUntil(lambda: state.poll.isActive() and not any(t.is_alive() for t in preview_threads()),
                    timeout=10000)
    dialog.notes.setChecked(False)
    state._collect()
    assert not ok(dialog).isEnabled() and dialog.preview.toPlainText() == ''


def test_a_stop_never_reaches_a_build_that_has_ended(monkeypatch):
    """The identity of an ended thread can already belong to the next build."""
    sent, about_to_send, ended, real = [], threading.Event(), threading.Event(), threading.Lock

    class Lock:
        """The stop thread gets here first, but the build takes the lock before it."""
        def __init__(self):
            self.lock = real()

        def __enter__(self):
            if threading.current_thread().name == 'patchtrace-export-stop':
                about_to_send.set()
                assert ended.wait(10)
            self.lock.acquire()

        def __exit__(self, *_):
            self.lock.release()
            if threading.current_thread().name == 'patchtrace-export-preview':
                ended.set()

    monkeypatch.setattr(export_job, 'threading', SimpleNamespace(Thread=threading.Thread, Lock=Lock))
    monkeypatch.setattr(export_job.ctypes.pythonapi, 'PyThreadState_SetAsyncExc', lambda *args: sent.append(args))
    builds = export_job.LatestBuild()
    builds.submit('k', lambda: about_to_send.wait(10))
    thread = preview_threads()[-1]
    builds.cancel()
    thread.join(10)
    for stopper in [t for t in threading.enumerate() if t.name == 'patchtrace-export-stop']:
        stopper.join(10)
    assert ended.is_set() and not sent


def test_a_stop_that_python_swallows_is_sent_again():
    """An exception raised into a weakref callback or finalizer is only reported, and the build carries on."""
    entered, swallowed, give_up = threading.Event(), threading.Event(), threading.Event()

    def build():
        try:
            entered.set()
            while not give_up.is_set():
                sum(range(100))
        except BaseException:  # noqa: B036 - stands in for the interpreter swallowing it
            swallowed.set()
        while not give_up.is_set():
            sum(range(100))

    builds = export_job.LatestBuild()
    builds.submit('k', build)
    assert entered.wait(10)
    thread = preview_threads()[-1]
    builds.cancel()
    try:
        thread.join(3)
        assert swallowed.is_set() and not thread.is_alive()
    finally:
        give_up.set()
        thread.join(10)


def test_a_preview_that_a_test_left_waiting_starts_no_build_in_the_next_one(window):
    dialog = ExportDialog(window.project, window.service.root, [], window)
    dialog.close()   # never shown, so it does not finish and nothing stops its timer
    assert dialog.preview_state.debounce.isActive()
    stop_export_previews()
    assert not dialog.preview_state.debounce.isActive()


WINDOW_LEFT_BEHIND = """
import gc, sys
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDockWidget, QMainWindow
from qt_support import stop_export_previews
app = QApplication([])
def leave_a_window():
    window = QMainWindow()
    window.itself = window                      # only the collector ends it
    docks = [QDockWidget(str(number), window) for number in range(4)]
    for dock in docks:
        window.addDockWidget(Qt.DockWidgetArea.BottomDockWidgetArea, dock)
    for dock in docks[1:]:
        window.tabifyDockWidget(docks[0], dock)
    window.show()
gc.disable()
leave_a_window()
gc.set_threshold(gc.get_count()[0] + int(sys.argv[1]))
gc.enable()
stop_export_previews()
"""


@pytest.mark.parametrize('objects', [10, 40, 100])
def test_the_collector_does_not_end_a_window_while_the_widgets_are_listed(objects):
    """It ran after that many new objects, in the middle of `allWidgets()`, and the process died."""
    done = subprocess.run([sys.executable, '-c', WINDOW_LEFT_BEHIND, str(objects)], capture_output=True, text=True,
                          timeout=120, env={**os.environ, 'PYTHONPATH': os.pathsep.join(sys.path)})
    assert done.returncode == 0, done.stderr
