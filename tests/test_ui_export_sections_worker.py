"""Opening the Export dialog reads no file of the project on the window thread (docs/specs/ui.md, "Export dialog").

A real MainWindow over an authored project with a published unified result, offscreen."""
from __future__ import annotations

import os
import sys
import threading
import time

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QDialog, QDialogButtonBox
from qt_support import join_gui_threads  # noqa: F401
from test_pilot_logic_staleness import prepare, unified_service  # noqa: F401
from unified_s0_fixtures import make_project

from patchtrace import ui, ui_export_v2
from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.gui.qt.tasks import CancelToken, TaskCancelled
from patchtrace.report2 import adapters, export_vm
from patchtrace.unified import pipeline, store


@pytest.fixture
def window(qtbot, tmp_path):
    service = make_project(tmp_path / 'project')
    pipeline.run_unified(service, pipeline.UnifiedOptions(isolate=False))
    view = ui.MainWindow(service, QSettings(str(tmp_path / 'ui.ini'), QSettings.Format.IniFormat), tmp_path / 'p')
    qtbot.addWidget(view)
    view.show()
    yield view
    view.close()


def watch_reads(monkeypatch) -> list[tuple[str, bool]]:
    seen: list[tuple[str, bool]] = []
    artifact, results = VerifiedArtifactReader.open_artifact.__func__, store.open_results

    def on_window() -> bool:
        return threading.current_thread() is threading.main_thread()

    def open_artifact(cls, record, root, cancel=None):
        seen.append((record.side, on_window()))
        return artifact(cls, record, root, cancel)

    def open_results(*args):
        seen.append(('unified', on_window()))
        return results(*args)

    monkeypatch.setattr(VerifiedArtifactReader, 'open_artifact', classmethod(open_artifact))
    monkeypatch.setattr(store, 'open_results', open_results)
    return seen


def export(monkeypatch, window, inside) -> None:
    """The Export action with the dialog's event loop replaced by `inside(dialog)`."""
    def exec_(dialog):
        inside(dialog)
        dialog.done(QDialog.DialogCode.Rejected)
        return QDialog.DialogCode.Rejected

    monkeypatch.setattr(ui.ExportDialog, 'exec', exec_)
    ui_export_v2.export_report(window, ui.ExportDialog)


def write_button(dialog):
    return dialog.buttons.button(QDialogButtonBox.StandardButton.Ok)


def labels(dialog) -> list[str]:
    return [dialog.sections_list.item(i).text() for i in range(dialog.sections_list.count())]


def expected_labels(window, sections) -> list[str]:
    model = export_vm.ExportViewModel(window.project, sections)
    model.set_contract(1)
    return [f'{r.label} ({r.count})' if r.enabled else f'{r.label}: {r.reason}' for r in model.section_rows()]


def test_the_dialog_opens_and_shows_report_v1_without_reading_a_file(qtbot, monkeypatch, window):
    seen = watch_reads(monkeypatch)

    def inside(dialog):
        qtbot.waitUntil(lambda: dialog.preview_state.settled)
        assert write_button(dialog).isEnabled() and dialog.preview.toPlainText()

    export(monkeypatch, window, inside)
    assert seen == []


def test_report_v2_waits_for_the_sections_and_shows_those_of_the_project(qtbot, monkeypatch, window):
    whole = adapters.collect_from_service(window.service)
    assert whole.build_facts is None or whole.build_facts
    assert whole.unified_result is not None
    expected, seen, gate = expected_labels(window, whole), watch_reads(monkeypatch), threading.Event()
    real = adapters._build_facts

    def held(*args, **kwargs):
        gate.wait(10)
        return real(*args, **kwargs)

    monkeypatch.setattr(adapters, '_build_facts', held)

    def inside(dialog):
        dialog.contract.setCurrentIndex(1)
        assert labels(dialog) == [ui_export_v2.READING]
        assert not write_button(dialog).isEnabled() and dialog.preview.toPlainText() == ''
        qtbot.wait(300)   # past the debounce: still no build without the sections
        assert not dialog.preview_state.settled and not write_button(dialog).isEnabled()
        gate.set()
        qtbot.waitUntil(lambda: dialog.preview_state.settled)
        assert labels(dialog) == expected
        assert write_button(dialog).isEnabled() and '## ' in dialog.preview.toPlainText()

    export(monkeypatch, window, inside)
    assert {what for what, _ in seen} == {'older', 'newer', 'unified'}
    assert [what for what, on_window in seen if on_window] == []


def test_closing_while_the_sections_are_read_stops_the_read(qtbot, monkeypatch, window):
    started, tokens = threading.Event(), []
    real = adapters._build_facts

    def held(artifacts, root, unknowns, cancel=None):
        started.set()
        tokens.append(cancel)
        qtbot_free_wait.wait(10)
        return real(artifacts, root, unknowns, cancel)

    qtbot_free_wait = threading.Event()
    monkeypatch.setattr(adapters, '_build_facts', held)

    def inside(dialog):
        dialog.contract.setCurrentIndex(1)
        assert started.wait(5)

    export(monkeypatch, window, inside)
    assert tokens[0]() is True, 'the dialog that asked is gone'
    qtbot_free_wait.set()
    qtbot.waitUntil(lambda: not window.panels.tasks.busy())


def test_sections_captured_for_the_worker_are_those_of_one_call(window):
    whole = adapters.collect_from_service(window.service)
    assert adapters.capture_from_service(window.service)() == whole


def test_a_failing_file_half_leaves_report_v2_bare_and_is_logged(qtbot, monkeypatch, window):
    def boom(*_args, **_kwargs):
        raise RuntimeError('unreadable')

    monkeypatch.setattr(adapters, '_with_unknowns', boom)

    def inside(dialog):
        dialog.contract.setCurrentIndex(1)
        qtbot.waitUntil(lambda: dialog.preview_state.settled)
        assert labels(dialog) == expected_labels(window, None) and write_button(dialog).isEnabled()

    export(monkeypatch, window, inside)
    assert 'Export sections unavailable: RuntimeError' in window.logs.toPlainText()


def test_the_arrival_of_the_sections_keeps_the_warning_on_screen(qtbot, monkeypatch, window):
    def inside(dialog):
        dialog.contract.setCurrentIndex(1)
        assert dialog.hint.text() == export_vm.LOCAL_WARNING
        qtbot.waitUntil(lambda: dialog.preview_state.settled)
        assert dialog.hint.text() == export_vm.LOCAL_WARNING

    export(monkeypatch, window, inside)


_WATCH: list | None = None


def _audit(event, args) -> None:
    if _WATCH is not None and event == 'open' and threading.current_thread() is threading.main_thread():
        _WATCH.append(args[0])


sys.addaudithook(_audit)   # a hook cannot be removed; it records only while `_WATCH` is a list


def project_opens(service, seen) -> list[str]:
    """What of the project was opened: a path under it, or a name relative to a directory descriptor, which is how
    the advisory sidecars are read."""
    root = str(service.root)
    return [name for name in (os.fsdecode(n) for n in seen if not isinstance(n, int))
            if name.startswith(root) or not os.path.isabs(name)]


@pytest.fixture
def led(qtbot, tmp_path, unified_service):  # noqa: F811
    """A window over a project with a stored unified result, advisories and leads."""
    prepare(unified_service)
    view = ui.MainWindow(unified_service, QSettings(str(tmp_path / 'ui.ini'), QSettings.Format.IniFormat),
                         tmp_path / 'profiles')
    qtbot.addWidget(view)
    view.show()
    qtbot.wait(300)
    qtbot.waitUntil(lambda: not view.panels.tasks.busy())
    yield view
    view.close()


def prepare_again(view) -> None:
    """The leads of the same inputs once more: the same result id and files, with a later time in the manifest."""
    folder = next((view.service.root / 'intelligence' / 'pilot').glob('*/manifest.json'))
    before = folder.read_bytes()
    time.sleep(1.1)
    prepare(view.service)
    assert folder.read_bytes() != before


@pytest.mark.parametrize('when', ['before report v2 is chosen', 'while the sections are read'])
def test_leads_that_are_stored_again_while_the_dialog_is_open_are_those_it_shows(qtbot, monkeypatch, led, when):
    """The rows and the files behind them must be of one state: an old row beside new files reads as damage."""
    whole = expected_labels(led, adapters.collect_from_service(led.service))
    started, gate, reads, real = threading.Event(), threading.Event(), [], adapters._leads

    def held(service):
        load = real(service)

        def read(unknowns):
            reads.append(1)
            started.set()
            gate.wait(10)
            return load(unknowns)
        return read

    monkeypatch.setattr(adapters, '_leads', held)

    def inside(dialog):
        if when.startswith('before'):
            prepare_again(led)
        dialog.contract.setCurrentIndex(1)
        assert started.wait(10)
        if when.startswith('while'):
            prepare_again(led)
        gate.set()
        qtbot.waitUntil(lambda: dialog.preview_state.settled, timeout=20000)
        assert labels(dialog) == whole
        assert 'pilot result is' not in dialog.preview.toPlainText()

    export(monkeypatch, led, inside)
    assert len(reads) == (1 if when.startswith('before') else 2)


def test_a_cancelled_read_runs_no_further_producer(monkeypatch, led):
    finish, token = adapters.capture_from_service(led.service), CancelToken()
    ran = []
    monkeypatch.setattr(adapters, '_build_facts', lambda *_args: ran.append(1))
    token.set()
    with pytest.raises(TaskCancelled):
        finish(token)
    assert ran == []


def test_with_stored_leads_and_advisories_the_window_thread_opens_no_project_file(qtbot, monkeypatch, led):
    view = led
    whole = expected_labels(view, adapters.collect_from_service(view.service))
    assert any(label.startswith('Leads (') for label in whole)
    assert any(label.startswith('Advisories (') for label in whole)
    seen: list = []

    def inside(dialog):
        dialog.contract.setCurrentIndex(1)
        qtbot.waitUntil(lambda: dialog.preview_state.settled)
        assert labels(dialog) == whole

    monkeypatch.setattr(sys.modules[__name__], '_WATCH', seen)
    try:
        export(monkeypatch, view, inside)
    finally:
        monkeypatch.undo()
    assert project_opens(view.service, seen) == []
