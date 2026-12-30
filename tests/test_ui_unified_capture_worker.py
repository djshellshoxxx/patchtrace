"""The Unified panel reads the input files and the raw output on its worker (docs/specs/ui.md, "Panels after an edit").

A real MainWindow over an authored project with a published result, offscreen."""
from __future__ import annotations

import threading

import pytest
from qt_support import join_gui_threads, settings  # noqa: F401
from test_ui_edit_refresh import answered  # noqa: F401
from test_ui_panels_after_edit import (  # noqa: F401
    opened,
    settle,
    unified,
    unified_text,
    unified_window,
)

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.unified import pipeline, read_model


def watch_reads(monkeypatch) -> list[tuple[str, bool]]:
    """(what was read, whether on the window thread) for every verified input and every hash of the raw output."""
    seen: list[tuple[str, bool]] = []
    opened_artifact, raw_state = VerifiedArtifactReader.open_artifact.__func__, pipeline._raw_state

    def on_window() -> bool:
        return threading.current_thread() is threading.main_thread()

    def open_artifact(cls, artifact, root, cancel=None):
        seen.append((artifact.side, on_window()))
        return opened_artifact(cls, artifact, root, cancel)

    def raw(*args):
        seen.append(('raw', on_window()))
        return raw_state(*args)

    monkeypatch.setattr(VerifiedArtifactReader, 'open_artifact', classmethod(open_artifact))
    monkeypatch.setattr(pipeline, '_raw_state', raw)
    return seen


def input_file(window, side: str):
    artifact = next(a for a in window.project.artifacts if a.side == side)
    return window.service.root / artifact.relative_path


def rewrite(path, data: bytes) -> None:
    path.chmod(0o600)
    path.write_bytes(data)


def reload(qtbot, window, controller) -> None:
    controller.reload()
    settle(qtbot, window)


def test_a_load_reads_and_verifies_the_files_on_the_worker(qtbot, monkeypatch, unified_window, unified):  # noqa: F811
    before = unified_text(unified)
    seen = watch_reads(monkeypatch)
    reload(qtbot, unified_window, unified)
    assert {what for what, _ in seen} == {'older', 'newer', 'raw'}, 'every load still verifies the three files'
    assert [what for what, on_window in seen if on_window] == []
    assert unified_text(unified) == before and unified.vm.stale_reason is None


@pytest.mark.parametrize('change', ['changed', 'missing'])
def test_an_input_replaced_after_the_capture_is_refused_by_the_load(
        qtbot, monkeypatch, unified_window, unified, change):  # noqa: F811
    window, path = unified_window, input_file(unified_window, 'newer')
    assert unified.vm.stale_reason is None
    capture = read_model.capture_candidates

    def then_replaced(service, **kwargs):
        captured = capture(service, **kwargs)
        if change == 'missing':
            path.chmod(0o600)
            path.unlink()
        else:
            data = bytearray(path.read_bytes())
            data[-1] ^= 1
            rewrite(path, bytes(data))
        return captured

    monkeypatch.setattr(read_model, 'capture_candidates', then_replaced)
    reload(qtbot, window, unified)
    monkeypatch.setattr(read_model, 'capture_candidates', capture)
    # no plan of these files: the stored result is shown for reference, as when the file was changed before the load
    assert unified.vm.stale_reason is not None
    refused = unified_text(unified)
    reload(qtbot, window, unified)
    assert unified_text(unified) == refused


def test_an_unexpected_failure_while_the_files_are_read_is_shown(
        qtbot, monkeypatch, unified_window, unified):  # noqa: F811
    def boom(*_args, **_kwargs):
        raise KeyError('older')

    monkeypatch.setattr(pipeline, 'read_plan', boom)
    reload(qtbot, unified_window, unified)
    assert 'PT-UNIFIED-INTERNAL: KeyError' in unified.panel.status.full_text()
