"""Fixed-offset raw pages stay responsive and never publish superseded bytes."""
from __future__ import annotations

import os
import stat
import threading

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication

from patchtrace import ui_raw_paging
from patchtrace.service import ProjectService
from patchtrace.ui import MainWindow


@pytest.fixture
def window(qtbot, tmp_path):
    service = ProjectService.sample(tmp_path / 'sample')
    view = MainWindow(service, QSettings(str(tmp_path / 'ui.ini'), QSettings.Format.IniFormat))
    qtbot.addWidget(view)
    view.show()
    view.mode.setCurrentIndex(3)
    qtbot.waitUntil(lambda: view._raw_sides.get('older') is not None, timeout=10000)
    yield view
    view.close()


def test_page_read_is_off_gui_thread_and_copy_waits_for_exact_new_page(window, qtbot, monkeypatch):
    original = ui_raw_paging.build_side
    started, release = threading.Event(), threading.Event()
    worker_ids = []
    main_thread = threading.get_ident()

    def held(*args, **kwargs):
        worker_ids.append(threading.get_ident())
        started.set()
        assert release.wait(5), 'test did not release the bounded page read'
        return original(*args, **kwargs)

    monkeypatch.setattr(ui_raw_paging, 'build_side', held)
    try:
        window.mode.setCurrentIndex(4)
        qtbot.waitUntil(started.is_set, timeout=3000)
        assert window.raw_paging.pending
        assert worker_ids and all(thread_id != main_thread for thread_id in worker_ids)
        token = window.raw_paging.token
        window.render_match()
        assert window.raw_paging.token is token
        assert window._raw_sides == {}
        assert 'Reading verified' in window.views['older'].toPlainText()
        QApplication.clipboard().setText('copy sentinel')
        window.copy_code('older')
        assert QApplication.clipboard().text() == 'copy sentinel'
    finally:
        release.set()
    qtbot.waitUntil(lambda: window._raw_sides.get('older') is not None, timeout=10000)
    assert window.views['older'].toPlainText().startswith('00000000')
    assert '01001101' in window.views['older'].toPlainText()


def test_redisplaying_the_same_page_rejects_changed_artifact_bytes(window, qtbot):
    older = next(artifact for artifact in window.project.artifacts if artifact.side == 'older')
    path = window.service.root / older.relative_path
    original = path.stat()
    path.chmod(original.st_mode | stat.S_IWRITE)
    with path.open('r+b') as stream:
        assert stream.read(1) == b'M'
        stream.seek(0)
        stream.write(b'X')
    os.utime(path, ns=(original.st_atime_ns, original.st_mtime_ns))
    assert path.stat().st_mtime_ns == original.st_mtime_ns

    QApplication.clipboard().setText('copy sentinel')
    window.render_match()
    window.copy_code('older')
    assert QApplication.clipboard().text() == 'copy sentinel'
    qtbot.waitUntil(lambda: 'artifact_changed' in window.views['older'].toPlainText(), timeout=10000)
    assert window._raw_sides['older'].rendered is None
    assert window._raw_sides['newer'].rendered is not None
    window.copy_code('older')
    assert QApplication.clipboard().text() == 'copy sentinel'


def test_mode_change_drops_late_page_result_and_clears_raw_copy(window, qtbot, monkeypatch):
    original = ui_raw_paging.build_side
    started, release, finished = threading.Event(), threading.Event(), threading.Event()

    def held(*args, **kwargs):
        started.set()
        assert release.wait(5), 'test did not release the bounded page read'
        try:
            return original(*args, **kwargs)
        finally:
            finished.set()

    monkeypatch.setattr(ui_raw_paging, 'build_side', held)
    try:
        window.mode.setCurrentIndex(4)
        qtbot.waitUntil(started.is_set, timeout=3000)
        window.mode.setCurrentIndex(0)
        assert window._raw_sides == {}
        assert not window.raw_paging.pending
    finally:
        release.set()
    qtbot.waitUntil(finished.is_set, timeout=5000)
    qtbot.wait(100)  # Let the queued result cross the GUI bridge.
    assert window._raw_sides == {}
    assert 'Reading verified' not in window.views['older'].toPlainText()
    assert window.mode.currentIndex() == 0


def test_rapid_page_changes_coalesce_on_one_lane_and_publish_only_latest(window, qtbot, monkeypatch):
    monkeypatch.setattr(ui_raw_paging, 'DEFAULT_PAGE_SIZE', 16)
    original = ui_raw_paging.build_side
    started, release = threading.Event(), threading.Event()
    first = True

    def held(*args, **kwargs):
        nonlocal first
        if first:
            first = False
            started.set()
            assert release.wait(5), 'test did not release the bounded page read'
        return original(*args, **kwargs)

    monkeypatch.setattr(ui_raw_paging, 'build_side', held)
    window.raw_page.setMaximum(9)
    try:
        window.raw_page.setValue(2)
        qtbot.waitUntil(started.is_set, timeout=3000)
        lane = window.raw_paging.lane
        window.raw_page.setValue(3)
        assert window.raw_paging.lane is lane
        assert len([thread for thread in threading.enumerate()
                    if thread.name == 'pt-lane-raw-fixed-paging']) == 1
        assert window._raw_sides == {}
        QApplication.clipboard().setText('copy sentinel')
        window.copy_code('older')
        assert QApplication.clipboard().text() == 'copy sentinel'
    finally:
        release.set()
    qtbot.waitUntil(lambda: window._raw_sides.get('older') is not None, timeout=10000)
    assert window.raw_page.value() == 3
    assert window.views['older'].toPlainText().startswith('00000020')
    window.copy_code('older')
    rendered = window._raw_sides['older'].rendered
    assert 'page 3/' in rendered.caption.lower()
    assert QApplication.clipboard().text().endswith(rendered.copy_text)
    assert '00000020' in QApplication.clipboard().text()


def test_failed_page_can_retry_same_selection_without_copying_old_bytes(window, qtbot, monkeypatch):
    original = ui_raw_paging.build_side
    attempts = 0

    def fail_once(*args, **kwargs):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise ValueError('synthetic page failure')
        return original(*args, **kwargs)

    monkeypatch.setattr(ui_raw_paging, 'build_side', fail_once)
    window.mode.setCurrentIndex(4)
    qtbot.waitUntil(lambda: 'Raw page unavailable' in window.views['older'].toPlainText(), timeout=10000)
    assert window._raw_sides == {}
    QApplication.clipboard().setText('copy sentinel')
    window.copy_code('older')
    assert QApplication.clipboard().text() == 'copy sentinel'
    window.render_match()
    qtbot.waitUntil(lambda: window._raw_sides.get('older') is not None, timeout=10000)
    assert attempts >= 3  # one failed read, then both sides of the retried request
    assert window.views['older'].toPlainText().startswith('00000000')
