"""Export work that stays off the GUI thread: the preview build queue and the report write (SPEC-50 section 8).
No Qt: `ui_export_v2` polls the queue and runs the write task on the window's worker.
"""
from __future__ import annotations

import ctypes
import threading
from collections.abc import Callable, Hashable
from pathlib import Path

from . import reports

STOP_AGAIN = 0.05   # seconds between stop requests while a stopped build is still running
CHANGED = ('PT-EXPORT: the project changed while the export dialog was open; nothing was written. '
           'Export again to review the current report.')


class _Stopped(SystemExit):
    """Raised inside a build nobody waits for. A SystemExit, so a thread it ends early prints nothing."""


def _stop(thread: threading.Thread, outcome: dict, ending: threading.Lock) -> None:
    """Raise `_Stopped` in `thread` until it ends: Python only reports one raised in a finalizer or callback.

    The lock keeps the thread alive meanwhile. The system gives the identity of an ended thread to a new one, which
    would be stopped in its place."""
    while thread.is_alive():
        with ending:
            if 'begun' in outcome and 'ended' not in outcome:  # else it is in the code of `threading`
                ctypes.pythonapi.PyThreadState_SetAsyncExc(ctypes.c_ulong(thread.ident), ctypes.py_object(_Stopped))
        thread.join(STOP_AGAIN)


class LatestBuild:
    """One build at a time on its own thread; only the newest request is kept, a superseded one is stopped.

    A build must be pure (no file, database or widget access): it is stopped by raising inside its thread.
    The thread is not a daemon: killing one that runs Python at interpreter shutdown can abort the process."""

    def __init__(self):
        self._running = None  # (key, thread, outcome, lock that the thread takes to end)
        self._next = None  # (key, build)

    def submit(self, key: Hashable, build: Callable[[], object]) -> None:
        if self._running and self._running[0] == key and 'stopped' not in self._running[2]:
            self._next = None
            return
        self.cancel()
        if self._running:
            self._next = (key, build)
        else:
            self._start(key, build)

    def cancel(self) -> None:
        """Nobody wants the running or queued build: forget both and end the thread at its next Python step."""
        self._next = None
        if not self._running or 'stopped' in self._running[2]:
            return
        _, thread, outcome, ending = self._running
        outcome['stopped'] = True
        threading.Thread(target=_stop, args=(thread, outcome, ending), name='patchtrace-export-stop',
                         daemon=False).start()

    def poll(self) -> tuple[Hashable, object, str] | None:
        """`(key, value, error text)` of the newest build once it has finished, else None."""
        if not self._running or self._running[1].is_alive():
            return None
        key, _, outcome, _ = self._running
        self._running = None
        if self._next:
            following, self._next = self._next, None
            self._start(*following)
            return None
        if 'stopped' in outcome:
            return None
        return key, outcome.get('value'), outcome.get('error', '')

    def _start(self, key, build) -> None:
        outcome, ending = {}, threading.Lock()

        def run():
            try:
                outcome['begun'] = True
                if 'stopped' not in outcome:
                    outcome['value'] = build()
            except _Stopped:
                pass
            except Exception as exc:  # noqa: BLE001 - the owner shows the refusal
                outcome['error'] = str(exc) or type(exc).__name__
            while 'ended' not in outcome:
                try:
                    with ending:
                        outcome['ended'] = True
                except _Stopped:
                    pass

        thread = threading.Thread(target=run, name='patchtrace-export-preview', daemon=False)
        self._running = (key, thread, outcome, ending)
        thread.start()


def opened_snapshot(service) -> tuple[object, str]:
    """The project an export dialog shows and the identity of the persisted snapshot it stands for."""
    service.store._check_open()
    project = service.project
    if service._commit_uncertain:  # memory may be behind the database: show what would be written
        project = service._reloaded(recover_interrupted=False)
    return project, service.store.snapshot_sha256()


def prepare_write(service, project, opened_sha256: str, destination: Path,
                  build: Callable[[], reports.RenderedReport]) -> Callable:
    """Owner thread: refuse a changed project or a protected destination.

    Returns the worker task `write(cancel, event=None)`, which gives the manifest, or None when cancelled. It loads and
    verifies the committed project and writes only if that is still the one the dialog opened on, `opened_sha256`.
    `project` is the same one in memory. `build` renders it, or returns the build the analyst previewed."""
    service.store._check_open()
    if service.store.snapshot_sha256() != opened_sha256:
        raise reports.ExportError(CHANGED)
    root = service.root
    reports.check_destination(project, destination, root)
    read = service.store.committed_reader()

    def write(cancel: threading.Event, event=None):
        if cancel.is_set():
            return None
        committed, sha256 = read()
        if sha256 != opened_sha256:
            raise reports.ExportError(CHANGED)
        if cancel.is_set():
            return None
        rendered = build()
        try:
            reports.write_report(committed, destination, rendered, project_root=root, cancelled=cancel.is_set)
        except reports.ExportCancelled as exc:
            for note in getattr(exc, '__notes__', ()):
                if event:
                    event(note)
            return None
        return rendered.manifest

    return write
