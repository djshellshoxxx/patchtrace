"""Export work that stays off the GUI thread: the preview build queue and the report write (SPEC-50 section 8).
No Qt: `ui_export_v2` polls the queue and runs the write task on the window's worker.
"""
from __future__ import annotations

import threading
from collections.abc import Callable, Hashable
from pathlib import Path

from . import reports

CHANGED = ('PT-EXPORT: the project changed while the export dialog was open; nothing was written. '
           'Export again to review the current report.')


class LatestBuild:
    """At most one build runs, on a daemon thread; only the newest request is kept, a superseded result is dropped.

    A build cannot be interrupted. An owner that goes away just stops polling: the thread holds no widget."""

    def __init__(self):
        self._running = None  # (key, thread, outcome)
        self._next = None  # (key, build)

    def submit(self, key: Hashable, build: Callable[[], object]) -> None:
        if self._running and self._running[0] == key:
            self._next = None
        elif self._running:
            self._next = (key, build)
        else:
            self._start(key, build)

    def drop(self) -> None:
        self._next = None

    def poll(self) -> tuple[Hashable, object, str] | None:
        """`(key, value, error text)` of the newest build once it has finished, else None."""
        if not self._running or self._running[1].is_alive():
            return None
        key, _, outcome = self._running
        self._running = None
        if self._next:
            following, self._next = self._next, None
            self._start(*following)
            return None
        return key, outcome.get('value'), outcome.get('error', '')

    def _start(self, key, build) -> None:
        outcome = {}

        def run():
            try:
                outcome['value'] = build()
            except Exception as exc:  # noqa: BLE001 - the owner shows the refusal
                outcome['error'] = str(exc) or type(exc).__name__

        thread = threading.Thread(target=run, name='patchtrace-export-preview', daemon=True)
        self._running = (key, thread, outcome)
        thread.start()


def opened_snapshot(service) -> tuple[object, str]:
    """The project an export dialog shows and the identity of the persisted snapshot it stands for."""
    service.store._check_open()
    project = service.project
    if service._commit_uncertain:  # memory may be behind the database: show what would be written
        project = service.store.load(recover_interrupted=False)
    return project, service.store.snapshot_sha256()


def prepare_write(service, project, opened_sha256: str, destination: Path,
                  build: Callable[[], reports.RenderedReport]) -> Callable:
    """Owner thread: reload and verify the committed project, refuse a changed one or a protected destination.

    Returns the worker task `write(cancel, event=None)`, which gives the manifest, or None when cancelled.
    `build` renders `project`, or returns the build the analyst previewed."""
    service.store._check_open()
    committed = service.store.load(recover_interrupted=False)
    if service.store.snapshot_sha256() != opened_sha256:
        raise reports.ExportError(CHANGED)
    root = service.root
    reports.check_destination(committed, destination, root)

    def write(cancel: threading.Event, event=None):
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
