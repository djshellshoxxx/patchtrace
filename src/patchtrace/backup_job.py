"""The project backup as a cancellable worker task with stage text. No Qt."""
from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


class _Cancelled(Exception):
    pass


@dataclass(frozen=True)
class StageStatus:
    """The job status line; the desktop shows an `analysis-progress` event without logging it."""
    message: str
    stage: str = 'analysis-progress'


def run(write: Callable[[Callable[[str], None]], Path], cancel: threading.Event, event: Callable) -> Path | None:
    """Run `ProjectService.prepare_backup`'s writer. None means cancelled, with the staging folder removed."""
    current = ''

    def checkpoint(stage: str) -> None:
        nonlocal current
        if cancel.is_set():
            raise _Cancelled
        if stage != current:
            current = stage
            event(stage)
            event(StageStatus(f'Backing up project · {stage}'))

    try:
        return write(checkpoint)
    except _Cancelled as exc:
        for note in getattr(exc, '__notes__', ()):
            event(note)
        return None
