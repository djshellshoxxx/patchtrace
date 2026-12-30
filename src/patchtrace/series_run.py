"""One pair project of `patchtrace series create --run`: the primary Ghidriff run and its result.

The same path as F5 in the window and `patchtrace compare` (`compare_cli.py`): the check of a bundled runtime,
`backend.run_comparison`, then `prepare_analysis` and `apply_import`. The target binaries are analysed statically by the
external runtime and never executed. Qt-free.
"""
from __future__ import annotations

import sys
import threading
from pathlib import Path

from .backend import BackendConfig
from .cli import _open
from .cli_backend_progress import CliBackendProgress
from .compare_cli import _must_preserve_output
from .runtime_discovery import require_bundle_ok


def run_pair(config: BackendConfig, path: Path, cancel: threading.Event) -> str | None:
    """Run one pair through the same backend/apply path the desktop uses; return an error or None."""
    from .backend import quarantine_failed_run, run_comparison  # looked up at each call
    service = _open(path)
    try:
        if any(run.status in {'completed', 'identical'} for run in service.project.runs):
            return None  # reuse the existing directional result
        try:
            require_bundle_ok(config, cancel)  # as the desktop does: a damaged bundled runtime is not started
        except (OSError, ValueError) as exc:  # also a cancelled check: the caller looks at the event
            return str(exc)
        snapshot = service.project.model_copy(deep=True)
        listener = CliBackendProgress(lambda event: print(f'{path.name}: {event.stage}: {event.message}',
                                                         file=sys.stderr))
        raw_path, run = run_comparison(config, snapshot, service.root, cancel, listener)
        if run.status == 'completed':
            try:
                if cancel.is_set():
                    raise ValueError('PT-CANCEL: cancelled before normalization')
                service.apply_import(service.prepare_analysis(raw_path, run))
                return None
            except Exception as exc:
                if _must_preserve_output(service, run):
                    return str(exc)   # the run may be committed: its output is evidence and stays in place
                run = quarantine_failed_run(service.root, run, exc)
                if cancel.is_set():
                    run = run.model_copy(update={'status': 'cancelled'})
        if note := service.try_record_terminal_run(run):
            return note.replace('\n', ' ')
        return None if run.status == 'identical' else (run.error or f'comparison {run.status}')
    finally:
        service.close()
