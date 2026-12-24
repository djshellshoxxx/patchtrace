"""Single-use locked-test runner (spec §2.1): refuses a second run for one preregistration SHA.

The receipt is written (exclusive create) and flushed to disk BEFORE evaluation, so a run that crashes or loses power
still counts as the one look. A folder that cannot be opened or flushed is refused before the receipt exists; every
error after it says that the preregistration is spent.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import errno
import os
import re
from collections.abc import Callable
from pathlib import Path

from .common import canonical_json


class LockedTestError(RuntimeError):
    pass


def lock_path(corpus_dir: Path, prereg_sha: str) -> Path:
    if not re.fullmatch(r'[0-9a-f]{64}', prereg_sha):
        raise LockedTestError('preregistration SHA-256 required')
    return Path(corpus_dir) / f'locked-test-{prereg_sha}.lock'


def _sync_folder(fd: int | None) -> None:
    """Flush the folder entry too, or a power loss can drop a receipt whose bytes were flushed."""
    if fd is None:
        return
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.ENOTSUP):     # how a file system says it cannot sync a folder
            raise


def _write_receipt(path: Path, data: bytes, spent: str) -> None:
    """Create the receipt and flush it. The folder is opened and flushed once before, so that one which cannot be is
    refused while the preregistration is unspent. An error after the creation says `spent`; the receipt stays."""
    if os.path.lexists(path):                                  # say so even when the folder cannot be flushed any more
        raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), str(path))
    folder = None if os.name == 'nt' else os.open(path.parent, os.O_RDONLY)     # Windows cannot open a folder for this
    try:
        _sync_folder(folder)
        handle = open(path, 'xb')
        try:
            with handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            _sync_folder(folder)
        except OSError as exc:
            raise LockedTestError('the receipt could not be flushed to disk, so the evaluation did not start '
                                  f'({exc.strerror or exc}); {spent}') from exc
        except BaseException as exc:
            exc.add_note(spent)
            raise
    finally:
        if folder is not None:
            with contextlib.suppress(OSError):                 # flushed or refused by now: closing decides nothing
                os.close(folder)


def run_locked_test(corpus_dir: Path, prereg_sha: str, evaluate: Callable[[], dict], *,
                    now: Callable[[], str] | None = None) -> dict:
    path = lock_path(corpus_dir, prereg_sha)
    stamp = (now or (lambda: dt.datetime.now(dt.UTC).strftime('%Y-%m-%dT%H:%M:%SZ')))()
    spent = f'the receipt {path.name} exists: this preregistration is spent and cannot run again'
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        _write_receipt(path, canonical_json({'prereg_sha256': prereg_sha, 'started': stamp}) + b'\n', spent)
    except FileExistsError:
        raise LockedTestError(f'locked-test already run or started for preregistration {prereg_sha[:12]}; '
                              f'{spent}') from None
    try:
        result = evaluate()
    except BaseException as exc:
        exc.add_note(spent)
        raise
    return {'receipt': str(path), 'started': stamp, 'result': result}
