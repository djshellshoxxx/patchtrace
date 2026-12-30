"""One file that a command writes where the person asked for it: the whole content or nothing, and never over
a file with other content unless they asked for that with ``--overwrite``. Standard library only."""
from __future__ import annotations

import os
import uuid
from pathlib import Path


class OutputRefused(Exception):
    """The command may not write there; nothing was written. The message names the path and the way out."""


def check_target(path: Path, *, overwrite: bool = False) -> None:
    """Refuse a target that `write_file` would refuse, so that a command can say so before it works."""
    if not path.parent.is_dir():
        raise OutputRefused(f'the folder of {path} does not exist')
    if os.path.lexists(path):
        if not path.is_file():
            raise OutputRefused(f'{path} is not a file')
        if not overwrite:
            raise OutputRefused(f'{path} exists and was not changed; choose a new file, or use --overwrite '
                                'to replace it')


def write_file(path: Path, data: bytes, *, overwrite: bool = False) -> bool:
    """Write ``data`` through a synced temporary file in the same folder. False if the file already holds it.

    Raises `OutputRefused`, or ``OSError`` if the disk refuses; the file at ``path`` is then unchanged."""
    if path.is_file():
        with path.open('rb') as stream:
            if stream.read(len(data) + 1) == data:
                return False
    check_target(path, overwrite=overwrite)
    target = path.resolve() if overwrite else path  # replace the file that a link names, not the link
    stage = target.with_name(f'.patchtrace-{uuid.uuid4().hex}.tmp')
    try:
        _create(stage, data)
        if overwrite:
            os.replace(stage, target)
        else:
            _publish(stage, target, data)
    except FileExistsError:  # another program was faster
        check_target(path)
        raise
    finally:
        stage.unlink(missing_ok=True)
    return True


def _create(path: Path, data: bytes) -> None:
    with path.open('xb') as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _publish(stage: Path, target: Path, data: bytes) -> None:
    """An exclusive create that shows the complete content at once."""
    try:
        os.link(stage, target)
    except FileExistsError:
        raise
    except OSError:  # no hard links here (FAT, some network shares): a plain exclusive create
        with target.open('xb') as stream:
            try:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            except BaseException:
                stream.close()
                target.unlink(missing_ok=True)
                raise
