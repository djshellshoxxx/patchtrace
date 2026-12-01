"""Neutral ordinary-source checkpoints; held-reader capabilities are a separate slice."""
from __future__ import annotations

from collections.abc import Callable
from contextlib import contextmanager
from typing import Literal

ReadCheckpoint = Callable[[int], None]
ReadFailure = Literal['cancelled', 'limited', 'changed', 'unavailable', 'invalid']
_MESSAGES = {
    'cancelled': 'the input operation was cancelled',
    'limited': 'the input operation exceeded its captured limit',
    'changed': 'the held input identity or bytes changed',
    'unavailable': 'the held input reader is unavailable',
    'invalid': 'the input reader contract is invalid',
}


class InputReadError(ValueError):
    def __init__(self, reason: ReadFailure):
        if type(reason) is not str or reason not in _MESSAGES:
            raise ValueError('PT-INPUT: invalid input-reader failure reason')
        self.reason = reason
        super().__init__(f'PT-INPUT: {_MESSAGES[reason]}')


def add_cleanup_note(primary: BaseException, note: str) -> None:
    """Diagnostics must not replace the primary, including for hostile exception subclasses."""
    try:
        BaseException.add_note(primary, note)
    except BaseException:
        pass


@contextmanager
def preserve_primary(manager, note: str):
    """Keep a body failure when file/SQLite cleanup also fails; never suppress a stop."""
    value = manager.__enter__()
    try:
        yield value
    except BaseException as primary:
        try:
            manager.__exit__(type(primary), primary, primary.__traceback__)
        except BaseException:
            add_cleanup_note(primary, note)
        raise
    else:
        manager.__exit__(None, None, None)
