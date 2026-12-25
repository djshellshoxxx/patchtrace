"""Pause the cyclic garbage collector for a bounded piece of work (stdlib only).

A full collection walks every tracked object of the program, so its length depends on the open project and not on the
work that happened to trigger it."""
from __future__ import annotations

import contextlib
import gc
import threading

_LOCK = threading.Lock()
_STATE = {'depth': 0, 'was_enabled': False}


@contextlib.contextmanager
def gc_paused():
    """Reference counting still frees everything at once; the collector runs again (and catches up) as soon as the
    outermost pause ends. Re-entrant and thread-safe: the first entrant records whether collection was enabled and
    the last one to leave restores exactly that. Also usable as a decorator, `@gc_paused()`."""
    with _LOCK:
        if _STATE['depth'] == 0:
            _STATE['was_enabled'] = gc.isenabled()
            gc.disable()
        _STATE['depth'] += 1
    try:
        yield
    finally:
        with _LOCK:
            _STATE['depth'] -= 1
            if _STATE['depth'] == 0 and _STATE['was_enabled']:
                gc.enable()
