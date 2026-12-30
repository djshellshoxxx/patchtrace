"""Pause the cyclic garbage collector for a bounded piece of work (stdlib only).

A full collection walks every tracked object of the program, so its length depends on the open project and not on the
work that happened to trigger it."""
from __future__ import annotations

import contextlib
import gc
import threading

IMMORTAL = 10_000  # CPython keeps the few hundred objects that never die among the frozen ones
_LOCK = threading.Lock()
_STATE = {'depth': 0, 'was_enabled': False}


@contextlib.contextmanager
def gc_paused():
    """Reference counting still frees everything at once; the collector runs again as soon as the outermost pause ends.
    What the work left behind joins the oldest objects then, without being looked at: the collector would otherwise walk
    all of it up to three times in a row, on the next thread that makes an object. The next full collection, which comes
    when the program has grown by a quarter, sees it. Re-entrant and thread-safe: the first entrant records whether
    collection was enabled and the last one to leave restores exactly that. Also usable as a decorator,
    `@gc_paused()`."""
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
                if gc.get_freeze_count() < IMMORTAL:  # else somebody froze objects, which stay frozen
                    gc.freeze()
                    gc.unfreeze()  # into the oldest generation
                gc.enable()
