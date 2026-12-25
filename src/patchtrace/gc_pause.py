"""Pause Python's cyclic garbage collector while many records are built at once. Pure stdlib."""
from __future__ import annotations

import contextlib
import gc
import threading

_GC_LOCK = threading.Lock()
_GC_STATE = {'depth': 0, 'was_enabled': False}


@contextlib.contextmanager
def gc_paused():
    """Pause the cyclic garbage collector while a run allocates its many small records (tens of thousands
    of frozen models at 10,000 pairings): repeated full collections made validation and view building
    superlinear. Reference counting still frees everything at once; the collector runs again (and
    catches up) as soon as the outermost pause ends. Re-entrant and thread-safe: the first entrant
    records whether collection was enabled and the last one to leave restores exactly that."""
    with _GC_LOCK:
        if _GC_STATE['depth'] == 0:
            _GC_STATE['was_enabled'] = gc.isenabled()
            gc.disable()
        _GC_STATE['depth'] += 1
    try:
        yield
    finally:
        with _GC_LOCK:
            _GC_STATE['depth'] -= 1
            if _GC_STATE['depth'] == 0 and _GC_STATE['was_enabled']:
                gc.enable()
