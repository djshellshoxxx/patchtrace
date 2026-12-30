"""Pause the cyclic garbage collector for a bounded piece of work (stdlib only).

A full collection walks every tracked object of the program, so its length depends on the open project and not on the
work that happened to trigger it."""
from __future__ import annotations

import contextlib
import gc
import sys
import threading

IMMORTAL = 10_000  # CPython keeps the few hundred objects that never die among the frozen ones
_LOCK = threading.Lock()
_STATE = {'depth': 0, 'was_enabled': False, 'size': 0}  # size: of the program when `_grown` was last true


def _grown() -> bool:
    """Whether the program is twice as large as when this was last true, or as at the end of its first
    pause. A smaller step would stop ordinary edits: when a save ends, the earlier project is still there
    beside the new one. It counts the memory blocks in use, which takes 1 ms; to count the objects would
    take a walk over them."""
    size, last = sys.getallocatedblocks(), _STATE['size']
    if last and size <= last * 2:
        return False
    _STATE['size'] = size
    return bool(last)


@contextlib.contextmanager
def gc_paused():
    """Reference counting still frees everything at once; the collector runs again as soon as the outermost
    pause ends. What the work left behind joins the oldest objects then, without being looked at: the
    collector would otherwise walk all of it up to three times in a row, on the next thread that makes an
    object. It does not count what joins them in this way, and its counts start again from zero, so it may
    not walk the oldest objects for a whole session. Therefore the pause itself ends with a full collection
    when the program has doubled: cycles that such work leaves do not pile up without end. That bounds small
    objects, not bytes, so paused work must not leave large buffers in cycles. Re-entrant and thread-safe: the
    first entrant records whether collection was enabled and the last one to leave restores exactly that. Also
    usable as a decorator, `@gc_paused()`."""
    with _LOCK:
        if _STATE['depth'] == 0:
            _STATE['was_enabled'] = gc.isenabled()
            gc.disable()
        _STATE['depth'] += 1
    try:
        yield
    finally:
        grown = False
        with _LOCK:
            _STATE['depth'] -= 1
            if _STATE['depth'] == 0 and _STATE['was_enabled']:
                if gc.get_freeze_count() < IMMORTAL:  # else somebody froze objects, which stay frozen
                    gc.freeze()
                    gc.unfreeze()  # into the oldest generation
                    grown = _grown()
                gc.enable()
        if grown:  # without the lock, which a finalizer may need
            gc.collect()
            with _LOCK:
                _STATE['size'] = sys.getallocatedblocks()
