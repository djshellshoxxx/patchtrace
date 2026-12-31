"""EH-EQ: equality of the unwind and handler metadata of a function pair (SPEC-31 05 s2.5, review R-16, S3). Pure.

SEH scope tables and other `.pdata` unwind data are invisible to bytes and to the decompiler, so every structural
proof needs EH-EQ: both functions without unwind data, or equal normalised UNWIND_INFO (version, flags, prolog size,
frame register and offset, unwind codes), the same handler (mapped, or the same import) and the same handler-data
length; `__C_specific_handler` scope records equal after the function start was subtracted (done by the PE tables) and
the filters were mapped; a GCC/LLVM exception table equal, and its type entries naming the same types. The
data of any other handler (the FuncInfo of `__CxxFrameHandler3`) are not compared. States: `absent`, `equal`,
`differs`, `unavailable` (a truncated or unreadable signature, another GCC/LLVM table, a type entry of which
nothing shows what it names, or a handler that cannot be mapped: never `equal` by absence of evidence). EH-EQ
says nothing about the handler blocks themselves: `uncovered_state` compares the code of the .pdata range that
is no part of the analysed body.
"""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import NamedTuple

from ..limits import UnifiedError
from .datamap import CONFLICT, MAPPED, TargetMap, Voter
from .fnview import FnView

PLAIN_FILTERS = (0, 1)        # 0 = __finally, 1 = EXCEPTION_EXECUTE_HANDLER: not RVAs


def _parse(text: str) -> dict | None:
    try:
        document = json.loads(text)
    except ValueError:
        return None
    return document if isinstance(document, dict) and document.get('v') == 1 else None


def _corrupt() -> UnifiedError:
    return UnifiedError('PT-UNIFIED-STORE', 'The IR database holds a malformed row', reason='ir-corrupt')


class _Uncovered(NamedTuple):
    size: int = 0
    digest: str | None = None       # with the jump table entries relative to the function; None: not read in full
    raw: str | None = None          # of the bytes as they stand, when that is another one
    imports: str | None = None      # of the imports whose slots the bytes refer to
    at: str | None = None           # of where in the function the bytes lie
    # (offset in the function, target RVA) of the calls and jumps out of it. None: the bytes may use another
    # outside address, or ingest did not look.
    calls: tuple[tuple[int, int], ...] | None = None
    spans: tuple[tuple[int, int], ...] = ()     # (offset in the function, its end), kept for tables, labels


def _pairs(value: object) -> bool:
    return isinstance(value, list) and all(
        isinstance(pair, list) and [type(item) for item in pair] == [int, int] for pair in value)


def _uncovered(text: str | None) -> _Uncovered:
    document = (_parse(text) or {}) if text else {}
    if 'uncovered' not in document:
        return _Uncovered()
    found, calls = document['uncovered'], document.get('uncovered_calls')
    spans = document.get('uncovered_spans', [])
    raw, imports, at = (document.get(f'uncovered_{name}') for name in ('raw', 'imports', 'at'))
    if not (isinstance(found, list) and len(found) == 2 and type(found[0]) is int and found[0] > 0
            and all(value is None or isinstance(value, str) for value in (found[1], raw, imports, at))
            and (calls is None or _pairs(calls)) and _pairs(spans)):
        raise _corrupt()
    return _Uncovered(found[0], found[1], raw, imports, at,
                      None if calls is None else tuple((offset, target) for offset, target in calls),
                      tuple((low, high) for low, high in spans))


def uncovered_spans(text: str | None) -> tuple[tuple[int, int], ...]:
    """(offset from the function entry, its end) of the .pdata bytes that the body of a function leaves out. The cases
    and labels that lead there (03 s12.10) are compared by their place in them."""
    return _uncovered(text).spans


def _same_reach(a: _Uncovered, b: _Uncovered, same_callee: Callable[[int, int], bool]) -> bool:
    """Equal bytes at the same place in both functions, and every call out of them reaches the counterpart."""
    return (a.digest == b.digest and a.at is not None and a.at == b.at
            and a.calls is not None and b.calls is not None
            and [offset for offset, _ in a.calls] == [offset for offset, _ in b.calls]
            and all(same_callee(t, u) for (_, t), (_, u) in zip(a.calls, b.calls, strict=True)))


def uncovered_state(old: str | None, new: str | None, *, identical: bool = False, same_body: bool = False,
                    same_callee: Callable[[int, int], bool] = lambda t, u: False,
                    ) -> tuple[str, tuple[str, ...]]:
    """('' | `equal` | `differs` | `unread`, limit slugs) of the .pdata bytes that the bodies of two functions leave
    out, from their `eh` documents (03 s12.6). Equal bytes are `equal` only when nothing found in them can
    lead elsewhere: both bodies hold the same code at the same offsets (`same_body`), because the bytes can
    jump back into them, the bytes use the same imports, and every function they call is the counterpart
    (`same_callee`). Otherwise they are `unread` (slug `imports` or `targets`): no known change, and no proof.
    `identical`: one artifact on both sides. The same holds for bytes that differ only in the entries of a jump
    table that moved with the function (slugs `moved` and `moved-targets`): that is no change either."""
    a, b = _uncovered(old), _uncovered(new)
    if not a.size and not b.size:
        return '', ()
    same = identical or same_body and a.imports == b.imports and _same_reach(a, b, same_callee)
    state = found = 'differs'
    if (a.size and a.digest is None) or (b.size and b.digest is None):
        state = found = 'unread'
    elif (a.size, a.raw or a.digest) == (b.size, b.raw or b.digest):
        state = 'equal' if same else 'unread'
        found = 'equal' if same else 'targets' if a.imports == b.imports else 'imports'
    elif a.raw and b.raw and (a.size, a.digest) == (b.size, b.digest):
        state, found = ('equal', 'moved') if same else ('unread', 'moved-targets')
    return state, (f'uncovered-older-{a.size}', f'uncovered-newer-{b.size}', f'uncovered-{found}')


def _within(view: FnView, rva: int) -> bool:
    return view.rva <= rva < view.rva + max(view.size, 1)


def _filter_state(old: FnView, new: FnView, a: int, b: int, targets: TargetMap, voter: Voter | None) -> str | None:
    """None = equal, else 'differs' or 'unavailable'."""
    if a in PLAIN_FILTERS or b in PLAIN_FILTERS:
        return None if a == b else 'differs'
    if _within(old, a) and _within(new, b):
        return None if a - old.rva == b - new.rva else 'differs'
    state = targets.function_state(a, b, voter)
    return None if state == MAPPED else ('differs' if state == CONFLICT else 'unavailable')


def _scopes_state(old: FnView, new: FnView, scopes_old: list, scopes_new: list, targets: TargetMap,
                  voter: Voter | None) -> str | None:
    if len(scopes_old) != len(scopes_new):
        return 'differs'
    verdict = None
    for (begin_a, end_a, filter_a, target_a), (begin_b, end_b, filter_b, target_b) in zip(scopes_old, scopes_new,
                                                                                           strict=True):
        if (begin_a, end_a, target_a) != (begin_b, end_b, target_b):
            return 'differs'
        state = _filter_state(old, new, filter_a, filter_b, targets, voter)
        if state == 'differs':
            return 'differs'
        verdict = verdict or state
    return verdict


def _catch_types(document: dict) -> list[str]:
    """What the type entries of the exception table name (03 s12.6), `?` for one that names nothing known."""
    found = document.get('types', ['?'] if 'lsda' in document else [])
    if not (isinstance(found, list) and all(isinstance(item, str) for item in found)):
        raise _corrupt()
    return found


def _exception_table_state(old: dict, new: dict, identical: bool) -> str | None:
    """None = equal, else 'differs' or 'unavailable'. Another table is no proof of a change by itself. With an
    equal one another type is, unless one build imports the type and the other one holds it: that can be the
    same type."""
    a, b = _catch_types(old), _catch_types(new)
    if old.get('lsda') != new.get('lsda') or len(a) != len(b):
        return 'unavailable'
    if any(x != y and '?' not in x + y and {x[:1], y[:1]} != {'i', 't'} for x, y in zip(a, b, strict=True)):
        return 'differs'
    return None if a == b and (identical or '?' not in ''.join(a)) else 'unavailable'


def eh_state(old: FnView, new: FnView, targets: TargetMap, voter: Voter | None = None, *,
             unreadable: bool = False) -> str:
    """`equal` | `differs` | `absent` | `unavailable` for the pair."""
    if unreadable:
        return 'unavailable'
    if old.eh is None and new.eh is None:
        return 'absent'
    if old.eh is None or new.eh is None:
        return 'differs'
    doc_old, doc_new = _parse(old.eh), _parse(new.eh)
    if doc_old is None or doc_new is None or doc_old.get('trunc') or doc_new.get('trunc'):
        return 'unavailable'
    for key in ('ver', 'fl', 'prolog', 'frame', 'codes', 'hlen'):
        if doc_old.get(key) != doc_new.get(key):
            return 'differs'
    pending = _exception_table_state(doc_old, doc_new, targets.identical)
    if pending == 'differs':
        return 'differs'
    handler_old, handler_new = doc_old.get('handler'), doc_new.get('handler')
    if (handler_old is None) != (handler_new is None):
        return 'differs'
    if handler_old is not None:
        state = targets.function_state(handler_old, handler_new, voter)
        if state == CONFLICT:
            return 'differs'
        if state != MAPPED:
            pending = 'unavailable'
    scopes_old, scopes_new = doc_old.get('scopes'), doc_new.get('scopes')
    if (scopes_old is None) != (scopes_new is None):
        return 'differs'
    if scopes_old is not None:
        state = _scopes_state(old, new, scopes_old, scopes_new, targets, voter)
        if state == 'differs':
            return 'differs'
        pending = pending or state
    return pending or 'equal'
