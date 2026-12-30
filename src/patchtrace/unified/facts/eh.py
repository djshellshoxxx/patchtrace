"""EH-EQ: equality of the unwind and handler metadata of a function pair (SPEC-31 05 s2.5, review R-16, S3). Pure.

SEH scope tables and other `.pdata` unwind data are invisible to bytes and to the decompiler, so every structural
proof needs EH-EQ: both functions without unwind data, or equal normalised UNWIND_INFO (version, flags, prolog size,
frame register and offset, unwind codes), the same handler (mapped, or the same import) and the same handler-data
length; `__C_specific_handler` scope records equal after the function start was subtracted (done by the PE tables) and
the filters were mapped; a GCC/LLVM exception table equal, and its type entries naming the same types; the
tables of a Microsoft C++ handler (`__CxxFrameHandler3` and 4) equal, with the same types, and with
destructors and handlers that correspond. Offsets in the function say the same only when both bodies hold the
same code at the same places. States: `absent`, `equal`, `differs`, `unavailable` (a truncated or unreadable
signature, handler data that nothing read, another GCC/LLVM table, a type entry of which nothing shows what
it names, or a handler that cannot be mapped: never `equal` by absence of evidence). EH-EQ says nothing about
the handler blocks themselves: `uncovered_state` compares the code of the .pdata range that is no part of the
analysed body."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from typing import NamedTuple

from .datamap import CONFLICT, MAPPED, UNMAPPED, TargetMap, Voter
from .fnview import FnView, corrupt

PLAIN_FILTERS = (0, 1)        # 0 = __finally, 1 = EXCEPTION_EXECUTE_HANDLER: not RVAs
VERSIONS = (1, 2)             # of the document; 1 does not tell when the data of a handler were not read
UNWIND_KEYS = ('ver', 'fl', 'prolog', 'frame', 'codes', 'hlen')


def _parse(text: str) -> dict | None:
    try:
        document = json.loads(text)
    except ValueError:
        return None
    return document if isinstance(document, dict) and document.get('v') in VERSIONS else None


class _Uncovered(NamedTuple):
    size: int = 0
    digest: str | None = None       # with the jump table entries relative to the function; None: not read in full
    raw: str | None = None          # of the bytes as they stand, when that is another one
    imports: str | None = None      # of the imports whose slots the bytes refer to
    at: str | None = None           # of where in the function the bytes lie
    # (offset in the function, target RVA) of the calls and jumps out of it. None: the bytes may use another
    # outside address, or ingest did not look.
    calls: tuple[tuple[int, int], ...] | None = None


def _uncovered(text: str | None) -> _Uncovered:
    document = (_parse(text) or {}) if text else {}
    if 'uncovered' not in document:
        return _Uncovered()
    found, calls = document['uncovered'], document.get('uncovered_calls')
    raw, imports, at = (document.get(f'uncovered_{name}') for name in ('raw', 'imports', 'at'))
    if not (isinstance(found, list) and len(found) == 2 and type(found[0]) is int and found[0] > 0
            and all(value is None or isinstance(value, str) for value in (found[1], raw, imports, at))
            and (calls is None or isinstance(calls, list) and all(
                isinstance(call, list) and [type(value) for value in call] == [int, int] for call in calls))):
        raise corrupt()
    return _Uncovered(found[0], found[1], raw, imports, at,
                      None if calls is None else tuple((offset, target) for offset, target in calls))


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


def _same_place(old: FnView, new: FnView, a: int, b: int) -> bool:
    return old.places.at(a) == new.places.at(b)


def _filter_state(old: FnView, new: FnView, a: int, b: int, targets: TargetMap, voter: Voter | None) -> str | None:
    """None = equal, else 'differs' or 'unavailable'."""
    if a in PLAIN_FILTERS or b in PLAIN_FILTERS:
        return None if a == b else 'differs'
    if old.places.inside(a) and new.places.inside(b):
        return None if _same_place(old, new, a, b) else 'differs'
    state = targets.function_state(a, b, voter)
    return None if state == MAPPED else ('differs' if state == CONFLICT else 'unavailable')


def _scopes_state(old: FnView, new: FnView, scopes_old: list, scopes_new: list, targets: TargetMap,
                  voter: Voter | None) -> str | None:
    if any(not isinstance(scope, list) or [type(value) for value in scope] != [int] * 4
           for scope in (*scopes_old, *scopes_new)):
        raise corrupt()
    if len(scopes_old) != len(scopes_new):
        return 'differs'
    verdict = None
    for (begin_a, end_a, filter_a, target_a), (begin_b, end_b, filter_b, target_b) in zip(scopes_old, scopes_new,
                                                                                           strict=True):
        # A record ends behind its last byte: the next address can belong to another part of the function.
        places = (begin_a, begin_b), (end_a - 1, end_b - 1), (target_a, target_b)
        if bool(target_a) != bool(target_b) or any(not _same_place(old, new, old.rva + x, new.rva + y)
                                                   for x, y in places):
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
        raise corrupt()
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


class _Cxx(NamedTuple):
    """The tables of a Microsoft C++ handler, as the document of the function holds them (03 s12.6)."""
    form: int
    tables: str
    places: str
    targets: list[int | str]        # RVA, negative: the destructor behind a jump; `i` and digest: an import
    types: list[str]
    data: list[int]


def _cxx(document: dict) -> _Cxx | None:
    if 'cxx' not in document:
        return None
    found = document['cxx']
    if not isinstance(found, dict) or found.keys() != set(_Cxx._fields):
        raise corrupt()
    table = _Cxx(**found)
    if not (type(table.form) is int and isinstance(table.tables, str) and isinstance(table.places, str)
            and isinstance(table.targets, list) and all(type(item) in (int, str) for item in table.targets)
            and isinstance(table.types, list) and all(isinstance(item, str) for item in table.types)
            and isinstance(table.data, list) and all(type(item) is int for item in table.data)):
        raise corrupt()
    return table


def _names(old: _Cxx, new: _Cxx) -> str:
    """Digest of the addresses in the tables of both sides, '' when there are none."""
    named = old.targets, old.data, new.targets, new.data
    return hashlib.sha256(repr(named).encode()).hexdigest() if any(named) else ''


def _unread(document: dict) -> bool:
    """Whether the handler has data that nothing read: said by the document, or not said by an old one."""
    return document.get('handler') is not None and (
        'data' in document
        or document.get('scopes') is None and not document.keys() & {'lsda', 'cxx', 'word'})


def _merged(*states: str | None) -> str | None:
    """None = equal, else 'differs' or 'unavailable': one change shows, whatever else is unknown."""
    return 'differs' if 'differs' in states else 'unavailable' if 'unavailable' in states else None


def _type_state(a: str, b: str, identical: bool) -> str | None:
    if '?' in a[:1] + b[:1]:
        return None if identical and a == b else 'unavailable'      # an address, or nothing known
    if a == b:
        return None
    # The number of an unnamed namespace can change with a rebuild, and two namespaces can hold one name.
    return 'unavailable' if a[:1] == b[:1] == 'a' and a[:33] == b[:33] else 'differs'


class _Tables:
    """Compares the C++ tables of a pair of functions."""

    def __init__(self, old: FnView, new: FnView, targets: TargetMap, voter: Voter | None,
                 same_body: bool) -> None:
        self.targets, self.voter, self.same_body = targets, voter, same_body
        self.home = self._same_place if same_body else None
        self.old, self.new = old, new
        self.names = ''                 # digest of the addresses in the tables under judgment

    def state(self, old: _Cxx, new: _Cxx) -> str | None:
        """Another place says that something changed only in a body that is the same."""
        self.targets.budget.tick(len(old.targets) + len(new.targets) + len(old.types) + len(new.types))
        if old.form != new.form:
            return 'unavailable'        # the two forms say the same in other words
        if (old.tables, len(old.targets), len(old.types)) != (new.tables, len(new.targets), len(new.types)):
            return 'differs'
        places = None if old.places == new.places else 'differs' if self.same_body else 'unavailable'
        types = [_type_state(a, b, self.targets.identical) for a, b in zip(old.types, new.types, strict=True)]
        return _merged(places, *types, *(self._target_state(a, b, old, new)
                                         for a, b in zip(old.targets, new.targets, strict=True)),
                       None if self._same_data(old, new) else 'unavailable')

    def _same_data(self, old: _Cxx, new: _Cxx) -> bool:
        """Whether the static objects that the tables destroy correspond."""
        return len(old.data) == len(new.data) and all(
            self.targets.data_state(a, b, self.voter) == MAPPED
            for a, b in zip(old.data, new.data, strict=True))

    def _target_state(self, a: int | str, b: int | str, old: _Cxx, new: _Cxx) -> str | None:
        if isinstance(a, str) and isinstance(b, str):
            return None if a == b else 'differs'
        if isinstance(a, str) or isinstance(b, str) or (a < 0) != (b < 0):
            return 'unavailable'
        t, u = abs(a), abs(b)
        found = self.targets.function_state(t, u, self.voter)
        if found == MAPPED:
            return None
        # Handlers look alike, so the matcher can leave them unpaired or pair them crosswise.
        code = self.targets.same_code(t, u, self.home)
        if code == MAPPED:
            self.names = self.names or _names(old, new)
            return None if self._same_unwind(t, u) else 'unavailable'
        if code == CONFLICT:
            return 'differs'
        return 'differs' if found == CONFLICT and not self._look_alike(t, u) else 'unavailable'

    def _same_place(self, a: int, b: int) -> bool:
        return self.old.places.inside(a) and _same_place(self.old, self.new, a, b)

    def _look_alike(self, t: int, u: int) -> bool:
        hashes = [reader.functions.get('h1', fid) for reader, fid in self._functions(t, u)]
        return len(hashes) < 2 or hashes[0] is None or hashes[0] == hashes[1]

    def _functions(self, t: int, u: int) -> list[tuple]:
        found = [(reader, reader.functions.rva_to_fid.get(rva))
                 for reader, rva in ((self.targets.older, t), (self.targets.newer, u))]
        return [(reader, fid) for reader, fid in found if fid is not None]

    def _same_unwind(self, t: int, u: int) -> bool:
        """Whether two handlers with the same code are unwound in the same way. Their data are the tables
        under judgment (form 3), or name nothing at all."""
        known = self.targets.unwinding
        if (t, u) not in known:
            known[t, u] = self._unwinding(t, u)
        found = known[t, u]
        if found is None:
            return False
        handlers, names = found
        return names in ('', self.names) and (
            handlers is None or self.targets.function_state(*handlers, self.voter) == MAPPED)

    def _unwinding(self, t: int, u: int) -> tuple[tuple[int, int] | None, str] | None:
        """The handlers of two functions that have the same unwind data, and the digest of the addresses in
        their tables, '' for none. None when the data are not the same, or not known to be."""
        texts = [reader.functions.eh[fid] for reader, fid in self._functions(t, u)]
        if len(texts) < 2 or None in texts:
            return (None, '') if texts == [None, None] else None
        documents = [_parse(text) for text in texts]
        if None in documents or any(each.get('trunc') or 'uncovered' in each for each in documents):
            return None
        a, b = documents
        if any(a.get(key) != b.get(key) for key in (*UNWIND_KEYS, 'word')) or _unread(a) or _unread(b):
            return None
        if a.get('handler') is None or b.get('handler') is None:
            return (None, '') if a.get('handler') is b.get('handler') else None
        if a.get('scopes') is not None or b.get('scopes') is not None or 'lsda' in a or 'lsda' in b:
            return None
        handlers, one, other = (a['handler'], b['handler']), _cxx(a), _cxx(b)
        if one is None or other is None:
            return (handlers, '') if one is other else None
        if '?' in ''.join(one.types) \
                or one._replace(targets=[], data=[]) != other._replace(targets=[], data=[]):
            return None
        return handlers, _names(one, other)


def eh_state(old: FnView, new: FnView, targets: TargetMap, voter: Voter | None = None, *,
             unreadable: bool = False, same_body: bool = True) -> str:
    """`equal` | `differs` | `absent` | `unavailable` for the pair. `same_body`: both hold the same code at
    the same places (`Places`). Without it equal places in the tables are no evidence: `COS-LAYOUT/1` allows
    blocks to trade places."""
    if unreadable:
        return 'unavailable'
    if old.eh is None and new.eh is None:
        return 'absent'
    if old.eh is None or new.eh is None:
        return 'differs'
    doc_old, doc_new = _parse(old.eh), _parse(new.eh)
    if doc_old is None or doc_new is None or doc_old.get('trunc') or doc_new.get('trunc'):
        return 'unavailable'
    if any(doc_old.get(key) != doc_new.get(key) for key in UNWIND_KEYS):
        return 'differs'
    handler_old, handler_new = doc_old.get('handler'), doc_new.get('handler')
    if (handler_old is None) != (handler_new is None):
        return 'differs'
    states = [_exception_table_state(doc_old, doc_new, targets.identical)]
    if handler_old is not None:
        found = targets.function_state(handler_old, handler_new, voter)
        states.append({MAPPED: None, CONFLICT: 'differs', UNMAPPED: 'unavailable'}[found])
    scopes_old, scopes_new = doc_old.get('scopes'), doc_new.get('scopes')
    if (scopes_old is None) != (scopes_new is None):
        return 'differs'
    if scopes_old is not None:
        states.append(_scopes_state(old, new, scopes_old, scopes_new, targets, voter))
    cxx_old, cxx_new = _cxx(doc_old), _cxx(doc_new)
    if cxx_old is not None and cxx_new is not None:
        states.append(_Tables(old, new, targets, voter, same_body).state(cxx_old, cxx_new))
    if (cxx_old is None) != (cxx_new is None) or doc_old.get('word') != doc_new.get('word'):
        states.append('unavailable')
    same = targets.identical and (old.rva, old.eh) == (new.rva, new.eh)
    if not same and (_unread(doc_old) or _unread(doc_new)):
        states.append('unavailable')
    if not same_body and (scopes_old or cxx_old is not None or 'lsda' in doc_old):
        states.append('unavailable')
    return _merged(*states) or 'equal'
