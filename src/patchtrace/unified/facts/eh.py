"""EH-EQ: equality of the unwind and handler metadata of a function pair (SPEC-31 05 s2.5, review R-16, S3). Pure.

SEH scope tables and other `.pdata` unwind data are invisible to bytes and to the decompiler, so every structural
proof needs EH-EQ: both functions without unwind data, or equal normalised UNWIND_INFO (version, flags, prolog size,
frame register and offset, unwind codes), a handler that corresponds and the same handler-data length;
`__C_specific_handler` scope records equal after the function start was subtracted (done by the PE tables),
with filters that correspond; a GCC/LLVM exception table equal, and its type entries naming the same types;
the tables of a Microsoft C++ handler (`__CxxFrameHandler3` and 4) equal, with the same types, and with
destructors and handlers that correspond. Offsets in the function say the same only when both bodies hold the
same code at the same places. States: `absent`, `equal`, `differs`, `unavailable` (a truncated or unreadable
signature, handler data that nothing read, another GCC/LLVM table, a type entry of which nothing shows what
it names, or a handler that cannot be mapped: never `equal` by absence of evidence; `REASONS` says why). EH-EQ
says nothing about the handler blocks themselves: `uncovered_state` compares the code of the .pdata range that
is no part of the analysed body."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Iterator
from functools import partial
from itertools import chain
from typing import NamedTuple

from .datamap import CONFLICT, MAPPED, UNMAPPED, TargetMap, Voter
from .fnview import FnView, corrupt
from .samecode import SameCode, Side, Unwinding, same_place

PLAIN_FILTERS = (0, 1)        # 0 = __finally, 1 = EXCEPTION_EXECUTE_HANDLER: not RVAs
VERSIONS = (1, 2)             # of the document; 1 does not tell when the data of a handler were not read
UNWIND_KEYS = ('ver', 'fl', 'prolog', 'frame', 'codes', 'hlen')
# Why nothing shows whether the exception data are equal: limit slugs, which `read_text` turns into sentences.
IMAGE, DAMAGED, UNREAD, HANDLER, FILTER, LSDA, TYPE, FORM, KIND, PLACES, TARGET, OBJECT = REASONS = tuple(
    f'eh-{reason}' for reason in ('image', 'damaged', 'unread', 'handler', 'filter', 'lsda', 'type', 'form', 'kind',
                                  'places', 'target', 'object'))
# Of one part of the exception data: None = equal, `differs`, the reason why that is unknown, or that reason
# with the two functions whose comparison (`SameCode.compare`) decides.
State = str | None | tuple[str, Voter]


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
        raise corrupt()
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


def _filter_state(old: Side, new: Side, a: int, b: int, same_code: SameCode, voter: Voter | None) -> State:
    if a in PLAIN_FILTERS or b in PLAIN_FILTERS:
        return None if a == b else 'differs'
    if old.places.inside(a) and new.places.inside(b):
        return None if same_place(old, new, a, b) else 'differs'
    return _judged(same_code, a, b, voter, FILTER)


def _mapped(state: str, reason: str) -> str | None:
    return None if state == MAPPED else 'differs' if state == CONFLICT else reason


def _judged(same_code: SameCode, a: int, b: int, voter: Voter | None, reason: str) -> State:
    """Two functions that the records name. Another one is a change also when nothing can compare the two, an
    import with a function of the image, for example, but a row pairs one of them with a third."""
    found = same_code.judge(a, b, voter)
    if found == UNMAPPED and same_code.targets.function_state(a, b, voter) == CONFLICT:
        return 'differs'
    return _mapped(found, reason) if isinstance(found, str) else (reason, found)


def _scope_states(old: Side, new: Side, scopes_old: list, scopes_new: list, same_code: SameCode,
                  voter: Voter | None) -> Iterator[State]:
    if any(not isinstance(scope, list) or [type(value) for value in scope] != [int] * 4
           for scope in (*scopes_old, *scopes_new)):
        raise corrupt()
    if len(scopes_old) != len(scopes_new):
        yield 'differs'
        return
    for (begin_a, end_a, filter_a, target_a), (begin_b, end_b, filter_b, target_b) in zip(scopes_old, scopes_new,
                                                                                           strict=True):
        # A record ends behind its last byte: the next address can belong to another part of the function.
        places = (begin_a, begin_b), (end_a - 1, end_b - 1), (target_a, target_b)
        if bool(target_a) != bool(target_b) or any(not same_place(old, new, old.rva + x, new.rva + y)
                                                   for x, y in places):
            yield 'differs'
        yield _filter_state(old, new, filter_a, filter_b, same_code, voter)


def _catch_types(document: dict) -> list[str]:
    """What the type entries of the exception table name (03 s12.6), `?` for one that names nothing known."""
    found = document.get('types', ['?'] if 'lsda' in document else [])
    if not (isinstance(found, list) and all(isinstance(item, str) for item in found)):
        raise corrupt()
    return found


def _exception_table_state(old: dict, new: dict, identical: bool) -> str | None:
    """None = equal, else 'differs' or the reason why that is unknown. Another table is no proof of a change by
    itself. With an equal one another type is, unless one build imports the type and the other one holds it:
    that can be the same type."""
    a, b = _catch_types(old), _catch_types(new)
    if old.get('lsda') != new.get('lsda') or len(a) != len(b):
        return LSDA
    if any(x != y and '?' not in x + y and {x[:1], y[:1]} != {'i', 't'} for x, y in zip(a, b, strict=True)):
        return 'differs'
    return None if a == b and (identical or '?' not in ''.join(a)) else TYPE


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


def _names(old: _Cxx | None, new: _Cxx | None, others: Iterable[tuple[str, Voter]] = ()) -> str:
    """Digest of the addresses in the tables of both sides, and of the `others` that have to be compared; ''
    when there are none."""
    tables = [table for table in (old, new) if table is not None]
    named = [*others, *(addresses for table in tables for addresses in (table.targets, table.data))]
    return hashlib.sha256(repr(named).encode()).hexdigest() if any(named) else ''


def _unread(document: dict) -> bool:
    """Whether the handler has data that nothing read: said by the document, or not said by an old one."""
    return document.get('handler') is not None and (
        'data' in document
        or document.get('scopes') is None and not document.keys() & {'lsda', 'cxx', 'word'})


def _handler_import(document: dict) -> str | None:
    """The import to which the handler only jumps, when ingest found one."""
    name = document.get('handler_import')
    if 'handler_import' in document and not (isinstance(name, str) and name):
        raise corrupt()
    return name


def _type_state(a: str, b: str, identical: bool) -> str | None:
    if '?' in a[:1] + b[:1]:
        return None if identical and a == b else TYPE               # an address, or nothing known
    if a == b:
        return None
    # The number of an unnamed namespace can change with a rebuild, and two namespaces can hold one name.
    return TYPE if a[:1] == b[:1] == 'a' and a[:33] == b[:33] else 'differs'


def _table_states(old: _Cxx, new: _Cxx, same_body: bool, identical: bool) -> Iterator[str | None]:
    """Of the tables without the addresses in them. Another place says that something changed only in a body
    that is the same."""
    if old.form != new.form:
        yield FORM                      # the two forms say the same in other words
    elif not _alike(old, new):
        yield 'differs'
    else:
        yield None if old.places == new.places else 'differs' if same_body else PLACES
        yield from (_type_state(a, b, identical) for a, b in zip(old.types, new.types, strict=True))


def _alike(old: _Cxx, new: _Cxx) -> bool:
    return (old.form, old.tables, len(old.targets), len(old.types)) == (
        new.form, new.tables, len(new.targets), len(new.types))


def _named_states(old: _Cxx | None, new: _Cxx | None, same_code: SameCode,
                  voter: Voter | None) -> Iterator[tuple[str, str | Voter]]:
    """Of the addresses in tables that are `_alike`: a reason, and a state of the target map, or the two
    functions that have to be compared."""
    if old is None or new is None or not _alike(old, new):
        return
    targets = same_code.targets
    targets.budget.tick(len(old.targets) + len(old.data))
    for a, b in zip(old.targets, new.targets, strict=True):
        if isinstance(a, str) and isinstance(b, str):
            yield TARGET, MAPPED if a == b else CONFLICT
        elif isinstance(a, str) or isinstance(b, str) or (a < 0) != (b < 0):
            yield TARGET, UNMAPPED
        else:
            yield TARGET, same_code.judge(abs(a), abs(b), voter)
    # the static objects that the tables destroy: another one is no known change
    yield OBJECT, MAPPED if len(old.data) == len(new.data) else UNMAPPED
    for a, b in zip(old.data, new.data, strict=False):
        yield OBJECT, MAPPED if targets.data_state(a, b, voter) == MAPPED else UNMAPPED


def _same_code(targets: TargetMap) -> SameCode:
    """The one of the run."""
    if targets.same_code is None:
        targets.same_code = SameCode(targets, partial(_unwinding, targets))
    return targets.same_code


def _unwinding(targets: TargetMap, old: Side, new: Side) -> Unwinding | None:
    """How two functions with the same code are unwound: EH-EQ but for the addresses in the C++ tables. None when
    the exception data differ, or nothing shows whether they do."""
    if old.eh is None and new.eh is None:
        return Unwinding()
    documents, voter = _documents(old, new), (old.rva, new.rva)
    if documents is None or any('uncovered' in each for each in documents):
        return None
    others = [state for state in _record_states(old, new, *documents, targets, voter, True) if state]
    if any(isinstance(state, str) for state in others):
        return None
    tables = [_cxx(each) for each in documents]
    return Unwinding(_names(*tables, others), lambda: (
        state for _reason, state in chain(others, _named_states(*tables, _same_code(targets), voter))))


def eh_state(old: FnView, new: FnView, targets: TargetMap, voter: Voter | None = None, *,
             unreadable: bool = False, same_body: bool = True) -> str:
    """The state alone of `eh_evidence`."""
    return eh_evidence(old, new, targets, voter, unreadable=unreadable, same_body=same_body)[0]


def eh_evidence(old: FnView, new: FnView, targets: TargetMap, voter: Voter | None = None, *,
                unreadable: bool = False, same_body: bool = True) -> tuple[str, tuple[str, ...]]:
    """(`equal` | `differs` | `absent` | `unavailable`, the `REASONS` for `unavailable`) of the pair.
    `same_body`: both hold the same code at the same places (`Places`). Without it equal places in the tables
    are no evidence: `COS-LAYOUT/1` allows blocks to trade places."""
    if not unreadable and old.eh is None and new.eh is None:
        return 'absent', ()
    found = {IMAGE} if unreadable else set(_states(old, new, targets, voter, same_body)) - {None}
    if 'differs' in found:
        return 'differs', ()            # one change shows, whatever else is unknown
    return ('unavailable', tuple(reason for reason in REASONS if reason in found)) if found else ('equal', ())


def _documents(old: Side, new: Side) -> tuple[dict, dict] | None:
    found = [None if side.eh is None else _parse(side.eh) for side in (old, new)]
    return None if any(each is None or each.get('trunc') for each in found) else (found[0], found[1])


def _states(old: FnView, new: FnView, targets: TargetMap, voter: Voter | None,
            same_body: bool) -> Iterator[str | None]:
    """The `State` of every part of the exception data, with the functions that they name compared."""
    if old.eh is None or new.eh is None:
        yield 'differs'
        return
    documents = _documents(old, new)
    if documents is None:
        yield DAMAGED
        return
    others = []
    for state in _record_states(old, new, *documents, targets, voter, same_body):
        if isinstance(state, tuple):
            others.append(state)
        else:
            yield state
    tables = [_cxx(each) for each in documents]
    same_code, names = _same_code(targets), _names(*tables, others)
    for reason, found in chain(others, _named_states(*tables, same_code, voter)):
        # Handlers look alike, so the matcher can leave them unpaired or pair them crosswise.
        yield _mapped(found if isinstance(found, str)
                      else same_code.compare(found, old, new, names), reason)


def _record_states(old: Side, new: Side, doc_old: dict, doc_new: dict, targets: TargetMap, voter: Voter | None,
                   same_body: bool) -> Iterator[State]:
    """The same without the addresses in the C++ tables."""
    handler_old, handler_new = doc_old.get('handler'), doc_new.get('handler')
    scopes_old, scopes_new = doc_old.get('scopes'), doc_new.get('scopes')
    if any(doc_old.get(key) != doc_new.get(key) for key in UNWIND_KEYS) \
            or (handler_old is None) != (handler_new is None) or (scopes_old is None) != (scopes_new is None):
        yield 'differs'
        return
    yield _exception_table_state(doc_old, doc_new, targets.identical)
    imports = [_handler_import(document) for document in (doc_old, doc_new)]
    if None not in imports:
        yield None if imports[0] == imports[1] else 'differs'
    elif handler_old is not None:
        yield _judged(_same_code(targets), handler_old, handler_new, voter, HANDLER)
    if scopes_old is not None:
        yield from _scope_states(old, new, scopes_old, scopes_new, _same_code(targets), voter)
    cxx_old, cxx_new = _cxx(doc_old), _cxx(doc_new)
    if cxx_old is not None and cxx_new is not None:
        yield from _table_states(cxx_old, cxx_new, same_body, targets.identical)
    same = targets.identical and (old.rva, old.eh) == (new.rva, new.eh)
    if not same and (_unread(doc_old) or _unread(doc_new)):
        yield UNREAD
    elif (cxx_old is None) != (cxx_new is None) or doc_old.get('word') != doc_new.get('word'):
        yield KIND
    if not same_body and (scopes_old or cxx_old is not None or 'lsda' in doc_old):
        yield PLACES
