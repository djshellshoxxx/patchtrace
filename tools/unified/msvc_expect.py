"""What the live check with cl.exe expects of each function, and the judgement of the stored rows. Pure.

`tests/fixtures/unified/msvc/expected.json` names every exported function of the fixture sources: it is the same in
both builds and only moves, or exactly one thing in it changed. The other functions of the sources are the helpers and
what the compiler makes of a filter, a handler or a cleanup. No table names them: the listings of the two builds show
whether their code is the same (`Code`, `joined`)."""
from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple, get_args

from patchtrace.unified.contracts import ChangeClass
from patchtrace.unified.facts.eh import REASONS
from patchtrace.unified.read_model import is_collapsed
from tools.unified.msvc_listing import owner_of

EXPECTED = Path(__file__).resolve().parents[2] / 'tests' / 'fixtures' / 'unified' / 'msvc' / 'expected.json'
LIMITS = frozenset(('uncovered', 'switch-not-compared', *REASONS))      # of the comparison, that may tell a change


class Function(NamedTuple):
    name: str
    source: str                     # c | cpp
    expect: str                     # same | changed
    change: str = ''
    words: tuple[str, ...] = ()     # the classes and limits that may tell the change
    table: bool = False             # written as a switch that can become a jump table
    part: bool = False              # the change stands in a filter, handler or cleanup, a function of its own


class Row(NamedTuple):
    """A stored row with its facts."""
    older: tuple[int, ...]
    newer: tuple[int, ...]
    decision: str
    verdict: str
    proof: str | None
    classes: tuple[str, ...]
    limits: tuple[str, ...]


class Outcome(NamedTuple):
    function: Function
    state: str
    text: str = ''

    @property
    def wrong(self) -> bool:
        return self.state in ('hidden', 'crossed', 'lost', 'no-place')


class Code(NamedTuple):
    """One build as the map file and the listing of the compiler show it."""
    places: Mapping[str, int]                   # RVA of each symbol
    texts: Mapping[str, tuple[str, ...]]        # `msvc_listing.Listing.code`


class Joined(NamedTuple):
    """A row with a proof, or a hidden one, that joins other functions than the same one of both builds."""
    wrong: bool
    text: str


def load(path: Path = EXPECTED) -> list[Function]:
    document = json.loads(path.read_text(encoding='utf-8'))
    if document.get('contract') != 'msvc-forms/1':
        raise ValueError(f'{path.name}: another contract')
    found = []
    for item in document['functions']:
        if more := set(item) - set(Function._fields):
            raise ValueError(f'{item.get("name")}: unknown keys {sorted(more)}')
        function = Function(**{**item, 'words': tuple(item.get('words', ()))})
        if not re.fullmatch(r'[a-z_]\w*', function.name):
            raise ValueError(f'{function.name!r} is no name of a function')
        if function.expect not in ('same', 'changed'):
            raise ValueError(f'{function.name}: expect is {function.expect!r}')
        if bool(function.words and function.change) != (function.expect == 'changed'):
            raise ValueError(f'{function.name}: a changed function, and only that, has its change and the words for it')
        if unknown := set(function.words) - set(get_args(ChangeClass)) - LIMITS:
            raise ValueError(f'{function.name}: no such class or limit: {sorted(unknown)}')
        found.append(function)
    if len({function.name for function in found}) != len(found):
        raise ValueError('a function is there twice')
    return found


def judge(function: Function, places: Mapping[str, tuple[int, int]], rows: Iterable[Row]) -> Outcome:
    """`places` has the RVA of each function in the two builds.

    An unchanged function is `proved`, `open` (paired and without a proof) or `unpaired`. A changed one is `told` by an
    expected word, `shown` by another one or `unpaired`; it is `hidden` when its pair has a proof or is shown as
    unchanged, and `lost` when no row has it. Either is `crossed` when a row with one of its places claims that it is
    the same as anything but itself: two functions of the table never have the same code."""
    if function.name not in places:
        return Outcome(function, 'no-place', 'the map files do not name it')
    old, new = places[function.name]
    own = [row for row in rows if old in row.older or new in row.newer]
    pair = next((row for row in own if (row.older, row.newer) == ((old,), (new,))), None)
    shown = pair or next(iter(own), None)
    text = '' if shown is None else ' '.join((shown.verdict, *shown.classes, *shown.limits))
    if crossed := next((row for row in own if row is not pair and _claims_equality(row)), None):
        return Outcome(function, 'crossed', _told(crossed))
    if function.expect == 'same':
        if pair is None:
            return Outcome(function, 'unpaired', text)
        return Outcome(function, 'proved', pair.proof) if _is_hidden(pair) else Outcome(function, 'open', text)
    if shown is None:
        return Outcome(function, 'lost', 'no row has it')
    if pair is not None and _claims_equality(pair):
        return Outcome(function, 'hidden', _told(pair))
    if pair is None:
        return Outcome(function, 'unpaired', text)
    said = {*pair.classes, *pair.limits, *(re.sub(r'-(?:older|newer)-\d+$', '', limit) for limit in pair.limits)}
    return Outcome(function, 'told' if said & set(function.words) else 'shown', text)


def _is_hidden(row: Row) -> bool:
    return row.verdict in ('unchanged', 'cosmetic') or is_collapsed(row.decision, row.verdict, row.proof)


def _claims_equality(row: Row) -> bool:
    return row.proof is not None or _is_hidden(row)


def _told(row: Row) -> str:
    sides = ' -> '.join(','.join(f'{rva:#x}' for rva in side) or 'none' for side in (row.older, row.newer))
    return f'{sides}: {row.decision} {row.verdict} with proof {row.proof}'


def changed_parts(old: Code, new: Code) -> dict[str, list[tuple[str, str]]]:
    """(side, name) of the filters, handlers and cleanups with code that the other build does not have for the same
    function, by that function. Their numbers do not count: two handlers can trade places."""
    found: dict[str, list[tuple[str, str]]] = {}
    for side, own, other in (('old', old, new), ('new', new, old)):
        there = defaultdict(set)
        for name, text in other.texts.items():
            there[owner_of(name)].add(text)
        for name, text in own.texts.items():
            if (owner := owner_of(name)) != name and text not in there[owner]:
                found.setdefault(owner, []).append((side, name))
    return found


def joined(table: Collection[str], old: Code, new: Code, rows: Iterable[Row]) -> list[Joined]:
    """The rows that claim equality of functions of the sources and join something else than the same code of the same
    function. `judge` has the functions of the table. It is wrong when the code differs, or when it is that of a
    handler that changed. Two functions with the same code that trade places hide nothing."""
    names = []
    for code in (old, new):
        at = defaultdict(list)
        for name in code.texts:
            if name in code.places:
                at[code.places[name]].append(name)
        names.append(at)
    changed = {part for parts in changed_parts(old, new).values() for part in parts}
    found = []
    for row in rows:
        if not _claims_equality(row):
            continue
        olds, news = ([name for rva in side for name in at.get(rva, ())]
                      for side, at in zip((row.older, row.newer), names, strict=True))
        if not (olds or news) or not {*olds, *news}.isdisjoint(table):
            continue
        single = len(row.older) == len(row.newer) == 1
        equal = [(a, b) for a in olds for b in news if single and old.texts[a] == new.texts[b]]
        if any(owner_of(a) == owner_of(b) for a, b in equal):
            continue
        found.append(Joined(not equal or any(('old', a) in changed or ('new', b) in changed for a, b in equal),
                            f'{", ".join(olds) or "?"} and {", ".join(news) or "?"}, {_told(row)}'))
    return found


def has_switch_proof(outcomes: Sequence[Outcome]) -> bool:
    """Whether one unchanged function with a jump table has a proof. Without any, the check of the changed ones says
    nothing about the tables: they have no proof because none is given for a `switch`."""
    return any(outcome.function.table and outcome.function.expect == 'same' and outcome.state == 'proved'
               for outcome in outcomes)


def enough(outcomes: Sequence[Outcome]) -> bool:
    """Whether at least a quarter of the unchanged functions have a proof. No changed function has a wrong proof where
    nothing is proved at all, so the check of the changed ones needs a floor. The pairs of clang 18 are at 61 to 93
    percent. A quarter still holds when nothing is proved for one of the two large groups of forms, `switch` or
    exception data, and not when it is so for both."""
    same = [outcome for outcome in outcomes if outcome.function.expect == 'same']
    return bool(same) and 4 * sum(outcome.state == 'proved' for outcome in same) >= len(same)
