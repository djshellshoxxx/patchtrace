"""What the live check with cl.exe expects of each function, and the judgement of the stored rows. Pure.

`tests/fixtures/unified/msvc/expected.json` names every exported function of the fixture sources: it is the same in
both builds and only moves, or exactly one thing in it changed."""
from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple, get_args

from patchtrace.unified.contracts import ChangeClass
from patchtrace.unified.facts.eh import REASONS
from patchtrace.unified.read_model import is_collapsed

EXPECTED = Path(__file__).resolve().parents[2] / 'tests' / 'fixtures' / 'unified' / 'msvc' / 'expected.json'
LIMITS = frozenset(('uncovered', 'switch-not-compared', *REASONS))      # of the comparison, that may tell a change


class Function(NamedTuple):
    name: str
    source: str                     # c | cpp
    expect: str                     # same | changed
    change: str = ''
    words: tuple[str, ...] = ()     # the classes and limits that may tell the change
    table: bool = False             # written as a switch that can become a jump table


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
        return self.state in ('hidden', 'lost', 'no-place')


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
    expected word, `shown` by another one or `unpaired`; it is `hidden` when a row with one of its places has a proof
    or is shown as unchanged, and `lost` when no row has them."""
    if function.name not in places:
        return Outcome(function, 'no-place', 'the map files do not name it')
    old, new = places[function.name]
    own = [row for row in rows if old in row.older or new in row.newer]
    pair = next((row for row in own if (row.older, row.newer) == ((old,), (new,))), None)
    shown = pair or next(iter(own), None)
    text = '' if shown is None else ' '.join((shown.verdict, *shown.classes, *shown.limits))
    if function.expect == 'same':
        if pair is None:
            return Outcome(function, 'unpaired', text)
        return Outcome(function, 'proved', pair.proof) if _is_hidden(pair) else Outcome(function, 'open', text)
    if shown is None:
        return Outcome(function, 'lost', 'no row has it')
    if wrong := next((row for row in own if row.proof is not None or _is_hidden(row)), None):
        sides = ' -> '.join(','.join(f'{rva:#x}' for rva in side) or 'none' for side in (wrong.older, wrong.newer))
        return Outcome(function, 'hidden', f'{sides}: {wrong.decision} {wrong.verdict} with proof {wrong.proof}')
    if pair is None:
        return Outcome(function, 'unpaired', text)
    said = {*pair.classes, *pair.limits, *(re.sub(r'-(?:older|newer)-\d+$', '', limit) for limit in pair.limits)}
    return Outcome(function, 'told' if said & set(function.words) else 'shown', text)


def _is_hidden(row: Row) -> bool:
    return row.verdict in ('unchanged', 'cosmetic') or is_collapsed(row.decision, row.verdict, row.proof)


def enough(outcomes: Sequence[Outcome]) -> bool:
    """Whether at least a quarter of the unchanged functions have a proof. No changed function has a wrong proof where
    nothing is proved at all, so the check of the changed ones needs a floor. The pairs of clang 18 are at 61 to 93
    percent. A quarter still holds when nothing is proved for one of the two large groups of forms, `switch` or
    exception data, and not when it is so for both."""
    same = [outcome for outcome in outcomes if outcome.function.expect == 'same']
    return bool(same) and 4 * sum(outcome.state == 'proved' for outcome in same) >= len(same)
