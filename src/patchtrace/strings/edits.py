"""Edited-string pairing (spec WB3 s5, WB3-S5): an only-older and an only-newer value that are one string edited.

Two routes, both conservative. Look-alikes (more than letter case differs) pair when their folded keys agree
one-to-one, unless both are linked and share no matched function. Other edits, a change of case among them, pair
only inside one matched function, when the two values are each other's clear best match (a tie pairs nothing),
bounded to `MAX_EDIT_PAIRS` x `MAX_EDIT_PAIRS` candidates per function. A pair is a hint about reading order, not
a claim that the author edited that string. Pure.
"""
from __future__ import annotations

import difflib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from .limits import MAX_EDIT_PAIRS
from .lookalike import pair_lookalikes

MIN_RATIO = 0.6
_SPEC = re.compile(r'%[-+ #0-9.*hlLjztI]*[A-Za-z]')


@dataclass(frozen=True)
class Candidate:
    """One unmatched value. `text` is the escaped display; `functions` the matched-function keys it is linked to."""
    key: bytes
    text: str
    functions: frozenset[str] = frozenset()


@dataclass(frozen=True)
class EditPair:
    older: bytes
    newer: bytes
    kind: str
    lookalike: bool = False
    format_spec: bool = False


@dataclass(frozen=True)
class EditResult:
    pairs: tuple[EditPair, ...]
    notes: tuple[str, ...] = field(default=())


def edit_kind(older: str, newer: str) -> str:
    """One insertion or deletion is `prefix` (at the start), `suffix` (at the end) or `insert`/`delete`; any other
    shape is `replace`."""
    ops = [op for op in difflib.SequenceMatcher(None, older, newer, autojunk=False).get_opcodes()
           if op[0] != 'equal']
    if len(ops) != 1 or ops[0][0] == 'replace':
        return 'replace'
    tag, i1, i2, j1, j2 = ops[0]
    if i1 == 0 and j1 == 0:
        return 'prefix'
    if i2 == len(older) and j2 == len(newer):
        return 'suffix'
    return tag


def _specs_changed(older: str, newer: str) -> bool:
    before, after = (_SPEC.findall(text.replace('%%', '')) for text in (older, newer))  # `%%` prints a sign
    return bool(before or after) and before != after


def _pair(older: Candidate, newer: Candidate, *, lookalike: bool = False) -> EditPair:
    return EditPair(older.key, newer.key, edit_kind(older.text, newer.text), lookalike,
                    _specs_changed(older.text, newer.text))


def pair_edits(older: Sequence[Candidate], newer: Sequence[Candidate]) -> EditResult:
    pairs: list[EditPair] = []
    used_old: set[bytes] = set()
    used_new: set[bytes] = set()
    by_old = _unique_by_text(older)
    by_new = _unique_by_text(newer)
    for found in pair_lookalikes(by_old, by_new):
        a, b = by_old[found.older], by_new[found.newer]
        if a.text.casefold() == b.text.casefold():
            continue  # only the letter case differs: they do not look the same, so this is an ordinary edit
        if a.functions and b.functions and not a.functions & b.functions:
            continue  # each build uses its text in other functions: one row would move evidence between them
        pairs.append(_pair(a, b, lookalike=True))
        used_old.add(a.key)
        used_new.add(b.key)
    notes: list[str] = []
    old_in, new_in = _by_function(older), _by_function(newer)
    for function in sorted(old_in.keys() | new_in.keys()):
        olds = [c for c in old_in.get(function, ()) if c.key not in used_old]
        news = [c for c in new_in.get(function, ()) if c.key not in used_new]
        if len(olds) > MAX_EDIT_PAIRS or len(news) > MAX_EDIT_PAIRS:
            notes.append(f'edit pairing skipped for a function with more than {MAX_EDIT_PAIRS} unmatched strings')
            continue
        for a, b in _mutual_best(olds, news):
            if a.key in used_old or b.key in used_new:
                continue
            pairs.append(_pair(a, b))
            used_old.add(a.key)
            used_new.add(b.key)
    return EditResult(tuple(sorted(pairs, key=lambda p: (p.older, p.newer))), tuple(notes))


def _by_function(items: Sequence[Candidate]) -> dict[str, list[Candidate]]:
    out: dict[str, list[Candidate]] = {}
    for item in items:
        for function in item.functions:
            out.setdefault(function, []).append(item)
    return out


def _unique_by_text(items: Sequence[Candidate]) -> dict[str, Candidate]:
    """Texts that map to exactly one candidate; a repeated display text cannot be paired without guessing."""
    seen: dict[str, Candidate | None] = {}
    for item in items:
        seen[item.text] = None if item.text in seen else item
    return {text: item for text, item in seen.items() if item is not None}


def _scores(olds: Sequence[Candidate], news: Sequence[Candidate]) -> list[list[float]]:
    table = []
    for a in olds:
        row = []
        for b in news:
            matcher = difflib.SequenceMatcher(None, a.text.casefold(), b.text.casefold(), autojunk=False)
            row.append(matcher.ratio())
        table.append(row)
    return table


def _best(scores: Sequence[float]) -> int | None:
    """Index of the clear winner at or above `MIN_RATIO`; a tie for first has no winner."""
    if not scores:
        return None
    top = max(scores)
    if top < MIN_RATIO or scores.count(top) > 1:
        return None
    return list(scores).index(top)


def _mutual_best(olds: Sequence[Candidate], news: Sequence[Candidate]) -> list[tuple[Candidate, Candidate]]:
    table = _scores(olds, news)
    out = []
    for i, row in enumerate(table):
        j = _best(row)
        if j is not None and _best([table[k][j] for k in range(len(olds))]) == i:
            out.append((olds[i], news[j]))
    return out


__all__ = ['Candidate', 'EditPair', 'EditResult', 'edit_kind', 'pair_edits']
