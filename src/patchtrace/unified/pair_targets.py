"""What the addresses in the instruction lines of two functions stand for (SPEC-31 07 s3, "code panes"). Pure,
Qt-free.

An address in an instruction text is a number and names nothing: one new import moves every later import slot,
and the old slot of one import is then the slot of its neighbour. So a call is known by its callee, and any
other address by what stands there: an import by its key, a function by the matched row that pairs it, a
string by its content. What has none of these is unknown, and nothing that is unknown may be called the same
on both sides. Which calls the change facts of the row mean, that list callees and no lines, is found here too.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence, Set
from functools import cached_property
from typing import NamedTuple

from .contracts import Delta, strip_unsafe
from .facts.fnview import Call, FnView
from .facts.operands import NOTE, NOTE_LIMIT, landing, short, string_row, target_notes
from .ir import schema
from .ir.features import F_CALL, F_COMPUTED, NULL_KEY
from .ir.operands import VK_ADDRESS
from .ir.reader import IrReader
from .read_model import FunctionPairs

IMPORT, FUNCTION, STRING, DATUM = 'import', 'function', 'string', 'datum'
_REAL_NAMES = schema.NAME_SRC_CODES['IMPORTED'], schema.NAME_SRC_CODES['USER_DEFINED']


class Target(NamedTuple):
    """`value`: an import key, the (older, newer) addresses of a function, the SHA-256 of a string, or the
    address of a datum, which no row and no key identifies."""
    kind: str
    value: object


Targets = tuple[Target | None, ...]     # what one line refers to outside of its function, None where unknown


class Functions:
    """The functions of the two images, and which one of the older build is which one of the newer build: by
    the matched rows of the result, and the two that are `shown` side by side are a pair in any case. A pair
    that nothing but the ladder supports is no evidence when either function has a look-alike, another
    function whose code is the same but for its addresses: which of them is meant was read off the calls (05
    s2.7)."""

    def __init__(self, older: IrReader, newer: IrReader, pairs: FunctionPairs, shown: tuple[int, int]):
        self._tables = {'older': older.functions, 'newer': newer.functions}
        self._pairs, self._shown = pairs, shown

    @cached_property
    def _bodies(self) -> tuple[Counter[int], ...]:
        return tuple(Counter(table.h1) for table in self._tables.values())

    def _has_look_alike(self, pair: tuple[int, int]) -> bool:
        tables = self._tables.values()
        keys = [table.h1[table.rva_to_fid[rva]] for table, rva in zip(tables, pair, strict=True)]
        return any(key == NULL_KEY or count[key] > 1 for key, count in zip(keys, self._bodies, strict=True))

    def is_entry(self, side: str, rva: int) -> bool:
        return rva in self._tables[side].rva_to_fid

    def _pair(self, side: str, rva: int) -> tuple[int, int] | None:
        if rva == self._shown[side == 'newer']:
            return self._shown
        old = rva if side == 'older' else self._pairs.older_of.get(rva)
        new = self._pairs.newer_of.get(old)
        if new is None or old in self._pairs.ladder_only and self._has_look_alike((old, new)):
            return None
        return old, new

    def target(self, side: str, value: int | str | None) -> Target | None:
        """What an import key or the address of a function stands for, None when nothing says it."""
        if value is None or isinstance(value, int) and not self.is_entry(side, value):
            return None
        table = self._tables[side]
        key = value if isinstance(value, str) else table.import_key[table.rva_to_fid[value]]
        if key is not None:
            return Target(IMPORT, key)
        pair = self._pair(side, value)
        return None if pair is None else Target(FUNCTION, pair)

    # What `target_notes` asks, so that a pane and a change fact name two targets in the same words.

    def target_name(self, side: str, _cls: str, value: int | str) -> str | None:
        if isinstance(value, str):
            return value
        table = self._tables[side]
        fid = table.rva_to_fid[value]
        return table.import_key[fid] or (table.name[fid] if table.get('name_src', fid) in _REAL_NAMES else None)

    def counterpart(self, side: str, _cls: str, value: int | str) -> int | None:
        pair = None if isinstance(value, str) else self._pair(side, value)
        return None if pair is None else pair[side == 'older']

    def names(self, old: Target, new: Target) -> tuple[str, str]:
        """What tells two targets apart, in the words of the change facts."""
        return target_notes(self, 'fn', *(target.value if target.kind == IMPORT else target.value[side]
                                          for side, target in enumerate((old, new))))


def is_call(view: FnView, index: int) -> bool:
    """A call, or a jump that leaves the function."""
    insn = view.insns[index]
    return bool(insn.flags & F_CALL) or insn.rva in view.calls_at


def line_targets(view: FnView, index: int, functions: Functions) -> Targets:
    """What one line refers to. A call has exactly one callee, or an unknown one: the text of an indirect call
    does not say what it reaches."""
    insn = view.insns[index]
    if is_call(view, index):
        calls = view.calls_at.get(insn.rva, ())
        if len(calls) != 1:
            return (None,)
        return (functions.target(view.side, calls[0].rva if calls[0].key is None else calls[0].key),)
    row = string_row(view, index)
    if row is not None:
        return (Target(STRING, row.sha),)
    out: list[Target | None] = []
    for opi, op in enumerate(insn.ops):
        if op.vkind != VK_ADDRESS or op.value in view.index_of:
            continue                                            # a place in the function itself: `same_place`
        kinds = {ref.kind for ref in view.refs.get((index, opi), ()) if ref.target == op.value}
        if isinstance(op.value, int) and 'code' not in kinds and not functions.is_entry(view.side, op.value):
            out.append(Target(DATUM, op.value))
        else:
            out.append(functions.target(view.side, op.value))
    return tuple(out)


def known(targets: Targets, data: Set[int]) -> bool:
    """Whether it is known what all of them are. Nothing says it of a datum but another pair of lines
    (`shared_data`)."""
    return all(target is not None and (target.kind != DATUM or target.value in data) for target in targets)


def shared_data(targets: Sequence[Sequence[Targets]], pairs: Iterable[tuple[int, int]]) -> set[int]:
    """The addresses that `pairs`, which the facts compared without a finding, give for one datum in both
    builds."""
    return {x.value for i, j in pairs for x, y in zip(targets[0][i], targets[1][j], strict=False)
            if x is not None and x == y and x.kind == DATUM}


def same_place(views: tuple[FnView, FnView], i: int, j: int, partner: Mapping[int, int]) -> bool:
    """Whether the places in the function itself to which two lines lead, behind any padding, are two lines
    that stand side by side (`partner`: older line -> newer line). True when neither line leads to one; a call
    of the function itself has a callee, not a place."""
    def places(view: FnView, index: int) -> list[int | None]:
        return [] if is_call(view, index) else [
            landing(view, op.value) for op in view.insns[index].ops
            if op.vkind == VK_ADDRESS and op.value in view.index_of]
    old, new = places(views[0], i), places(views[1], j)
    return len(old) == len(new) and all(
        x is not None and partner.get(x) == y for x, y in zip(old, new, strict=True))


def other_targets(targets: Sequence[Sequence[Targets]], pairs: Iterable[tuple[int, int]],
                  functions: Functions,
                  compared: Set[tuple[int, int]]) -> tuple[dict[int, str], dict[int, str]]:
    """Names of the two imports or functions that the lines of a pair refer to, by line, when both are known
    and not the same. `compared`: the pairs that the facts compared without a finding. They decide about two
    functions there: they see through a thunk, and know two copies of the same code."""
    names: tuple[dict[int, str], dict[int, str]] = {}, {}
    for i, j in pairs:
        for x, y in zip(targets[0][i], targets[1][j], strict=False):
            if x is None or y is None or x == y or x.kind != y.kind or x.kind not in (IMPORT, FUNCTION):
                continue
            if x.kind == IMPORT or (i, j) not in compared:
                names[0][i], names[1][j] = functions.names(x, y)
    return names


def callee_text(call: Call) -> str:
    """The callee of a call in the words of a C4 delta, without a note."""
    if call.rva is not None:
        return f'0x{call.rva:x}'
    return 'indirect call' if call.key is None else short(call.key)


def listed_callees(delta: Delta) -> tuple[str | None, str | None]:
    """The older and the newer callee that a C4 delta names, without the note behind an address. A key has no note,
    and the name in it can hold the separator."""
    heads = (text and text.partition(NOTE)[0] for text in (delta.old, delta.new))
    return tuple(text if head and '!' in head else head
                 for text, head in zip((delta.old, delta.new), heads, strict=True))


class ListedCalls(NamedTuple):
    """What the C4 deltas say of the calls. `names`: a note by line, for each side. `pairs`: the pairs of lines
    with a callee that the facts list as gone on the older side and one that they list as new on the newer
    side, each with these callees in the words of `callee_text`."""
    names: tuple[dict[int, str], dict[int, str]]
    pairs: dict[tuple[int, int], tuple[tuple[str, ...], tuple[str, ...]]]


def listed_calls(views: tuple[FnView, FnView], pairs: Iterable[tuple[int, int]], deltas: Iterable[Delta],
                 functions: Functions) -> ListedCalls:
    """A C4 delta lies at the entry of the function and says which callees have no counterpart on the other
    side, the older and the newer ones in the order of their addresses. So one delta need not name the two
    callees of one line, but two lines that stand side by side, each with a listed callee, do not call the same.
    They are named when something tells the two callees apart. So is a call without a partner that reaches one of
    two listed functions at one address. A site with several callees is not named: which of them the facts mean is
    not known."""
    out = ListedCalls(({}, {}), {})
    listed: tuple[set[str], set[str]] = set(), set()
    notes: dict[str, tuple[str, str]] = {}                      # of two functions at one address
    for delta in deltas:
        if delta.channel != 'C4':
            continue
        callees = listed_callees(delta)
        for own, callee in zip(listed, callees, strict=True):
            if callee is not None:
                own.add(callee)
        if callees[0] == callees[1] and callees[0] not in (delta.old, delta.new):
            notes[callees[0]] = tuple(text[len(callees[0] + NOTE):] for text in (delta.old, delta.new))
    if not all(listed):
        return out
    calls = [[view.calls_at.get(insn.rva, ()) for insn in view.insns] for view in views]
    at_both = set.intersection(*({call.rva for call in view.calls if call.rva is not None} for view in views))
    for rva in at_both:                                         # listed beside others, or without a note
        text = f'0x{rva:x}'
        if text in listed[0] and text in listed[1] and text not in notes:
            notes[text] = target_notes(functions, 'fn', rva, rva)
    notes = {callee: two for callee, two in notes.items() if two[0] != two[1]}
    paired: tuple[set[int], set[int]] = set(), set()
    for i, j in pairs:
        paired[0].add(i)
        paired[1].add(j)
        here = calls[0][i], calls[1][j]
        old, new = (tuple(text for text in map(callee_text, side) if text in own)
                    for side, own in zip(here, listed, strict=True))
        if not old or not new:
            continue
        out.pairs[i, j] = old, new
        if len(here[0]) != 1 or len(here[1]) != 1:
            continue
        told = None
        if old == new:
            told = notes.get(old[0])
        elif views[0].text(i) == views[1].text(j):              # else the lines show the difference
            told = _callee_names(views, (i, j), functions)
        if told is not None:
            out.names[0][i], out.names[1][j] = told
    for side, lines in enumerate(calls):
        for index, here in enumerate(lines):
            if len(here) == 1 and index not in paired[side] and callee_text(here[0]) in notes:
                out.names[side][index] = notes[callee_text(here[0])][side]
    return out


def _callee_names(views: tuple[FnView, FnView], lines: tuple[int, int],
                  functions: Functions) -> tuple[str, str] | None:
    """What two calls reach that read the same, because they go through one slot: the import key or the real
    symbol, else the words of the facts. None when a direct call reaches no function: nothing says what stands
    there."""
    words, names = [], []
    for view, index in zip(views, lines, strict=True):
        (call,) = view.calls_at[view.insns[index].rva]
        value = call.key if call.rva is None else call.rva
        if value is None and not view.insns[index].flags & F_COMPUTED:
            return None
        words.append(callee_text(call))
        name = None if value is None else functions.target_name(view.side, 'fn', value)
        names.append(strip_unsafe(name, replacement='?')[:NOTE_LIMIT] if name else words[-1])
    return tuple(names if names[0] != names[1] else words)
