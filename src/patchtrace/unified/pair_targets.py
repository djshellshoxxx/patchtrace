"""What the addresses in the instruction lines of two functions stand for (SPEC-31 07 s3, "code panes"). Pure,
Qt-free.

An address in an instruction text is a number and names nothing: one new import moves every later import slot,
and the old slot of one import is then the slot of its neighbour. So a reference is known by what it leads to,
and a call by its callee: an import by its key, a function by the matched row that pairs it, a string by its
content. What has none of these is unknown, and nothing that is unknown may be called the same on both sides.
`References` has the one rule for calls and for the addresses that a line takes: which thing the address
stands for in each build, and whether the two are known to be different.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence, Set
from functools import cached_property
from typing import NamedTuple

from .contracts import Delta
from .facts.datamap import KIND_THUNK, MAX_THUNK_DEPTH
from .facts.fnview import Call, FnView
from .facts.operands import NO_COUNTERPART, NOTE, landing, name_notes, short, string_row, target_notes
from .ir import schema
from .ir.features import F_CALL, F_COMPUTED, NULL_KEY, is_direct_branch
from .ir.operands import VK_ADDRESS
from .ir.reader import IrReader
from .read_model import FunctionPairs

IMPORT, FUNCTION, STRING, DATUM = 'import', 'function', 'string', 'datum'
_REAL_NAMES = schema.NAME_SRC_CODES['IMPORTED'], schema.NAME_SRC_CODES['USER_DEFINED']
_SIDES = 'older', 'newer'


class Target(NamedTuple):
    """`value`: an import key, the (older, newer) addresses of a function, the SHA-256 of a string, or the
    address of a datum, which no row and no key identifies."""
    kind: str
    value: object


Value = int | str | None                # an address or an import key, None for a callee that is not known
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

    def _get(self, side: str, column: str, value: Value) -> int | None:
        """One fact about the function at an address, None also when no function starts there."""
        table = self._tables[side]
        fid = table.rva_to_fid.get(value)
        return None if fid is None else table.get(column, fid)

    def is_entry(self, side: str, value: Value) -> bool:
        return value in self._tables[side].rva_to_fid

    def _pair(self, side: str, rva: int) -> tuple[int, int] | None:
        if rva == self._shown[side == 'newer']:
            return self._shown
        old = rva if side == 'older' else self._pairs.older_of.get(rva)
        new = self._pairs.newer_of.get(old)
        if new is None or old in self._pairs.ladder_only and self._has_look_alike((old, new)):
            return None
        return old, new

    def _import_key(self, side: str, value: Value) -> str | None:
        if isinstance(value, str) or not self.is_entry(side, value):
            return value if isinstance(value, str) else None
        table = self._tables[side]
        return table.import_key[table.rva_to_fid[value]]

    def _own(self, side: str, value: Value) -> Target | None:
        """The import at an address, or the function with the row that pairs it."""
        key = self._import_key(side, value)
        if key is not None:
            return Target(IMPORT, key)
        pair = self._pair(side, value) if self.is_entry(side, value) else None
        return None if pair is None else Target(FUNCTION, pair)

    def _next(self, side: str, value: Value) -> int | None:
        """The function that a thunk leads to. An import stub is the end of a chain."""
        if self._get(side, 'kind', value) != KIND_THUNK or self._import_key(side, value) is not None:
            return None
        return self._get(side, 'thunk_target', value)

    def _end(self, side: str, value: Value) -> Value:
        for _ in range(MAX_THUNK_DEPTH):
            following = self._next(side, value)
            if following is None:
                break
            value = following
        return value

    def target(self, side: str, value: Value) -> Target | None:
        """What an import key or the address of a function stands for, None when nothing says it. A thunk
        stands for the function that it leads to (05 s2.7)."""
        own, depth = self._own(side, value), 0
        while own is None and depth < MAX_THUNK_DEPTH and (value := self._next(side, value)) is not None:
            own, depth = self._own(side, value), depth + 1
        if own is None or own.kind == IMPORT:
            return own
        ends = {self._own(build, self._end(build, rva)) for build, rva in zip(_SIDES, own.value, strict=True)}
        return ends.pop() if len(ends) == 1 and None not in ends else own

    def same(self, old: Value, new: Value, *, listed: bool = False) -> bool | None:
        """Whether two references lead to one import or function, None when nothing shows it. They do not when
        both are known and differ, when something else stands in place of the one that is known, or when both
        functions have a real name and the names differ. A name that one build does not have says nothing, and
        neither does one that both have: it is stored without its class and namespace, so several functions
        can have it. The same code at both places is no difference in itself, whatever its names, unless the
        facts have it `listed` as two callees."""
        if old is None or new is None:
            return None
        found = self.target('older', old), self.target('newer', new)
        if None not in found:
            return found[0] == found[1]
        ends = self._end('older', old), self._end('newer', new)
        if any(self._pairs.newer_of.get(x) == y for x, y in ((old, new), ends)):
            return True                                         # look-alikes: not proven, and not denied
        if self._tables['older'] is self._tables['newer'] and old == new:
            return True
        if self._is_replaced(found[0], old, 'newer', new) or self._is_replaced(found[1], new, 'older', old):
            return False
        names = [self.target_name(side, 'fn', end) for side, end in zip(_SIDES, ends, strict=True)]
        body = self._get('older', 'h0', ends[0])
        alike = body is not None and body == self._get('newer', 'h0', ends[1])
        if alike and not listed:
            return True
        return False if None not in names and names[0] != names[1] else None

    def all_same(self, olds: Sequence[Value], news: Sequence[Value]) -> bool:
        """Whether each callee of one site, which can have several, is the same as one of the other site."""
        known = [{value: self.target(side, value) for value in values}
                 for side, values in zip(_SIDES, (olds, news), strict=True)]
        shared = {*known[0].values()} & {*known[1].values()} - {None}
        rest = [[value for value, target in found.items() if target not in shared] for found in known]
        return (all(any(self.same(old, new) for new in news) for old in rest[0])
                and all(any(self.same(old, new) for old in olds) for new in rest[1]))

    def _is_replaced(self, target: Target | None, own: Value, side: str, other: Value) -> bool:
        """Whether `other` is something else than the `target` of `own` in the other build, although no row and
        no key says what it is. The counterpart of a function stands elsewhere then, as it does for the facts.
        An import was replaced by a function of the image, but not by a thunk that leads nowhere and can be its
        stub, or, where the line has the slot itself (`own` is a key), by what is no slot."""
        if target is None or target.kind == FUNCTION:
            return target is not None
        if not self.is_entry(side, other):
            return isinstance(own, str)
        end = self._end(side, other)
        return self.is_entry(side, end) and self._get(side, 'kind', end) != KIND_THUNK

    # What `target_notes` asks, so that a pane and a change fact name two targets in the same words.

    def target_name(self, side: str, _cls: str, value: Value) -> str | None:
        key = self._import_key(side, value)
        if key is not None or self._get(side, 'name_src', value) not in _REAL_NAMES:
            return key
        table = self._tables[side]
        return table.name[table.rva_to_fid[value]]

    def counterpart(self, side: str, _cls: str, value: Value) -> int | None:
        pair = self._pair(side, value) if isinstance(value, int) else None
        return None if pair is None else pair[side == 'older']

    def names(self, old: Value, new: Value) -> tuple[str, str] | None:
        """What tells two references apart, in the words of the change facts. Two thunks that read the same have
        the words for the functions that they lead to."""
        for pair in ((old, new), (self._end('older', old), self._end('newer', new))):
            notes = target_notes(self, 'fn', *pair)
            if notes[0] != notes[1]:
                return notes
        return None


def is_call(view: FnView, index: int) -> bool:
    """A call, or a jump that leaves the function."""
    insn = view.insns[index]
    return bool(insn.flags & F_CALL) or insn.rva in view.calls_at


def is_place(view: FnView, index: int, value: Value) -> bool:
    """Whether an address of a line is a place in the function itself. Its entry stands for the function,
    unless a branch goes there."""
    return value in view.index_of and (value != view.rva or is_direct_branch(view.insns[index].flow))


def callees(view: FnView, index: int) -> tuple[Value, ...]:
    """The callees of a call, by key or address. None is an unknown one: the text of an indirect call does not
    say what it reaches, and no function starts where a direct one leads."""
    calls = view.calls_at.get(view.insns[index].rva, ())
    return tuple(call.rva if call.key is None else call.key for call in calls)


def line_values(view: FnView, index: int) -> tuple[Value, ...]:
    """The import keys and the addresses that one line refers to, None for a place in the function itself. For
    a call that is its callee. Empty for a site with several callees, of which none is meant alone."""
    if is_call(view, index):
        found = callees(view, index)
        return found if len(found) == 1 else ()
    return tuple(None if is_place(view, index, op.value) else op.value
                 for op in view.insns[index].ops if op.vkind == VK_ADDRESS)


def line_targets(view: FnView, index: int, functions: Functions) -> Targets:
    """What one line refers to. A call has exactly one callee, or an unknown one."""
    if is_call(view, index):
        return tuple(functions.target(view.side, value) for value in line_values(view, index)) or (None,)
    row = string_row(view, index)
    if row is not None:
        return (Target(STRING, row.sha),)
    out: list[Target | None] = []
    for opi, op in enumerate(view.insns[index].ops):
        if op.vkind != VK_ADDRESS or is_place(view, index, op.value):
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
            if op.vkind == VK_ADDRESS and is_place(view, index, op.value)]
    old, new = places(views[0], i), places(views[1], j)
    return len(old) == len(new) and all(
        x is not None and partner.get(x) == y for x, y in zip(old, new, strict=True))


def value_text(value: Value) -> str:
    """A callee in the words of a C4 delta, without a note."""
    return 'indirect call' if value is None else f'0x{value:x}' if isinstance(value, int) else short(value)


def callee_text(call: Call) -> str:
    return value_text(call.key if call.rva is None else call.rva)


def listed_callees(delta: Delta) -> tuple[str | None, str | None]:
    """The older and the newer callee that a C4 delta names, without the note behind an address. A key has no
    note, and the name in it can hold the separator."""
    heads = (text and text.partition(NOTE)[0] for text in (delta.old, delta.new))
    return tuple(text if head and '!' in head else head
                 for text, head in zip((delta.old, delta.new), heads, strict=True))


class References:
    """What the lines of two functions refer to, compared by one rule for calls and for the addresses that a line
    takes or reads. Two lines that stand side by side and read the same refer to different things when
    `Functions.same` denies it. Two calls through one slot do so also when the C4 deltas list the callee of the
    older line as gone and that of the newer one as new, because their text does not show that the addresses
    differ. A C4 delta lies at the entry of the function and lists the callees that are left over in the order of
    their addresses, so one delta need not name the two callees of one line. Two lines that read otherwise are
    named when both things are known.

    `names`: a note by line, for each side. A line without a partner has one too when it refers to an address
    that both functions refer to and that stands for two things. `calls`: the pairs of calls with a callee that
    C4 lists as gone and one that it lists as new, in the words of `callee_text`. `unknown`: the other pairs
    that read the same and have no name, while one of their lines refers to a function and nothing says that
    both refer to the same one."""

    def __init__(self, views: tuple[FnView, FnView], pairs: Iterable[tuple[int, int]], deltas: Iterable[Delta],
                 functions: Functions) -> None:
        self.names: tuple[dict[int, str], dict[int, str]] = {}, {}
        self.calls: dict[tuple[int, int], tuple[tuple[str, ...], tuple[str, ...]]] = {}
        self.unknown: set[tuple[int, int]] = set()
        self._functions = functions
        self._listed: tuple[set[str], set[str]] = set(), set()
        self._stored: dict[str, tuple[str, str]] = {}           # the notes of two callees at one address
        self._at_one: dict[int, tuple[str | None, str | None] | None] = {}
        for delta in deltas:
            if delta.channel == 'C4':
                self._list(delta)
        values = [[line_values(view, k) for k in range(len(view.insns))] for view in views]
        paired: tuple[set[int], set[int]] = set(), set()
        for i, j in pairs:
            paired[0].add(i)
            paired[1].add(j)
            self._compare(views, (i, j), (values[0][i], values[1][j]))
        self._name_the_others(values, paired)

    def _list(self, delta: Delta) -> None:
        callees = listed_callees(delta)
        for own, callee in zip(self._listed, callees, strict=True):
            if callee is not None:
                own.add(callee)
        if callees[0] == callees[1] and callees[0] not in (delta.old, delta.new):
            notes = tuple(text[len(callees[0] + NOTE):] for text in (delta.old, delta.new))
            if notes[0] != notes[1]:
                self._stored[callees[0]] = notes

    def _both_listed(self, old: Value, new: Value) -> bool:
        return value_text(old) in self._listed[0] and value_text(new) in self._listed[1]

    def _compare(self, views: tuple[FnView, FnView], lines: tuple[int, int],
                 values: tuple[tuple[Value, ...], tuple[Value, ...]]) -> None:
        call = all(is_call(view, index) for view, index in zip(views, lines, strict=True))
        if call:
            found = tuple(tuple(text for text in map(callee_text, view.calls_at.get(view.insns[index].rva, ()))
                                if text in own) for view, index, own in zip(views, lines, self._listed, strict=True))
            if all(found):
                self.calls[lines] = found
        alike = views[0].text(lines[0]) == views[1].text(lines[1])
        for old, new in zip(*values, strict=False):
            told = self._apart(views, lines, (old, new)) if alike else self._known_apart(old, new)
            for own, index, note in zip(self.names, lines, told or (None, None), strict=True):
                if note is not None:
                    own[index] = note
        named = any(index in own for own, index in zip(self.names, lines, strict=True))
        if alike and not named and lines not in self.calls and self._is_open(views, lines, values):
            self.unknown.add(lines)

    def _is_open(self, views: tuple[FnView, FnView], lines: tuple[int, int],
                 values: tuple[tuple[Value, ...], tuple[Value, ...]]) -> bool:
        """Whether one of two lines refers to a function, and nothing says that both refer to the same one."""
        calls = [is_call(view, index) for view, index in zip(views, lines, strict=True)]
        if not any(calls):
            functions = [pair for pair in zip(*values, strict=False)
                         if any(map(self._functions.is_entry, _SIDES, pair))]
            return any(self._functions.same(*pair) is not True for pair in functions)
        olds, news = (callees(view, index) if call else own
                      for view, index, call, own in zip(views, lines, calls, values, strict=True))
        return (any(isinstance(value, str) or self._functions.is_entry(side, value)
                    for side, own in zip(_SIDES, (olds, news), strict=True) for value in own)
                and not self._functions.all_same(olds, news))

    def _apart(self, views: tuple[FnView, FnView], lines: tuple[int, int],
               values: tuple[Value, Value]) -> tuple[str | None, str | None] | None:
        """What tells two references apart whose lines read the same, None when nothing does."""
        if values[0] == values[1]:
            return self._apart_at(values[0])
        sides = list(zip(views, lines, values, strict=True))
        if not all(is_call(view, index) for view, index, _ in sides):
            return self._named(*values) if self._functions.same(*values) is False else None
        if any(value is None and not view.insns[index].flags & F_COMPUTED for view, index, value in sides):
            return None                                         # nothing stands where a direct call leads
        return self._through_a_slot(*values)

    def _known_apart(self, old: Value, new: Value) -> tuple[str, str] | None:
        """The text of the two lines shows a change, so only what is known on both sides says more."""
        found = self._functions.target('older', old), self._functions.target('newer', new)
        return None if None in found or found[0] == found[1] else self._functions.names(old, new)

    def _apart_at(self, value: Value) -> tuple[str, str] | None:
        """The names of the two functions or imports that stand at one address. The words of a stored delta count
        also for a counterpart that only the facts know."""
        if value not in self._at_one:
            stored = self._stored.get(value_text(value))
            same = self._functions.same(value, value, listed=self._both_listed(value, value))
            apart = same is False or same is None and stored is not None and any(
                note != NO_COUNTERPART and self._functions.target_name(side, 'fn', value) is None
                for side, note in zip(_SIDES, stored, strict=True))         # it is no name, so a counterpart
            self._at_one[value] = (stored or self._functions.names(value, value)) if apart else None
        return self._at_one[value]

    def _named(self, old: Value, new: Value) -> tuple[str | None, str | None] | None:
        """Two import slots, or a slot that is one in one build only: nothing names the other side then."""
        if isinstance(old, str) and isinstance(new, str):
            return self._functions.names(old, new)
        return name_notes(*(value if isinstance(value, str) else None for value in (old, new)))

    def _through_a_slot(self, old: Value, new: Value) -> tuple[str, str] | None:
        """The two callees by import key or real symbol, else in the words of the facts."""
        listed = self._both_listed(old, new)
        same = self._functions.same(old, new, listed=listed)
        if same or same is None and not listed:
            return None
        words = value_text(old), value_text(new)
        names = name_notes(*(self._functions.target_name(side, 'fn', value)
                             for side, value in zip(_SIDES, (old, new), strict=True)))
        names = tuple(name or word for name, word in zip(names, words, strict=True))
        return names if names[0] != names[1] else words if words[0] != words[1] else None

    def _name_the_others(self, values: Sequence[Sequence[tuple[Value, ...]]],
                         paired: tuple[Set[int], Set[int]]) -> None:
        at_both = set.intersection(*({value for line in side for value in line if isinstance(value, int)}
                                     for side in values))
        for side, lines in enumerate(values):
            for index, line in enumerate(lines):
                for value in line if index not in paired[side] else ():
                    if value in at_both and (told := self._apart_at(value)) is not None:
                        self.names[side][index] = told[side]
