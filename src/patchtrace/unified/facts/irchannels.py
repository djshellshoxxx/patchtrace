"""IR change channels C0-C5 of one chosen pair, with the deltas and proof inputs behind them (SPEC-31 05 s2.1-s2.3, S3).

C0/C1 compare the raw and the address-masked body keys, C2 is the aligned operand classifier with target consistency
(`operands.py`, `layout.py`), C3 the CFG filter (counts, MD indices and the block-body multiset: equality is a filter,
never a proof), C4 the callee multiset mapped through the matched rows (pure jump thunks collapse, imports compare by
key, an unmatched callee is a semantic difference), C5 the multiset of ALL non-address constants and of the defined
strings. A channel whose data is missing is `unavailable`; absence is never `equal`. No channel decides anything: the
verdict rules of `verdict.py` read this output. Pure; the readers are only read.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass

from ..contracts import Delta
from ..ir import schema
from ..ir.reader import IrReader
from ..limits import DEFAULT_LIMITS, Budget, UnifiedLimits
from . import SWITCH_NOT_COMPARED, severity
from .align import align
from .datamap import MAPPED, UNMAPPED, Section, TargetMap, Voter
from .eh import eh_evidence, uncovered_spans, uncovered_state
from .fnview import FnView, load_view
from .layout import compare_cfg, positional_cfg_equal
from .operands import (
    CallTarget,
    Consistency,
    DeltaInfo,
    call_target,
    callee_of,
    operand_deltas,
    short,
    string_notes,
    target_notes,
    with_note,
)
from .trace import trace_arg_only

CHANNELS_IR = ('C0', 'C1', 'C2', 'C3', 'C4', 'C5')
ROW_FLAGS = ('tiny', 'thunk', 'import', 'oversize', 'truncated', 'library', 'mask-missing', 'mask-unlocated',
             'uncovered-code')


@dataclass(frozen=True)
class IrSides:
    """The two ProgramIR readers of a run. `identical` = the same artifact on both sides (every address maps to itself);
    `*_sections` are the PE sections as (start rva, end rva), needed only for the DATA-MAP region shift (rule c)."""
    older: IrReader
    newer: IrReader
    older_sections: tuple[Section, ...] = ()
    newer_sections: tuple[Section, ...] = ()
    identical: bool = False


@dataclass(frozen=True)
class IrPair:
    """Everything the verdict needs from the IR for one pair (05 s2.5)."""
    states: dict[str, str]                                   # C0..C5
    deltas: tuple[tuple[Delta, DeltaInfo], ...]              # sorted by severity (05 s2.6)
    targets: tuple[int, int, int]                            # address operand pairs: mapped, unmapped, conflict
    eh: str
    positional_cfg: bool                                     # COS-ADDR/1: blocks and successors equal positionally
    layout_ok: bool                                          # COS-LAYOUT/1: polarity-preserving block bijection
    mask_unlocated: bool                                     # an unlocated address field: no COS-ADDR possible
    leftovers: tuple[tuple[CallTarget, ...], tuple[CallTarget, ...]]    # C4: callees only in the older / newer function
    limits_hit: tuple[str, ...]
    flags: tuple[str, ...]
    counts_differ: bool = False                              # block or edge counts differ (the C3 anchor of a block delta)
    trace_arg: bool = False                                  # F17: every constant delta feeds a tracing call
    uncovered: str = ''                                      # .pdata bytes outside the bodies: '' | equal | differs | unread


def _flags(table_old, table_new, fo: int, fn: int) -> tuple[str, ...]:
    out = []
    for name in ROW_FLAGS:
        bit = schema.FN_FLAGS[name]
        if (table_old.get('flags', fo) or 0) & bit or (table_new.get('flags', fn) or 0) & bit:
            out.append(name)
    both = schema.FN_FLAGS['pdata-confirmed']
    if (table_old.get('flags', fo) or 0) & both and (table_new.get('flags', fn) or 0) & both:
        out.append('pdata-confirmed')
    return tuple(sorted(out))


def _equal(a: object, b: object) -> str:
    return 'unavailable' if a is None or b is None else ('equal' if a == b else 'differs')


def _call_key(target: CallTarget) -> tuple:
    return (target.kind, target.value if isinstance(target.value, int) else -1,
            target.value if isinstance(target.value, str) else '')


def _targets_of(view: FnView) -> list[CallTarget]:
    return sorted(map(callee_of, view.calls), key=_call_key)


Loose = Mapping[Voter, Voter | None]        # rows that map nothing -> the one pair they rest on (`channels.loose_pairs`)
SAME, NAMED, ROW, LOOK_ALIKE, OTHER = range(5)       # what is known about two callees, the surest answer first


def _relation(a: CallTarget, b: CallTarget, targets: TargetMap, voter: Voter | None, loose: Loose) -> int:
    """SAME: one callee. NAMED, ROW, LOOK_ALIKE: nothing proves that they are one, and nothing says that they are two:
    they are look-alikes, and what they refer to says that they belong together; a row that maps nothing pairs them;
    or they are look-alikes that neither rows nor names tell apart. OTHER: two callees."""
    if a.kind == 'ind' or b.kind == 'ind':
        return SAME if a.kind == b.kind else OTHER
    if a.kind == b.kind == 'imp':
        return SAME if a.value == b.value else OTHER
    if a.kind != b.kind:
        key = targets.import_key('newer', b.value) if a.kind == 'imp' else targets.import_key('older', a.value)
        return SAME if key == (a.value if a.kind == 'imp' else b.value) else OTHER
    state = targets.function_state(a.value, b.value, voter)
    if state != UNMAPPED:
        return SAME if state == MAPPED else OTHER
    ends = targets.stands_for(a.value, b.value)
    if targets.names_tell_apart(*ends[-1], voter):
        return OTHER
    # A row that rests on the judged call alone says nothing.
    paired = any(pair in loose and (voter is None or loose[pair] != voter) for pair in ends)
    if targets.refer_to_the_same(*ends[-1]):
        return NAMED
    if not (paired or targets.unpaired_look_alikes(*ends[-1], voter) or targets.undecided(a.value, b.value, voter)):
        return OTHER
    return ROW if paired or any(targets.has_row(*pair, voter) for pair in ends) else LOOK_ALIKE


def _distinct(targets: list[CallTarget]) -> list[tuple[CallTarget, int]]:
    """Runs of equal targets of a sorted list as (target, count)."""
    out: list[tuple[CallTarget, int]] = []
    for target in targets:
        if out and out[-1][0] == target:
            out[-1] = (target, out[-1][1] + 1)
        else:
            out.append((target, 1))
    return out


@dataclass(frozen=True)
class _Matched:
    """Calls of both sides paired by their callees."""
    pairs: tuple[tuple[CallTarget, CallTarget, int], ...]    # (older callee, newer callee, number of calls)
    only_old: list[CallTarget]
    only_new: list[CallTarget]
    is_open: bool                                            # of some pair it is not known whether it is one callee


def _match_calls(calls_old: list[CallTarget], calls_new: list[CallTarget], targets: TargetMap, voter: Voter | None,
                 budget: Budget, loose: Loose) -> _Matched:
    """Every old call takes the first unused new call (both lists sorted) of the same callee, and only then one of
    which it is not known whether it is the same. Equal targets are adjacent, so this runs over the distinct targets
    with their multiplicities: the work grows with distinct callee pairs, never with calls."""
    olds, news = _distinct(calls_old), _distinct(calls_new)
    left, right = [count for _, count in olds], [count for _, count in news]
    unsure: list[tuple[int, bool, int, int]] = []
    pairs: list[tuple[CallTarget, CallTarget, int]] = []

    def take(i: int, k: int) -> bool:
        taken = min(left[i], right[k])
        if taken:
            left[i] -= taken
            right[k] -= taken
            pairs.append((olds[i][0], news[k][0], taken))
        return taken > 0
    for i, (a, _count) in enumerate(olds):
        for k, (b, _total) in enumerate(news):
            if not left[i]:
                break
            if not right[k]:
                continue
            budget.tick()
            relation = _relation(a, b, targets, voter, loose)
            if relation == SAME:
                take(i, k)
            elif relation != OTHER:
                unsure.append((relation, a != b, i, k))      # the one at the same address first
    is_open = any([take(i, k) for _relation_, _elsewhere, i, k in sorted(unsure)])
    return _Matched(tuple(pairs), [a for (a, _), n in zip(olds, left, strict=True) for _ in range(n)],
                    [b for (b, _), n in zip(news, right, strict=True) for _ in range(n)], is_open)


def callee_leftovers(old: FnView, new: FnView, targets: TargetMap, voter: Voter | None, budget: Budget | None = None,
                     loose: Loose | None = None) -> tuple[list[CallTarget], list[CallTarget]]:
    """C4: the callees without a counterpart on the other side (empty on both sides = `equal` or not known)."""
    found = _match_calls(_targets_of(old), _targets_of(new), targets, voter, budget or Budget(), loose or {})
    return found.only_old, found.only_new


Deltas = list[tuple[Delta, DeltaInfo]]


def _called_at(view: FnView, rva: int | None) -> CallTarget | None:
    """The callee of the call at that address as C4 counts it; None where nothing is called (a function pointer)."""
    index = None if rva is None else view.index_of.get(rva)
    return None if index is None else call_target(view, index)


def _call_delta(cls: str, older: Delta | None, newer: Delta | None, info: DeltaInfo | None = None) -> tuple[Delta, DeltaInfo]:
    """A C2 delta of the older call of one delta and the newer call of another one."""
    return (Delta(cls=cls, channel='C2', older_rva=None if older is None else older.older_rva,
                  newer_rva=None if newer is None else newer.newer_rva, old=None if older is None else older.old,
                  new=None if newer is None else newer.new), info or DeltaInfo())


Calls = tuple[dict[int, CallTarget], dict[int, CallTarget]]       # older and newer calls: index of the delta -> callee
Match = Callable[[list[CallTarget], list[CallTarget]], _Matched]
Pairs = dict[int, tuple[CallTarget, CallTarget]]              # index of a `callee` delta -> its two callees


def _settle_calls(deltas: Deltas, old: FnView, new: FnView, only_old: Sequence[CallTarget],
                  only_new: Sequence[CallTarget], match: Match) -> tuple[Deltas, list[CallTarget], list[CallTarget]]:
    """What the C2 deltas may say about calls, and the callees that C4 has left over and that they do not name
    (05 s7, *Calls*). The alignment knows places, C4 knows how often each callee is called.

    A `callee` delta stands when both its callees are left over. One call more or less in a run of calls that look
    alike shifts the others against each other: the alignment then has a `callee` delta for each of them and one
    unmatched call at the end, and none of these is what changed. Such a delta is taken apart into its two calls.
    Calls that only changed places with each other keep their `callee` deltas. So does an instruction that loads
    another function without calling it; it names what no call has named, a call through that pointer.

    The first places come first. Nothing says which place is the first one when two blocks of equal size
    changed places, so their deltas are settled together (`_replacing`), or the order of one build would
    decide."""
    left = Counter(only_old), Counter(only_new)
    calls: Calls = ({}, {})
    replaced: dict[int, Pairs] = {}                                # by place
    loads: dict[int, Pairs] = {}
    for at, (delta, info) in enumerate(deltas):
        if delta.cls == 'callee':
            place = (delta.older_rva or 0) + (delta.newer_rva or 0)
            older, newer = _called_at(old, delta.older_rva), _called_at(new, delta.newer_rva)
            if older is not None and newer is not None:
                replaced.setdefault(place, {})[at] = older, newer
            elif info.tokens[0] is not None and info.tokens[1] is not None:
                loads.setdefault(place, {})[at] = info.tokens[0], info.tokens[1]
    for place in sorted(replaced):
        found = _replacing(replaced[place], left)
        for at, (older, newer) in replaced[place].items():
            if at not in found:
                calls[0][at], calls[1][at] = older, newer
    turned = match(*(sorted(side.values(), key=_call_key) for side in calls))
    unmatched = [(side, at, info.tokens[side]) for at, (delta, info) in enumerate(deltas)
                 for side, cls in enumerate(('call-removed', 'call-added')) if delta.cls == cls]
    if unmatched or turned.only_old or turned.only_new:
        for side, at, target in unmatched:
            if target is not None:
                calls[side][at] = target
        deltas = _tell_calls(deltas, calls, left, match)
    for place in sorted(loads):
        _replacing(loads[place], left)
    gone, came = (sorted(side.elements(), key=_call_key) for side in left)
    return deltas, gone, came


def _replacing(pairs: Pairs, left: tuple[Counter, Counter]) -> set[int]:
    """Which `callee` deltas of one place have both callees `left` over; they use them up. Where fewer calls
    of a callee are left over than these deltas ask for, nothing says which delta it is: none gets one."""
    asked = {at: pair for at, pair in pairs.items() if left[0][pair[0]] > 0 and left[1][pair[1]] > 0}
    before, after = (Counter(pair[side] for pair in asked.values()) for side in (0, 1))
    found = {at for at, (old, new) in asked.items()
             if before[old] <= left[0][old] and after[new] <= left[1][new]}
    for at in found:
        left[0][asked[at][0]] -= 1
        left[1][asked[at][1]] -= 1
    return found


def _tell_calls(deltas: Deltas, calls: Calls, left: tuple[Counter, Counter], match: Match) -> Deltas:
    """Each of the `calls` is `call-removed` or `call-added` as long as its callee is `left` over, the first place
    first; it uses that up. The others are still made: `unknown`, which claims nothing and blocks every proof, one
    delta for both places of a moved call."""
    said: tuple[set[int], set[int]] = (set(), set())
    still: tuple[dict[CallTarget, deque[int]], dict[CallTarget, deque[int]]] = ({}, {})
    for side, place in enumerate(('older_rva', 'newer_rva')):
        for at in sorted(calls[side], key=lambda at: getattr(deltas[at][0], place) or 0):
            target = calls[side][at]
            if left[side][target]:
                left[side][target] -= 1
                said[side].add(at)
            else:
                still[side].setdefault(target, deque()).append(at)
    moved: dict[int, int] = {}
    for before, after, count in match(*(sorted((target for target, places in side.items() for _ in places),
                                               key=_call_key) for side in still)).pairs:
        for _ in range(count):
            moved[still[0][before].popleft()] = still[1][after].popleft()
    alone = [{at for places in side.values() for at in places} for side in still]
    out = [item for at, item in enumerate(deltas) if at not in calls[0] and at not in calls[1]]
    for at in sorted({*calls[0], *calls[1]}):
        delta = deltas[at][0]
        if at in said[0]:
            out.append(_call_delta('call-removed', delta, None, DeltaInfo(tokens=(calls[0][at], None))))
        if at in said[1]:
            out.append(_call_delta('call-added', None, delta, DeltaInfo(tokens=(None, calls[1][at]))))
        if at in moved:
            out.append(_call_delta('unknown', delta, deltas[moved[at]][0]))
        if at in alone[0] or at in alone[1]:
            out.append(_call_delta('unknown', delta if at in alone[0] else None, delta if at in alone[1] else None))
    return out


def _undecided(old: FnView, new: FnView, targets: TargetMap, voter: Voter | None) -> bool:
    """A callee of the older function has a counterpart among the newer callees only because nothing says that it
    changed: whether the callees are equal is unknown."""
    olds, news = ({t.value for t in _targets_of(view) if t.kind == 'fn'} for view in (old, new))
    return targets.any_undecided(olds, news, voter)


def _text_of(target: CallTarget) -> str:
    return 'indirect call' if target.kind == 'ind' else (f'0x{target.value:x}' if target.kind == 'fn' else str(target.value))


def _call_deltas(old: FnView, new: FnView, only_old: Sequence[CallTarget], only_new: Sequence[CallTarget],
                 targets: TargetMap) -> Deltas:
    """C4 deltas for the callees that no C2 delta names (replacements pair up in order). A removed or added call has
    the address of its instruction when the function calls that callee only there. Every other delta has the address
    of the function."""
    def places(view: FnView, callees: Sequence[CallTarget]) -> list[int]:
        sites: dict[CallTarget, list[int]] = {}
        for call in view.calls if callees else ():
            sites.setdefault(callee_of(call), []).append(call.site)
        return [sites[target][0] if len(sites.get(target, ())) == 1 else view.rva for target in callees]
    gone, came = only_old[len(only_new):], only_new[len(only_old):]
    out: Deltas = []
    for before, after in zip(only_old, only_new, strict=False):
        notes = target_notes(targets, 'fn', before.value, after.value) if before == after else (None, None)
        out.append((Delta(cls='callee', channel='C4', older_rva=old.rva, newer_rva=new.rva,
                          old=with_note(_text_of(before), notes[0]), new=with_note(_text_of(after), notes[1])),
                    DeltaInfo(tokens=(before, after))))
    for before, at in zip(gone, places(old, gone), strict=True):
        out.append((Delta(cls='call-removed', channel='C4', older_rva=at, newer_rva=None,
                          old=short(_text_of(before))), DeltaInfo(tokens=(before, None))))
    for after, at in zip(came, places(new, came), strict=True):
        out.append((Delta(cls='call-added', channel='C4', older_rva=None, newer_rva=at,
                          new=short(_text_of(after))), DeltaInfo(tokens=(None, after))))
    return out


def _constant_residue(old: FnView, new: FnView, deltas: Iterable[tuple[Delta, DeltaInfo]]) -> list[tuple[Delta, DeltaInfo]]:
    """C5: constants and strings that exist on one side only and that no C2 delta already explains."""
    out: list[tuple[Delta, DeltaInfo]] = []
    removed = Counter(c.value for c in old.consts)
    added = Counter(c.value for c in new.consts)
    removed.subtract(added)
    surplus_old = Counter({v: n for v, n in removed.items() if n > 0})
    surplus_new = Counter({v: -n for v, n in removed.items() if n < 0})
    for delta, info in deltas:
        if delta.cls in ('constant', 'frame'):
            before, after = info.values
            if before is not None and surplus_old.get(before, 0) > 0:
                surplus_old[before] -= 1
            if after is not None and surplus_new.get(after, 0) > 0:
                surplus_new[after] -= 1
    site_old = {c.value: c.site for c in reversed(old.consts)}
    site_new = {c.value: c.site for c in reversed(new.consts)}
    values_old, values_new = sorted(surplus_old.elements()), sorted(surplus_new.elements())
    for before, after in zip(values_old, values_new, strict=False):
        out.append((Delta(cls='constant', channel='C5', older_rva=site_old[before], newer_rva=site_new[after],
                          old=f'0x{before:x}' if before >= 0 else f'-0x{-before:x}',
                          new=f'0x{after:x}' if after >= 0 else f'-0x{-after:x}'), DeltaInfo(values=(before, after))))
    for before in values_old[len(values_new):]:
        out.append((Delta(cls='constant', channel='C5', older_rva=site_old[before], newer_rva=None,
                          old=f'0x{before:x}' if before >= 0 else f'-0x{-before:x}'), DeltaInfo(values=(before, None))))
    for after in values_new[len(values_old):]:
        out.append((Delta(cls='constant', channel='C5', older_rva=None, newer_rva=site_new[after],
                          new=f'0x{after:x}' if after >= 0 else f'-0x{-after:x}'), DeltaInfo(values=(None, after))))
    out.extend(_string_residue(old, new, deltas))
    return out


def _string_residue(old: FnView, new: FnView, deltas: Iterable[tuple[Delta, DeltaInfo]]) -> list[tuple[Delta, DeltaInfo]]:
    rows_old = [row for rows in old.strings.values() for row in rows]
    rows_new = [row for rows in new.strings.values() for row in rows]
    surplus_old = Counter(r.sha for r in rows_old)
    surplus_old.subtract(Counter(r.sha for r in rows_new))
    gone = Counter({sha: n for sha, n in surplus_old.items() if n > 0})
    came = Counter({sha: -n for sha, n in surplus_old.items() if n < 0})
    for delta, info in deltas:
        if delta.cls == 'string':
            before, after = info.shas
            if before is not None and gone.get(before, 0) > 0:
                gone[before] -= 1
            if after is not None and came.get(after, 0) > 0:
                came[after] -= 1
    first_old = {r.sha: r for r in reversed(rows_old)}
    first_new = {r.sha: r for r in reversed(rows_new)}
    out = []
    list_old, list_new = sorted(gone.elements()), sorted(came.elements())
    for k in range(max(len(list_old), len(list_new))):
        before = first_old[list_old[k]] if k < len(list_old) else None
        after = first_new[list_new[k]] if k < len(list_new) else None
        texts = None if before is None else short(before.prefix), None if after is None else short(after.prefix)
        if texts[0] == texts[1]:                # two strings that differ behind the stored start
            texts = string_notes(before, after)
        out.append((Delta(cls='string', channel='C5', older_rva=None if before is None else before.site,
                          newer_rva=None if after is None else after.site, old=texts[0], new=texts[1]),
                    DeltaInfo(strings=(None if before is None else before.prefix, None if after is None else after.prefix))))
    return out


def _same_places(old: FnView, new: FnView) -> bool:
    """Every instruction, padding included, lies at the same place in both functions (`fnview.Places`)."""
    return ([(old.places.at(insn.rva), insn.mnem) for insn in old.insns]
            == [(new.places.at(insn.rva), insn.mnem) for insn in new.insns])


def _constants_equal(old: FnView, new: FnView) -> str:
    """C5: the multiset of ALL non-address constants and of the defined strings (rarity filters are keys only)."""
    same_constants = Counter(c.value for c in old.consts) == Counter(c.value for c in new.consts)
    same_strings = (Counter(r.sha for rows in old.strings.values() for r in rows)
                    == Counter(r.sha for rows in new.strings.values() for r in rows))
    return 'equal' if same_constants and same_strings else 'differs'


def _cfg_filter(old: FnView, new: FnView, table_old, table_new, fo: int, fn: int) -> str:
    """C3: counts, MD indices and the block-body multiset (a filter, never a proof)."""
    for column in ('n_bb', 'n_edge', 'md_td', 'md_bu'):
        if table_old.get(column, fo) != table_new.get(column, fn):
            return 'differs'
    keys_old = Counter(b.h1 for b in old.blocks)
    keys_new = Counter(b.h1 for b in new.blocks)
    return 'equal' if keys_old == keys_new else 'differs'


class IrFacts:
    """Per-run state: the target map (votes over all matched pairs) and the two readers. `analyze` is O(the pair)."""

    def __init__(self, sides: IrSides, pairs: Iterable[tuple[int, int]], *, limits: UnifiedLimits = DEFAULT_LIMITS,
                 budget: Budget | None = None, call_pairs: Mapping[Voter, Voter | None] | None = None,
                 loose: Loose | None = None):
        self.sides, self.limits, self.budget, self.loose = sides, limits, budget or Budget(), loose or {}
        self.targets = TargetMap(sides.older, sides.newer, pairs, older_sections=sides.older_sections,
                                 newer_sections=sides.newer_sections, identical=sides.identical,
                                 call_pairs=call_pairs, limits=limits, budget=self.budget)
        self.unreadable = tuple(
            any('pdata-unreadable' in warning for warning in (reader.manifest.warnings if reader.manifest else ()))
            for reader in (sides.older, sides.newer))
        self._spans: dict[tuple[int, int], tuple[bool, list[tuple[int, int]]]] = {}

    def _same_destination(self, t: int, u: int, voter: Voter, *, moved: bool = False) -> bool:
        """Whether a jump to `t` of the older build and one to `u` of the newer build reach the same code: two mapped
        functions, or one place inside two mapped functions that have the same bytes. With `moved` the bytes
        can differ in the addresses of operands when the place is the beginning of a block."""
        if self.targets.function_state(t, u, voter) == MAPPED:
            return True
        rvas = self.sides.older.functions.rva, self.sides.newer.functions.rva
        f, g = bisect_right(rvas[0], t) - 1, bisect_right(rvas[1], u) - 1
        if f < 0 or g < 0 or t - rvas[0][f] != u - rvas[1][g] \
                or self.targets.function_state(rvas[0][f], rvas[1][g], voter) != MAPPED:
            return False
        if (f, g) not in self._spans:
            self._spans[f, g] = self._equal_spans(f, g)
        (same, spans), offset = self._spans[f, g], t - rvas[0][f]
        index = bisect_right(spans, offset, key=lambda span: span[0]) - 1
        return index >= 0 and (offset < spans[index][1] if same else moved and offset == spans[index][0])

    def _destination(self, t: int, u: int, voter: Voter, equal: Sequence[tuple[int, int]] = ()) -> str:
        """The state (05 s2.7) of two places outside the functions, which need not be function entries.
        `equal`: the (offset, its end) of the bytes that both functions hold outside their bodies, when these
        are proved equal."""
        offset = t - voter[0]
        if offset == u - voter[1] and any(low <= offset < high for low, high in equal):
            return MAPPED
        state = self.targets.function_state(t, u, voter)
        return MAPPED if state == UNMAPPED and self._same_destination(t, u, voter, moved=True) else state

    def _equal_spans(self, f: int, g: int) -> tuple[bool, list[tuple[int, int]]]:
        """(whether both functions hold the same bytes, the (begin, end) offsets of their blocks). There are
        none when these differ, or when the bytes differ in more than the addresses of operands."""
        older, newer = self.sides.older, self.sides.newer
        same, masked = (_equal(older.functions.get(key, f), newer.functions.get(key, g)) == 'equal'
                        for key in ('h0', 'h1'))
        if not same and not masked:
            return False, []
        spans = []
        for reader, fid in ((older, f), (newer, g)):
            start = reader.functions.rva[fid]
            spans.append(sorted((b.rva - start, b.rva - start + b.size) for b in reader.blocks(fid)))
            self.budget.tick(len(spans[-1]))
        return same, spans[0] if spans[0] == spans[1] else []

    def analyze(self, older_rva: int, newer_rva: int) -> IrPair | None:
        """The IR channels of the chosen pair, or None when either function is not in its IR."""
        older, newer = self.sides.older, self.sides.newer
        fo, fn = older.functions.rva_to_fid.get(older_rva), newer.functions.rva_to_fid.get(newer_rva)
        if fo is None or fn is None:
            return None
        table_old, table_new = older.functions, newer.functions
        voter = (older_rva, newer_rva)
        states = {c: 'unavailable' for c in CHANNELS_IR}
        states['C0'] = _equal(table_old.get('h0', fo), table_new.get('h0', fn))
        states['C1'] = _equal(table_old.get('h1', fo), table_new.get('h1', fn))
        flags = _flags(table_old, table_new, fo, fn)
        unlocated = bool((table_old.get('flags', fo) or 0) & schema.FN_FLAGS['mask-unlocated']
                         or (table_new.get('flags', fn) or 0) & schema.FN_FLAGS['mask-unlocated'])
        old, new = load_view(older, 'older', fo), load_view(newer, 'newer', fn)
        same_body = old is not None and new is not None and states['C1'] == 'equal' and _same_places(old, new)
        # The bytes that the bodies leave out are not decoded, and a jump in them can lead to another part.
        uncovered, uncovered_slugs = uncovered_state(
            table_old.eh[fo], table_new.eh[fn], identical=self.sides.identical,
            same_body=same_body and old.places.begins == new.places.begins,
            same_callee=lambda t, u: self._same_destination(t, u, voter))
        if old is None or new is None:
            return IrPair(states, (), (0, 0, 0), 'unavailable', False, False, unlocated, ((), ()), uncovered_slugs,
                          flags, uncovered=uncovered)
        self.budget.tick(len(old.insns) + len(new.insns))
        alignment = align(old, new, limits=self.limits, budget=self.budget)
        operands = operand_deltas(old, new, alignment, self.targets, voter)
        equal = uncovered_spans(table_old.eh[fo]) if uncovered == 'equal' else ()
        cfg = compare_cfg(old, new, alignment, self.targets, voter,
                          lambda t, u: self._destination(t, u, voter, equal))
        cons = Consistency(*(a + b for a, b in zip(operands.cons.as_tuple(), cfg.cons.as_tuple(), strict=True)))

        def match(calls_old: list[CallTarget], calls_new: list[CallTarget]) -> _Matched:
            return _match_calls(calls_old, calls_new, self.targets, voter, self.budget, self.loose)
        callees = match(_targets_of(old), _targets_of(new))
        only_old, only_new = callees.only_old, callees.only_new
        deltas, gone, came = _settle_calls([*operands.deltas, *cfg.deltas], old, new, only_old, only_new, match)
        states['C4'] = 'differs' if only_old or only_new else \
            'unavailable' if callees.is_open or _undecided(old, new, self.targets, voter) else 'equal'
        deltas += _call_deltas(old, new, gone, came, self.targets)
        residue = _constant_residue(old, new, deltas)
        deltas += residue
        if not deltas and not cfg.layout_ok:        # else the row says nothing about why the code differs
            deltas += cfg.resized[:self.limits.l28_deltas_per_pair]
        states['C2'] = 'differs' if any(d.channel == 'C2' for d, _ in deltas) else 'equal'
        states['C3'] = _cfg_filter(old, new, table_old, table_new, fo, fn)
        states['C5'] = _constants_equal(old, new)
        deltas.sort(key=lambda item: severity(item[0]))
        eh, eh_reasons = eh_evidence(old, new, self.targets, voter, unreadable=any(self.unreadable),
                                     same_body=same_body)
        limits_hit = (*(('align-cap',) if alignment.capped else ()), *sorted(self.targets.limits_hit),
                      *uncovered_slugs, *(() if cfg.switches_ok else (SWITCH_NOT_COMPARED,)), *eh_reasons)
        counts_differ = any(table_old.get(c, fo) != table_new.get(c, fn) for c in ('n_bb', 'n_edge'))
        return IrPair(states, tuple(deltas), cons.as_tuple(), eh, positional_cfg_equal(old, new), cfg.layout_ok,
                      unlocated, (tuple(only_old), tuple(only_new)), limits_hit, flags, counts_differ,
                      trace_arg_only(old, new, deltas, self.targets), uncovered)

    def function_name(self, side: str, rva: int) -> str | None:
        return self.targets.function_name(side, rva)
