"""Two functions that do the same, although no row pairs them (SPEC-31 05 s2.5, EH-EQ). Pure, bounded.

Cleanups, handlers and the destructors that they call look alike, so the matcher leaves many of them unpaired
or pairs them crosswise, above all in an image without symbols. `SameCode` compares two such functions
themselves. No other row shows a change behind them, so the comparison is as strict as COS-ADDR/1: the same
code (`h1`) with every instruction at the same place, the same edges, the same entry, the same strings,
everything that it refers to corresponds, and EH-EQ holds. What it calls, and what its own exception tables
name, corresponds when the matched rows say so, or when it passes this same comparison, at most `MAX_NESTED`
steps below the function that is asked about: a longer chain, or a cycle, is no proof."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import NamedTuple

from ..ir import schema
from ..ir.ins import Insn
from ..ir.reader import IrReader
from .datamap import CONFLICT, MAPPED, MAX_THUNK_DEPTH, UNMAPPED, TargetMap, Voter, references
from .fnview import Places, spans

MAX_NESTED = 4
MAX_WORK = 1 << 23          # per run, in rows read and compared; then no further functions are
_PAIR_WORK = 32             # what the comparison of two functions costs without their rows


class Side(NamedTuple):
    """What the exception data of a function are compared with; a `FnView` has it too."""
    rva: int
    eh: str | None
    places: Places


def same_place(old: Side, new: Side, a: int, b: int) -> bool:
    return old.places.at(a) == new.places.at(b)


def inside_both(old: Side, new: Side, a: int, b: int) -> bool:
    """Whether two addresses are one place in a pair of functions with the same code."""
    return old.places.inside(a) and new.places.inside(b) and same_place(old, new, a, b)


class Unwinding(NamedTuple):
    """How two functions are unwound, when their exception data are equal but for addresses."""
    names: str = ''                                     # digest of the addresses in the tables, '' for none
    named: Callable[[], Iterable[str | Voter]] = tuple  # what those are: states, or functions to compare


class _Function(NamedTuple):
    """The comparison of two functions alone. `inside`: the addresses in the middle of another function, which
    must be the one that leads to them. `calls`: what they call, as far as it has to be compared."""
    state: str
    old: Side | None = None
    new: Side | None = None
    unwinding: Unwinding = Unwinding()
    inside: frozenset[Voter] = frozenset()
    calls: frozenset[Voter] = frozenset()


def _joined(states: Iterable[str]) -> str:
    """One known difference counts more than what is unknown."""
    found = set(states)
    return CONFLICT if CONFLICT in found else MAPPED if found <= {MAPPED} else UNMAPPED


class SameCode:
    """The comparisons of one run, each made once. `unwinding` compares the exception data of a pair with the
    same code: None when they are not equal, or nothing shows it."""

    def __init__(self, targets: TargetMap, unwinding: Callable[[Side, Side], Unwinding | None]) -> None:
        self.targets, self._unwinding = targets, unwinding
        self._functions: dict[Voter, _Function] = {}
        self._named: dict[Voter, tuple[str, frozenset[Voter]]] = {}
        self._chains: dict[tuple[Voter, int, bool], str] = {}
        self._work = 0

    def judge(self, t: int, u: int, voter: Voter | None) -> str | Voter:
        """`mapped` when `u` is the counterpart of `t`, for the function pair `voter`. `conflict` when they have
        other code and a row pairs one of them with another function. The two themselves when they look alike:
        then `compare` tells more. Else `unmapped`."""
        found = self.targets.function_state(t, u, voter)
        if found == MAPPED:
            return MAPPED
        t, u = self._end('older', t), self._end('newer', u)
        imported = [self.targets.import_key(*side) is not None for side in (('older', t), ('newer', u))]
        if imported[0] != imported[1] \
                or not (self.targets.is_entry('older', t) and self.targets.is_entry('newer', u)):
            return UNMAPPED                     # an import against a function, or code that is no function
        keys = [reader.functions.get('h1', reader.functions.rva_to_fid[rva])
                for reader, rva in ((self.targets.older, t), (self.targets.newer, u))]
        return UNMAPPED if None in keys else (t, u) if keys[0] == keys[1] else found

    def compare(self, pair: Voter, old: Side, new: Side, names: str, nested: int = MAX_NESTED) -> str:
        """`mapped` when running the one or the other of two functions that look alike is no change, for the
        functions `old` and `new`, which hold the same code and lead to them. `names` is the digest of the
        tables of those two. `conflict` when the two use another import, string or datum, or a function that
        belongs to another one."""
        function = self._function(pair)
        state = self._chain(pair, nested, function.unwinding.names in ('', names))
        if state != MAPPED or not function.inside:
            return state
        self._spend(len(function.inside))
        return MAPPED if all(inside_both(old, new, a, b) for a, b in function.inside) else UNMAPPED

    def _end(self, side: str, rva: int) -> int:
        """The function that a chain of jumps leads to."""
        for _ in range(MAX_THUNK_DEPTH):
            target = self.targets.thunk_target(side, rva)
            if target is None or self.targets.import_key(side, rva) is not None:
                break
            rva = target
        return rva

    def _spend(self, work: int) -> bool:
        self._work += work
        self.targets.budget.tick(work)
        return self._work <= MAX_WORK

    def _chain(self, pair: Voter, nested: int, shared: bool) -> str:
        """The functions themselves and everything below them, `nested` steps deep. `shared`: their tables name
        nothing, or are those of the function that leads to them (form 3), which is being judged itself."""
        key = pair, nested, shared
        if key not in self._chains:
            self._chains[key] = self._follow(pair, nested, shared)
        return self._chains[key]

    def _follow(self, pair: Voter, nested: int, shared: bool) -> str:
        function = self._function(pair)
        if function.state != MAPPED:
            return function.state
        state, named = (MAPPED, frozenset()) if shared else self._targets(pair)
        if state != MAPPED or not (function.calls or named):
            return state
        below = sorted(function.calls | named)
        if not nested or not self._spend(len(below)):
            return UNMAPPED
        return _joined(self.compare(each, function.old, function.new, function.unwinding.names, nested - 1)
                       for each in below)

    def _targets(self, pair: Voter) -> tuple[str, frozenset[Voter]]:
        """What the tables of two functions name: the state of what is known, and what has to be compared."""
        if pair not in self._named:
            found = list(self._functions[pair].unwinding.named())
            self._named[pair] = (_joined(item for item in found if isinstance(item, str)) if self._spend(len(found))
                                 else UNMAPPED, frozenset(item for item in found if not isinstance(item, str)))
        return self._named[pair]

    def _function(self, pair: Voter) -> _Function:
        if pair not in self._functions:
            self._functions[pair] = self._compare(*pair)
        return self._functions[pair]

    def _compare(self, t: int, u: int) -> _Function:
        """Two functions with equal `h1`, without the functions that they lead to."""
        sides = [(reader, reader.functions.rva_to_fid[rva], rva)
                 for reader, rva in ((self.targets.older, t), (self.targets.newer, u))]
        unlocated = schema.FN_FLAGS['mask-unlocated']
        if not self._spend(_PAIR_WORK) or any((reader.functions.get('flags', fid) or 0) & unlocated
                                              for reader, fid, _rva in sides):
            return _Function(UNMAPPED)
        bodies = [reader.instructions(fid) for reader, fid, _rva in sides]
        old, new = (Side(rva, reader.functions.eh[fid], Places(rva, spans(rva, insns), reader.functions.eh[fid]))
                    for (reader, fid, rva), insns in zip(sides, bodies, strict=True))
        (shape_old, shas_old), (shape_new, shas_new) = (
            self._shape(reader, fid, side.places, insns)
            for (reader, fid, _rva), side, insns in zip(sides, (old, new), bodies, strict=True))
        refs = [references(reader, fid, insns) for (reader, fid, _rva), insns in zip(sides, bodies, strict=True)]
        if (shape_old != shape_new or not self._spend(len(refs[0]) + len(refs[1]))
                or [(a.ord, a.opi, a.kind) for a in refs[0]] != [(b.ord, b.opi, b.kind) for b in refs[1]]):
            return _Function(UNMAPPED)
        states, inside, calls = {MAPPED if shas_old == shas_new else CONFLICT}, set(), set()
        for a, b in zip(*refs, strict=True):
            if a.kind == 'stack':
                continue                        # no address: the masked body compares it
            if a.kind == 'import':
                known = a.import_key is not None and b.import_key is not None
                states.add(UNMAPPED if not known else MAPPED if a.import_key == b.import_key else CONFLICT)
            elif a.target is None or b.target is None:
                states.add(UNMAPPED)
            elif a.kind == 'data':
                states.add(self.targets.data_state(a.target, b.target, (t, u)))
            elif self.targets.same_place(old.places, new.places, a.target, b.target):
                continue
            elif not (self.targets.is_entry('older', a.target) or self.targets.is_entry('newer', b.target)):
                inside.add((a.target, b.target))
            else:
                judged = self.judge(a.target, b.target, (t, u))
                states.add(judged) if isinstance(judged, str) else calls.add(judged)
        state = _joined(states)
        unwinding = self._unwinding(old, new) if state == MAPPED else None
        if unwinding is None:
            return _Function(CONFLICT if state == CONFLICT else UNMAPPED)
        return _Function(MAPPED, old, new, unwinding, frozenset(inside), frozenset(calls))

    def _shape(self, reader: IrReader, fid: int, places: Places, instructions: list[Insn]) -> tuple[tuple, list[str]]:
        """Where the instructions, the edges and the strings of a function are, and the strings."""
        blocks, strings = reader.blocks(fid), reader.strings(fid)
        self._spend(len(instructions) + len(blocks) + len(strings))
        return (([(places.at(insn.rva), insn.mnem) for insn in instructions],
                 [(places.at(block.rva), block.succ) for block in blocks],
                 [places.at(row.site) for row in strings]), [row.sha for row in strings])
