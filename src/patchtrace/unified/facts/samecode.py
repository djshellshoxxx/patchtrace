"""Two functions that do the same, although no row pairs them (SPEC-31 05 s2.5, EH-EQ). Pure, bounded.

Cleanups, handlers, filters and the destructors that they call look alike, so the matcher leaves many of them
unpaired or pairs them crosswise, above all in an image without symbols. `SameCode` compares two such
functions themselves, also when they are equal to the last byte. No other row shows a change behind them, so
the comparison is as strict as COS-ADDR/1: the same code (`h1`) with every instruction at the same place, the
same edges, the same entry, the same strings, everything that it refers to corresponds, case by case in the
tables of a `switch` and in arrays of labels, and EH-EQ holds. What it calls, and what its own exception data
name, corresponds when the matched rows say so, or when it passes this same comparison, at most `MAX_NESTED`
steps below the function that is asked about: a longer chain, or a cycle, is no proof."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from typing import NamedTuple

from ..ir.ins import Insn
from ..ir.reader import IrReader
from .datamap import (
    CONFLICT,
    MAPPED,
    MAX_THUNK_DEPTH,
    UNMAPPED,
    Leads,
    TargetMap,
    Voter,
    paired_cases,
    paired_rows,
    references,
)
from .fnview import Places, spans

MAX_NESTED = 4
MAX_WORK = 1 << 23          # per run, in rows read and compared; then no further functions are
MAX_HELD = 1 << 22          # characters of `eh` documents whose functions are held at a time
_PAIR_WORK = 32             # what the comparison of two functions costs without their rows
_KEPT_WORK = 8              # ... and one more thing that is kept of it until the end of the run
_ROW_OF_TEXT = 128          # characters of an `eh` document that cost as much as a row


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
    """The comparison of two functions alone. `names` of their `Unwinding`. `inside`: the addresses in the middle
    of another function, which must be the one that leads to them. `calls`: what they call, as far as it has to
    be compared. `cases`: the same for what only an entry of a jump table leads to. Another function there takes
    the proof away and is no known change, because what follows the certain entries can be other data. `whole`:
    all other entries lead to the same place. It is kept for every pair, so it holds nothing as long as a
    function or its tables."""
    state: str
    names: str = ''
    inside: frozenset[Voter] = frozenset()
    calls: frozenset[Voter] = frozenset()
    cases: frozenset[Voter] = frozenset()
    whole: bool = True


class _Spent(Exception):
    """The work of the run has reached `MAX_WORK`. What was not known by then stays unknown, and is not kept."""


class _Body(NamedTuple):
    """The code of one function: where its instructions, edges and strings are, the strings, and where it leads."""
    side: Side
    shape: tuple
    strings: list[str]
    leads: Leads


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
        self._sides: dict[tuple[str, int], Side] = {}
        self._work = self._held = 0

    def judge(self, t: int, u: int, voter: Voter | None) -> str | Voter:
        """`mapped` when `u` is the counterpart of `t`, for the function pair `voter`: the same import, or a
        row pairs them, and that row says what changed in them. `conflict` when they have other code and a row
        pairs one of them with another function. The two themselves when they look alike, to the last byte or
        not: then `compare` tells more. Else `unmapped`."""
        found = self.targets.function_state(t, u, voter)
        t, u = self._end('older', t), self._end('newer', u)
        imported = [self.targets.import_key(*side) is not None for side in (('older', t), ('newer', u))]
        if found == MAPPED:
            if self.targets.identical or self.targets.pair_old.get(t) == u or all(imported):
                return MAPPED
            found = UNMAPPED                    # equal bytes alone (rule 5(iv)): what they lead to can differ
        if imported[0] != imported[1] \
                or not (self.targets.is_entry('older', t) and self.targets.is_entry('newer', u)):
            return UNMAPPED                     # an import against a function, or code that is no function
        keys = [reader.functions.get('h1', reader.functions.rva_to_fid[rva])
                for reader, rva in ((self.targets.older, t), (self.targets.newer, u))]
        return UNMAPPED if None in keys else (t, u) if keys[0] == keys[1] else found

    def compare(self, pair: Voter, old: Side, new: Side, names: str) -> str:
        """`mapped` when running the one or the other of two functions that look alike is no change, for the
        functions `old` and `new`, which hold the same code and lead to them. `names` is the digest of the
        tables of those two. `conflict` when the two use another import, string or datum, or a function that
        belongs to another one."""
        try:
            return self._below(pair, old, new, names, MAX_NESTED)
        except _Spent:
            return UNMAPPED

    def _end(self, side: str, rva: int) -> int:
        """The function that a chain of jumps leads to."""
        for _ in range(MAX_THUNK_DEPTH):
            target = self.targets.thunk_target(side, rva)
            if target is None or self.targets.import_key(side, rva) is not None:
                break
            rva = target
        return rva

    def _spend(self, work: int) -> None:
        self._work += work
        self.targets.budget.tick(work)
        if self._work > MAX_WORK:
            raise _Spent

    def _below(self, pair: Voter, old: Side, new: Side, names: str, nested: int) -> str:
        function = self._function(pair)
        state = self._chain(pair, nested, function.names in ('', names))
        if state == MAPPED and not function.whole:
            return UNMAPPED                     # what is below was compared: it can be a known change
        if state != MAPPED or not function.inside:
            return state
        self._spend(len(function.inside))
        return MAPPED if all(inside_both(old, new, a, b) for a, b in function.inside) else UNMAPPED

    def _chain(self, pair: Voter, nested: int, shared: bool) -> str:
        """The functions themselves and everything below them, `nested` steps deep. `shared`: their tables name
        nothing, or are those of the function that leads to them (form 3), which is being judged itself."""
        function = self._function(pair)
        if function.state != MAPPED or shared and not (function.calls or function.cases):
            return function.state
        key = pair, nested, shared
        if key not in self._chains:
            found = self._follow(pair, function, nested, shared)
            self._spend(_KEPT_WORK)
            self._chains[key] = found
        return self._chains[key]

    def _follow(self, pair: Voter, function: _Function, nested: int, shared: bool) -> str:
        state, named = (MAPPED, frozenset()) if shared else self._targets(pair)
        known = function.calls | named
        if state != MAPPED or not (known or function.cases):
            return state
        if not nested:
            return UNMAPPED
        below = sorted(known | function.cases)
        self._spend(len(below))
        old, new = self._sides_of(pair)
        states = set()
        for each in below:
            found = self._below(each, old, new, function.names, nested - 1)
            states.add(UNMAPPED if found == CONFLICT and each not in known else found)
        return _joined(states)

    def _targets(self, pair: Voter) -> tuple[str, frozenset[Voter]]:
        """What the tables of two functions name: the state of what is known, and what has to be compared."""
        if pair not in self._named:
            found = list(self._unwound(*self._sides_of(pair)).named())
            look_alikes = frozenset(item for item in found if not isinstance(item, str))
            self._spend(len(found) + _KEPT_WORK * len(look_alikes))
            self._named[pair] = _joined(item for item in found if isinstance(item, str)), look_alikes
        return self._named[pair]

    def _unwound(self, old: Side, new: Side) -> Unwinding | None:
        """Reads both documents, and the answer can hold what is in them: it is not to be kept."""
        self._spend(sum(len(side.eh or '') for side in (old, new)) // _ROW_OF_TEXT)
        return self._unwinding(old, new)

    def _sides_of(self, pair: Voter) -> tuple[Side, Side]:
        return self._side('older', pair[0]), self._side('newer', pair[1])

    def _side(self, name: str, rva: int, insns: Sequence[Insn] | None = None) -> Side:
        """The places of one function. They can be as long as its document, and a function that looks like many
        others is in many pairs, so they are read once as long as there is room for them."""
        if (name, rva) not in self._sides:
            reader, fid = self._row(name, rva)
            eh = reader.functions.eh[fid]
            if insns is None:
                insns = reader.instructions(fid)
                self._spend(len(insns))
            places = Places(rva, spans(rva, insns), eh)
            self._spend(_KEPT_WORK + len(places.begins))
            size = _ROW_OF_TEXT * _KEPT_WORK + len(eh or '')
            if self._held + size > MAX_HELD:
                self._sides.clear()
                self._held = 0
            self._held += size
            self._sides[name, rva] = Side(rva, eh, places)
        return self._sides[name, rva]

    def _function(self, pair: Voter) -> _Function:
        if pair not in self._functions:
            self._functions[pair] = self._compare(*pair)
        return self._functions[pair]

    def _compare(self, t: int, u: int) -> _Function:
        """Two functions with equal `h1`, without the functions that they lead to."""
        self._spend(_PAIR_WORK)
        one, other = self._body('older', t), self._body('newer', u)
        if one.shape != other.shape:
            return _Function(UNMAPPED)
        rows, all_rows = paired_rows(one.leads, other.leads)
        places, whole = paired_cases(one.leads, other.leads)
        states = {MAPPED if one.strings == other.strings else CONFLICT, MAPPED if all_rows else UNMAPPED}
        inside, calls, cases = set(), set(), set()

        def lead(a: int, b: int) -> str | Voter:
            """The state of two places in code, or the functions there that have to be compared."""
            if self.targets.same_place(one.side.places, other.side.places, a, b):
                return MAPPED
            if self.targets.is_entry('older', a) or self.targets.is_entry('newer', b):
                return self.judge(a, b, (t, u))
            inside.add((a, b))
            return MAPPED

        for a, b in rows:
            if a.kind == 'stack':
                continue                        # no address: the masked body compares it
            if a.kind == 'import':
                known = a.import_key is not None and b.import_key is not None
                states.add(UNMAPPED if not known else MAPPED if a.import_key == b.import_key else CONFLICT)
            elif a.target is None or b.target is None:
                states.add(UNMAPPED)
            elif a.kind == 'data':
                states.add(self.targets.data_state(a.target, b.target, (t, u)))
            else:
                found = lead(a.target, b.target)
                states.add(found) if isinstance(found, str) else calls.add(found)
        for place in places:
            found = lead(*place)
            if isinstance(found, str):
                whole &= found == MAPPED
            else:
                cases.add(found)
        state = _joined(states)
        unwinding = self._unwound(one.side, other.side) if state == MAPPED else None
        if unwinding is None:
            return _Function(CONFLICT if state == CONFLICT else UNMAPPED)
        cases -= calls
        self._spend(_KEPT_WORK * (len(inside) + len(calls) + len(cases)))
        return _Function(MAPPED, unwinding.names, frozenset(inside), frozenset(calls), frozenset(cases), whole)

    def _row(self, name: str, rva: int) -> tuple[IrReader, int]:
        reader = self.targets.older if name == 'older' else self.targets.newer
        return reader, reader.functions.rva_to_fid[rva]

    def _body(self, name: str, rva: int) -> _Body:
        reader, fid = self._row(name, rva)
        insns, blocks, strings = reader.instructions(fid), reader.blocks(fid), reader.strings(fid)
        leads = references(reader, fid, insns, blocks)
        if labels := [table for block in blocks for table in block.labels]:     # no known jump reads them
            tables = tuple(tuple(None if case is None else -case if case < 0 else blocks[case].rva for case in table)
                           for table in labels)
            leads = leads._replace(tables={**leads.tables, -1: tables}, known=leads.known and all(tables),
                                   certain={**leads.certain, -1: (0,) * len(tables)})
        self._spend(len(insns) + sum(1 + len(block.succ) for block in blocks) + len(strings) + leads.size)
        side = self._side(name, rva, insns)
        at = side.places.at
        return _Body(side, ([(at(insn.rva), insn.mnem) for insn in insns],
                            [(at(block.rva), block.succ) for block in blocks],
                            [at(row.site) for row in strings]), [row.sha for row in strings], leads)
