"""DATA-MAP/1 and target consistency (SPEC-31 05 s2.7, review R-01, S3, amendment A-30). Pure, deterministic, bounded.

Equal bytes at a moved address re-target every relative operand, so no proof may trust an address operand until its
target is proven to reach the counterpart. `TargetMap` answers, for a pair of targets (t in the older image, u in the
newer one) seen by one function pair r: `mapped`, `unmapped` (no evidence either way: not a delta, but it blocks every
proof) or `conflict` (a target maps elsewhere: a semantic delta); data targets add `string` (both defined strings with
different content).

Function targets are mapped by (i) a `matched` row of tier A or M (`pairs`; not a look-alike pair that is
no evidence for the row under judgment, see `undecided`), (ii) two imports with the same key,
(iii) thunks that lead to mapped targets: a thunk stands for its target, and rule (iv) never answers for it
what the matched rows of the targets leave open, (iv) two bodies with equal `h0` that sit at the same RVA or
are the consensus of the call operands of other matched pairs, unless a look-alike pair of one of them is not
known to be right or the two refer to different functions or data, or name different imports or strings, or
not every case of a `switch` and every computed call is known to lead to the same place (`_refer_to_others`).
Data targets are mapped by (a) two defined strings with equal SHA-256, unique per side, (b) the bidirectional
consensus of the data operands of OTHER matched pairs with equal `h1`, unless what the look-alikes that are
not known to be right say contradicts it (`_contradicted`), (c) a region shift: a single-use datum between
neighbours that moved by the same displacement within one section, (d) the PE header region, which does not
shift. A consensus that points elsewhere is a `conflict`: the patched function of a
swapped global is a dissenter, the innocent ones keep their mapping.
Identical artifacts (X vs X) map every address to itself.

Consensus (A-30, p15, and the review amendments of 05 s2.7 rules 3 and 4(b)). The raw consensus of a datum is the
partner voted by a strict majority of its voters, with at least two voters (none when the datum is incomplete, L-40).
The consensus additionally needs no blocking competing claim: for consensus(t) = u, a claim (t', u), t' != t, is
explained when t' has a raw consensus u' != u AND t itself casts no vote for u' (an explanation contested by the datum
under judgment is void: two globals swapped). An unexplained claim blocks when it has >= 2 voters, or with ANY number of
voters when it is stationary (t' == u: the same address on both sides, still referenced as itself); an incomplete t'
(or an incomplete u) always blocks. Symmetrically for consensus(u) = t with claims (t, u'). Leave-one-out (rule 4(b)):
row r maps (t, u) when at least two voters in all voted for it (r's own vote counts toward that floor) and u is the
strict majority of the voters of t OTHER than r (and t of u's), with no blocking claim; r's vote never tips the
majority. In that count an explained dissent is ignored: a vote for (t, u') whose u' has a full-table (blocking-aware)
consensus other than t, symmetrically (t', u); a dissent whose other datum has no consensus still counts (p15: two
retargets against one genuine referrer are a tie). `data_token`, the confirmed neighbours of the region shift and the
`conflict` test use the full-table consensus. Every table is built once per datum and cached, and a row's leave-one-out
count subtracts only its own votes, so judging all rows is O(votes).

What is still decided by majority: a lone MOVED dissenting vote never blocks, so the typical patched function stays a
`conflict` beside the innocent `mapped` referrers. The innocent mapping rests on at least two agreeing functions with no
unexplained competing claim, and the dissenter itself is never mapped. Documented residual: several functions retargeted
A -> B' where B moved to B' and kept a single referrer still map (by votes alone it is "B' is A moved, the referrer of B
retargeted"); likewise two globals that swap places with no other referrers map as a layout swap. Known cost: two
functions retargeted together to a brand-new global make every referrer of the old datum `unmapped`, and swapped globals
make their keepers `unmapped` (`review`, never a wrong `cosmetic`).

Orientation (A-30, p11): every rule is symmetric under swapping the images and mirroring the pairs, except which vote
pairs a capped table (`datamap-cap`) keeps; the data of a dropped pair are incomplete and abstain either way.
"""
from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence, Set
from copy import copy
from itertools import zip_longest
from typing import NamedTuple

from ..ir import schema
from ..ir.features import F_COMPUTED, F_JUMP, F_NOP
from ..ir.ins import Insn
from ..ir.operands import VK_ADDRESS
from ..ir.reader import BlockRow, IrReader, RefRow
from ..limits import DEFAULT_LIMITS, Budget, UnifiedLimits
from .fnview import FLAG_UNLOCATED, FnView, Places, spans

MAPPED, UNMAPPED, CONFLICT, STRING = 'mapped', 'unmapped', 'conflict', 'string'
DENIED = 'denied'            # while look-alike pairs are checked: more readers of the datum say otherwise
KIND_THUNK = 1
MAX_THUNK_DEPTH = 4
MAX_SAME_CODE_ROUNDS = 8     # look-alike pairs proven through look-alike callees, one call level per round

Voter = tuple[int, int]
Callee = int | str | None    # where a call leads: a function, an import, or not known
Section = tuple[int, int]


def data_target(insn) -> int | None:
    """The one in-image address an instruction's address operands point at, else None (none or several)."""
    found = {op.value for op in insn.ops if op.vkind == VK_ADDRESS and isinstance(op.value, int)}
    return next(iter(found)) if len(found) == 1 else None


def string_sha(view: FnView, index: int) -> str | None:
    """SHA-256 of the defined string an instruction references, when it references exactly one."""
    rows = view.strings.get(view.insns[index].rva, ())
    if len(rows) == 1 and data_target(view.insns[index]) is not None:
        return rows[0].sha
    return None


class Leads(NamedTuple):
    """Where the code of a function leads. `rows`: its `ref` rows, and one more for every address that has none.
    `located`: ingest found every address in the bytes, so `h1` leaves them all out. `tables`: where each entry of
    the jump tables leads (None: to no code), by the number of the instruction that jumps. `certain`: how many
    entries of each table are certain. `known`: these are all tables."""
    rows: list[RefRow]
    located: bool
    tables: dict[int, tuple[tuple[int | None, ...], ...]]
    certain: dict[int, tuple[int, ...]]
    known: bool

    @property
    def size(self) -> int:
        return len(self.rows) + sum(len(table) for tables in self.tables.values() for table in tables)


def _tables(insns: Sequence[Insn], blocks: Sequence[BlockRow], outward: Mapping[int, int]) -> tuple[
        dict[int, tuple[tuple[int | None, ...], ...]], dict[int, tuple[int, ...]], bool]:
    """`tables`, `certain` and `known` of `Leads` (03 s12.10). `outward` counts the calls by site. A table is
    missing when a jump has several targets and nothing says which case leads where: another function with the
    same edges can use them for other cases."""
    jumps = {number for number, insn in enumerate(insns) if insn.flags & F_COMPUTED and insn.flags & F_JUMP}
    ends = {insn.rva + len(insn.raw): number for number, insn in enumerate(insns)}
    tables, certain, known = {}, {}, True
    for block in blocks:
        number = ends.get(block.rva + block.size)
        if block.tables and number is not None:
            tables[number] = tables.get(number, ()) + tuple(tuple(
                None if case is None else -case if case < 0 else blocks[case].rva for case in table)
                for table in block.tables)
            certain[number] = certain.get(number, ()) + tuple(
                len(table) if count is None else count
                for table, count in zip_longest(block.tables, block.sure[:len(block.tables)]))
        elif block.tables is not None or number in jumps and outward.get(
                insns[number].rva, 0) + sum(kind == 'switch' for _, kind in block.succ) > 1:
            known = False
        jumps.discard(number)
    return tables, certain, known and not jumps


def references(reader: IrReader, fid: int, insns: Sequence[Insn], blocks: Sequence[BlockRow]) -> Leads:
    """Where the code of a function leads. An address without a row is an operand that Ghidra knows to be one,
    but made no reference for (03 s6; `h1` leaves it out), or a callee that only the `call` row names, because
    the call is computed."""
    rows = reader.refs(fid)
    named = {(row.ord, row.opi, row.target if row.import_key is None else row.import_key)
             for row in rows if row.kind != 'stack'}
    for number, insn in enumerate(insns):
        for opi, op in enumerate(insn.ops):
            if op.vkind == VK_ADDRESS and (number, opi, op.value) not in named:
                rows.append(RefRow(number, opi, 'code', op.value if isinstance(op.value, int) else None, None))
    led = {(row.ord, row.target if row.import_key is None else row.import_key) for row in rows if row.kind != 'stack'}
    numbers = {insn.rva: number for number, insn in enumerate(insns)}
    calls = reader.calls(fid)
    for call in calls:
        number = numbers.get(call.site, -1)
        callee = None if call.callee is None else reader.functions.get('rva', call.callee)
        if callee is not None and (number, callee) not in led:
            rows.append(RefRow(number, -1, 'code', callee, None))
        elif callee is None and call.import_key is not None and (number, call.import_key) not in led:
            rows.append(RefRow(number, -1, 'import', None, call.import_key))
    return Leads(rows, not (reader.functions.get('flags', fid) or 0) & FLAG_UNLOCATED,
                 *_tables(insns, blocks, Counter(call.site for call in calls)))


def _row_keys(rows: Iterable[RefRow]) -> list[tuple[int, int, str]]:
    return [(row.ord, row.opi, row.kind) for row in rows]


def paired_rows(old: Leads, new: Leads) -> tuple[list[tuple[RefRow, RefRow]], bool]:
    """The rows of the two functions for the same operand, and whether these are all addresses in their code."""
    keys = _row_keys(old.rows), _row_keys(new.rows)
    if keys[0] == keys[1]:
        return list(zip(old.rows, new.rows, strict=True)), old.located and new.located
    found: list[dict[tuple, list[RefRow]]] = [defaultdict(list), defaultdict(list)]
    for side, rows, own in zip(found, (old.rows, new.rows), keys, strict=True):
        for key, row in zip(own, rows, strict=True):
            side[key].append(row)
    return [pair for key, rows in found[0].items() if len(rows) == len(found[1].get(key, ()))
            for pair in zip(rows, found[1][key], strict=True)], False


def paired_cases(old: Leads, new: Leads) -> tuple[dict[tuple[int, int], bool], bool]:
    """The two places that entries with the same number lead to, each two of them once and in order, with
    whether such an entry is certain in both tables. And whether that is all there is to compare: both lead to
    code or both do not, and no table has more entries than the other."""
    lengths = [{jump: [*map(len, tables)] for jump, tables in side.tables.items()} for side in (old, new)]
    places: set[tuple] = set()
    certain: set[tuple] = set()
    for jump, tables in old.tables.items():
        others = new.tables.get(jump, ())
        if len(tables) == len(others):
            for one, other, *counts in zip(tables, others, old.certain[jump], new.certain[jump], strict=True):
                pairs = [*zip(one, other, strict=False)]
                places.update(pairs)
                certain.update(pairs[:min(counts)])
    whole = old.known and new.known and lengths[0] == lengths[1] and all((a is None) == (b is None) for a, b in places)
    return {pair: pair in certain for pair in sorted(pair for pair in places if None not in pair)}, whole


def one_to_one(pairs: Collection[tuple[int, int]]) -> bool:
    """Whether no two places have become one, and none two: else one of the pairs is wrong, whatever its two
    addresses say."""
    return len({a for a, _ in pairs}) == len(pairs) == len({b for _, b in pairs})


class _Votes:
    """Distinct voters per (old datum, new datum), per class ('data', 'fn', or 'jump' for the callers that reach a
    function through a jump and have no vote for it, see `_add_votes_of_jumps`). Per datum only `kept + 1` voters are
    remembered (L-40): enough to know whether anybody other than the function under judgment voted for it. Beyond
    `cap_pairs` distinct pairs a new pair is dropped and both of its data are `incomplete`: a majority over the votes
    that were kept could contradict the full one, so an incomplete datum has no consensus and no region shift."""

    def __init__(self, cap_pairs: int, kept: int):
        self.cap_pairs, self.remembered = cap_pairs, kept + 1
        self.count: dict[tuple, int] = {}
        self.by_old: dict[str, dict[int, dict[int, int]]] = {'data': {}, 'fn': {}, 'jump': {}}
        self.by_new: dict[str, dict[int, dict[int, int]]] = {'data': {}, 'fn': {}, 'jump': {}}
        self.voters_old: dict[tuple, set[Voter]] = {}
        self.voters_new: dict[tuple, set[Voter]] = {}
        self.incomplete_old: dict[str, set[int]] = {'data': set(), 'fn': set(), 'jump': set()}
        self.incomplete_new: dict[str, set[int]] = {'data': set(), 'fn': set(), 'jump': set()}
        self.of: dict[Voter, set[tuple]] = {}             # the kept votes of each voter, for leave-one-out (O(votes))
        self.capped = False

    def add(self, cls: str, t: int, u: int, voter: Voter) -> None:
        key = (cls, t, u)
        if key not in self.count:
            if len(self.count) >= self.cap_pairs:
                self.capped = True
                self.incomplete_old[cls].add(t)
                self.incomplete_new[cls].add(u)
                return
            self.count[key] = 0
        self.count[key] += 1
        self.of.setdefault(voter, set()).add(key)
        self.by_old[cls].setdefault(t, {})[u] = self.count[key]
        self.by_new[cls].setdefault(u, {})[t] = self.count[key]
        for table, datum in ((self.voters_old, (cls, t)), (self.voters_new, (cls, u))):
            seen = table.setdefault(datum, set())
            if len(seen) < self.remembered:
                seen.add(voter)

    def without(self, muted: Set[Voter]) -> _Votes:
        """The same table without the votes of `muted`; a datum of a dropped pair stays incomplete."""
        out = _Votes(self.cap_pairs, self.remembered - 1)
        out.take(self, (voter for voter in self.of if voter not in muted))
        for mine, theirs in ((self.incomplete_old, out.incomplete_old), (self.incomplete_new, out.incomplete_new)):
            for cls, data in mine.items():
                theirs[cls] |= data
        return out

    def take(self, other: _Votes, voters: Iterable[Voter]) -> None:
        """Add the votes that `voters` have in `other`."""
        for voter in voters:
            for cls, t, u in sorted(other.of.get(voter, ())):
                self.add(cls, t, u, voter)

    @staticmethod
    def majority(table: dict[int, int] | None) -> int | None:
        """The partner chosen by a strict majority of the voters, with at least two of them (the raw consensus of
        05 s2.7 rule 3)."""
        if not table:
            return None
        total = sum(table.values())
        value, count = min(table.items(), key=lambda item: (-item[1], item[0]))
        return value if count >= 2 and count * 2 > total else None


class _Layout:
    """How far the code moved, by address: the distance of every (older, newer) function of `moves`, per image
    (None: the pairs disagree, or the function at this address of both images is `unsure`)."""

    def __init__(self, moves: Set[Voter], unsure: Set[int] = frozenset()):
        self._sides: list[tuple[list[int], list[int | None]]] = []
        for side in (0, 1):
            found: dict[int, int | None] = {}
            for move in moves:
                distance = move[1] - move[0]
                found[move[side]] = distance if found.get(move[side], distance) == distance else None
            found.update(dict.fromkeys(unsure))
            rvas = sorted(found)
            self._sides.append((rvas, [found[rva] for rva in rvas]))

    def beside(self, *spans: tuple[int, int]) -> list[int | None]:
        """How far the nearest functions below and above `spans` moved, one span per image: at most four."""
        return [moved[at] for (rvas, moved), (low, high) in zip(self._sides, spans, strict=True)
                for at in (bisect_left(rvas, low) - 1, bisect_right(rvas, high)) if 0 <= at < len(rvas)]

    def enclose(self, *spans: tuple[int, int]) -> bool:
        """Some function stands below its span in one of the images, and some function above."""
        ends = [(rvas[0] < low, high < rvas[-1])
                for (rvas, _), (low, high) in zip(self._sides, spans, strict=True) if rvas]
        return any(below for below, _ in ends) and any(above for _, above in ends)

    def contradicts(self, t: int, u: int) -> bool:
        """The functions beside the pair (t, u) all moved farther than it did, or all less far."""
        known = [moved for moved in self.beside((t, t), (u, u)) if moved is not None]
        return bool(known) and not min(known) <= u - t <= max(known)


def _changed_places(switched: Mapping[Voter, Set[Voter]]) -> set[int]:
    """The functions that may have changed places, of `switched`: (address called before, address called
    now) -> the callers. Calls of one caller left such a function and calls of another one came to it, or it
    is linked by such calls to one of which this is true."""
    left: dict[int, set[Voter]] = defaultdict(set)
    came: dict[int, set[Voter]] = defaultdict(set)
    linked: dict[int, set[int]] = defaultdict(set)
    for (t, u), callers in switched.items():
        left[t] |= callers
        came[u] |= callers
        linked[t].add(u)
        linked[u].add(t)
    check = [rva for rva in linked if left[rva] and came[rva] and len(left[rva] | came[rva]) > 1]
    found = set(check)
    while check:
        more = linked[check.pop()] - found
        found |= more
        check += more
    return found


class _Told(NamedTuple):
    """The look-alikes of one masked body, told apart by what they refer to (`TargetMap._refers_to`)."""
    olds: Set[frozenset]                    # what they refer to in the older image
    news: Set[frozenset]
    pairs: dict[frozenset, Voter]           # the identified ones: exactly one in each image refers to this
    in_order: bool                          # those stand in the same order in both images


class TargetMap:
    def __init__(self, older: IrReader, newer: IrReader, pairs: Iterable[tuple[int, int]], *,
                 older_sections: Sequence[Section] = (), newer_sections: Sequence[Section] = (),
                 identical: bool = False, call_pairs: Mapping[Voter, Voter | None] | None = None,
                 limits: UnifiedLimits = DEFAULT_LIMITS, budget: Budget | None = None):
        self.older, self.newer, self.identical, self.limits = older, newer, identical, limits
        self.budget = budget or Budget()
        self.sections = {'older': tuple(sorted(older_sections)), 'newer': tuple(sorted(newer_sections))}
        self.pair_old: dict[int, int] = {}
        self.pair_new: dict[int, int] = {}
        for o, n in sorted(set(pairs)):
            if o not in self.pair_old and n not in self.pair_new:     # a contradictory row never maps anything
                self.pair_old[o], self.pair_new[n] = n, o
        self.limits_hit: set[str] = set()
        self._refuted: set[Voter] = set()                       # look-alike pairs that are evidence for nobody
        self._top: dict[Voter, Voter] = {}                      # look-alike pair -> the row that it hangs on
        self._hanging: dict[Voter, list[Voter]] = {}
        self._proven: set[Voter] = set()                        # the same code with the same references
        self._different: set[Voter] = set()                     # they refer to different things
        self._disputed: set[Voter] = set()                      # a caller or the layout contradicts them
        self._borne: set[Voter] = set()                         # most callers and the layout agree with them
        self._denied: set[Voter] = set()                        # a reader of the same data contradicts them
        self._leaning: set[Voter] = set()                       # they call a pair that is not known
        self._unsupported: Set[Voter] = frozenset()             # no votes prove them (`_check_look_alikes`)
        self._uncalled: Set[Voter] = frozenset()                # only other look-alikes call them
        self._claims: set[Voter] = set()                        # what callers call instead of one of them
        self._went: dict[Voter, set[Voter]] = defaultdict(set)  # call from one look-alike to another -> its callers
        self._same_code_cache: dict[Voter, bool] = {}
        self._cases_read: dict[tuple[str, int], tuple[Leads, Places | None, tuple[Callee, ...]]] = {}
        self._cases_cache: dict[Voter, tuple[frozenset[Voter], str]] = {}
        self._leads_cache: dict[tuple[str, int], tuple[Leads, Places]] = {}
        self._followers: dict[Voter, set[Voter]] = {}           # look-alike pair -> its matched callers
        self._names_cache: dict[tuple[str, int], dict[tuple[int, int], str]] = {}
        self._places: dict[tuple[str, int], dict[int, int]] = {}
        self._bodies: dict[str, dict[int, list[int]]] = {}
        self._named_by: dict[tuple[str, int | None], dict[frozenset, list[int]]] = {}
        self._referred: dict[tuple[str, int], frozenset] = {}
        self._between: dict[frozenset[Voter], Set[Voter]] = {}     # some of these pairs -> all their callers
        self._told: dict[int, _Told] = {}
        self._beside: _Layout | None = None                     # how far the rows moved that no look-alike has
        self._callers_of_jump: dict[Voter, set[Voter]] = {}     # a thunk that votes itself -> the voters that call it
        self._derived = {} if identical else self._look_alikes(call_pairs or {})
        self._resting = {pair: anchor for pair, anchor in self._derived.items() if anchor is not None}
        self._use(_Votes(limits.l40_data_pairs, limits.l40_votes_kept))
        self.same_code: object | None = None                    # of `eh`, which compares look-alikes once per run
        self.work: Counter[str] = Counter()                     # per-datum table builds (bounded-work tests)
        self._strings: dict[str, dict[str, set[int]]] | None = None
        if not identical:
            self._collect_votes(self.budget)
        if self._votes.capped:
            self.limits_hit.add('datamap-cap')
        if self._derived:
            self._check_look_alikes()
            if self._all is not None and self._all._votes.capped:      # the votes of the claims came on top
                self.limits_hit.add('datamap-cap')
        doubtful = (self._refuted | self._resting.keys() | self._denied | self._leaning
                    | self._disputed - self._proven)
        self._doubtful = tuple(self._with_thunks(side, {pair[i] for pair in doubtful})
                               for i, side in enumerate(('older', 'newer')))

    def _use(self, votes: _Votes, silent: Set[Voter] = frozenset(), everybody: _Votes | None = None) -> None:
        """Judge on `votes` from here on, a table without the votes of `silent`. `everybody` holds these votes
        and others, which support nothing but still contradict (`_contradicted`): `_all` is this map with all
        of them. All per-datum caches belong to one state of one table."""
        self._votes, self._silent, self._all = votes, silent, None
        self._consensus_cache: dict[tuple, int | None] = {}
        self._blocked_cache: dict[tuple, bool] = {}
        self._filtered_cache: dict[tuple, tuple[int, frozenset[int]]] = {}
        self._own_index: dict[Voter, dict[tuple, Counter[int]]] = {}
        self._others_cache: dict[tuple, bool] = {}
        self._open_cache: dict[tuple, bool] = {}
        self._elsewhere: dict[tuple[str, str, int], int] = {}   # votes of a function for look-alikes elsewhere
        self._confirmed: tuple[list[tuple[int, int]], list[int], list[tuple[int, int]], list[int]] | None = None
        if everybody is not None:
            self._all = copy(self)
            self._all._use(everybody)

    # --- pairs derived from calls (rule 5(i), 2026-12-24) ---------------------------------------------------

    def _look_alikes(self, call_pairs: Mapping[Voter, Voter | None]) -> dict[Voter, Voter | None]:
        """The pairs of `call_pairs` (tier A from the ladder alone -> their only anchor, if there is just one)
        whose masked body `h1` is not unique in both images: which look-alike is meant was read off the calls, or
        is what the calls left over."""
        if not call_pairs:
            return {}
        tables = self.older.functions, self.newer.functions
        self.budget.tick(sum(table.n for table in tables))
        counts = [Counter(table.get('h1', fid) for fid in range(table.n)) for table in tables]
        out = {}
        for (o, n), anchor in call_pairs.items():
            fids = self._function('older', o), self._function('newer', n)
            if self.pair_old.get(o) != n or None in fids:
                continue
            if any(c[table.get('h1', fid)] != 1 for table, c, fid in zip(tables, counts, fids, strict=True)):
                out[(o, n)] = anchor
        return out

    def _weigh_callers(self, calls: Mapping[Voter, set[Voter]]) -> None:
        """Who contradicts a look-alike pair. `calls`: the aligned call targets of matched pairs with equal
        `h1`. One of these is enough for a dispute, and then the pair proves nothing:
        * a matched caller went from or to one of the two functions only. If the caller is a look-alike pair
          itself, neither of the two pairs is known;
        * the pair moved otherwise than the functions beside it: either than the independent ones and those
          that all callers say stayed, or than all functions of which the callers say anything. Next to the
          end of the images, where nothing is known on one side, only the former counts, and only if one of
          the two addresses kept its bytes.
        A disputed pair still shows a changed call when more callers agree with it than contradict it (a
        look-alike pair or the only anchor does not count) and it moved exactly as far as an independent pair
        beside it. A call that switched between two functions which both stand where they stood changed for
        certain: it contradicts neither of them. That one caller alone says that a function beside them stayed
        does not count where the independent functions moved: the caller may have switched too. But the images
        are the same when functions change places with all that they refer to. So where calls left such a
        function and calls of another caller came to it (`_changed_places`), nothing is certain: all these
        calls contradict, and the calls that stayed do not support the pairs."""
        if not self._derived:
            return
        self.budget.tick(10 * len(self.pair_old))
        by_old = {pair[0]: pair for pair in self._derived}
        by_new = {pair[1]: pair for pair in self._derived}
        independent = {pair for pair in self.pair_old.items() if pair not in self._derived}
        said = Counter(pair for voter, targets in calls.items() if voter not in self._derived
                       for pair in targets if self._same_h1(*pair))
        stayed = {t for t, u in said if t == u}
        alone = {rva for rva in stayed if said[(rva, rva)] == 1}
        stayed -= {rva for pair in said if pair[0] != pair[1] for rva in pair}
        layout, landmarks = _Layout(independent), _Layout(independent | {(rva, rva) for rva in stayed})
        everything = _Layout(independent | said.keys(),
                             {rva for rva in alone if set(layout.beside((rva, rva), (rva, rva))) - {0}})
        agree: Counter[Voter] = Counter()
        against: Counter[Voter] = Counter()
        switched: dict[Voter, set[Voter]] = defaultdict(set)
        for voter, targets in calls.items():
            for t, u in targets:
                span = min(t, u), max(t, u)
                if (t != u and self._in_place(t) and self._in_place(u)
                        and set(everything.beside(span, span)) <= {0}):
                    switched[(t, u)].add(voter)
        swapped = _changed_places(switched)
        for voter, targets in calls.items():
            for t, u in targets:
                if (t, u) in self._derived and (t, u) != voter:
                    self._followers.setdefault((t, u), set()).add(voter)
                contradicted = {by_old.get(t), by_new.get(u)} - {None, (t, u)}
                if contradicted and voter in self._derived:
                    self._disputed.add(voter)
                if (t, u) in switched and t not in swapped:
                    continue
                if contradicted and self._same_h1(t, u):
                    self._claims.add((t, u))
                against.update(contradicted)
                if (t, u) in self._derived and voter not in self._derived and voter != self._derived[(t, u)]:
                    agree[(t, u)] += 1
        for pair in self._derived:
            t, u = pair
            if (against[pair]
                    or landmarks.contradicts(t, u) and (landmarks.enclose((t, t), (u, u))
                                                        or self._in_place(t) or self._in_place(u))
                    or everything.contradicts(t, u) and everything.enclose((t, t), (u, u))):
                self._disputed.add(pair)
            if (agree[pair] > against[pair] and not {t, u} & swapped
                    and u - t in layout.beside((t, t), (u, u))):
                self._borne.add(pair)
            if agree[pair]:
                self._resting.pop(pair, None)

    def _in_place(self, rva: int) -> bool:
        """The same bytes at this address on both sides."""
        h0 = self._h0('older', rva)
        return h0 is not None and h0 == self._h0('newer', rva)

    def _check_look_alikes(self) -> None:
        """Compare what the two functions of every look-alike pair refer to. A conflict: the other matched
        functions, or the imports and strings that the two name, say that these are two different functions,
        so the pair is refuted, and with it a look-alike that calls it. All mapped: the same code with the
        same references, so calling either of them is no change, whatever the pair rests on. That needs judges
        who have no part in it: neither the look-alike pairs that are not proven yet nor any matched function
        that calls them has a vote, or a changed function that calls a look-alike would prove the pair, and
        the pair the function. References to other look-alike pairs count once those are proven (in rounds, so
        the result depends on no order). A disputed pair needs two of these judges (`_others_agree`), and
        without the support of the callers and the layout no votes prove it (`_unsupported`): the judges may
        have changed like the callers that contradict it. A refuted pair supports nothing afterwards, and
        nothing that rests on it alone is left standing. But it still contradicts (`_contradicted`), because a
        judge may be the changed function: a vote that is taken away can take a proof away and never gives
        one. And one judge is enough to deny a pair when no other one confirms it: it is not known, but keeps
        its vote. If only look-alikes call the pair (`_uncalled`), one judge is always enough, and then the
        pair is refuted. So is one that two different functions call. At last the pairs that call one that is
        not known are doubted too (`_spread_doubt`)."""
        everything, judges, everybody, muted, proven = self._votes, None, None, frozenset(), self._proven
        rejected = self._unsupported = self._disputed - self._borne
        self._uncalled = {pair for pair in self._derived if self._callers_of(pair) <= self._derived.keys()}

        def unproven() -> set[Voter]:
            left = self._derived.keys() - proven
            return left | {self._resting[pair] for pair in left if pair in self._resting}

        def found_with(votes: _Votes, silent: set[Voter]) -> dict[Voter, set[str]]:
            nonlocal everybody, muted
            dissent = {pair for pair in self._derived.keys() - proven - rejected if pair in everything.of}
            before, muted = muted, self._and_jumps(silent - dissent)     # `dissent` is a part of `silent`
            if everybody is None or not muted <= before:
                everybody = everything.without(muted)
            else:
                everybody.take(everything, sorted(before - muted))
            self._use(votes, silent, everybody if dissent else None)
            left = sorted(self._derived.keys() - proven)
            return {pair: self._reference_states(*pair) for pair in left}

        self.budget.tick(4 * (1 + MAX_SAME_CODE_ROUNDS) * len(everything.of))
        silent = self._and_jumps(unproven())
        states = found_with(everything.without(silent), silent)
        self._different = {pair for pair, found in states.items() if CONFLICT in found}
        denied = {pair for pair, found in states.items() if DENIED in found}
        for _ in range(MAX_SAME_CODE_ROUNDS):
            silent, before = self._and_jumps(
                unproven().union(*map(self._callers_of, self._derived.keys() - proven))), silent
            if judges is None:
                judges = everything.without(silent)
            else:
                judges.take(everything, sorted(before - silent))
            states = found_with(judges, silent)
            other = {pair for pair, found in states.items() if CONFLICT in found} - self._different
            self._different |= other
            same = {pair for pair, found in states.items() if found <= {MAPPED}} - self._different
            same -= denied & self._uncalled
            if not same and not other:
                break
            proven |= same
        misled = {pair for pair in self._uncalled if self._callers_of(pair) & self._different}
        self._refuted = self._different | (rejected | denied & self._uncalled | misled) - proven
        self._unsupported = frozenset()
        self._denied = denied - self._refuted - proven
        self._spread_doubt()
        self._hang_on(self._derived.keys() - proven - self._refuted)
        claimed = []
        for t, u in sorted(self._claims):
            pairs = {(t, self.pair_old.get(t)), (self.pair_new.get(u), u)} & self._derived.keys()
            if not pairs <= proven and (t, u) not in everything.of:
                claimed += [(*vote, (t, u)) for vote in self._votes_of(t, u)]
        silent = self._and_jumps(self._refuted)
        if not claimed and not silent & everything.of.keys():
            self._use(everything, silent)
            return
        votes = everything.without(silent)
        for vote in claimed:
            everything.add(*vote)
        self._use(votes, silent, everything)

    def _spread_doubt(self) -> None:
        """What hangs on a pair that is not known.
        * A look-alike pair that is not proven and calls a refuted or denied pair is not known either
          (`_leaning`): its bytes say nothing about the functions that it calls, and those that call it may
          have changed. It is refuted if only look-alikes call it or if it is disputed. The same holds for the
          pairs that call this one, and when functions without a matched row stand in between, or call two
          different functions (`_calls_without_row`).
        * What supports a pair that the ladder read off one call is that row and the other matched callers,
          but no look-alike pair that is not known. With nothing left the pair is refuted; a last row is no
          evidence for itself (`_no_evidence`)."""
        read = {pair: {anchor, *(row for row in self._callers_of(pair) if row not in self._derived)}
                for pair, anchor in self._derived.items() if anchor is not None and pair not in self._proven}
        self.budget.tick(sum(map(len, read.values())) + sum(map(len, self._followers.values())))
        resting_on: dict[Voter, list[Voter]] = {}
        for pair in read:
            resting_on.setdefault(self._derived[pair], []).append(pair)
        callers, between = self._calls_without_row()
        check, doubted = list(read), [*filter(self._not_known, self._derived), *between]
        while check or doubted:
            if check:
                pair = check.pop()
                if pair not in self._refuted and all(map(self._not_known, read[pair])):
                    self._refuted.add(pair)
                    doubted.append(pair)
                continue
            pair = doubted.pop()
            check += resting_on.get(pair, ())
            if not (self._says_nothing(pair) or pair in self._leaning or pair in between):
                continue
            for row in callers.get(pair, set()) | self._callers_of(pair) & self._derived.keys():
                if row in self._proven or row in self._refuted or row in self._leaning or row in between:
                    continue
                if row not in self._derived:
                    between.add(row)
                elif row in self._uncalled or row in self._disputed:
                    self._refuted.add(row)
                elif row not in self._denied:
                    self._leaning.add(row)
                else:
                    continue
                doubted.append(row)
        left = {pair: {row for row in rows if not self._not_known(row)} for pair, rows in read.items()}
        self._resting = {pair: min(rows) for pair, rows in left.items() if len(rows) == 1}

    def _calls_without_row(self) -> tuple[dict[Voter, set[Voter]], set[Voter]]:
        """The calls that the look-alike pairs that are not proven make through pairs of functions without a
        matched row: the callers of each pair that is reached, and the pairs without a row that read, call or
        name two different things, or whose cases lead to two different places. Each pair is looked at
        once."""
        callers: dict[Voter, set[Voter]] = defaultdict(set)
        others: set[Voter] = set()
        level = sorted(self._derived.keys() - self._proven)
        seen = set(level)
        for _ in range(MAX_THUNK_DEPTH + 1):
            found = set()
            for pair in level:
                if pair not in self._derived and self._cases(*pair)[1] == CONFLICT:
                    others.add(pair)
                for kind, t, u in self._shared_references(*pair):
                    rows = self._rows(t, u) if kind != 'data' else set()
                    if (kind == 'case' and pair not in self._derived and (t, u) not in rows
                            and self._leads_elsewhere(t, u, pair[1] - pair[0], 1, True)):
                        others.add(pair)
                    if kind != 'data' and not rows and self._same_h1(t, u):
                        callers[(t, u)].add(pair)
                        found.add((t, u))
                    elif pair in self._derived:
                        continue                                 # `_reference_states` looked at it
                    elif (self.data_state(t, u) == CONFLICT if kind == 'data'
                          else not all(row == (t, u) or self._not_known(row, True) for row in rows)):
                        others.add(pair)
                    for row in rows:
                        callers[row].add(pair)
            level = sorted(found - seen)
            seen |= found
        return callers, others

    def _shared_references(self, t: int, u: int) -> list[tuple[str, int, int]]:
        """The data and the functions, other than themselves, that two functions refer to at the same place,
        and those that the same entry of a jump table or the same computed call leads to (`case`)."""
        refs = self.older.refs(self._function('older', t)), self.newer.refs(self._function('newer', u))
        self.budget.tick(1 + sum(map(len, refs)))
        return sorted({('case', *pair) for pair in self._cases(t, u)[0]} | {
                       (a.kind, a.target, b.target) for a, b in zip(*refs, strict=False)
                       if a.kind == b.kind and None not in (a.target, b.target) and (
                           a.kind == 'data' or a.kind == 'code' and (a.target, b.target) != (t, u)
                           and self.is_entry('older', a.target) and self.is_entry('newer', b.target))})

    def _callers_of(self, pair: Voter) -> Set[Voter]:
        return self._followers.get(pair, frozenset())

    def _hang_on(self, pairs: Set[Voter]) -> None:
        """A look-alike pair that is not proven and that one row alone calls, directly or through other such
        pairs, says nothing that this row did not say: the ladder read the pair off that call. It hangs on the
        row, and the row counts as one voter with everything that hangs on it (`_own_partners`)."""
        callers = {pair: {self._resting.get(pair), *self._callers_of(pair)} - self._refuted - {None}
                   for pair in pairs}
        top: dict[Voter, Voter] = {}
        for _ in range(MAX_SAME_CODE_ROUNDS):
            self.budget.tick(sum(map(len, callers.values())))
            found = {}
            for pair in pairs:
                tops = {top.get(caller, caller) for caller in callers[pair]} - {pair}
                if len(tops) == 1:
                    found[pair] = tops.pop()
                elif not tops and pair in top:
                    found[pair] = top[pair]                      # they call each other only
            if found == top:
                break
            top = found
        self._top = top
        for pair, row in top.items():
            self._hanging.setdefault(row, []).append(pair)

    def _leads(self, side: str, rva: int) -> tuple[Leads, Places]:
        """Where the code of a function leads, and what its places are. Read once per function, and only for
        look-alikes."""
        if (side, rva) not in self._leads_cache:
            reader, fid = self.older if side == 'older' else self.newer, self._function(side, rva)
            insns, blocks = reader.instructions(fid), reader.blocks(fid)
            leads = references(reader, fid, insns, blocks)
            self.budget.tick(len(insns) + len(blocks) + leads.size)
            self._leads_cache[side, rva] = leads, Places(rva, spans(rva, insns), reader.functions.eh[fid])
        return self._leads_cache[side, rva]

    def _reference_states(self, t: int, u: int) -> set[str]:
        """What is not known is no proof, and it takes nothing away from what tells the two apart: one import,
        text, object or callee is enough for two functions. So is a certain case of a `switch`. An entry
        behind those can be other data (05 s2.5), so it is no proof and no difference."""
        if not self._same_h1(t, u):
            return {UNMAPPED}
        if self._names_say_others(self._function('older', t), self._function('newer', u)):
            return {CONFLICT}
        (old, at_old), (new, at_new) = self._leads('older', t), self._leads('newer', u)
        (rows, all_rows), (cases, all_cases) = paired_rows(old, new), paired_cases(old, new)
        self.budget.tick(len(old.rows) + len(new.rows) + len(cases))
        states = {self._reference_state(at_old, at_new, a, b) for a, b in rows}
        for (a, b), certain in cases.items():
            state = self._code_state(at_old, at_new, a, b)
            states.add(state if certain or state != CONFLICT else UNMAPPED)
        return states if all_rows and all_cases and one_to_one(cases) else states | {UNMAPPED}

    def _reference_state(self, old: Places, new: Places, a: RefRow, b: RefRow) -> str:
        t, u = old.entry, new.entry
        if a.kind == 'stack':
            return MAPPED                                        # no address: the masked body compares it
        if a.kind == 'import':
            return MAPPED if a.import_key is not None and a.import_key == b.import_key else UNMAPPED
        if a.target is None or b.target is None:
            return UNMAPPED
        if a.kind != 'data':
            return self._code_state(old, new, a.target, b.target)
        shas = self._string_at('older', t, a), self._string_at('newer', u, b)
        state, uncalled = self.data_state(a.target, b.target, (t, u), shas), (t, u) in self._uncalled
        if state == UNMAPPED and (self._agreed('o', 'data', a.target) not in (None, b.target)
                                  or self._agreed('n', 'data', b.target) not in (None, a.target)):
            return CONFLICT                                      # what has no vote prevents a proof only
        if ((state == UNMAPPED or state == MAPPED and uncalled and None in shas)
                and self._denied_by_readers(a.target, b.target, 1 if uncalled else 2)):
            return DENIED
        return UNMAPPED if state == STRING else state            # two texts, or one that was edited

    def _code_state(self, old: Places, new: Places, a: int, b: int) -> str:
        place = self._place_inside('older', old.entry, a), self._place_inside('newer', new.entry, b)
        if place[0] == place[1] if any(p is not None for p in place) else (
                old.sizes == new.sizes and self.same_place(old, new, a, b)):
            return MAPPED                                        # the same place inside both functions
        if (a, b) in self._different:
            return CONFLICT                                      # they call two different functions
        return self.function_state(a, b, (old.entry, new.entry), checking=True)

    def same_place(self, old: Places, new: Places, a: int, b: int) -> bool:
        """Whether two addresses are one place in two functions with the same code. The entry of another function
        is none, wherever that lies: nothing compared its code."""
        if self.is_entry('older', a) or self.is_entry('newer', b):
            return (a, b) == (old.entry, new.entry)
        return old.inside(a) and new.inside(b) and old.at(a) == new.at(b)

    def _place_inside(self, side: str, rva: int, target: int) -> int | None:
        """The instruction of the function at `rva` that a jump to `target` reaches: its number, padding not
        counted, -1 for the entry, None when it is no instruction of this function. Two functions with equal
        `h1` have the same instructions in the same order, but not always at the same distances, and other
        functions can stand between their blocks."""
        if self.is_entry(side, target):
            return -1 if target == rva else None                 # it calls itself, or another function
        fid = self._function(side, rva)
        if (side, fid) not in self._places:
            instructions = (self.older if side == 'older' else self.newer).instructions(fid)
            self.budget.tick(len(instructions))
            places, number = {}, 0
            for insn in instructions:
                places[insn.rva] = number
                number += not insn.flags & F_NOP
            self._places[(side, fid)] = {at: place for at, place in places.items() if place < number}
        return self._places[(side, fid)].get(target)

    # What a look-alike calls or prints by name says which one it is, without any address or vote. For a call
    # from one look-alike to another, but for no state or proof, so do the functions that it calls.

    def _same_code(self, t: int, u: int) -> bool:
        """Two copies of the same code with the same references: a call of either does the same."""
        if (t, u) not in self._same_code_cache:
            self._same_code_cache[(t, u)] = self._same_h1(t, u) and self._reference_states(t, u) <= {MAPPED}
        return self._same_code_cache[(t, u)]

    def _denied_by_readers(self, t: int, u: int, share: int) -> bool:
        """The voters of one of the two data are more than `share` times as many as those that pair t with u:
        2 when most of them must say otherwise, 1 when one of them is enough."""
        old, new = self._partners('o', 'data', t), self._partners('n', 'data', u)
        return max(sum(old.values()), sum(new.values())) > share * old.get(u, 0)

    def _names(self, side: str, fid: int) -> dict[tuple[int, int], str]:
        """The import keys and string hashes that a function refers to, by operand (a string by
        instruction)."""
        found = self._names_cache.get((side, fid))
        if found is None:
            reader = self.older if side == 'older' else self.newer
            refs, texts = reader.refs(fid), reader.strings(fid)
            self.budget.tick(1 + len(refs) + len(texts))
            found = {(ref.ord, ref.opi): ref.import_key for ref in refs
                     if ref.kind == 'import' and ref.import_key}
            if texts:
                ordinals = {insn.rva: i for i, insn in enumerate(reader.instructions(fid))}
                sites = Counter(row.site for row in texts)
                found |= {(ordinals[row.site], -1): row.sha for row in texts
                          if sites[row.site] == 1 and row.site in ordinals}
            self._names_cache[(side, fid)] = found
        return found

    def _string_at(self, side: str, rva: int, ref: RefRow) -> str | None:
        return self._names(side, self._function(side, rva)).get((ref.ord, -1))

    def _names_say_others(self, fo: int, fn: int) -> bool:
        """The two look-alikes name different imports or strings, and another look-alike in the other image
        names exactly what one of them does: that one is its counterpart. Without it the text or the import
        may as well have been edited."""
        old, new = self._names('older', fo), self._names('newer', fn)
        if old == new or not old or not new:
            return False
        h1 = self.older.functions.get('h1', fo)
        return (frozenset(old.items()) in self._names_of_look_alikes('newer', h1)
                or frozenset(new.items()) in self._names_of_look_alikes('older', h1))

    def names_tell_apart(self, t: int, u: int, voter: Voter | None) -> bool:
        """Whether what two look-alikes refer to says that a call that went from t to u reaches another
        function now. One of them at least must be identified: exactly one look-alike of each image refers to
        what it does. So must the other one, unless it was added or removed: no look-alike of the opposite
        image refers to what it does. But the images are the same when nobody touched the call and the
        look-alikes were edited instead. This therefore decides only
        * when the identified look-alikes stand in the same order in both images, and t and u not at the same
          place among their look-alikes; where one of the two was added or removed, the other callers must not
          say otherwise;
        * or, when both are identified, when the other callers say so.
        They say so when more of them agree with what is identified than went from t to u like this call."""
        if not self._same_h1(t, u):
            return False
        fo, fn = self._function('older', t), self._function('newer', u)
        old, new = self._refers_to('older', fo), self._refers_to('newer', fn)
        if not old or not new or old == new:
            return False
        h1 = self.older.functions.get('h1', fo)
        told = self._told_by_names(h1)
        moved = told.in_order and (bisect_left(self._look_alikes_of('older', h1), fo)
                                   != bisect_left(self._look_alikes_of('newer', h1), fn))
        kept, came = told.pairs.get(old), told.pairs.get(new)          # what t became, and what u was
        if kept and came:
            return moved or self._more_went({kept, came}, {(t, u), (came[0], kept[1])}, voter) > 0
        if not moved or not kept and (not came or old in told.news) or not came and new in told.olds:
            return False
        return self._more_went({kept or came}, {(t, u)}, voter) >= 0

    def refer_to_the_same(self, t: int, u: int) -> bool:
        """Two look-alikes, each identified, and by the same: the wrapper that is still called, whatever the
        rows say. Those that differ in their data alone refer to the same as others and are not identified."""
        if not self._same_h1(t, u):
            return False
        fid = self._function('older', t)
        return self._told_by_names(self.older.functions.get('h1', fid)).pairs.get(self._refers_to('older', fid)) == (t, u)

    def _remember_call(self, t: int, u: int, caller: Voter) -> None:
        if caller not in self._derived:
            for pair in self.stands_for(t, u):
                if self._same_h1(*pair):
                    self._went[pair].add(caller)

    def _more_went(self, pairs: Set[Voter], others: Set[Voter], voter: Voter | None) -> int:
        """How many more callers went between the functions of one of `pairs` than of `others`, without
        `voter`."""
        agree, against = self._callers_between(pairs), self._callers_between(others)
        return len(agree) - (voter in agree) - len(against) + (voter in against)

    def _callers_between(self, pairs: Set[Voter]) -> Set[Voter]:
        """The callers that went between the functions of one of `pairs`; built once, however many of them ask."""
        key = frozenset(pairs)
        if key not in self._between:
            ways = [self._went[pair] for pair in sorted(key) if pair in self._went]
            self.budget.tick(1 + sum(map(len, ways)))
            self._between[key] = set().union(*ways)
        return self._between[key]

    def _refers_to(self, side: str, fid: int) -> frozenset:
        """What tells a function from its look-alikes, by operand: the imports and the strings that it names
        and the functions that it calls (`_known_as`). What is not known is left out, and so are its data:
        which of them belong together rests on votes, and rule 5 has the say about those."""
        found = self._referred.get((side, fid))
        if found is None:
            reader = self.older if side == 'older' else self.newer
            own, refs = reader.functions.rva[fid], reader.refs(fid)
            self.budget.tick(1 + len(refs))
            names: dict[tuple[int, int], object] = dict(self._names(side, fid))
            for ref in refs:
                if ref.kind == 'code' and ref.target not in (None, own) and self.is_entry(side, ref.target):
                    names[(ref.ord, ref.opi)] = self._known_as(side, ref.target)
            found = frozenset(item for item in names.items() if item[1] is not None)
            self._referred[(side, fid)] = found
        return found

    def _known_as(self, side: str, rva: int) -> object:
        """What both images know a function by, or what it jumps to: its import key; else its matched row,
        unless that is a look-alike pair that is not proven; else its masked code. That is less than a match,
        but two functions with different code are not the same one."""
        for _ in range(MAX_THUNK_DEPTH + 1):
            key, target = self.import_key(side, rva), self.thunk_target(side, rva)
            if key is not None:
                return key
            if target is None:
                break
            rva = target
        row = (rva, self.pair_old.get(rva)) if side == 'older' else (self.pair_new.get(rva), rva)
        if None not in row and not self._not_known(row, True):
            return row
        fid, table = self._function(side, rva), (self.older if side == 'older' else self.newer).functions
        return None if fid is None else table.get('h1', fid)

    def _told_by_names(self, h1: int) -> _Told:
        if h1 not in self._told:
            olds, news = sides = defaultdict(list), defaultdict(list)
            for side, reader, found in zip(('older', 'newer'), (self.older, self.newer), sides, strict=True):
                for fid in self._look_alikes_of(side, h1):
                    found[self._refers_to(side, fid)].append(reader.functions.rva[fid])
            pairs = {key: (rvas[0], news[key][0]) for key, rvas in olds.items()
                     if key and len(rvas) == 1 and len(news.get(key, ())) == 1}
            moved = [u for _t, u in sorted(pairs.values())]
            self._told[h1] = _Told(olds.keys(), news.keys(), pairs, moved == sorted(moved))
        return self._told[h1]

    def _names_of_look_alikes(self, side: str, h1: int | None) -> dict[frozenset, list[int]]:
        """What the functions of one image with this masked body name -> these functions in address order."""
        if (side, h1) not in self._named_by:
            named = self._named_by[(side, h1)] = defaultdict(list)
            for fid in self._look_alikes_of(side, h1):
                named[frozenset(self._names(side, fid).items())].append(fid)
        return self._named_by[(side, h1)]

    def _look_alikes_of(self, side: str, h1: int | None) -> list[int]:
        """The functions of one image with this masked body, in address order."""
        if side not in self._bodies:
            table = (self.older if side == 'older' else self.newer).functions
            self.budget.tick(table.n)
            bodies = self._bodies[side] = defaultdict(list)
            for fid in range(table.n):
                bodies[table.get('h1', fid)].append(fid)
        return self._bodies[side].get(h1, [])

    def undecided(self, t: int, u: int, voter: Voter | None) -> bool:
        """Whether t became u is unknown to `voter`, neither equal nor changed: their matched pair is no
        evidence for it, or they are look-alikes and the pair of one of them says nothing about others
        (`_no_rival`), or no more is known than that their bytes are equal (`_may_be_one`); and no other rule
        decides."""
        return ((self._leaves_open(t, u, voter) or self._may_be_one(t, u, voter))
                and self.function_state(t, u, voter) == UNMAPPED)

    def _may_be_one(self, t: int, u: int, voter: Voter | None) -> bool:
        """Two functions with equal bytes and no matched row that rule 5(iv) would map, if what their bytes do
        not say did not tell that t is not u, or leave open whether it is (`_cases_open`)."""
        return self._meant(t, u, voter) and self._cases_open(t, u)

    def _meant(self, t: int, u: int, voter: Voter | None) -> bool:
        """Of two functions without a matched row, u is the one that stands where t stood, or that the callers
        other than `voter` call instead of t."""
        if t == u:
            return not self._called_elsewhere(t, voter)
        # A function that still stands where it stood can be the one that is meant.
        return not self._in_place(t) and not self._in_place(u) and self._bidirectional('fn', t, u, voter)

    def _leaves_open(self, t: int, u: int, voter: Voter | None, checking: bool = False) -> bool:
        """The rows of the two, or of the functions that they jump to, do not say whether t became u."""
        return any(self._no_evidence((x, y), voter, checking) or self._same_h1(x, y) and any(
                       self._not_known(row, True) if checking else self._no_rival(row)
                       for row in self._rows(x, y))
                   for x, y in self.stands_for(t, u))

    def has_row(self, t: int, u: int, voter: Voter | None) -> bool:
        """A matched row pairs the two, whatever it is worth, and it does not rest on a call of `voter` alone."""
        return self.pair_old.get(t) == u and (voter is None or self._resting.get((t, u)) != voter)

    def _rows(self, t: int, u: int) -> set[Voter]:
        """The matched pairs of the two functions: one when they are a pair, none when neither has a row."""
        rows = {(t, self.pair_old.get(t)), (self.pair_new.get(u), u)}
        return {row for row in rows if None not in row}

    def any_undecided(self, olds: Set[int], news: Set[int], voter: Voter | None) -> bool:
        """Some function of `olds` is `undecided` against one of `news`. Only the few look-alikes are
        compared, and a function without a matched row with the few that can be meant by it (`_meant`)."""
        if self.identical:
            return False
        left, right = olds & self._doubtful[0], news & self._doubtful[1]
        return any(self.undecided(t, u, voter) for some_old, some_new in ((left, news), (olds, right))
                   for t in sorted(some_old) for u in sorted(some_new)) or any(
            self.undecided(t, u, voter) for t in sorted(olds - self.pair_old.keys())
            for u in sorted(news & ({t} | self._partners('o', 'fn', t).keys())))

    def stands_for(self, t: int, u: int) -> list[Voter]:
        """The two functions, then what they jump to: a pure jump thunk stands for its target."""
        return [(t, u), *self._jump_to(t, u)]

    def unpaired_look_alikes(self, t: int, u: int, voter: Voter | None) -> bool:
        """The same masked code, no matched row holds either of them, and nothing says that one of them is a
        third function: one with the same bytes that stands where it stood, or that the other callers call.
        Neither does when u stands just where t went if it moved with a function beside it: then t may be u,
        and the callers that say otherwise may be the ones that were changed."""
        if not self._same_h1(t, u) or self._rows(t, u):
            return False
        return (self._moved_along(t, u) or self._meant(t, u, voter)
                or not self._is_a_third('older', t, u, voter) and not self._is_a_third('newer', u, t, voter))

    def _is_a_third(self, side: str, rva: int, other: int, voter: Voter | None) -> bool:
        """Whether rule 5(iv) maps the function at `rva` to another one than `other`: the one at its own address, or
        the consensus of all callers. That is one function at most, so the votes need no walk for each caller."""
        mate = rva
        if rva == other or not self._in_place(rva):
            mate, voter = self._consensus(side[0], 'fn', rva), None
        return (mate not in (None, other)
                and self.function_state(*((rva, mate) if side == 'older' else (mate, rva)), voter) == MAPPED)

    def _moved_along(self, t: int, u: int) -> bool:
        """u stands as far behind t as one of the functions beside them moved."""
        if self._beside is None:
            self.budget.tick(len(self.pair_old))
            self._beside = _Layout({pair for pair in self.pair_old.items() if pair not in self._derived})
        return u - t in self._beside.beside((t, t), (u, u))

    def _same_h1(self, t: int, u: int) -> bool:
        fo, fn = self._function('older', t), self._function('newer', u)
        if fo is None or fn is None:
            return False
        h1 = self.older.functions.get('h1', fo)
        return h1 is not None and h1 == self.newer.functions.get('h1', fn)

    def _no_evidence(self, pair: Voter, voter: Voter | None, checking: bool = False) -> bool:
        """Nobody may rely on the pair, or not `voter`: it is the only one that the pair rests on."""
        return self._not_known(pair, checking) or (
            voter is not None and pair not in self._proven and self._resting.get(pair) == voter)

    def _not_known(self, pair: Voter, checking: bool = False) -> bool:
        """Two look-alikes of which nothing proves that they are the same function, and somebody contradicts
        it. While look-alike pairs are being checked (`checking`), every one that is not proven yet."""
        if checking:
            return pair in self._derived and pair not in self._proven
        return (self._says_nothing(pair) or pair in self._leaning
                or pair in self._disputed and pair not in self._proven)

    def _says_nothing(self, pair: Voter) -> bool:
        """Not known, and a call of only one of the two is not known to be a change either."""
        return pair in self._refuted or pair in self._denied

    def _no_rival(self, pair: Voter) -> bool:
        """A call of only one of the two is not known to be a change: nothing is known about the pair, or it
        was read off one call and nothing else supports it."""
        return self._says_nothing(pair) or pair in self._resting and pair not in self._proven

    # --- votes -----------------------------------------------------------------------------------------------------------

    def _collect_votes(self, budget: Budget) -> None:
        """Rule 2: matched pairs with equal `h1` are aligned by their reference lists; each aligned data or call
        reference votes for the pair of its targets."""
        calls: dict[Voter, set[Voter]] = {}
        jumps: dict[Voter, set[Voter]] = defaultdict(set)
        for o, n in sorted(self.pair_old.items()):
            budget.tick()
            for cls, t, u in self._votes_of(o, n, calls):
                self._votes.add(cls, t, u, (o, n))
                if cls == 'fn':
                    self._remember_call(t, u, (o, n))
                    jumps[(t, u)].add((o, n))
        self._add_votes_of_jumps(jumps)
        for caller, targets in calls.items():
            for t, u in targets:
                self._remember_call(t, u, caller)
        self._weigh_callers(calls)

    def _add_votes_of_jumps(self, called: Mapping[Voter, set[Voter]]) -> None:
        """A pure jump thunk without a matched row votes for what it leads to like one with a row: once, however many
        functions call it, or one changed jump would be a majority. `called`: the function pairs that got votes, with
        their voters. The vote of a thunk that one function alone calls is that function's own. All its callers
        together only contradict (`_called_elsewhere`)."""
        reached = dict(called)
        for _ in range(MAX_THUNK_DEPTH):
            farther: dict[Voter, set[Voter]] = defaultdict(set)
            behind: dict[Voter, set[Voter]] = defaultdict(set)
            for thunk, voters in sorted(called.items()):
                self.budget.tick(1 + len(reached[thunk]))
                for pair in self._jump_to(*thunk)[:1]:
                    if pair[0] in self.pair_old or pair[1] in self.pair_new:
                        continue
                    voter = thunk if len(voters) > 1 else min(voters)
                    if voter is thunk:
                        self._callers_of_jump[thunk] = voters
                    farther[pair].add(voter)
                    behind[pair] |= reached[thunk]
                    if ('fn', *pair) not in self._votes.of.get(voter, ()):
                        self._votes.add('fn', *pair, voter)
            for pair, callers in sorted(behind.items()):
                for caller in sorted(callers):
                    if not {('fn', *pair), ('jump', *pair)} & self._votes.of.get(caller, set()):
                        self._votes.add('jump', *pair, caller)
            called, reached = farther, behind

    def _and_jumps(self, voters: Set[Voter]) -> set[Voter]:
        """These voters and the thunks that nobody else calls."""
        out = set(voters)
        for _ in range(MAX_THUNK_DEPTH):
            more = {thunk for thunk, callers in self._callers_of_jump.items() if thunk not in out and callers <= out}
            if not more:
                break
            out |= more
        return out

    def _votes_of(self, o: int, n: int,
                  calls: dict[Voter, set[Voter]] | None = None) -> list[tuple[str, int, int]]:
        """What the pair (o, n) votes for, sorted; the calls that are no votes are added to `calls`."""
        old_rvas, new_rvas = self.older.functions.rva_to_fid, self.newer.functions.rva_to_fid
        if not self._same_h1(o, n):
            return []
        refs_old, refs_new = self.older.refs(old_rvas[o]), self.newer.refs(new_rvas[n])
        if len(refs_old) != len(refs_new) or any((a.opi, a.kind) != (b.opi, b.kind)
                                                 for a, b in zip(refs_old, refs_new, strict=True)):
            return []
        seen: set[tuple[str, int, int]] = set()
        for a, b in zip(refs_old, refs_new, strict=True):
            if a.target is None or b.target is None:
                continue
            if a.kind == 'data':
                seen.add(('data', a.target, b.target))
            elif a.kind == 'code' and a.target in old_rvas and b.target in new_rvas and \
                    a.target not in self.pair_old and b.target not in self.pair_new:
                seen.add(('fn', a.target, b.target))        # rule 2: neither target is in a pair (A-30, p11)
            elif a.kind == 'code' and calls is not None:
                calls.setdefault((o, n), set()).add((a.target, b.target))
        return sorted(seen)

    # --- consensus (rule 3, A-30) --------------------------------------------------------------------------------------------
    # `side` is 'o' (an older datum x and its newer partners) or 'n' (the converse). Everything here is cached per datum
    # (or per datum pair), so judging every row costs O(votes) in all, not O(voters x partners) (review finding 3).

    def _incomplete(self, side: str, cls: str, x: int) -> bool:
        return x in (self._votes.incomplete_old if side == 'o' else self._votes.incomplete_new)[cls]

    def _partners(self, side: str, cls: str, x: int) -> dict[int, int]:
        """Voters per partner of x (full tables)."""
        return (self._votes.by_old if side == 'o' else self._votes.by_new)[cls].get(x) or {}

    def _against(self, side: str, cls: str, x: int, y: int) -> int:
        """The voters that pair x with another one than y."""
        partners = self._partners(side, cls, x)
        return sum(partners.values()) - partners.get(y, 0)

    def _votes_for(self, cls: str, t: int, u: int) -> int:
        return self._votes.count.get((cls, t, u), 0)

    def _raw(self, side: str, cls: str, x: int) -> int | None:
        """The raw consensus: a strict majority of >= 2 voters, none for an incomplete datum."""
        key = ('raw', side, cls, x)
        if key not in self._consensus_cache:
            self._consensus_cache[key] = None if self._incomplete(side, cls, x) else \
                _Votes.majority(self._partners(side, cls, x))
        return self._consensus_cache[key]

    def _blocked(self, side: str, cls: str, x: int, y: int, judge: TargetMap | None = None) -> bool:
        """Rule 3 on the full tables, for consensus(x) = y. y incomplete blocks (the claims of its dropped pairs are
        unknown). A competing claim (x', y), x' != x, is explained when x' has a raw consensus y' other than y AND x
        itself casts no vote for y' (an explanation contested by the datum under judgment is void: a swap). An
        unexplained claim blocks when it has >= 2 voters, or with any number of voters when it is stationary (x' == y,
        the same address on both sides); an incomplete x' always blocks. A single moved dissenting vote never
        blocks. With a `judge` (the map whose `_all` this is) the raw consensus y' is that of its votes, and
        it must outnumber what all votes say: votes that support nothing explain nothing but contradict."""
        judge = judge or self
        key = (side, cls, x, y)
        if key in self._blocked_cache:
            return self._blocked_cache[key]
        self.work['blocked'] += 1
        other = 'n' if side == 'o' else 'o'
        blocked = self._incomplete(other, cls, y)
        if not blocked:
            for x2, count in sorted(self._partners(other, cls, y).items()):
                if x2 == x:
                    continue
                if self._incomplete(side, cls, x2):
                    blocked = True
                    break
                y2 = judge._raw(side, cls, x2)
                vote = (cls, x, y2) if side == 'o' else (cls, y2, x)
                explained = (y2 is not None and y2 != y and self._votes.count.get(vote, 0) == 0
                             and judge._partners(side, cls, x2)[y2] > self._against(side, cls, x2, y2))
                if not explained and (count >= 2 or x2 == y):
                    blocked = True
                    break
        self._blocked_cache[key] = blocked
        return blocked

    def _agreed(self, side: str, cls: str, x: int) -> int | None:
        """The rule-3 consensus of x on the full tables: its raw consensus y unless a competing claim blocks it."""
        y = self._raw(side, cls, x)
        return None if y is None or self._blocked(side, cls, x, y) else y

    def _consensus(self, side: str, cls: str, x: int) -> int | None:
        """The same, unless the votes that support nothing contradict it."""
        key = ('cons', side, cls, x)
        if key not in self._consensus_cache:
            y = self._agreed(side, cls, x)
            if y is not None and self._contradicted(side, cls, x, y, self._partners(side, cls, x)[y]):
                y = None
            self._consensus_cache[key] = y
        return self._consensus_cache[key]

    def _contradicted(self, side: str, cls: str, x: int, y: int, support: int,
                      voter: Voter | None = None) -> bool:
        """The votes that support nothing (`_use`) contradict that y is the partner of x, for which `support`
        voters stand: with those votes as many voters (other than `voter`, an explained dissent ignored) say
        otherwise, or a competing claim blocks y."""
        everybody = self._all
        if everybody is None:
            return False
        other = 'n' if side == 'o' else 'o'
        if len(everybody._partners(side, cls, x)) == 1 == len(everybody._partners(other, cls, y)):
            return everybody._incomplete(side, cls, x) or everybody._incomplete(other, cls, y)
        if voter is None:
            against = everybody._against(side, cls, x, y)
        else:
            against, ignored = everybody._filtered(side, cls, x, self)
            own = everybody._own_partners(voter, side, cls, x)
            against -= sum(votes for p, votes in own.items() if p != y and p not in ignored)
            against -= 0 if y in ignored else everybody._partners(side, cls, x).get(y, 0)
        return (support <= against or everybody._incomplete(side, cls, x)
                or everybody._blocked(side, cls, x, y, self))

    def _filtered(self, side: str, cls: str, x: int,
                  judge: TargetMap | None = None) -> tuple[int, frozenset[int]]:
        """Rule 4(b), once per datum: the total of the votes of x that count, and the partners whose votes are an
        explained dissent (a partner with a full-table consensus other than x, that of `judge` if there is
        one, see `_blocked`), which are ignored."""
        key = (side, cls, x)
        if key not in self._filtered_cache:
            self.work['filtered'] += 1
            other = 'n' if side == 'o' else 'o'
            ignored = frozenset(p for p in self._partners(side, cls, x)
                                if (judge or self)._consensus(other, cls, p) not in (None, x))
            total = sum(c for p, c in self._partners(side, cls, x).items() if p not in ignored)
            self._filtered_cache[key] = (total, ignored)
        return self._filtered_cache[key]

    def _own_partners(self, voter: Voter, side: str, cls: str, x: int) -> Mapping[int, int]:
        """The partners of x that `voter` itself voted for, with the number of its votes (indexed once per
        voter): one, and one more for each look-alike pair that hangs on the same row (`_hang_on`)."""
        top = self._top.get(voter, voter)
        index = self._own_index.get(top)
        if index is None:
            index = self._own_index[top] = {}
            for one in (top, *self._hanging.get(top, ())):
                for cls_, t, u in self._votes.of.get(one, ()):
                    index.setdefault(('o', cls_, t), Counter())[u] += 1
                    index.setdefault(('n', cls_, u), Counter())[t] += 1
        return index.get((side, cls, x), {})

    def _others_agree(self, side: str, cls: str, x: int, y: int, voter: Voter) -> bool:
        """Rule 4(b) for one direction, O(the voter's own partners of x) after the per-datum tables: at least two voters
        for y in all (the voter's own vote counts toward that floor), y the strict majority of the voters of x OTHER
        than `voter` (an explained dissent ignored, y itself always counted), and no competing claim blocks y."""
        if self._incomplete(side, cls, x):
            return False
        total, ignored = self._filtered(side, cls, x)
        count = self._partners(side, cls, x).get(y, 0)
        if y in ignored:
            total += count                                       # y itself always counts
        own = self._own_partners(voter, side, cls, x)
        others_y = count - own.get(y, 0)
        others_total = total - sum(votes for p, votes in own.items() if p == y or p not in ignored)
        # Its own vote counts toward the floor: a silent voter has none in the table and needs one other
        # voter, but a disputed pair needs two.
        floor = 1 if voter in self._silent and voter not in self._disputed else 2
        return (count >= floor and others_y >= 1 and others_y * 2 > others_total
                and not self._blocked(side, cls, x, y)
                and not self._contradicted(side, cls, x, y, others_y, voter))

    def _bidirectional(self, cls: str, t: int, u: int, voter: Voter | None = None) -> bool:
        """consensus(t) = u and consensus(u) = t: on the full tables without `voter`, else over the other voters (rule
        4(b), A-30)."""
        if voter is None:
            return self._consensus('o', cls, t) == u and self._consensus('n', cls, u) == t
        if voter in self._unsupported:
            return False
        return self._others_agree('o', cls, t, u, voter) and self._others_agree('n', cls, u, t, voter)

    def _voted_by_others(self, voters: set[Voter] | None, voter: Voter | None) -> bool:
        return bool(voters) and bool(voters - {voter})

    # --- function targets ---------------------------------------------------------------------------------------------------

    def _with_thunks(self, side: str, rvas: set[int]) -> frozenset[int]:
        """These functions and the thunks that lead to them."""
        if rvas:
            table = (self.older if side == 'older' else self.newer).functions
            self.budget.tick(table.n)
            leads = {rva: self.thunk_target(side, rva) for rva, fid in table.rva_to_fid.items()
                     if table.get('kind', fid) == KIND_THUNK}
            for _ in range(MAX_THUNK_DEPTH):
                rvas = rvas | {rva for rva, target in leads.items() if target in rvas}
        return frozenset(rvas)

    def _function(self, side: str, rva: int) -> int | None:
        return (self.older if side == 'older' else self.newer).functions.rva_to_fid.get(rva)

    def is_entry(self, side: str, rva: int) -> bool:
        return self._function(side, rva) is not None

    def import_key(self, side: str, rva: int) -> str | None:
        fid = self._function(side, rva)
        return None if fid is None else (self.older if side == 'older' else self.newer).functions.import_key[fid]

    def function_name(self, side: str, rva: int) -> str | None:
        """The real symbol of a function (imported or user defined), never a default `FUN_` label."""
        fid = self._function(side, rva)
        table = (self.older if side == 'older' else self.newer).functions
        real = schema.NAME_SRC_CODES['IMPORTED'], schema.NAME_SRC_CODES['USER_DEFINED']
        if fid is None or table.get('name_src', fid) not in real:
            return None
        return table.name[fid]

    def target_name(self, side: str, cls: str, value: int | str | None) -> str | None:
        """The import key or the real symbol of a function (`cls` `fn`); a datum has no name in the IR."""
        if cls != 'fn' or not isinstance(value, int):
            return value if isinstance(value, str) else None
        return self.import_key(side, value) or self.function_name(side, value)

    def counterpart(self, side: str, cls: str, value: int | str | None) -> int | None:
        """The address that a function (`fn`) or a datum (`data`) has in the other build, None when it is not known."""
        if not isinstance(value, int):
            return None
        if cls == 'data':
            return self._consensus(side[0], 'data', value)
        other = (self.pair_old if side == 'older' else self.pair_new).get(value)
        pair = (value, other) if side == 'older' else (other, value)
        return None if other is None or self._no_rival(pair) else other

    def thunk_target(self, side: str, rva: int) -> int | None:
        fid = self._function(side, rva)
        if fid is None:
            return None
        table = (self.older if side == 'older' else self.newer).functions
        return table.get('thunk_target', fid) if table.get('kind', fid) == KIND_THUNK else None

    def _h0(self, side: str, rva: int) -> int | None:
        fid = self._function(side, rva)
        return None if fid is None else (self.older if side == 'older' else self.newer).functions.get('h0', fid)

    def function_state(self, t: int | None, u: int | None, voter: Voter | None = None, _depth: int = 0,
                       checking: bool = False) -> str:
        if t is None or u is None:
            return UNMAPPED                                      # an unresolved target is no evidence either way
        if self.identical:
            return MAPPED if t == u else CONFLICT
        if self.pair_old.get(t) == u and not self._no_evidence((t, u), voter, checking):
            return MAPPED
        key_old, key_new = self.import_key('older', t), self.import_key('newer', u)
        if key_old is not None and key_new is not None:
            return MAPPED if key_old == key_new else CONFLICT
        ends = self._jump_to(t, u) if _depth < MAX_THUNK_DEPTH else []
        rivals = self._rows(t, u) - {(t, u)}
        if ends:                                                 # a thunk stands for its target
            state = self.function_state(*ends[0], voter, _depth + 1, checking)
            if not checking and (self._same_code(*ends[-1]) if state == UNMAPPED
                                 else self._only_jumps_doubted(t, u, *ends[0])):
                return UNMAPPED                                  # two copies of one function, or not known
            if state != UNMAPPED:
                return state
            if any(self._rows(*pair) for pair in ends):
                # Whether the matched targets are the same is not known, and that the jumps look alike does
                # not say it: only a row that does not rest on their look says that these are two others.
                return UNMAPPED if all(self._not_known(pair, True) for pair in rivals) else CONFLICT
        known = {pair for pair in rivals
                 if not (self._not_known(pair, True) if checking else self._no_rival(pair))}
        if known and (known == rivals or not known <= self._uncalled - self._proven):
            if not checking and self._same_code(t, u):
                return UNMAPPED                                  # another copy of the same function
            return CONFLICT                                      # a matched row pairs one of them with another function
        if key_old is not None or key_new is not None:
            return UNMAPPED                                      # an import against a function: no evidence
        if rivals or self._not_known((t, u), checking):
            return UNMAPPED                                      # which look-alike is meant is not known
        h0 = self._h0('older', t)
        if h0 is None or h0 != self._h0('newer', u):
            return UNMAPPED
        same = self._meant(t, u, voter) and not self._refer_to_others(t, u, _depth, checking)
        return MAPPED if same else UNMAPPED

    def _jump_to(self, t: int, u: int) -> list[Voter]:
        """A pure jump thunk stands for its target: what t and u stand for, one jump farther each time (an
        import stub is the end of the chain). Empty when neither of them is a thunk."""
        found: list[Voter] = []
        while len(found) < MAX_THUNK_DEPTH:
            old = self.thunk_target('older', t) if self.import_key('older', t) is None else None
            new = self.thunk_target('newer', u) if self.import_key('newer', u) is None else None
            if old is None and new is None:
                break
            t, u = t if old is None else old, u if new is None else new
            found.append((t, u))
        return found

    def _only_jumps_doubted(self, t: int, u: int, target_old: int, target_new: int) -> bool:
        """Two thunks of which a row is evidence for nobody, while the rows of their targets are not proven
        and nobody else contradicts them: those who contradict the thunks mean the targets."""
        rows = self._rows(target_old, target_new)
        return (any(map(self._says_nothing, self._rows(t, u)))
                and bool(rows) and all(self._not_known(row, True) for row in rows))

    def _refer_to_others(self, t: int, u: int, depth: int, checking: bool) -> bool:
        """Two functions with the same bytes and no matched row are not known to be the same function when
        they read, call or name two different things, or look-alikes of which it is not known whether they are
        the same, or when a case of a `switch` or a computed call is not known to lead to the same place
        (`_leads_elsewhere` when that is a function). Computed once per depth and state of the votes, so many
        callers of large functions cost no more."""
        if depth >= MAX_THUNK_DEPTH:
            return False
        key = (t, u, depth, checking)
        if key not in self._others_cache:
            self._others_cache[key] = self._cases(t, u)[1] != MAPPED or any(
                self.data_state(x, y) == CONFLICT if kind == 'data'
                else kind == 'case' and self._leads_elsewhere(x, y, u - t, depth + 1, checking)
                or self._calls_others(x, y, depth + 1, checking)
                for kind, x, y in self._shared_references(t, u))
        return self._others_cache[key]

    def _leads_elsewhere(self, t: int, u: int, moved: int, depth: int, checking: bool) -> bool:
        """The same case of a `switch`, or the same computed call, in two functions, of which the second one
        stands `moved` behind the first one, leads to two functions that are not known to be the same. Equal
        bytes say that what a function calls by address moved just as far as the function. Where a case leads
        is not in its bytes, so this has to be seen."""
        return u - t != moved and self.function_state(t, u, None, depth, checking) != MAPPED

    def _cases(self, t: int, u: int) -> tuple[frozenset[Voter], str]:
        """What two functions with the same code lead to, as far as their bytes do not say it. The functions
        that the same entries of their jump tables, or the same computed calls, lead to, and what everything
        else says: that the two are not the same (`conflict`), or that this is not known (05 s2.5)."""
        if (t, u) not in self._cases_cache:
            old, at_old, calls_old = self._cases_of('older', t)
            new, at_new, calls_new = self._cases_of('newer', u)
            places, whole = paired_cases(old, new)
            self.budget.tick(1 + len(places) + len(calls_old) + len(calls_new))
            led, states = self._computed_calls(t, u, calls_old, calls_new)
            states |= {MAPPED if whole else UNMAPPED, self._names_state(t, u)}
            for a, b in places:
                entries = self.is_entry('older', a), self.is_entry('newer', b)
                if all(entries) and (a, b) != (t, u):
                    led.add((a, b))
                elif at_old.sizes != at_new.sizes and not any(entries):
                    states.add(UNMAPPED)                         # the numbers of their parts say nothing
                elif not self.same_place(at_old, at_new, a, b):
                    states.add(CONFLICT)
            if not one_to_one(led):
                states.add(CONFLICT)
            self._cases_cache[t, u] = frozenset(led), next(
                state for state in (CONFLICT, UNMAPPED, MAPPED) if state in states)
        return self._cases_cache[t, u]

    def _computed_calls(self, t: int, u: int, old: Sequence[Callee],
                        new: Sequence[Callee]) -> tuple[set[Voter], set[str]]:
        """The pairs of functions that the same calls of two functions with the same code lead to, without
        those that stand in the code, and what the other calls say. `old` and `new` are those of
        `_cases_of`."""
        if len(old) != len(new):
            return set(), {UNMAPPED}                             # one build alone knows where a jump goes
        led = {(a, b) for a, b in zip(old, new, strict=True) if isinstance(a, int) and isinstance(b, int)}
        states = {CONFLICT if isinstance(a, str) and isinstance(b, str) else UNMAPPED
                  for a, b in zip(old, new, strict=True) if a != b and (a, b) not in led}
        if led:
            refs = self.older.refs(self._function('older', t)), self.newer.refs(self._function('newer', u))
            self.budget.tick(sum(map(len, refs)))
            led -= {(a.target, b.target) for a, b in zip(*refs, strict=False) if a.kind == b.kind == 'code'}
            led.discard((t, u))
        return led, states

    def _names_state(self, t: int, u: int) -> str:
        """What the imports and the strings say that two functions with the same code use at the same place.
        An import that one build alone knows is not known; a string that Ghidra defined in one build alone
        says nothing."""
        old = self._names('older', self._function('older', t))
        new = self._names('newer', self._function('newer', u))
        if any(old[operand] != new[operand] for operand in old.keys() & new.keys()):
            return CONFLICT
        return UNMAPPED if any(opi >= 0 for _, opi in old.keys() ^ new.keys()) else MAPPED

    def _cases_of(self, side: str, rva: int) -> tuple[Leads, Places | None, tuple[Callee, ...]]:
        """What the IR holds about the cases of a function, and where its calls lead, in order. A jump that
        has a table is no call. Read once. How many targets Ghidra listed for a jump does not say whether it
        has any (03 s12.10)."""
        if (side, rva) not in self._cases_read:
            reader, fid = self.older if side == 'older' else self.newer, self._function(side, rva)
            blocks, calls = reader.blocks(fid), reader.calls(fid)
            self.budget.tick(1 + len(blocks) + len(calls))
            leads, places = Leads([], True, {}, {}, True), None  # no jump that has a table or several targets
            if len({call.site for call in calls}) < len(calls) or any(
                    block.tables is not None or any(kind == 'switch' for _, kind in block.succ)
                    for block in blocks):
                kept = (side, rva) in self._leads_cache
                leads, places = self._leads(side, rva)
                leads = leads._replace(rows=[])
                if not kept:                                     # as long as the code, and read for this only
                    del self._leads_cache[side, rva]
            switches = [range(b.rva, b.rva + b.size) for b in blocks if b.tables is not None]
            self._cases_read[side, rva] = leads, places, tuple(
                call.import_key if call.callee is None else reader.functions.get('rva', call.callee)
                for call in calls if call.kind == 'call' or not any(call.site in block for block in switches))
        return self._cases_read[side, rva]

    def _cases_open(self, t: int, u: int, depth: int = 0) -> bool:
        """Two functions with the same bytes and no matched row: what the bytes do not say (`_cases`) is
        another thing, or is not known to be the same one, in these two or in two such functions that they
        call. So is what a row says that leaves it open, and a jump that lies too deep to be followed."""
        h0 = self._h0('older', t)
        if self._rows(t, u):
            return False
        if depth >= MAX_THUNK_DEPTH:
            return bool(self._jump_to(t, u))
        if h0 is None or h0 != self._h0('newer', u):
            return False
        key = (t, u, depth)
        if key not in self._open_cache:
            led, state = self._cases(t, u)
            self._open_cache[key] = (
                state != MAPPED
                or any(self.function_state(x, y, None, depth + 1) != MAPPED for x, y in sorted(led))
                or any(kind != 'data' and (self._leaves_open(x, y, None) or self._cases_open(x, y, depth + 1))
                       for kind, x, y in self._shared_references(t, u)))
        return self._open_cache[key]

    def _calls_others(self, t: int, u: int, depth: int, checking: bool) -> bool:
        state = self.function_state(t, u, None, depth, checking)
        if state != UNMAPPED:
            return state == CONFLICT
        return (t == u or self._h0('older', t) != self._h0('newer', u)       # another function, or it was edited
                or self._leaves_open(t, u, None, checking)
                or self._refer_to_others(t, u, depth, checking))

    def _called_elsewhere(self, rva: int, voter: Voter | None) -> bool:
        """Of the matched callers other than `voter` that call this address on one of the two sides, at least
        as many call a look-alike of it on the other side as call the same address: another function may stand
        there now. A jump thunk is one of these callers. It is enough when that holds with the functions behind it
        counted too: the thunk stayed, and it may be the direct calls that were changed."""
        for side in 'on':
            elsewhere = here = 0
            for cls in ('fn', 'jump'):
                partners, own = self._partners(side, cls, rva), self._own_partners(voter, side, cls, rva)
                if (side, cls, rva) not in self._elsewhere:
                    self.budget.tick(1 + len(partners))
                    self._elsewhere[side, cls, rva] = self._votes_elsewhere(side, rva, partners)
                elsewhere += self._elsewhere[side, cls, rva] - self._votes_elsewhere(side, rva, own)
                here += partners.get(rva, 0) - own.get(rva, 0)
                if elsewhere and elsewhere >= here:
                    return True
        return False

    def _votes_elsewhere(self, side: str, rva: int, partners: Mapping[int, int]) -> int:
        """How many of these votes go to a look-alike at another address."""
        return sum(count for p, count in partners.items()
                   if p != rva and self._same_h1(*((rva, p) if side == 'o' else (p, rva))))

    # --- data targets -------------------------------------------------------------------------------------------------------

    def _section(self, side: str, rva: int) -> Section | None:
        sections = self.sections[side]
        index = bisect_right([s[0] for s in sections], rva) - 1
        return sections[index] if index >= 0 and rva < sections[index][1] else None

    def _string_index(self) -> dict[str, dict[str, set[int]]]:
        """sha -> targets of the defined strings per side (built once; uniqueness is global, not per pair)."""
        if self._strings is None:
            self._strings = {'older': self._string_targets(self.older, self.budget),
                             'newer': self._string_targets(self.newer, self.budget)}
        return self._strings

    @staticmethod
    def _string_targets(reader: IrReader, budget: Budget) -> dict[str, set[int]]:
        """O(image): it decodes every function that references a string, so it ticks the run's budget."""
        out: dict[str, set[int]] = defaultdict(set)
        for fid in range(reader.functions.n):
            budget.tick()
            rows = reader.strings(fid)
            if not rows:
                continue
            instructions = reader.instructions(fid)
            budget.tick(len(instructions))
            by_rva = {insn.rva: insn for insn in instructions}
            for row in rows:
                insn = by_rva.get(row.site)
                target = data_target(insn) if insn is not None else None
                if target is not None:
                    out[row.sha].add(target)
        return out

    def _confirmed_pairs(self) -> tuple[list[tuple[int, int]], list[int], list[tuple[int, int]], list[int]]:
        """(old datum, new datum) pairs with a bidirectional consensus (full tables), ascending by the old datum and by
        the new one, with their keys for bisection."""
        if self._confirmed is None:
            found = sorted((t, u) for t in self._votes.by_old['data']
                           if (u := self._consensus('o', 'data', t)) is not None and self._consensus('n', 'data', u) == t)
            by_new = sorted(found, key=lambda pair: (pair[1], pair[0]))
            self._confirmed = (found, [t for t, _ in found], by_new, [u for _, u in by_new])
        return self._confirmed

    def _region_shift(self, t: int, u: int, voter: Voter | None) -> bool:
        """Rule (c): no consensus and no vote from another function; the nearest confirmed pairs below and above t (in
        older order, within t's section) and below and above u (in newer order, within u's section) all sit in both
        sections and moved by the same displacement u - t (which keeps their order); at least one exists. Symmetric
        under swapping the images (A-30, p11)."""
        if t in self._votes.incomplete_old['data'] or u in self._votes.incomplete_new['data']:
            return False                                         # dropped votes: "nobody else voted" is unknown
        votes = self._votes if self._all is None else self._all._votes
        for cls_votes, datum in ((votes.voters_old, ('data', t)), (votes.voters_new, ('data', u))):
            if self._voted_by_others(cls_votes.get(datum), voter):
                return False
        section_old, section_new = self._section('older', t), self._section('newer', u)
        if section_old is None or section_new is None:
            return False
        by_old, olds, by_new, news = self._confirmed_pairs()
        neighbours: set[tuple[int, int]] = set()
        for ordered, keys, at, index, section in ((by_old, olds, t, 0, section_old), (by_new, news, u, 1, section_new)):
            position = bisect_left(keys, at)
            for candidate in (position - 1, position):
                if 0 <= candidate < len(ordered) and section[0] <= ordered[candidate][index] < section[1]:
                    neighbours.add(ordered[candidate])
        return bool(neighbours) and all(
            section_old[0] <= t_n < section_old[1] and section_new[0] <= u_n < section_new[1] and u_n - t_n == u - t
            for t_n, u_n in neighbours)

    def data_token(self, side: str, rva: int) -> str | None:
        """The token of the datum pair a data address belongs to (bidirectional consensus), else None: the same text
        on both sides, so equal pseudo-code stays equal and a swapped global changes it."""
        if self.identical:
            return f'@D:{rva:x}'
        if side == 'older':
            partner = self._consensus('o', 'data', rva)
            return None if partner is None or self._consensus('n', 'data', partner) != rva else f'@D:{rva:x}.{partner:x}'
        partner = self._consensus('n', 'data', rva)
        return None if partner is None or self._consensus('o', 'data', partner) != rva else f'@D:{partner:x}.{rva:x}'

    def data_state(self, t: int, u: int, voter: Voter | None = None,
                   shas: tuple[str | None, str | None] = (None, None)) -> str:
        if self.identical:
            return MAPPED if t == u else CONFLICT
        sha_old, sha_new = shas
        if sha_old is not None and sha_new is not None:
            if sha_old != sha_new:
                return STRING
            index = self._string_index()
            if len(index['older'].get(sha_old, ())) == 1 and len(index['newer'].get(sha_new, ())) == 1:
                return MAPPED
        header = [s[0] for s in (self.sections['older'][:1] + self.sections['newer'][:1])]
        if t == u and header and t < min(header):
            return MAPPED                                        # the PE header region does not shift
        cons_old, cons_new = self._consensus('o', 'data', t), self._consensus('n', 'data', u)
        if (cons_old is not None and cons_old != u) or (cons_new is not None and cons_new != t):
            if t == u and voter in self._refuted:
                return UNMAPPED                                  # it reads the same address as before
            return CONFLICT                                      # r is a dissenter of the full-table consensus
        if self._bidirectional('data', t, u, voter):
            return MAPPED                                        # the other functions agree, nothing competes
        if (cons_old is None and cons_new is None and voter not in self._unsupported
                and self._region_shift(t, u, voter)):
            return MAPPED
        return UNMAPPED
