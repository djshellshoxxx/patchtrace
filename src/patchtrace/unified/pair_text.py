"""Code text for one unified row, read from what the result stores (SPEC-31 07 s3 "code panes"). Qt-free.

Two channels per row, each an aligned `PairText` with one provenance line per side, or the reason it is unavailable:

- `decompiled`: the C text of the on-demand decompile (S3b), when the result carries the part `decomp.jsonl.gz`;
  lines are `{side, rva, status, code}`, the part is checked against its manifest digest before any line is used.
- `disassembly`: the Ghidra-produced instruction text (`ins.txt`) of the stored ProgramIR, one line per instruction with
  its RVA; the pairs come from the stored-IR alignment of `facts/align.py`, and a line diff pairs the lines that it
  leaves alone on both sides (a function that is too long to align is paired by position). A pair of lines is marked when
  its text differs or the change facts of the row list a change there; two strings (or two targets) that the instruction
  text cannot tell apart are named behind it, in the words of the facts. The notes count the listed changes that no
  marked line shows.

Nothing is fabricated: a side without a function, a function the IR does not hold, a sidecar without text, a failed
decompile and a result without decompiled text each say so. The readers are opened lazily, kept per IR key until
`close()`, and guarded by a lock because the panel loads on a worker thread.
"""
from __future__ import annotations

import hashlib
import json
import threading
from bisect import bisect_left
from collections import Counter
from collections.abc import Callable, Iterable, Sequence, Set
from dataclasses import dataclass, replace
from itertools import product
from pathlib import Path
from typing import NamedTuple

from ..alignment import diff_hunks
from ..gui.pair_text import PairHunk, PairText, align_pair
from . import store
from .contracts import ChangeFacts, Delta, IrRef, SideRef, strip_unsafe
from .facts.align import align, diff_tokens, family, patience_anchors, strict_token, weak_token
from .facts.fnview import FnView, view_of
from .facts.operands import NOTE, short, string_notes, string_row
from .ir.features import F_CALL, F_JUMP, is_direct_branch
from .ir.place import ir_dir
from .ir.reader import IrReader
from .limits import UnifiedError
from .pair_targets import (
    Functions,
    References,
    Targets,
    callee_text,
    is_call,
    known,
    line_targets,
    listed_callees,
    same_place,
    shared_data,
)
from .read_model import UnifiedRowView, UnifiedViewModel, records_for
from .read_text import RowRecord, clean

DECOMPILED, DISASSEMBLY = 'decompiled', 'disassembly'
CHANNELS = (DECOMPILED, DISASSEMBLY)
MAX_LINES = 4000
DECOMP_PART = store.DECOMP
NO_FUNCTION = 'No function on this side.'
NOT_STORED = 'Disassembly text is not stored for this function in the ProgramIR.'
NOT_IN_IR = 'This function is not in the stored ProgramIR.'
NO_IR = 'No ProgramIR is stored for this result.'
NO_RESULT = 'The result directory is not available.'
NO_DECOMP = ('Decompiled code is not stored in this result. Review pairs are decompiled on demand by Ghidra when '
             'extraction is configured.')
DECOMP_UNREADABLE = 'The stored decompiled text failed verification and is not shown.'
DECOMP_MISSING = 'The decompiler produced no text for this function.'
DECOMP_STATUS = {'timeout': 'The decompiler timed out on this function.',
                 'failed': 'The decompiler failed on this function.'}
NOT_ALIGNED = 'not aligned: a function is over 4,000 instructions or the IR has no instruction data for it'
NO_CHANGES, NO_MARKS = 'No changes', 'No marked changes'
NOT_SHOWN_EQUAL = 'no line is marked, but the change facts do not show this row as unchanged'
SAME_TEXT = 'lines marked although both sides read the same, because the change facts list a change there: {count}'
NOT_KNOWN = ('lines marked although both sides read the same, because nothing shows that they refer to the '
             'same code or data: {count}')
NOT_CONFIRMED = ('lines not marked that refer to a function, although nothing confirms that it is the same one '
                 'in both builds: {count}')
OMITTED = 'entries of the change facts that are not stored, so a line that reads the same can be unmarked: {count}'
NOT_AT_A_LINE = 'listed in the change facts, but at no marked line: {classes}'
READS_THE_SAME = ('listed as added or removed in the change facts, although every line of it reads the same on both sides: '
                  '{classes}')
FACTS_CAPPED = ('the change facts were not aligned in full (align-cap), so what they list as added or removed can be '
                'unchanged')
_BLOCKS = ('block-added', 'block-removed')
_DECOMP_KEYS = frozenset({'side', 'rva', 'status', 'code'})


@dataclass(frozen=True, slots=True)
class CodeChannel:
    """One kind of code text: `pair` and its per-side provenance lines, or None and the `reason` it is unavailable.
    `label` says what the text is; `notes` are honest limits (alignment skipped or capped, an empty side);
    `unmarked` is what may be said when the pair has no hunk."""
    channel: str
    label: str
    pair: PairText | None = None
    provenance: tuple[str, str] = ('', '')
    reason: str = ''
    notes: tuple[str, ...] = ()
    unmarked: str = NO_MARKS


@dataclass(frozen=True, slots=True)
class RowCode:
    decompiled: CodeChannel
    disassembly: CodeChannel

    def channel(self, name: str) -> CodeChannel:
        return self.decompiled if name == DECOMPILED else self.disassembly


@dataclass(frozen=True, slots=True)
class _Side:
    """One side of a pair: code lines, or a message in their place (`lines` empty). `keys` are what two lines are
    compared by when they differ from the shown text (the instruction without its address), one per line. `count` is
    the number of instruction lines, `cut` says that the function has more."""
    lines: tuple[str, ...] = ()
    message: str = ''
    keys: tuple[str, ...] = ()
    count: int = 0
    cut: bool = False

    def named(self, notes: dict[int, str]) -> _Side:
        """The same lines with `notes` (line index -> what the operand stands for) behind their text."""
        if not notes:
            return self
        lines, keys = (tuple(f'{text}{NOTE}{notes[k]}' if k in notes else text for k, text in enumerate(texts))
                       for texts in (self.lines, self.keys))
        return replace(self, lines=lines, keys=keys)


def _unavailable(channel: str, label: str, reason: str) -> CodeChannel:
    return CodeChannel(channel, label, reason=reason)


def _root(result_dir: Path) -> Path | None:
    """The project root of `runs/<run>/unified/results/<id16>`, or None for any other layout."""
    parents = result_dir.parents
    return parents[4] if len(parents) > 4 and parents[3].name == 'runs' and parents[1].name == 'unified' else None


def increasing_chain(pairs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The longest subsequence of `pairs` (sorted by the first index) whose second index also increases: blocks the
    alignment paired out of address order stay unmatched here, so a pane never has to cross its rows."""
    tails: list[int] = []
    links: list[int | None] = []
    ends: list[int] = []
    for position, (_, new) in enumerate(pairs):
        at = bisect_left(tails, new)
        links.append(ends[at - 1] if at else None)
        if at == len(tails):
            tails.append(new)
            ends.append(position)
        else:
            tails[at], ends[at] = new, position
    chain: list[tuple[int, int]] = []
    cursor = ends[-1] if ends else None
    while cursor is not None:
        chain.append(pairs[cursor])
        cursor = links[cursor]
    return chain[::-1]


def joined(pair: PairText) -> PairText:
    """Changed rows that follow each other are one change to walk to. Only the hunks are joined: a gap and a pair beside
    it keep their own rows, so the two lines of a pair stay side by side."""
    hunks: list[PairHunk] = []
    for hunk in pair.hunks:
        last = hunks[-1] if hunks else None
        if last is not None and last.start + last.length == hunk.start:
            operation = hunk.operation if hunk.operation == last.operation else 'replace'
            hunks[-1] = PairHunk(last.start, last.length + hunk.length, operation)
        else:
            hunks.append(hunk)
    return replace(pair, hunks=tuple(hunks))


def _region(i: int, j: int, i_end: int, j_end: int) -> tuple[str, int, int, int, int] | None:
    if i_end <= i and j_end <= j:
        return None
    return ('replace' if i_end > i and j_end > j else 'delete' if i_end > i else 'insert', i, i_end, j, j_end)


_Pairs = list[tuple[int, int]]              # (older line, newer line)
_Lines = tuple[Set[int], Set[int]]          # line indexes of the older and of the newer side
_NO_LINES: _Lines = (frozenset(), frozenset())


def ir_opcodes(old: Sequence[str], new: Sequence[str], anchors: Sequence[tuple[int, int]],
               changed: _Lines = _NO_LINES) -> list[tuple[str, int, int, int, int]]:
    """Half-open opcodes over the full instruction lines (NOPs included) from the lines that stand side by side: such a
    pair is `equal` when its text is the same and neither line is `changed` (the facts list a change there), `replace`
    otherwise. Whatever lies between two pairs is a gap on the side that has instructions there; no line in it has a
    counterpart, also when its text occurs on both sides."""
    ops: list[tuple[str, int, int, int, int]] = []
    i = j = 0
    for ai, aj in [*anchors, (len(old), len(new))]:
        if (gap := _region(i, j, ai, aj)) is not None:
            ops.append(gap)
        if ai < len(old) and aj < len(new):
            same = old[ai] == new[aj] and ai not in changed[0] and aj not in changed[1]
            ops.append(('equal' if same else 'replace', ai, ai + 1, aj, aj + 1))
        i, j = ai + 1, aj + 1
    return ops


class _Unknown:
    """The token of a line that refers to something unknown: it equals no other one."""

    def __repr__(self) -> str:
        return '?'


class LineTokens(NamedTuple):
    """What the lines of one side are compared by, one of each per line: its text; the same, but with what
    stands at its address in place of the address (`pair_targets`), which finds it again elsewhere; and the
    kind of instruction (05 s2.3). `unknown` are the calls of an unknown callee: their text says nothing about
    what belongs together."""
    text: Sequence
    named: Sequence
    strict: Sequence
    weak: Sequence
    unknown: Set[int] = frozenset()

    def read(self) -> Sequence:
        return [_Unknown() if k in self.unknown else text for k, text in enumerate(self.text)]


class _Found(NamedTuple):
    """Increasing (older line, newer line), and whether some lines were too many to compare."""
    pairs: list[tuple[int, int]]
    capped: bool


_Span = tuple[int, int, int, int]           # older start and end, newer start and end: half-open line ranges


def _tokens(view: FnView, texts: Sequence[str], targets: Sequence[Targets], data: Set[int]) -> LineTokens:
    named, strict, unknown = [], [], set()
    for k, (insn, text, found) in enumerate(zip(view.insns, texts, targets, strict=True)):
        if known(found, data):
            strict.append((strict_token(insn), found))
            named.append(strict[k] if found else text)
            continue
        named.append(_Unknown())
        if is_call(view, k):
            unknown.add(k)
        strict.append((strict_token(insn), named[k] if k in unknown else None))
    weak = [(family(insn.mnem), weak_token(insn)[1]) for insn in view.insns]
    return LineTokens(texts, named, strict, weak, unknown)


class LinePairs:
    """The lines of two functions that stand side by side.

    The pairs of the alignment come first (`by_line` are the others). It pairs a block as a whole or not at
    all, so what it leaves alone on both sides (cases of a switch that look alike, the second half of a block
    that a new check cuts in two) is paired here: first the lines that read the same, then the instructions of
    the same kind, so that a changed operand stands beside its counterpart. Unless `capped`, no line that
    reads the same is left alone on both sides between two pairs."""

    def __init__(self, old: LineTokens, new: LineTokens, aligned: Iterable[tuple[int, int]]) -> None:
        self.old, self.new = old, new
        self._ways = [(old.named, new.named), (old.read(), new.read())]
        if self._ways[0] == self._ways[1]:
            self._ways.pop()
        whole = 0, len(old.text), 0, len(new.text)
        known = increasing_chain(sorted(aligned))
        self.differ = [(i, j) for i, j in known if old.text[i] != new.text[j]]
        text = self._between([(i, j) for i, j in known if old.text[i] == new.text[j]], whole, self._same_text)
        kind = self._between(text.pairs, whole, self._same_kind)
        self.pairs, self.capped = kind.pairs, text.capped or kind.capped
        self.by_line = set(kind.pairs) - set(known)

    @staticmethod
    def _between(anchors: Iterable[tuple[int, int]], span: _Span, find: Callable[[_Span], _Found]) -> _Found:
        """The `anchors` and, between two of them, what `find` pairs there."""
        pairs: list[tuple[int, int]] = []
        capped = False
        i, end_i, j, end_j = span
        for ai, aj in [*anchors, (end_i, end_j)]:
            if i < ai and j < aj:
                found = find((i, ai, j, aj))
                pairs.extend(found.pairs)
                capped |= found.capped
            pairs.append((ai, aj))
            i, j = ai + 1, aj + 1
        return _Found(pairs[:-1], capped)

    @staticmethod
    def _diff(span: _Span, strict: tuple[Sequence, Sequence], weak: tuple[Sequence, Sequence]) -> _Found:
        i, end_i, j, end_j = span
        pairs, capped = diff_tokens(strict[0][i:end_i], strict[1][j:end_j], weak[0][i:end_i], weak[1][j:end_j])
        return _Found([(i + a, j + b) for a, b in pairs], capped)

    def _same_kind(self, span: _Span) -> _Found:
        return self._diff(span, (self.old.strict, self.new.strict), (self.old.weak, self.new.weak))

    def same(self, i: int, j: int) -> bool:
        """Two lines that read the same and are known to refer to the same."""
        return self.old.text[i] == self.new.text[j] and self.old.named[i] == self.new.named[j]

    def _may_be_same(self, i: int, j: int) -> bool:
        old, new = self.old.named[i], self.new.named[j]
        return self.old.text[i] == self.new.text[j] and (old == new or isinstance(old, _Unknown)
                                                         or isinstance(new, _Unknown))

    def _unmarked(self, found: _Found) -> list[tuple[int, int]]:
        return [(i, j) for i, j in found.pairs if self.same(i, j)]

    def _equal_lines(self, span: _Span) -> _Found:
        """A line diff. The lines that occur once on each side say what belongs together, by what they refer
        to or by their text: whichever leaves fewer lines marked, then whichever has more lines that may be
        the same."""
        i, end_i, j, end_j = span

        def found_by(way: tuple[Sequence, Sequence]) -> _Found:
            anchors = patience_anchors(way[0][i:end_i], way[1][j:end_j])
            return self._between([(i + a, j + b) for a, b in anchors], span,
                                 lambda part: self._diff(part, way, way))
        return max(map(found_by, self._ways), key=lambda way: (
            len(self._unmarked(way)), sum(self._may_be_same(*pair) for pair in way.pairs)))

    def _same_text(self, span: _Span) -> _Found:
        """What stands between two lines that the alignment pairs and that read the same: its pairs of two different
        lines, and the equal lines that it left alone. A new check cuts a block in two, the alignment pairs the check
        with the one at the end of the whole block, and the equal lines of the second half stand on both sides of that
        pair. The pairs of two different lines give way when more lines are unmarked without them. They stay when one
        side has no other line there (every operand changed), or when both lines of one of them would be unmarked."""
        i, end_i, j, end_j = span
        given = self.differ[bisect_left(self.differ, (i, j)):bisect_left(self.differ, (end_i, end_j))]
        found = self._between(given, span, self._equal_lines)
        if not given or len(given) in (end_i - i, end_j - j):
            return found
        other = self._equal_lines(span)
        unmarked = self._unmarked(other)
        olds, news = {a for a, _ in unmarked}, {b for _, b in unmarked}
        if len(unmarked) <= len(self._unmarked(found)) or any(a in olds and b in news for a, b in given):
            return found
        fits, ends = [], [(i - 1, j - 1), *other.pairs, (end_i, end_j)]
        for a, b in given:
            at = bisect_left(ends, (a, b))
            if ends[at - 1][0] < a < ends[at][0] and ends[at - 1][1] < b < ends[at][1]:
                fits.append((a, b))
        return _Found(sorted([*other.pairs, *fits]), other.capped)


def _by_position(old: Sequence[str], new: Sequence[str]) -> list[tuple[int, int]]:
    """Line k with line k, for instructions without an alignment: all of them when both sides have the same opcode at
    every line, else the equal ones at the start and, when both sides have as many, at the end."""
    size, even = min(len(old), len(new)), len(old) == len(new)
    if even and all(a.partition(' ')[0] == b.partition(' ')[0] for a, b in zip(old, new, strict=True)):
        return [(k, k) for k in range(size)]
    start, end = next((k for k in range(size) if old[k] != new[k]), size), size
    while even and end > start and old[end - 1] == new[end - 1]:
        end -= 1
    return [(k, k) for k in (*range(start), *range(end, size))]


def _line_of(view: FnView, delta: Delta, rva: int | None, text: str | None) -> int | None:
    """The shown instruction that one side of a C2 delta quotes. A delta of the block graph lies at the start of its
    block, which can be padding, and quotes the branch that ends it or the first instruction."""
    index = None if rva is None else view.index_of.get(rva)
    if index is None or delta.cls not in ('cfg', 'condition', *_BLOCKS):
        return index
    block = view.block_of[index]
    if view.blocks[block].rva == rva and view.block_kept[block]:
        end = view.terminator(block)
        if delta.cls not in _BLOCKS and end is not None and text == short(view.text(end)):
            return end
        index = view.block_kept[block][0]
    return index if text is not None and text.startswith(short(view.text(index))) else None     # else below the cut


def _lines_in_block(view: FnView, rva: int | None) -> range:
    """The shown lines of the block that starts at `rva`, padding included."""
    block = None if rva is None else view.block_start_ord(rva)
    return range(0) if block is None else range(bisect_left(view.block_of, block), bisect_left(view.block_of, block + 1))


def _leads_somewhere(view: FnView, index: int) -> bool:
    """A branch, or an instruction that refers to code: what a `cfg` delta can be about. The first instruction of a block
    that ends without a branch only stands for its block."""
    insn = view.insns[index]
    return is_direct_branch(insn.flow) or bool(insn.flags & F_JUMP) or (not insn.flags & F_CALL and any(
        row.kind == 'code' for opi in range(len(insn.ops)) for row in view.refs.get((index, opi), ())))


def _quoted(views: tuple[FnView, FnView], delta: Delta) -> tuple[int | None, ...]:
    """The older and the newer line that a C2 delta quotes, None where it quotes none or the line is not shown."""
    return tuple(_line_of(view, delta, rva, text) for view, rva, text in zip(
        views, (delta.older_rva, delta.newer_rva), (delta.old, delta.new), strict=True))


def _lines_of(views: tuple[FnView, FnView], delta: Delta) -> tuple[int | None, ...]:
    """The quoted lines when the delta is about them, and not about two blocks that end without a branch."""
    lines = _quoted(views, delta)
    if delta.cls == 'cfg' and not any(k is not None and _leads_somewhere(v, k) for v, k in zip(views, lines, strict=True)):
        return None, None
    return lines


def _listed(views: tuple[FnView, FnView], deltas: Iterable[Delta],
            anchors: Iterable[tuple[int, int]]) -> tuple[tuple[dict[int, str], ...], tuple[set[str], ...]]:
    """What the deltas say about the lines, per side: each line that C2 calls changed with the note behind its text (or
    an empty string), and the strings that changed, by digest. Several deltas can be about one jump: one for each of its
    tables that changed. Two lines that stand side by side are changed when one
    delta is about both. A line with a partner was neither added nor removed, whatever a delta about it alone says:
    facts that could not pair a block (L-27) list it as added and removed. C4 deltas lie at the entry of the function
    (`References` finds their lines) and C5 deltas at the first use of a value: neither names an instruction that
    changed."""
    said: tuple[dict[int, list[str]], ...] = ({}, {})
    strings: tuple[set[str], ...] = (set(), set())
    partner = dict(anchors)
    paired = partner.keys(), set(partner.values())
    for delta in deltas:
        if delta.cls == 'string':
            for own, view, rva in zip(strings, views, (delta.older_rva, delta.newer_rva), strict=True):
                own.update(row.sha for row in view.strings.get(rva, ()))
        lines = _lines_of(views, delta)
        together = None not in lines and partner.get(lines[0]) == lines[1]
        for side, (view, index, text) in enumerate(zip(views, lines, (delta.old, delta.new), strict=True)):
            if index is not None and delta.channel == 'C2' and (together or index not in paired[side]):
                plain = short(view.text(index)) + NOTE
                notes = said[side].setdefault(index, [])
                if text and text.startswith(plain) and text[len(plain):] not in notes:
                    notes.append(text[len(plain):])
    return tuple({index: _joined(notes) for index, notes in lines.items()} for lines in said), strings


def _joined(notes: list[str]) -> str:
    more = f', and {len(notes) - 2} more' if len(notes) > 2 else ''
    return ', '.join(notes[:2]) + more


class _Marked:
    """The marked lines of one side and what stands in them: the callees and constants in the words of the C4 and C5
    deltas, and the strings by digest."""

    def __init__(self, view: FnView, lines: Set[int], cut: bool) -> None:
        self.view, self.lines, self.cut = view, lines, cut
        self.callees = {callee_text(call) for call in view.calls if self.at(call.site)}
        self.constants = {f'0x{row.value:x}' if row.value >= 0 else f'-0x{-row.value:x}'
                          for row in view.consts if self.at(row.site)}
        self.strings = {row.sha for site, rows in view.strings.items() if self.at(site) for row in rows}

    def at(self, rva: int | None) -> bool:
        return self.view.index_of.get(rva) in self.lines

    def shows(self, delta: Delta, rva: int | None, text: str | None) -> bool:
        """Whether a marked line has what one side of a C4 or C5 delta names. The delta itself lies at the entry of the
        function or at the first use of the value, which need not be the use that changed."""
        if rva is None or text is None:
            return False
        if delta.channel == 'C4':
            return listed_callees(delta)[self.view.side == 'newer'] in self.callees
        if delta.channel == 'C5' and delta.cls == 'constant':
            return text in self.constants
        if delta.channel == 'C5' and delta.cls == 'string':
            return any(row.sha in self.strings for row in self.view.strings.get(rva, ()))
        return self.at(rva)


_Callees = tuple[tuple[str, ...], tuple[str, ...]]      # of the older and of the newer call of a pair


def _calls_not_shown(older: _Marked, newer: _Marked, deltas: Iterable[Delta],
                     unmarked: Iterable[_Callees]) -> list[Delta]:
    """The C4 deltas that no marked line shows. Either no such line has a callee that they name, or it is another call
    of that callee: the facts list both callees of each `unmarked` pair, so one delta stands for the pair. That is one
    that is not shown anyway, else one that names both callees, else one that names one of them."""
    calls = [delta for delta in deltas if delta.channel == 'C4']
    missing = {k for k, delta in enumerate(calls) if not older.shows(delta, delta.older_rva, delta.old)
               and not newer.shows(delta, delta.newer_rva, delta.new)}
    left, free = Counter(unmarked), dict(enumerate(map(listed_callees, calls)))
    for shown, fits in product((False, True), (all, any)):
        for k, callees in list(free.items()):
            pair = None if shown == (k in missing) else next((pair for pair, count in left.items() if count and fits(
                callee in found for callee, found in zip(callees, pair, strict=True))), None)
            if pair is not None:
                left[pair] -= 1
                del free[k]
    return [delta for k, delta in enumerate(calls) if k in missing or k not in free]


def _not_at_a_line(older: _Marked, newer: _Marked, deltas: Iterable[Delta],
                   unmarked: Iterable[_Callees]) -> tuple[Counter[str], Counter[str]]:
    """The listed changes that no marked line shows, by class: what the facts list as added or removed and the pane shows
    beside equal lines, and the others. A value in a marked line counts as shown, also when that line is marked for
    another reason, and a block with any of its lines. For the callees and `unmarked` see `_calls_not_shown`."""
    same: Counter[str] = Counter()
    other = Counter(delta.cls for delta in _calls_not_shown(older, newer, deltas, unmarked))
    for delta in deltas:
        if delta.channel == 'C4':
            continue
        if delta.channel != 'C2':
            shown = older.shows(delta, delta.older_rva, delta.old) or newer.shows(delta, delta.newer_rva, delta.new)
            other[delta.cls] += not shown
            continue
        if delta.cls in _BLOCKS:
            lines = [(side, _lines_in_block(side.view, rva))
                     for side, rva in ((older, delta.older_rva), (newer, delta.newer_rva)) if rva is not None]
            whole = all(rows and (not side.cut or rows.stop < len(side.view.insns)) for side, rows in lines)
        else:
            quoted = zip((older, newer), _quoted((older.view, newer.view), delta), strict=True)
            lines = [(side, (line,)) for side, line in quoted if line is not None]
            whole = bool(lines) and None in (delta.older_rva, delta.newer_rva)
        if not any(line in side.lines for side, rows in lines for line in rows):
            (same if whole else other)[delta.cls] += 1
    return +same, +other


def _string_names(views: tuple[FnView, FnView], pairs: Iterable[tuple[int, int]],
                  listed: tuple[Set[str], Set[str]]) -> tuple[dict[int, str], dict[int, str]]:
    """Names of the strings that changed, from the stored strings, so that a row whose facts were cut short (L-28) or
    whose stored deltas name none is not shown as unchanged. A paired instruction names its string when the other one
    does not refer to it, but to another string or to what is no string in that build. One without a partner names it
    when the facts list a change of this string (`listed`): their delta lies at its first use only."""
    names: tuple[dict[int, str], dict[int, str]] = {}, {}
    paired: tuple[set[int], set[int]] = set(), set()
    for lines in pairs:
        rows = [string_row(view, index) for view, index in zip(views, lines, strict=True)]
        others = [{row.sha for row in view.strings.get(view.insns[index].rva, ())}
                  for view, index in zip(views, lines, strict=True)]
        for side, index in enumerate(lines):
            paired[side].add(index)
            if rows[side] is not None and rows[side].sha not in others[1 - side]:
                names[side][index] = string_notes(*rows)[side]
    for side, view in enumerate(views):
        for index in set(range(len(view.insns))) - paired[side]:
            row = string_row(view, index)
            if row is not None and row.sha in listed[side]:
                names[side][index] = string_notes(row, None)[0]
    return names


def _unmarked(facts: ChangeFacts | None) -> str:
    """What a pair without a marked line may be called: only a proof makes it `No changes`."""
    return NO_CHANGES if facts is not None and facts.verdict in ('unchanged', 'cosmetic') else NO_MARKS


def _channel(channel: str, label: str, pair: PairText, provenance: tuple[str, str], notes: list[str],
             facts: ChangeFacts | None) -> CodeChannel:
    unmarked = _unmarked(facts)
    if not pair.hunks and unmarked != NO_CHANGES:
        notes = [*notes, NOT_SHOWN_EQUAL]
    return CodeChannel(channel, label, pair, provenance, notes=tuple(notes), unmarked=unmarked)


def _one_sided(real: _Side, other: _Side, older_is_real: bool) -> PairText:
    """The code of one side next to the message of the other: the whole code is a gap against the message."""
    count = max(len(real.lines), 1)
    code = '\n'.join(real.lines)
    note = '\n'.join([other.message] + [''] * (count - 1))
    older, newer = (code, note) if older_is_real else (note, code)
    mapping = tuple(range(len(real.lines)))
    hunk = PairHunk(0, count, 'delete' if older_is_real else 'insert')
    return PairText(older, newer, (hunk,), mapping if older_is_real else (), () if older_is_real else mapping)


def _pair(older: _Side, newer: _Side, opcodes: Callable[[_Side, _Side], list]) -> PairText | None:
    """The aligned pair, or None when neither side has code (the reasons then speak for themselves)."""
    if older.lines and newer.lines:
        return align_pair(older.lines, newer.lines, opcodes(older, newer))
    if older.lines or newer.lines:
        return _one_sided(older if older.lines else newer, newer if older.lines else older, bool(older.lines))
    return None


def _text_opcodes(older: _Side, newer: _Side) -> list[tuple[str, int, int, int, int]]:
    # every line ends with a newline, so empty lines survive `splitlines` and the opcodes index these lists
    hunks = diff_hunks(''.join(f'{line}\n' for line in older.lines), ''.join(f'{line}\n' for line in newer.lines),
                       'code')
    return [(h.operation, h.old_start, h.old_end, h.new_start, h.new_end) for h in hunks]


def _reasons(older: _Side, newer: _Side) -> str:
    messages = [m for m in dict.fromkeys((older.message, newer.message)) if m]
    return ' '.join(messages)


class RowCodeSource:
    """`(view model, row) -> RowCode`. Any thread, one call at a time; `close()` releases the readers."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._closed = False
        self._readers: dict[Path, IrReader] = {}
        self._decomp: dict[Path, tuple[tuple[str, int, int] | None,
                                       dict[tuple[str, int], tuple[str, str | None]]]] = {}

    def close(self) -> None:
        """Final: a load that starts (or is still running) after this call opens no reader that outlives it."""
        self._closed = True
        with self._lock:
            self._release()

    def _release(self) -> None:
        for reader in self._readers.values():
            reader.close()
        self._readers.clear()
        self._decomp.clear()

    def __call__(self, vm: UnifiedViewModel, row: UnifiedRowView) -> RowCode:
        with self._lock:
            try:
                if self._closed:
                    return RowCode(_unavailable(DECOMPILED, 'Decompiled code', NO_RESULT),
                                   _unavailable(DISASSEMBLY, 'Disassembly', NO_RESULT))
                return self._code(vm, row)
            finally:
                if self._closed:
                    self._release()

    def _code(self, vm: UnifiedViewModel, row: UnifiedRowView) -> RowCode:
        try:
            record = records_for(vm, [row]).get(row.row_id)
        except UnifiedError:
            record = None
        if vm.manifest is None or vm.result_dir is None or record is None:
            return RowCode(_unavailable(DECOMPILED, 'Decompiled code', NO_RESULT),
                           _unavailable(DISASSEMBLY, 'Disassembly', NO_RESULT))
        producer = self._producer(vm)
        return RowCode(self._decompiled(vm, record, producer), self._disassembly(vm, record, producer))

    # -- shared --
    def _reader(self, root: Path, run_id: str, ref: IrRef) -> IrReader:
        directory = ir_dir(root, run_id, ref.ir_key)
        if directory not in self._readers:
            self._readers[directory] = IrReader.open(directory)
        return self._readers[directory]

    def _producer(self, vm: UnifiedViewModel) -> str:
        """`Ghidra <version>` of the stored ProgramIR, or the producer kind, or an empty string."""
        manifest, root = vm.manifest, _root(vm.result_dir)
        if manifest is None or root is None or manifest.ir_older is None:
            return ''
        try:
            producer = self._reader(root, manifest.ghidriff_run_id, manifest.ir_older).manifest.producer
        except (UnifiedError, OSError, ValueError):
            return ''
        return f'Ghidra {clean(producer.ghidra, 32)}' if producer.kind == 'ghidra' else producer.kind

    @staticmethod
    def _provenance(vm: UnifiedViewModel, side: str, ref: SideRef | None, source: str, ir_key: str = '') -> str:
        manifest = vm.manifest
        digest = manifest.older_sha256 if side == 'older' else manifest.newer_sha256
        name = clean(ref.name, 80) if ref is not None and ref.name else 'unnamed function'
        where = f'{name} at 0x{ref.rva:X}' if ref is not None else 'no function'
        parts = [f'{side.capitalize()}: {where}', source, f'artifact {digest[:12]}', f'result {(vm.result_id or "")[:12]}']
        if ir_key:
            parts.insert(2, f'ir {ir_key[:12]}')
        return clean(' | '.join(parts), 400)

    # -- decompiled C --
    def _decomp_records(self, vm: UnifiedViewModel) -> dict[tuple[str, int], tuple[str, str | None]] | None:
        """The verified records of the stored decompile part by (side, rva), None when the part is not there or does
        not verify (a result is never read from a part that disagrees with its manifest)."""
        directory = vm.result_dir
        part = next((p for p in vm.manifest.parts if p.name == DECOMP_PART), None)
        identity = (part.sha256, part.bytes, part.records) if part is not None else None
        cached = self._decomp.get(directory)
        if cached is not None and cached[0] == identity:
            return cached[1]
        found = None if part is None else self._read_decomp(directory / DECOMP_PART, part)
        # Decompilation can upgrade the SAME result id in place. Never reuse a cached
        # missing part or old text after the manifest's verified part identity changes.
        # A read that failed is not kept: another program can hold the file for a moment.
        self._decomp.pop(directory, None)
        if found is not None:
            self._decomp[directory] = identity, found
        return found

    @staticmethod
    def _read_decomp(path: Path, part) -> dict[tuple[str, int], tuple[str, str | None]] | None:
        digest, size, records = hashlib.sha256(), 0, {}
        try:
            for line in store.part_lines(path):
                digest.update(line)
                size += len(line)
                document = json.loads(line.decode('utf-8'))
                side, rva, status, code = (document.get(k) for k in ('side', 'rva', 'status', 'code'))
                if (set(document) != _DECOMP_KEYS or side not in ('older', 'newer') or type(rva) is not int
                        or status not in ('ok', 'timeout', 'failed') or (status == 'ok') != (type(code) is str)
                        or (side, rva) in records):
                    return None
                records[side, rva] = (status, code)
        except (UnifiedError, ValueError, UnicodeDecodeError, AttributeError):
            return None
        if digest.hexdigest() != part.sha256 or size != part.bytes or len(records) != part.records:
            return None
        return records

    def _c_side(self, records, side: str, refs: tuple[SideRef, ...]) -> _Side:
        if not refs:
            return _Side(message=NO_FUNCTION)
        found = records.get((side, refs[0].rva))
        if found is None:
            return _Side(message=DECOMP_MISSING)
        status, code = found
        if status == 'ok' and code:
            return _Side(tuple(strip_unsafe(line, keep_layout=True) for line in code.splitlines()))
        return _Side(message=DECOMP_STATUS.get(status, DECOMP_MISSING))

    def _decompiled(self, vm, record: RowRecord, producer: str) -> CodeChannel:
        older_refs, newer_refs = record.match.older, record.match.newer
        label = f'Decompiled on demand by {producer}' if producer else 'Decompiled on demand'
        records = self._decomp_records(vm)
        if records is None:
            part = any(p.name == DECOMP_PART for p in vm.manifest.parts)
            return _unavailable(DECOMPILED, label, DECOMP_UNREADABLE if part else NO_DECOMP)
        older, newer = self._c_side(records, 'older', older_refs), self._c_side(records, 'newer', newer_refs)
        pair = _pair(older, newer, _text_opcodes)
        if pair is None:
            return _unavailable(DECOMPILED, label, _reasons(older, newer))
        notes = [m for m in (older.message, newer.message) if m]
        return _channel(DECOMPILED, label, pair, (
            self._provenance(vm, 'older', older_refs[0] if older_refs else None, label),
            self._provenance(vm, 'newer', newer_refs[0] if newer_refs else None, label)), notes, record.facts)

    # -- disassembly --
    def _ir_side(self, root: Path, run_id: str, ref: IrRef, side: str,
                 refs: tuple[SideRef, ...]) -> tuple[_Side, FnView | None]:
        if not refs:
            return _Side(message=NO_FUNCTION), None
        reader = self._reader(root, run_id, ref)
        fid = reader.functions.rva_to_fid.get(refs[0].rva)
        if fid is None:
            return _Side(message=NOT_IN_IR), None
        texts = reader.texts(fid)                   # ingest stores one text for each instruction
        shown, more = reader.instructions(fid, first=MAX_LINES) if texts else [], len(texts) - MAX_LINES
        texts = texts[:MAX_LINES]
        if not texts or len(texts) != len(shown):
            return _Side(message=NOT_STORED), None
        keys = [clean(text, 240) for text in texts]
        lines = [f'{ins.rva:08x}  {key}' for ins, key in zip(shown, keys, strict=True)]
        if more > 0:
            lines.append(f'... {more} more instructions not shown')
            keys.append(lines[-1])
        return (_Side(tuple(lines), keys=tuple(keys), count=len(shown), cut=more > 0),
                view_of(reader, side, fid, shown, texts))

    def _disassembly(self, vm, record: RowRecord, producer: str) -> CodeChannel:
        older_refs, newer_refs = record.match.older, record.match.newer
        label = f'Disassembly from ProgramIR ({producer})' if producer else 'Disassembly from ProgramIR'
        manifest, root = vm.manifest, _root(vm.result_dir)
        if root is None or manifest.ir_older is None or manifest.ir_newer is None:
            return _unavailable(DISASSEMBLY, label, NO_IR)
        try:
            older, old_view = self._ir_side(root, manifest.ghidriff_run_id, manifest.ir_older, 'older', older_refs)
            newer, new_view = self._ir_side(root, manifest.ghidriff_run_id, manifest.ir_newer, 'newer', newer_refs)
        except (UnifiedError, OSError, ValueError):
            return _unavailable(DISASSEMBLY, label, NO_IR)
        notes = [m for m in (older.message, newer.message) if m]
        if older.lines and newer.lines:
            readers = [self._reader(root, manifest.ghidriff_run_id, ref)
                       for ref in (manifest.ir_older, manifest.ir_newer)]
            functions = Functions(*readers, vm.function_pairs, (older_refs[0].rva, newer_refs[0].rva))
            pair = self._marked_pair(older, newer, old_view, new_view, record.facts, notes, functions)
        else:
            pair = _pair(older, newer, _text_opcodes)
        if pair is None:
            return _unavailable(DISASSEMBLY, label, _reasons(older, newer))
        keys = (manifest.ir_older.ir_key, manifest.ir_newer.ir_key)
        return _channel(DISASSEMBLY, label, pair, (
            self._provenance(vm, 'older', older_refs[0] if older_refs else None, label, keys[0]),
            self._provenance(vm, 'newer', newer_refs[0] if newer_refs else None, label, keys[1])), notes,
            record.facts if older.lines and newer.lines else None)

    @classmethod
    def _marked_pair(cls, older: _Side, newer: _Side, old: FnView | None, new: FnView | None,
                     facts: ChangeFacts | None, notes: list[str], functions: Functions) -> PairText:
        """Both functions side by side: the lines that differ, the lines at which the facts list a change, and
        the lines that read the same and do not refer to the same, or are not known to."""
        parts = older.keys[:older.count], newer.keys[:newer.count]
        aligned = old is not None and new is not None and not older.cut and not newer.cut
        if not aligned:
            notes.append(NOT_ALIGNED)
        cut = [(older.count, newer.count)] if older.cut and newer.cut else []
        if old is None or new is None:
            pairs = [*_by_position(*parts), *cut]
            return joined(align_pair(older.lines, newer.lines, ir_opcodes(older.keys, newer.keys, pairs)))
        views, deltas = (old, new), facts.deltas if facts is not None else ()
        targets = tuple([line_targets(view, k, functions) for k in range(len(view.insns))] for view in views)
        anchors, unclear = cls._anchors(views, parts, targets, facts, notes) if aligned else (_by_position(*parts), [])
        said, strings = _listed(views, deltas, anchors)
        references = References(views, anchors, deltas, functions)
        texts = _string_names(views, anchors, strings)
        names = [{**known, **{k: note for k, note in table.items() if note}, **text}
                 for known, table, text in zip(references.names, said, texts, strict=True)]
        shown = [side.named(own) for side, own in zip((older, newer), names, strict=True)]
        changed = tuple(table.keys() | own.keys() for table, own in zip(said, names, strict=True))
        silent = {(i, j) for i, j in anchors if shown[0].keys[i] == shown[1].keys[j]}
        listed = {(i, j) for i, j in silent if i in changed[0] or j in changed[1]}
        unclear = silent.intersection(unclear) - listed
        for note, pairs in ((SAME_TEXT, listed), (NOT_KNOWN, unclear)):
            if pairs:
                notes.append(note.format(count=len(pairs)))
        changed = changed[0] | {i for i, _ in unclear}, changed[1] | {j for _, j in unclear}
        opcodes = ir_opcodes(shown[0].keys, shown[1].keys, [*anchors, *cut], changed)
        ranges = [change for operation, *change in opcodes if operation != 'equal']
        marked = (_Marked(old, {k for a, b, _, _ in ranges for k in range(a, b)}, older.cut),
                  _Marked(new, {k for _, _, c, d in ranges for k in range(c, d)}, newer.cut))
        unmarked = [found for (i, _), found in references.calls.items() if i not in marked[0].lines]
        unknown = sum(i not in marked[0].lines for i, _ in references.unknown)
        if unknown:
            notes.append(NOT_CONFIRMED.format(count=unknown))
        missed = _not_at_a_line(*marked, deltas, unmarked)
        for note, missing in zip((READS_THE_SAME, NOT_AT_A_LINE), missed, strict=True):
            if ranges and missing:
                notes.append(note.format(classes=', '.join(f'{n} {cls}' for cls, n in sorted(missing.items()))))
        if facts is not None and 'align-cap' in facts.limits_hit:
            notes.append(FACTS_CAPPED)
        if facts is not None and facts.deltas_omitted:
            notes.append(OMITTED.format(count=facts.deltas_omitted))
        return joined(align_pair(shown[0].lines, shown[1].lines, opcodes))

    @staticmethod
    def _anchors(views: tuple[FnView, FnView], texts: tuple[Sequence[str], Sequence[str]],
                 targets: tuple[Sequence[Targets], ...], facts: ChangeFacts | None,
                 notes: list[str]) -> tuple[_Pairs, _Pairs]:
        """The line pairs of two functions that are shown whole, and those of them that read the same and are not
        known to refer to the same, among the ones that the alignment does not have. The alignment keeps the
        branches that end its blocks apart from the other instructions."""
        if texts[0] == texts[1]:    # these belong together, also when the builds split them into other blocks
            return _by_position(*texts), []
        alignment = align(*views)
        ends = [pair for pair in alignment.terminators.values() if None not in pair]
        aligned = [*alignment.instruction_map.items(), *ends]
        compared: set[tuple[int, int]] = set()      # without a finding: none when the facts are not complete
        if (facts is not None and dict(facts.channels)['C2'] in ('equal', 'differs')
                and not facts.deltas_omitted and 'align-cap' not in facts.limits_hit):
            compared = set(aligned) - {_lines_of(views, d) for d in facts.deltas if d.channel == 'C2'}
        data = shared_data(targets, compared)
        tokens = [_tokens(*side, data) for side in zip(views, texts, targets, strict=True)]
        found = LinePairs(*tokens, aligned)
        if alignment.capped or found.capped:
            notes.append('alignment capped (L-27): instructions beyond the cap are shown unmatched')
        partner = dict(found.pairs)
        return found.pairs, [(i, j) for i, j in found.by_line if texts[0][i] == texts[1][j]
                             and not (found.same(i, j) and same_place(views, i, j, partner))]
