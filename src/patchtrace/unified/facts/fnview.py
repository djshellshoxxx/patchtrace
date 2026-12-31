"""One decoded function of a `program-ir/1` side, as the L2 IR channels read it (SPEC-31 05 s2, S3). Pure.

`FnView` is a snapshot of the on-demand rows of ONE function: the instructions (NOP family included, `kept` lists the
others in address order, which is the stream every key and every alignment uses), the basic blocks, the operand
references, calls, string references and constants. Loading touches only the public `IrReader` accessors; a function
without instruction data (oversize or truncated by the extractor, no `ins` row) has no view and every channel of its
pair is `unavailable` (never `cosmetic` by absence, 05 s5).
"""
from __future__ import annotations

import json
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from functools import cached_property
from typing import Literal, NamedTuple

from ..ir import schema
from ..ir.cxxeh import part_place, span_at
from ..ir.features import F_CALL, F_NOP, is_direct_branch
from ..ir.ins import Insn
from ..ir.reader import BlockRow, ConstRow, IrReader, RefRow, StringRow
from ..limits import UnifiedError

Side = Literal['older', 'newer']
FLAG_TINY, FLAG_THUNK, FLAG_IMPORT = (schema.FN_FLAGS[n] for n in ('tiny', 'thunk', 'import'))
FLAG_OVERSIZE, FLAG_TRUNCATED = schema.FN_FLAGS['oversize'], schema.FN_FLAGS['truncated']
FLAG_UNLOCATED, FLAG_MASK_MISSING = schema.FN_FLAGS['mask-unlocated'], schema.FN_FLAGS['mask-missing']


def corrupt() -> UnifiedError:
    return UnifiedError('PT-UNIFIED-STORE', 'The IR database holds a malformed row', reason='ir-corrupt')


def _parts(eh: str | None) -> list[tuple[int, int]]:
    """The `parts` of an `eh` document (03 s12.6): (begin, end) of each, as offsets from the entry, ascending."""
    if eh is None or '"parts"' not in eh:
        return []
    try:
        document = json.loads(eh)
    except ValueError:
        return []                   # EH-EQ names the damage
    found = document.get('parts', []) if isinstance(document, dict) else []
    if not (isinstance(found, list) and all(isinstance(part, list) and [type(value) for value in part] == [int, int]
                                            for part in found)
            and all(a[0] < b[0] for a, b in zip(found, found[1:], strict=False))
            and (not found or 0 in (begin for begin, _size in found))):
        raise corrupt()
    return [(begin, begin + size) for begin, size in found]


def spans(entry: int, insns: Iterable[Insn]) -> Iterator[tuple[int, int]]:
    """(begin, end) of each piece of an analysed body, as offsets from the entry, ascending. Another function can
    lie between two of them."""
    begin = end = None
    for insn in insns:
        if insn.rva != end:
            if end is not None:
                yield begin - entry, end - entry
            begin = insn.rva
        end = insn.rva + len(insn.raw)
    if end is not None:
        yield begin - entry, end - entry


class Places:
    """Where an address lies in a function: in which part of its .pdata range, and at which offset in that part
    (`cxxeh.part_place`, 03 s12.6). `sizes` of the parts in the order of their numbers, none for a single one.
    A handler can go on in code that the analysis did not see, so the analysed `body` (`spans`) is read only for
    a function without a .pdata entry that was read, and is the extent of that."""

    def __init__(self, entry: int, body: Iterable[tuple[int, int]], eh: str | None) -> None:
        parts = _parts(eh)
        self.entry = entry
        self._spans = parts or list(body) or [(0, 1)]
        self.begins = [begin for begin, _end in parts] or [0]
        self._own = self.begins.index(0)
        own, *others = sorted(parts, key=lambda part: part[0] != 0) or [(0, 1)]
        self.sizes = [end - begin for begin, end in (own, *others)] if others else []

    def at(self, rva: int) -> tuple[int, int]:
        return part_place(self.begins, self._own, rva - self.entry)

    def inside(self, rva: int) -> bool:
        return span_at(self._spans, rva - self.entry) is not None


class Call(NamedTuple):
    """A call or tail jump with its target resolved to an RVA (None for an import or an unresolved indirect call)."""
    site: int
    rva: int | None
    key: str | None
    kind: str


@dataclass(frozen=True)
class FnView:
    side: str
    fid: int
    rva: int
    size: int
    flags: int
    insns: tuple[Insn, ...]
    texts: tuple[str, ...]
    kept: tuple[int, ...]                       # indexes into `insns` of the non-NOP instructions
    blocks: tuple[BlockRow, ...]                # a function without a block list is ONE block (ordinal 0)
    block_of: tuple[int, ...]                   # block ordinal of every instruction index
    block_kept: tuple[tuple[int, ...], ...]     # per block: indexes of its non-NOP instructions
    index_of: dict[int, int]                    # instruction rva -> index into `insns`
    refs: dict[tuple[int, int], tuple[RefRow, ...]]     # (instruction ordinal, operand index) -> rows
    calls: tuple[Call, ...]
    strings: dict[int, tuple[StringRow, ...]]   # instruction rva -> string references
    consts: tuple[ConstRow, ...]
    eh: str | None
    h1: bytes | None = None                     # address-masked body key of the whole function (C1)

    @cached_property
    def places(self) -> Places:
        return Places(self.rva, spans(self.rva, self.insns), self.eh)

    @cached_property
    def calls_at(self) -> dict[int, tuple[Call, ...]]:
        """The call rows of every call site, sorted (one lookup per call instead of a scan of all calls). A computed
        jump can have several, some of them to an address that is the entry of no function."""
        out: dict[int, list[Call]] = {}
        for call in self.calls:
            out.setdefault(call.site, []).append(call)
        # Each callee has an address or an import key, and one site can have callees of both kinds.
        return {site: tuple(sorted(rows, key=lambda call: (call.rva is None, call.rva or 0, call.key or '', call.kind)))
                for site, rows in out.items()}

    @cached_property
    def _next_calls(self) -> dict[int, int | None]:
        """Per non-NOP instruction: the next call instruction of its block, or None (built once, O(instructions))."""
        out: dict[int, int | None] = {}
        for members in self.block_kept:
            following = None
            for index in reversed(members):
                out[index] = following
                if self.insns[index].flags & F_CALL:
                    following = index
        return out

    def following_call(self, index: int) -> int | None:
        """The first call instruction after `index` among the non-NOP instructions of its block, else None."""
        members = self.block_kept[self.block_of[index]]
        position = bisect_right(members, index)
        if position == len(members):
            return None
        first = members[position]
        return first if self.insns[first].flags & F_CALL else self._next_calls[first]

    @cached_property
    def entry(self) -> tuple[int, int] | None:
        """Where the function is entered: (block ordinal, non-NOP instructions of that block in front of the
        entry), or None when no instruction starts at the entry. The entry need not be the first block nor a
        block start."""
        index = self.index_of.get(self.rva)
        if index is None:
            return None
        block = self.block_of[index]
        return block, sum(1 for k in self.block_kept[block] if k < index)

    def text(self, index: int) -> str:
        if 0 <= index < len(self.texts):
            return self.texts[index]
        insn = self.insns[index]
        return insn.mnem

    def block_start_ord(self, rva: int) -> int | None:
        """Ordinal of the block that STARTS at `rva` (a direct branch target), else None."""
        index = self.index_of.get(rva)
        if index is None:
            return None
        block = self.block_of[index]
        return block if self.blocks[block].rva == rva else None

    def terminator(self, block: int) -> int | None:
        """Index of the direct JMP/Jcc that ends `block` (the instruction `bb.h1` leaves out), else None."""
        members = self.block_kept[block]
        if members and is_direct_branch(self.insns[members[-1]].flow):
            return members[-1]
        return None

    def body(self, block: int) -> tuple[int, ...]:
        """The non-NOP instructions of `block` without its terminating direct branch (the `bb.h1` body)."""
        members = self.block_kept[block]
        return members[:-1] if self.terminator(block) is not None else members


def load_view(reader: IrReader, side: Side, fid: int) -> FnView | None:
    """The view of one function, or None when the IR has no instruction data for it."""
    if (reader.functions.get('flags', fid) or 0) & (FLAG_OVERSIZE | FLAG_TRUNCATED):
        return None
    insns = reader.instructions(fid)
    return view_of(reader, side, fid, insns, reader.texts(fid)) if insns else None


def view_of(reader: IrReader, side: Side, fid: int, insns: Sequence[Insn], texts: Sequence[str]) -> FnView | None:
    """The view over instructions that the caller has decoded: all of them, or the first ones of a long function. A
    view of the first ones is there to look things up; nothing may be aligned or proved with it."""
    functions = reader.functions
    flags = functions.get('flags', fid) or 0
    if flags & (FLAG_OVERSIZE | FLAG_TRUNCATED) or not insns:
        return None
    rva = functions.get('rva', fid)
    blocks = tuple(reader.blocks(fid)) or (BlockRow(0, insns[0].rva, 1, len(insns), None, None, ()),)
    starts = [block.rva for block in blocks]
    block_of = tuple(max(0, bisect_right(starts, insn.rva) - 1) for insn in insns)
    kept = tuple(i for i, insn in enumerate(insns) if not insn.flags & F_NOP)
    per_block: list[list[int]] = [[] for _ in blocks]
    for i in kept:
        per_block[block_of[i]].append(i)
    refs: dict[tuple[int, int], list[RefRow]] = {}
    for row in reader.refs(fid):
        refs.setdefault((row.ord, row.opi), []).append(row)
    strings: dict[int, list[StringRow]] = {}
    for row in reader.strings(fid):
        strings.setdefault(row.site, []).append(row)
    return FnView(
        side=side, fid=fid, rva=rva, size=functions.get('size', fid) or 0, flags=flags, insns=tuple(insns),
        texts=tuple(texts), kept=kept, blocks=blocks, block_of=block_of,
        block_kept=tuple(tuple(b) for b in per_block), index_of={insn.rva: i for i, insn in enumerate(insns)},
        refs={key: tuple(value) for key, value in refs.items()},
        calls=tuple(Call(row.site, None if row.callee is None else functions.get('rva', row.callee), row.import_key,
                         row.kind) for row in reader.calls(fid)),
        strings={key: tuple(value) for key, value in strings.items()}, consts=tuple(reader.constants(fid)),
        eh=functions.eh[fid], h1=functions.get('h1', fid))


def positional_cfg_equal(old: FnView, new: FnView) -> bool:
    """The blocks correspond by ordinal: same block count, and per block the same kept length, the same terminator
    mnemonic and the same successor list. COS-ADDR/1 and the positional alignment need it. The successors of a
    `switch` are the set of its targets: which case leads to which one is compared in `layout.compare_cfg`."""
    if len(old.blocks) != len(new.blocks):
        return False
    for number, (block_old, block_new) in enumerate(zip(old.blocks, new.blocks, strict=True)):
        if block_old.succ != block_new.succ or len(old.block_kept[number]) != len(new.block_kept[number]):
            return False
        term_old, term_new = old.terminator(number), new.terminator(number)
        if (term_old is None) != (term_new is None):
            return False
        if term_old is not None and old.insns[term_old].mnem != new.insns[term_new].mnem:
            return False
    return True
