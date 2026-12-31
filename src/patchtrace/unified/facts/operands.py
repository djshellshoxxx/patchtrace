"""Operand-delta classifier C2 with target consistency (SPEC-31 05 s2.2, review R-01 and R-14, S3). Pure.

Every operand of every ALIGNED instruction pair is compared, also when the masked bytes are equal (R-01: equal masked
bytes say nothing about where an address operand points). Address operands go through `TargetMap`: `mapped` is silent,
`unmapped` is not a delta but blocks every proof, `conflict` (the target maps elsewhere) and `string` (two defined
strings with different content) are semantic deltas. Scalar differences are `constant` (`frame` for `sub/add rsp`),
stack differences are `frame` (R-14), other memory differences `struct-offset` (also when only one build uses the base
register RBP as its frame register), register differences `register-only`;
unmatched instructions are `call-added`/`call-removed` for calls and `unknown` otherwise. Direct branches are the
CFG logic's (`layout.py`).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import NamedTuple

from ..contracts import Delta, strip_unsafe
from ..ir.features import F_CALL, F_COMPUTED, F_COND, F_JUMP, F_NOP
from ..ir.ins import Insn, Op
from ..ir.operands import VK_ADDRESS, VK_MEMORY, VK_REGISTER, VK_SCALAR, VK_STACK
from ..ir.reader import StringRow
from ..ir.records import MAX_TEXT
from .align import Alignment, family
from .datamap import CONFLICT, MAPPED, STRING, UNMAPPED, TargetMap, Voter, string_sha
from .fnview import Call, FnView

TEXT_LIMIT = 120
NOTE = ' ; '                        # between an instruction text and what its operand stands for
NOTE_LIMIT = 77                     # leaves 40 characters of `TEXT_LIMIT` to the instruction
NO_COUNTERPART = 'no confirmed counterpart'
NON_WRITING = frozenset({'CMP', 'TEST', 'BT', 'PUSH', 'JMP', 'CALL', 'NOP', 'LEA', 'UCOMISS', 'UCOMISD', 'COMISS',
                         'COMISD', 'CMPPS', 'CMPPD', 'PREFETCHT0', 'PREFETCHT1', 'PREFETCHT2', 'PREFETCHNTA'})
FRAME_REGISTERS = frozenset({'RSP', 'ESP'})
# Every literal of an instruction text (address, immediate, displacement) except an index scale (`RCX*0x4`).
_LITERAL = re.compile(r'(?<![*\w])-?(?:0x[0-9a-fA-F]+|\d+)')


class CallTarget(NamedTuple):
    """Identity of a call target: ('fn', rva), ('imp', import key) or ('ind', None) for an unresolved indirect call."""
    kind: str
    value: object


@dataclass(frozen=True)
class DeltaInfo:
    """What an anchored second channel needs to know about one delta (05 s2.5 MAT-ANCHOR); parallel to `Delta`."""
    tokens: tuple[CallTarget | None, CallTarget | None] = (None, None)    # call classes: old, new target
    values: tuple[int | None, int | None] = (None, None)                    # constant / struct offset: old, new
    data: tuple[int | None, int | None] = (None, None)                      # data-ref: old, new datum
    strings: tuple[str | None, str | None] = (None, None)                   # string: old, new prefix
    shas: tuple[str | None, str | None] = (None, None)                      # string: old, new SHA-256
    effect: bool = False                                                    # block delta: holds a store or a call
    condition: bool = False                                                 # an operator change (relational/logical)


@dataclass
class Consistency:
    """Address operand pairs by state (05 s2.7); `string` counts with the conflicts, so neither can pass a proof."""
    mapped: int = 0
    unmapped: int = 0
    conflict: int = 0

    def add(self, state: str) -> None:
        if state == MAPPED:
            self.mapped += 1
        elif state == UNMAPPED:
            self.unmapped += 1
        else:
            self.conflict += 1

    def as_tuple(self) -> tuple[int, int, int]:
        return (self.mapped, self.unmapped, self.conflict)


@dataclass
class OperandResult:
    deltas: list[tuple[Delta, DeltaInfo]] = field(default_factory=list)
    cons: Consistency = field(default_factory=Consistency)


def short(text: object, limit: int = TEXT_LIMIT) -> str:
    from ...secondary.evidence_view import sanitize_text
    return sanitize_text(text, limit)


def string_row(view: FnView, index: int) -> StringRow | None:
    """The defined string an instruction references, when it references exactly one."""
    rows = view.strings.get(view.insns[index].rva, ())
    return rows[0] if len(rows) == 1 else None


def with_note(text: object, note: str | None) -> str:
    """The instruction text and, behind it, what its operand stands for. The note is what tells the two sides apart,
    so a long instruction gives way to it."""
    if not note:
        return short(text)
    from ...secondary.evidence_view import sanitize_text
    return sanitize_text(text, TEXT_LIMIT - len(NOTE) - len(note)) + NOTE + note


def _literal(row: StringRow, room: int) -> str:
    """The stored start of a defined string as one quoted literal: `"` and `\\` escaped, so the text of an image
    cannot end the literal, and `...` behind it when the string goes on. The text is untrusted."""
    text, out, left = strip_unsafe(row.prefix or '', replacement='?'), [], room - len('""...')
    for char in text:
        piece = f'\\{char}' if char in '"\\' else char
        if len(piece) > left:
            break
        out.append(piece)
        left -= len(piece)
    return f'"{"".join(out)}"' + ('...' if len(out) < len(text) or row.length > len(row.prefix or '') else '')


def string_notes(old: StringRow | None, new: StringRow | None) -> tuple[str | None, str | None]:
    """How the strings of the two sides are named. Two different strings that read the same (only the first 64
    characters are stored, and controls became `?`) carry their digests."""
    notes = tuple(None if row is None else _literal(row, NOTE_LIMIT) for row in (old, new))
    if old is not None and new is not None and old.sha != new.sha and notes[0] == notes[1]:
        digests = f' sha256 {old.sha[:12]}', f' sha256 {new.sha[:12]}'
        return tuple(_literal(row, NOTE_LIMIT - len(digest)) + digest
                     for row, digest in zip((old, new), digests, strict=True))
    return notes


def name_notes(old: str | None, new: str | None) -> tuple[str | None, str | None]:
    """Two import keys or symbols as notes. Two different ones that read the same up to the limit carry their
    digests, as two strings do. The names are untrusted text."""
    notes = tuple(strip_unsafe(name, replacement='?')[:NOTE_LIMIT] if name else None for name in (old, new))
    if notes[0] is None or notes[0] != notes[1] or old == new:
        return notes
    digests = [f' sha256 {hashlib.sha256(name.encode()).hexdigest()[:12]}' for name in (old, new)]
    return tuple(note[:NOTE_LIMIT - len(digest)] + digest for note, digest in zip(notes, digests, strict=True))


def target_notes(targets: TargetMap, cls: str, x: object, y: object) -> tuple[str, str]:
    """What tells two targets apart when the instructions read the same: their symbols, or the known
    counterpart of each one. `cls` is `fn` or `data`."""
    names = name_notes(*(targets.target_name(side, cls, value) for side, value in (('older', x), ('newer', y))))
    if names[0] == names[1]:
        names = None, None
    found = [targets.counterpart(side, cls, value) for side, value in (('older', x), ('newer', y))]
    return tuple(name or (NO_COUNTERPART if other is None else f'{build} counterpart at RVA 0x{other:x}')
                 for name, other, build in zip(names, found, ('newer', 'older'), strict=True))


def is_frame_alloc(insn: Insn) -> bool:
    return (insn.mnem in ('SUB', 'ADD') and len(insn.ops) == 2 and insn.ops[0].vkind == VK_REGISTER
            and insn.ops[0].value in FRAME_REGISTERS and insn.ops[1].vkind == VK_SCALAR)


def is_store(insn: Insn) -> bool:
    """A write to memory: a destination operand that is memory, stack or a data address, on an instruction that writes."""
    if insn.mnem in NON_WRITING or not insn.ops:
        return False
    first = insn.ops[0]
    return first.vkind in (VK_MEMORY, VK_STACK) or (first.vkind == VK_ADDRESS and isinstance(first.value, int)
                                                    and insn.ops[0].offset is not None)


def holds_effect(view: FnView, block: int) -> bool:
    """A block that stores to memory or calls: adding or removing one is a semantic change (05 s2.5)."""
    return any(view.insns[i].flags & F_CALL or is_store(view.insns[i]) for i in view.block_kept[block])


def callee_of(call: Call) -> CallTarget:
    if call.rva is not None:
        return CallTarget('fn', call.rva)
    return CallTarget('imp', call.key) if call.key is not None else CallTarget('ind', None)


def call_target(view: FnView, index: int) -> CallTarget | None:
    rows = view.calls_at.get(view.insns[index].rva, ())
    return callee_of(rows[0]) if rows else None


def landing(view: FnView, rva: int) -> int | None:
    """The first non-NOP instruction at or after `rva` (a branch into padding lands on the next real instruction)."""
    index = view.index_of.get(rva)
    while index is not None and index < len(view.insns) and view.insns[index].flags & F_NOP:
        index += 1
    return index if index is not None and index < len(view.insns) else None


def _target_kind(view: FnView, index: int, opi: int, value: object, targets: TargetMap, side: str) -> str:
    if isinstance(value, str):
        return 'import'
    for row in view.refs.get((index, opi), ()):
        if row.target == value and row.kind in ('code', 'data'):
            return row.kind
    if isinstance(value, int) and targets.is_entry(side, value):
        return 'code'
    return 'unknown'


def address_state(old: FnView, new: FnView, i: int, j: int, opi: int, ox: Op, oy: Op, align: Alignment,
                  targets: TargetMap, voter: Voter | None) -> tuple[str, str]:
    """(state, context) of one address operand pair; context is `function`, `data` or `code`."""
    vx, vy = ox.value, oy.value
    if vx is None or vy is None:
        return UNMAPPED, 'data'
    if targets.identical:     # the same artifact on both sides: an address is the same thing wherever it points
        function = isinstance(vx, str) or (targets.is_entry('older', vx) and targets.is_entry('newer', vy))
        return (MAPPED if vx == vy else CONFLICT), 'function' if function else 'data'
    if isinstance(vx, str) or isinstance(vy, str):
        key_old = vx if isinstance(vx, str) else targets.import_key('older', vx)
        key_new = vy if isinstance(vy, str) else targets.import_key('newer', vy)
        if key_old is None or key_new is None:
            return UNMAPPED, 'function'
        return (MAPPED if key_old == key_new else CONFLICT), 'function'
    kind_old = _target_kind(old, i, opi, vx, targets, 'older')
    kind_new = _target_kind(new, j, opi, vy, targets, 'newer')
    if kind_old == kind_new == 'data':
        return targets.data_state(vx, vy, voter, (string_sha(old, i), string_sha(new, j))), 'data'
    if kind_old == kind_new == 'code':
        if targets.is_entry('older', vx) and targets.is_entry('newer', vy):
            return targets.function_state(vx, vy, voter), 'function'
        land_old, land_new = landing(old, vx), landing(new, vy)
        if land_old is not None and land_new is not None:
            mapped = align.instruction_map.get(land_old)
            if mapped is not None:
                return (MAPPED if mapped == land_new else CONFLICT), 'code'
        return UNMAPPED, 'code'
    if {kind_old, kind_new} == {'code', 'data'}:
        return CONFLICT, 'data'
    return UNMAPPED, 'data'


def _delta(cls: str, old: FnView, new: FnView, i: int | None, j: int | None, info: DeltaInfo | None = None,
           notes: tuple[str | None, str | None] = (None, None)) -> tuple[Delta, DeltaInfo]:
    return (Delta(cls=cls, channel='C2', older_rva=None if i is None else old.insns[i].rva,
                  newer_rva=None if j is None else new.insns[j].rva,
                  old=None if i is None else with_note(old.text(i), notes[0]),
                  new=None if j is None else with_note(new.text(j), notes[1])),
            info or DeltaInfo())


def _shape(text: str) -> str | None:
    """The listing text with its literals masked: what an instruction encodes beside its operand values (index scale,
    access size, segment); None when the text may have been cut at the IR text cap."""
    return None if len(text) >= MAX_TEXT else _LITERAL.sub('#', text)


def _compare_operands(old: FnView, new: FnView, i: int, j: int, align: Alignment, targets: TargetMap,
                      voter: Voter | None, out: OperandResult) -> None:
    before, mapped = len(out.deltas), out.cons.mapped
    _compare_operand_values(old, new, i, j, align, targets, voter, out)
    x, y = old.insns[i], new.insns[j]
    if len(out.deltas) != before or x.mnem != y.mnem:
        return
    if x.raw != y.raw:
        # The operand facts carry no SIB scale and no access size: equal facts over differing bytes and a differing
        # listing shape (`*0x4` -> `*0x8`, `dword ptr` -> `qword ptr`) is a change no operand class describes.
        shape_old, shape_new = _shape(old.text(i)), _shape(new.text(j))
        if shape_old is not None and shape_new is not None and shape_old != shape_new:
            out.deltas.append(_delta('unknown', old, new, i, j))
            return
    if len(x.raw) != len(y.raw) and _is_direct(x) and _is_direct(y) and out.cons.mapped > mapped:
        out.deltas.append(length_delta(old, new, i, j))


def length_delta(old: FnView, new: FnView, i: int, j: int) -> tuple[Delta, DeltaInfo]:
    """A direct jump or call to the same target in an encoding of another length."""
    texts = [f'{short(view.text(k), TEXT_LIMIT - 16)} ({len(view.insns[k].raw)} bytes)'
             for view, k in ((old, i), (new, j))]
    return Delta(cls='layout-only', channel='C1', older_rva=old.insns[i].rva, newer_rva=new.insns[j].rva,
                 old=texts[0], new=texts[1]), DeltaInfo()


def _is_direct(insn: Insn) -> bool:
    """A call or a jump with its target in the instruction."""
    return bool(insn.flags & (F_CALL | F_JUMP | F_COND)) and not insn.flags & F_COMPUTED


def _compare_operand_values(old: FnView, new: FnView, i: int, j: int, align: Alignment, targets: TargetMap,
                            voter: Voter | None, out: OperandResult) -> None:
    x, y = old.insns[i], new.insns[j]
    if len(x.ops) != len(y.ops):
        out.deltas.append(_delta('unknown', old, new, i, j))
        return
    for opi, (ox, oy) in enumerate(zip(x.ops, y.ops, strict=True)):
        if {ox.vkind, oy.vkind} == {VK_STACK, VK_MEMORY} and ox.regs == oy.regs:
            # The builds disagree about the role of one base register (RBP), not about where the operand points: the
            # encoded displacements are comparable, a Ghidra stack offset is not.
            values = _displacement(x, ox), _displacement(y, oy)
            if None in values:
                if x.raw != y.raw:
                    out.deltas.append(_delta('unknown', old, new, i, j))
            elif values[0] != values[1]:
                out.deltas.append(_delta('struct-offset', old, new, i, j, DeltaInfo(values=_ints(*values))))
        elif ox.vkind != oy.vkind:
            out.deltas.append(_delta('unknown', old, new, i, j))
        elif ox.vkind == VK_ADDRESS:
            state, context = address_state(old, new, i, j, opi, ox, oy, align, targets, voter)
            out.cons.add(state)
            _address_delta(state, context, old, new, i, j, opi, targets, out)
            if ox.regs != oy.regs:
                out.deltas.append(_delta('register-only', old, new, i, j))
        elif ox.vkind == VK_SCALAR and ox.value != oy.value:
            cls = 'frame' if is_frame_alloc(x) and is_frame_alloc(y) else 'constant'
            out.deltas.append(_delta(cls, old, new, i, j, DeltaInfo(values=_ints(ox.value, oy.value))))
        elif ox.vkind in (VK_STACK, VK_MEMORY):
            if ox.value != oy.value:
                cls = 'frame' if ox.vkind == VK_STACK else 'struct-offset'
                out.deltas.append(_delta(cls, old, new, i, j, DeltaInfo(values=_ints(ox.value, oy.value))))
            if ox.regs != oy.regs:
                out.deltas.append(_delta('register-only', old, new, i, j))
        elif ox.vkind == VK_REGISTER and ox.value != oy.value:
            out.deltas.append(_delta('register-only', old, new, i, j))


def _displacement(insn: Insn, op: Op) -> int | None:
    """The encoded displacement of a memory operand; 0 without one, None when the field was not located."""
    if op.offset is not None and op.length is not None:
        return int.from_bytes(insn.raw[op.offset:op.offset + op.length], 'little', signed=True)
    return 0 if op.value is None else None


def _ints(a: object, b: object) -> tuple[int | None, int | None]:
    return (a if isinstance(a, int) else None, b if isinstance(b, int) else None)


def _address_delta(state: str, context: str, old: FnView, new: FnView, i: int, j: int, opi: int, targets: TargetMap,
                   out: OperandResult) -> None:
    if state not in (CONFLICT, STRING):
        return
    x, y = old.insns[i].ops[opi].value, new.insns[j].ops[opi].value
    alike = short(old.text(i)) == short(new.text(j))
    if state == STRING:
        rows = string_row(old, i), string_row(new, j)
        out.deltas.append(_delta('string', old, new, i, j, DeltaInfo(
            strings=tuple(None if r is None else r.prefix for r in rows), shas=tuple(None if r is None else r.sha for r in rows)),
            string_notes(*rows)))
    elif context == 'function':
        out.deltas.append(_delta('callee', old, new, i, j, DeltaInfo(tokens=(_callee_token(old, i, x),
                                                                              _callee_token(new, j, y))),
                                 target_notes(targets, 'fn', x, y) if alike else (None, None)))
    elif context == 'code':
        out.deltas.append(_delta('cfg', old, new, i, j))
    else:
        out.deltas.append(_delta('data-ref', old, new, i, j, DeltaInfo(data=_ints(x, y)),
                                 target_notes(targets, 'data', x, y) if alike else (None, None)))


def _callee_token(view: FnView, index: int, value: object) -> CallTarget:
    """The identity of the called function as C4 names it: Ghidra's reference of a call through an import thunk names
    the import, its call record the thunk. Without a resolved call record the operand says what is meant."""
    target = call_target(view, index)
    if target is not None and target.kind != 'ind':
        return target
    return CallTarget('imp', value) if isinstance(value, str) else CallTarget('fn', value)


def operand_deltas(old: FnView, new: FnView, align: Alignment, targets: TargetMap,
                   voter: Voter | None = None) -> OperandResult:
    """05 s2.2: every operand of every aligned pair, plus the unmatched instructions of paired blocks."""
    out = OperandResult()
    for i, j in align.pairs:
        _compare_operands(old, new, i, j, align, targets, voter, out)
    for i, j in align.replaced:
        x, y = old.insns[i], new.insns[j]
        if x.mnem != y.mnem and family(x.mnem) in ('SETcc', 'CMOVcc'):
            out.deltas.append(_delta('comparison', old, new, i, j, DeltaInfo(condition=True)))
        elif x.mnem != y.mnem and family(x.mnem) == 'Jcc':
            # A Jcc inside a body (a call-terminator override, or no block list) is no layout edge: its targets are
            # compared as operands, so no successor swap can make a changed condition a layout change.
            out.deltas.append(_delta('condition', old, new, i, j, DeltaInfo(condition=True)))
        _compare_operands(old, new, i, j, align, targets, voter, out)
    for i in align.old_only:
        target = call_target(old, i) if old.insns[i].flags & F_CALL else None
        cls = 'call-removed' if target is not None else 'unknown'
        out.deltas.append(_delta(cls, old, new, i, None, DeltaInfo(tokens=(target, None))))
    for j in align.new_only:
        target = call_target(new, j) if new.insns[j].flags & F_CALL else None
        cls = 'call-added' if target is not None else 'unknown'
        out.deltas.append(_delta(cls, old, new, None, j, DeltaInfo(tokens=(None, target))))
    return out
