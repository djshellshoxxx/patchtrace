"""CFG edge logic: the positional equality COS-ADDR/1 needs and the polarity-preserving block bijection COS-LAYOUT/1
needs (SPEC-31 05 s2.5, review R-04, S3). Pure.

Equal block counts, edge counts, MD indices and body multisets do NOT prove two CFGs isomorphic (a then/else swap keeps
them all), so the proofs compare the edges themselves. Blocks are paired by the alignment (unique body key first);
every edge of an old block must map, through that pairing, to an edge of the paired new block with the same polarity.
A conditional branch may be inverted only by the closed table JZ/JNZ, JB/JAE, JBE/JA, JL/JGE, JLE/JG, JS/JNS, JO/JNO,
JP/JNP with the successors swapped; a terminating unconditional JMP to the fall-through block may be added or removed.
Branch operands whose edges are verified count as `mapped` targets; anything else is a `cfg` delta (never cosmetic).
The edges of a `switch` are the set of its targets. Which case reaches which one is compared from the jump
tables. The entry points must correspond too: the same blocks and edges entered at another block are another
function (a bound check that moved in front of the first write turns do-while into while and changes nothing
else).
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from ..contracts import Delta
from ..ir.features import F_COMPUTED, F_JUMP, is_conditional_branch
from .align import Alignment
from .datamap import CONFLICT, MAPPED, UNMAPPED, TargetMap, Voter
from .fnview import FnView, positional_cfg_equal
from .operands import (
    CallTarget,
    Consistency,
    DeltaInfo,
    holds_effect,
    length_delta,
    short,
    target_notes,
    with_note,
)

__all__ = ['CfgResult', 'INVERSE', 'compare_cfg', 'condition_code', 'inverted', 'positional_cfg_equal']

_CANON = {'E': 'Z', 'NE': 'NZ', 'C': 'B', 'NAE': 'B', 'NC': 'AE', 'NB': 'AE', 'NA': 'BE', 'NBE': 'A', 'NGE': 'L',
          'NL': 'GE', 'NG': 'LE', 'NLE': 'G', 'PE': 'P', 'PO': 'NP'}
_INVERSE_PAIRS = (('Z', 'NZ'), ('B', 'AE'), ('BE', 'A'), ('L', 'GE'), ('LE', 'G'), ('S', 'NS'), ('O', 'NO'), ('P', 'NP'))
INVERSE = {**dict(_INVERSE_PAIRS), **{b: a for a, b in _INVERSE_PAIRS}}


def condition_code(mnemonic: str) -> str | None:
    if not mnemonic.startswith('J') or mnemonic == 'JMP':
        return None
    code = mnemonic[1:]
    code = _CANON.get(code, code)
    return code if code in INVERSE else None


def inverted(a: str, b: str) -> bool:
    """`a` and `b` are conditional jumps with opposite conditions (the closed table)."""
    code_a, code_b = condition_code(a), condition_code(b)
    return code_a is not None and code_b is not None and INVERSE[code_a] == code_b


@dataclass
class CfgResult:
    deltas: list[tuple[Delta, DeltaInfo]] = field(default_factory=list)
    cons: Consistency = field(default_factory=Consistency)
    layout_ok: bool = True       # every block paired by key, every terminator and edge polarity-preserving
    switches_ok: bool = True     # False: the cases of a jump could not all be compared, so nothing is proved
    # Deltas for jumps that differ in length alone. They say why a function without a layout proof differs.
    resized: list[tuple[Delta, DeltaInfo]] = field(default_factory=list)


def _edge(edges, kind: str) -> int | None:
    found = [target for target, k in edges if k == kind]
    return found[0] if len(found) == 1 else None


def _block_delta(cls: str, old: FnView, new: FnView, bo: int | None, bn: int | None, i: int | None, j: int | None,
                 info: DeltaInfo | None = None,
                 notes: tuple[str | None, str | None] = (None, None)) -> tuple[Delta, DeltaInfo]:
    """A delta located at a block (and its terminating branch when there is one)."""
    first_old = old.block_kept[bo][0] if bo is not None and old.block_kept[bo] and i is None else i
    first_new = new.block_kept[bn][0] if bn is not None and new.block_kept[bn] and j is None else j
    older_rva = old.blocks[bo].rva if bo is not None else (None if i is None else old.insns[i].rva)
    newer_rva = new.blocks[bn].rva if bn is not None else (None if j is None else new.insns[j].rva)
    return (Delta(cls=cls, channel='C2', older_rva=older_rva, newer_rva=newer_rva,
                  old=None if first_old is None else with_note(old.text(first_old), notes[0]),
                  new=None if first_new is None else with_note(new.text(first_new), notes[1])), info or DeltaInfo())


def _same_edges(edges_old, edges_new, mapping: dict[int, int]) -> tuple[bool, bool]:
    """(old edges map onto the new edges, some successor of either side has no paired block)."""
    paired_new = set(mapping.values())          # symmetric: an unpaired successor on EITHER side counts (A-31)
    unpaired = any(t not in mapping for t, _ in edges_old) or any(t not in paired_new for t, _ in edges_new)
    if unpaired:
        return False, True
    return sorted((mapping[t], k) for t, k in edges_old) == sorted(edges_new), False


def _target(view: FnView, index: int) -> int | None:
    operands = view.insns[index].ops
    return operands[0].value if operands and isinstance(operands[0].value, int) else None


def _check_external(old: FnView, new: FnView, to: int, tn: int, targets: TargetMap, voter: Voter | None,
                    out: CfgResult) -> str:
    """The state of a direct jump that leaves the function (a tail call): a function target, not an edge. A
    retargeted one is the same callee change as a retargeted call: it carries both call identities, so C4
    anchors it and does not report it a second time (05 s2.5)."""
    target_old, target_new = _target(old, to), _target(new, tn)
    state = targets.function_state(target_old, target_new, voter)
    out.cons.add(state)
    if state != MAPPED:
        out.layout_ok = False
    if state == CONFLICT:
        alike = short(old.text(to)) == short(new.text(tn))
        out.deltas.append(_block_delta('callee', old, new, None, None, to, tn, DeltaInfo(
            tokens=(CallTarget('fn', target_old), CallTarget('fn', target_new))),
            target_notes(targets, 'fn', target_old, target_new) if alike else (None, None)))
    return state


def _fall_through_jump_ok(old: FnView, new: FnView, bo: int, bn: int, to: int | None, tn: int | None,
                          mapping: dict[int, int]) -> bool:
    """One block ends with an unconditional JMP, the other falls through into the same (mapped) block."""
    view, term = (old, to) if to is not None else (new, tn)
    if view.insns[term].mnem != 'JMP':
        return False
    edges_old, edges_new = old.blocks[bo].succ, new.blocks[bn].succ
    if len(edges_old) != 1 or len(edges_new) != 1:
        return False
    (t_old, k_old), (t_new, k_new) = edges_old[0], edges_new[0]
    kinds = {'jump', 'fall'}
    return {k_old, k_new} == kinds and k_old != k_new and mapping.get(t_old) == t_new


def _tables(view: FnView, number: int) -> tuple[tuple[tuple[int | None, ...], int | None], ...] | None:
    """The jump tables of the computed jump that ends the block, each with its number of certain cases (None:
    the cases are complete); () when they are not known. None when the jump has no table: it goes to no more
    than one known place, or to constants that the code loads. The same when the block has no such jump."""
    block, last = view.blocks[number], view.block_kept[number][-1:]
    if block.chosen:
        return None
    if block.tables is not None:
        return tuple(zip(block.tables, block.sure, strict=False))
    if not last or not (view.insns[last[0]].flags & F_COMPUTED and view.insns[last[0]].flags & F_JUMP):
        return None
    outward = view.calls_at.get(view.insns[last[0]].rva, ())
    return () if sum(kind == 'switch' for _, kind in block.succ) + len(outward) > 1 else None


def _case_delta(old: FnView, new: FnView, bo: int, bn: int, mapping: dict[int, int], place: int, before: int,
                after: int) -> tuple[Delta, DeltaInfo]:
    """The first entry of a jump table that leads elsewhere, located at the jump. The new text also names the
    block that is paired with the old target: an address alone does not tell a moved block from another
    one."""
    out = []
    for view, block, case, paired in ((old, bo, before, None), (new, bn, after, mapping.get(before))):
        jump = view.block_kept[block][-1]
        target = -case if case < 0 else view.blocks[case].rva
        instead = '' if paired is None else f' instead of 0x{view.blocks[paired].rva:x}'
        out.append((view.insns[jump].rva,
                    with_note(view.text(jump), f'entry {place} of its jump table: 0x{target:x}{instead}')))
    (rva_old, text_old), (rva_new, text_new) = out
    delta = Delta(cls='cfg', channel='C2', older_rva=rva_old, newer_rva=rva_new, old=text_old, new=text_new)
    return delta, DeltaInfo()


def _case_state(before: int | None, after: int | None, mapping: dict[int, int],
                destination: Callable[[int, int], str]) -> str:
    """Whether two entries of a table lead to the same place (the states of 05 s2.7)."""
    if before is None or after is None:
        return MAPPED if before is after else UNMAPPED
    if before < 0 and after < 0:
        return destination(-before, -after)
    return MAPPED if mapping.get(before) == after else CONFLICT


def _check_labels(old: FnView, new: FnView, mapping: dict[int, int], destination: Callable[[int, int], str],
                  out: CfgResult) -> None:
    """The arrays with addresses of the function's code that no known jump reads (03 s12.10). What uses them
    is not known, so a difference is not named as a change, but nothing is proved either."""
    both = [[table for block in view.blocks for table in block.labels] for view in (old, new)]
    if [len(table) for table in both[0]] != [len(table) for table in both[1]] or not all(
            table and all(_case_state(before, after, mapping, destination) == MAPPED
                          for before, after in zip(table, counterpart, strict=True))
            for table, counterpart in zip(*both, strict=True)):
        out.layout_ok = out.switches_ok = False


def _check_switch(old: FnView, new: FnView, bo: int, bn: int, mapping: dict[int, int],
                  destination: Callable[[int, int], str], out: CfgResult) -> None:
    """Every case of a `switch` leads to the paired block (03 s12.10). What follows the certain cases of a
    table can be other data: a difference there is neither a change nor a sign that there is none. The same
    holds for an entry that leads to no code in one build only. Two complete tables of different length have
    different bounds in the code, which is a delta of its own."""
    tables_old, tables_new = _tables(old, bo), _tables(new, bn)
    if tables_old is None and tables_new is None:
        return
    if not tables_old or not tables_new or len(tables_old) != len(tables_new):
        out.layout_ok = out.switches_ok = False
        return
    for (table_old, sure_old), (table_new, sure_new) in zip(tables_old, tables_new, strict=True):
        if not table_old or not table_new:  # not all cases were read
            out.layout_ok = out.switches_ok = False
        certain = min(len(table) if sure is None else sure
                      for table, sure in ((table_old, sure_old), (table_new, sure_new)))
        if len(table_old) != len(table_new):
            out.layout_ok = False
            out.switches_ok &= sure_old is None and sure_new is None
        for place, (before, after) in enumerate(zip(table_old, table_new, strict=False)):
            state = _case_state(before, after, mapping, destination)
            if state == MAPPED:
                continue
            out.layout_ok = False
            if state == UNMAPPED or place >= certain:
                out.switches_ok = False
            else:
                out.deltas.append(_case_delta(old, new, bo, bn, mapping, place, before, after))
                break


def _check_block(old: FnView, new: FnView, bo: int, bn: int, to: int | None, tn: int | None, mapping: dict[int, int],
                 targets: TargetMap, voter: Voter | None, destination: Callable[[int, int], str],
                 out: CfgResult) -> None:
    edges_old, edges_new = old.blocks[bo].succ, new.blocks[bn].succ
    same, unpaired = _same_edges(edges_old, edges_new, mapping)
    mismatch = _block_delta('cfg', old, new, bo, bn, to, tn)
    if to is None and tn is None:
        if not same:
            out.layout_ok = False
            out.deltas.append(mismatch)
        elif not targets.identical:
            _check_switch(old, new, bo, bn, mapping, destination, out)
        return
    if to is None or tn is None:
        if not _fall_through_jump_ok(old, new, bo, bn, to, tn, mapping):
            out.layout_ok = False
            out.deltas.append(mismatch)
        return
    x, y = old.insns[to], new.insns[tn]
    leaves_old, leaves_new = old.block_start_ord(_target(old, to) or -1) is None, \
        new.block_start_ord(_target(new, tn) or -1) is None
    if leaves_old or leaves_new:
        if leaves_old != leaves_new:
            out.cons.add(CONFLICT)
            out.layout_ok = False
            out.deltas.append(mismatch)
            return
        state = _check_external(old, new, to, tn, targets, voter, out)
        # A conditional tail call keeps its polarity and its fall-through edge: the taken edge leaves the function,
        # so no successor swap can compensate an inverted condition.
        if x.mnem != y.mnem:
            out.layout_ok = False
            conditional = is_conditional_branch(x.flow) and is_conditional_branch(y.flow)
            out.deltas.append(_block_delta('condition', old, new, bo, bn, to, tn, DeltaInfo(condition=True))
                              if conditional else mismatch)
        elif not same:
            out.layout_ok = False
            out.deltas.append(mismatch)
        elif len(x.raw) != len(y.raw) and state == MAPPED:
            out.resized.append(length_delta(old, new, to, tn))
        return
    if x.mnem == y.mnem:
        out.cons.add(MAPPED if same else (UNMAPPED if unpaired else CONFLICT))
        if not same:
            out.layout_ok = False
            out.deltas.append(mismatch)
        elif len(x.raw) != len(y.raw):
            out.resized.append(length_delta(old, new, to, tn))
        return
    cond_old, fall_old, cond_new, fall_new = (_edge(edges_old, 'cond'), _edge(edges_old, 'fall'),
                                              _edge(edges_new, 'cond'), _edge(edges_new, 'fall'))
    if is_conditional_branch(x.flow) and is_conditional_branch(y.flow):
        swapped = (inverted(x.mnem, y.mnem) and None not in (cond_old, fall_old, cond_new, fall_new)
                   and mapping.get(cond_old) == fall_new and mapping.get(fall_old) == cond_new)
        if swapped:
            out.cons.add(MAPPED)
            return
        out.layout_ok = False
        out.cons.add(UNMAPPED if unpaired else CONFLICT)
        out.deltas.append(_block_delta('condition', old, new, bo, bn, to, tn, DeltaInfo(condition=True)))
        return
    out.layout_ok = False
    out.cons.add(CONFLICT)
    out.deltas.append(mismatch)


def _check_entry(old: FnView, new: FnView, mapping: dict[int, int], out: CfgResult) -> None:
    """No proof without corresponding entry points (05 s2.5). Entry blocks that are not paired with each other
    are a `cfg` delta, which blocks every proof. An entry that no instruction starts at, or that lies at
    another place inside the paired block, is `unmapped`: no evidence either way, so no claim, but no proof
    either."""
    at_old, at_new = old.entry, new.entry
    if at_old is not None and at_new is not None:
        if mapping.get(at_old[0]) != at_new[0]:
            out.layout_ok = False
            out.deltas.append(_block_delta('cfg', old, new, at_old[0], at_new[0], None, None))
            return
        if at_old[1] == at_new[1]:
            return
    out.layout_ok = False
    out.cons.add(UNMAPPED)


def compare_cfg(old: FnView, new: FnView, align: Alignment, targets: TargetMap, voter: Voter | None = None,
                destination: Callable[[int, int], str] | None = None) -> CfgResult:
    """`destination(t, u)` tells whether two places outside the functions are the same one (the state of 05
    s2.7)."""
    destination = destination or (lambda t, u: targets.function_state(t, u, voter))
    out = CfgResult(layout_ok=align.by_key and not align.capped)
    mapping = align.block_map
    if not align.capped:                # a capped alignment pairs no block: nothing is known about the entry
        _check_entry(old, new, mapping, out)
        if not targets.identical:
            _check_labels(old, new, mapping, destination, out)
    for (bo, bn), (to, tn) in align.terminators.items():
        _check_block(old, new, bo, bn, to, tn, mapping, targets, voter, destination, out)
    for ordinal in align.old_blocks_only:
        out.layout_ok = False
        out.deltas.append(_block_delta('block-removed', old, new, ordinal, None, None, None,
                                       DeltaInfo(effect=holds_effect(old, ordinal))))
    for ordinal in align.new_blocks_only:
        out.layout_ok = False
        out.deltas.append(_block_delta('block-added', old, new, None, ordinal, None, None,
                                       DeltaInfo(effect=holds_effect(new, ordinal))))
    return out
