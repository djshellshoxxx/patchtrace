"""The ladder as a fusion source (04 s1, 05 s1.1; 01 s5 `compute`): the analyst's 1:1 corrections as P00 anchors going
in, and a `Correspondence` over two real sidecars coming out as the `AdapterOutput` the arbiter takes.

Fusion never sees function ids, only RVAs: the atoms of sources `pt-ladder` and `pt-bytes` (one per pair, with the pass,
tier and evidence class of the pair) and the display names of the paired functions. A function that the ladder
does not pair is a one-sided observation with a reason: a leftover, or a member of a group (`duplicate`,
`icf`, `inlined-into`, `outlined-from`). A group is never a `SourceGroup`: that would take its functions away
from the pairs of other sources. Imports and externals have no rows; `limitations` counts them.
"""
from __future__ import annotations

from collections.abc import Iterable

from ..contracts import Atom
from ..ir import schema
from ..ir.reader import IrReader
from ..ladder.types import Correspondence
from ..limits import Budget
from . import AdapterOutput, Ledger, NodeRecord, clean_name

_IMPORT = schema.FN_FLAGS['import']
_KIND = {schema.KIND_CODES['normal']: 'function', schema.KIND_CODES['thunk']: 'thunk',
         schema.KIND_CODES['external']: 'external'}


def anchor_pairs(atoms: Iterable[Atom], older: IrReader, newer: IrReader) -> tuple[tuple[tuple[int, int], ...], int]:
    """The tier-M 1:1 corrections as (older fid, newer fid), sorted, and the number of corrections that name an address
    which is no function entry of the IR (they stay manual atoms for fusion; the ladder cannot use them)."""
    found, skipped = set(), 0
    for atom in atoms:
        if atom.tier != 'M' or atom.cardinality != '1:1' or atom.older_rva is None or atom.newer_rva is None:
            continue
        fids = (older.functions.rva_to_fid.get(atom.older_rva), newer.functions.rva_to_fid.get(atom.newer_rva))
        if None in fids:
            skipped += 1
        else:
            found.add(fids)
    return tuple(sorted(found)), skipped


def _node(side: str, reader: IrReader, fid: int) -> NodeRecord:
    table = reader.functions
    kind = 'import' if table.get('flags', fid) & _IMPORT else _KIND[table.get('kind', fid)]
    return NodeRecord(side, table.get('rva', fid), clean_name(table.name[fid]), kind)  # type: ignore[arg-type]


def ladder_output(corr: Correspondence, older: IrReader, newer: IrReader, *, anchors_skipped: int = 0,
                  budget: Budget | None = None) -> AdapterOutput:
    """Atoms, names and limitations of one ladder run. A `partial` run (deadline or cancel) names its stop reason: it is
    a degrading limitation, so the result is `partial` too. Leftovers and group members of kind `function` or
    `thunk` become one-sided tier-W atoms with a node each (A-29: an IR-only result shows them as
    `older-only`/`newer-only` rows); imports and externals are only counted."""
    ledger = Ledger()
    if corr.status == 'partial':
        ledger.flag(f'ladder-partial:{corr.stop_reason}')
    for slug, count in corr.limits_hit:
        ledger.count(f'ladder-limit-{slug}', count)
    ledger.count('ladder-anchors-outside-ir', anchors_skipped)
    nodes = {(pair.older_fid, pair.newer_fid) for pair in corr.pairs}
    records = [_node('older', older, o) for o, _ in sorted(nodes)] + [_node('newer', newer, n) for _, n in sorted(nodes)]
    atoms = list(corr.atoms())
    for side, reader, items in (('older', older, corr.older_only), ('newer', newer, corr.newer_only)):
        rvas = corr.older_rva if side == 'older' else corr.newer_rva
        single = [(item.fid, corr.leftover_atom(side, item)) for item in items]  # type: ignore[arg-type]
        single += [(fid, corr.member_atom(side, fid, group))  # type: ignore[arg-type]
                   for fid, group in corr.group_members(side)]  # type: ignore[arg-type]
        for fid, atom in sorted(single, key=lambda x: rvas[x[0]]):
            if budget is not None:
                budget.tick()
            record = _node(side, reader, fid)  # type: ignore[arg-type]
            if record.kind in ('function', 'thunk'):
                atoms.append(atom)
                records.append(record)
            else:
                ledger.count(f'ladder-leftovers-not-shown:{record.kind}', 1)
    return AdapterOutput(atoms=tuple(atoms), nodes=tuple(records), limitations=ledger.render())
