"""A3 call delta of one modified pair: rename-invariant classes of every callee change (sets, not counts)."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import NamedTuple

from ..models import ComparisonProject
from .apis import api_hits
from .contracts import GraphNode, Pairing, Side
from .contracts_delta import MAX_CHANGES, ApiHintPort, CallDelta, CalleeChange, ChangeClass, Downgrade
from .labels import is_default_name
from .limits import CANCEL_DELTA_INTERVAL, CancelCheck, GraphError
from .noise import DEFAULT_HUBS, HubRegistry, hub_flags
from .project_input import SHARED_NAME, Entry
from .resolver import node_label
from .snapshot import CallSnapshot
from .text import sanitize

_ORDER: dict[str, int] = {c: i for i, c in enumerate(
    ('call-to-new-function', 'added-call', 'removed-call', 'callee-deleted', 'cannot-determine', 'same-link'))}
_NEW_CLASSES = frozenset({'added-call', 'call-to-new-function'})
_NOTE = 'only distinct callees are compared: call counts, order and call sites are not known'
_SHARED_NOTE = 'a listed name can mean several functions; a call to another one of them would not show'


@dataclass(frozen=True)
class DeltaContext:
    hints: ApiHintPort | None = None
    registry: HubRegistry = DEFAULT_HUBS
    diff_types: Mapping[str, tuple[str, ...]] = field(default_factory=dict)  # match id -> Ghidriff diff types


def diff_types_by_match(project: ComparisonProject) -> dict[str, tuple[str, ...]]:
    """Ghidriff's `diff_type` flags per match (hint text and the renumber-only test only)."""
    found: dict[str, tuple[str, ...]] = {}
    for match in project.matches:
        for record in (*match.older, *match.newer):
            types = record.metadata.get('diff_types')
            if isinstance(types, list):
                found[match.id] = tuple(sanitize(t, 40) for t in types if isinstance(t, str))
                break
    return found


class _Pair(NamedTuple):
    """One modified pair under comparison: the records whose call lists are compared."""
    snap: CallSnapshot
    ctx: DeltaContext
    older: Entry
    newer: Entry

    def caller(self, side: Side) -> str:
        return (self.older if side == 'older' else self.newer).label


def lookup(snap: CallSnapshot, side: Side, label: str, caller: str | None = None) -> tuple[int, GraphNode] | None:
    """The unique node of a raw label (same encoding rule as the resolver); ambiguous labels have none. A name that
    several functions can have may have two nodes: the one of its record, or the other one when `caller` is not tied
    to the record."""
    graph = snap.side(side)
    positions = graph.by_label.get(node_label(label), ())
    if len(positions) > 1 and snap.pairs.names.has(side, label):
        tied = caller is None or snap.pairs.names.ties_callee(side, label, caller)
        positions = tuple(p for p in positions if (graph.nodes[p].kind != 'ambiguous') == tied)
    return (positions[0], graph.nodes[positions[0]]) if len(positions) == 1 else None


def _flags(pair: _Pair, side: Side, label: str, found: tuple[int, GraphNode] | None, pairing: Pairing,
           cls: ChangeClass) -> tuple[str, ...]:
    flags: list[str] = ['inferred'] if pairing.inferred else []
    if found is None:
        return tuple(flags)
    position, node = found
    if node.kind == 'external':
        flags.append('import')
        if cls in _NEW_CLASSES:
            flags.append('newly-imported')
    if 'thunk-suspect' in node.flags:
        flags.append('thunk-suspect')
    fan_in = pair.snap.side(side).graph.in_degree(position) if _one_function(pair, label, node) else 0
    flags.extend(hub_flags(pair.ctx.registry, label, fan_in))
    return tuple(flags)


def _one_function(pair: _Pair, label: str, node: GraphNode) -> bool:
    """Whether the callers of a node are those of one function. A node stands for a name, so it can hold the callers
    of several functions; then their sum makes none of them a hub."""
    if node.kind == 'external' or is_default_name(label):
        return True
    return node.kind in {'function', 'paired-unchanged'} and not pair.snap.pairs.names.unknown(label)


def _change(pair: _Pair, cls: ChangeClass, older: str | None, newer: str | None, pairing: Pairing,
            reason: str = '') -> CalleeChange:
    old_found = lookup(pair.snap, 'older', older, pair.caller('older')) if older is not None else None
    new_found = lookup(pair.snap, 'newer', newer, pair.caller('newer')) if newer is not None else None
    side: Side = 'newer' if newer is not None else 'older'
    label, found = (newer, new_found) if newer is not None else (older, old_found)
    assert label is not None
    flags = _flags(pair, side, label, found, pairing, cls)
    hits = api_hits(pair.ctx.hints, label) if found is not None and found[1].kind == 'external' and cls != 'same-link' else ()
    return CalleeChange(
        cls=cls, older_label=sanitize(older) if older is not None else None,
        newer_label=sanitize(newer) if newer is not None else None,
        older_node=old_found[1].id if old_found else None, newer_node=new_found[1].id if new_found else None,
        pairing=pairing, flags=(*flags, 'api-hint') if hits else flags, api=hits, reason=sanitize(reason, 200))


def _doubt(pair: _Pair, side: Side, label: str, pairing: Pairing) -> str:
    """Why the function that a call list names `label` has no counterpart that can be named."""
    names = pair.snap.pairs.names
    told = {'many': 'the callee pairs with several functions', 'contested': 'engines disagree on the pairing'}
    if names.several(side, label) and not (pairing.kind in told and names.has(side, label)
                                           and names.ties_callee(side, label, pair.caller(side))):
        return SHARED_NAME
    return told.get(pairing.kind, 'no pairing was found for this callee')


def _undetermined(pair: _Pair, side: Side, label: str, pairing: Pairing) -> CalleeChange:
    labels = (label, None) if side == 'older' else (None, label)
    return _change(pair, 'cannot-determine', *labels, pairing, _doubt(pair, side, label, pairing))


def _old_changes(pair: _Pair, old: list[str], new: set[str], covered: set[str]) -> list[CalleeChange]:
    out = []
    for label in old:
        pairing = pair.snap.pairs.callee('older', pair.older.label, label)
        if pairing.kind in {'one', 'many'}:
            covered.update(pairing.partners)
        if pairing.kind == 'one':
            partner = pairing.partners[0]
            if partner not in new:
                out.append(_change(pair, 'removed-call', label, None, pairing))
                continue
            # The newer list can name another function that way: a link is a pair that both ends agree on.
            back = pair.snap.pairs.callee('newer', pair.newer.label, partner)
            if back.kind == 'one' and back.partners == (label,):
                out.append(_change(pair, 'same-link', label, partner, pairing))
            else:
                why = _doubt(pair, 'newer', partner, back)
                out.append(_change(pair, 'cannot-determine', label, partner, pairing, why))
        elif pairing.kind == 'removed':
            out.append(_change(pair, 'callee-deleted', label, None, pairing))
        else:
            out.append(_undetermined(pair, 'older', label, pairing))
    return out


def _new_changes(pair: _Pair, old: set[str], new: list[str], covered: set[str]) -> list[CalleeChange]:
    out, pairs = [], pair.snap.pairs
    for label in new:
        if label in covered:
            continue
        pairing = pairs.callee('newer', pair.newer.label, label)
        if pairing.kind == 'one':
            partner = pairing.partners[0]
            if partner in old:  # the older list may name this very function
                why = _doubt(pair, 'older', partner, pairs.callee('older', pair.older.label, partner))
                out.append(_change(pair, 'cannot-determine', partner, label, pairing, why))
            else:
                out.append(_change(pair, 'added-call', partner, label, pairing))
        elif pairing.kind == 'added':
            found = lookup(pair.snap, 'newer', label)
            external = found is not None and found[1].kind == 'external'
            out.append(_change(pair, 'added-call' if external else 'call-to-new-function', None, label, pairing))
        else:
            out.append(_undetermined(pair, 'newer', label, pairing))
    return out


def _shares_names(pair: _Pair) -> bool:
    """Whether a compared name can mean several functions. The name is compared once, however many of them are
    called, so nothing says that the calls are the same or that only some of them changed."""
    names = pair.snap.pairs.names
    lists: tuple[tuple[Side, Entry], ...] = (('older', pair.older), ('newer', pair.newer))
    return any(names.several(side, label) or names.unknown(label) for side, entry in lists for label in entry.callees)


def _downgrade(changes: list[CalleeChange], diff_types: tuple[str, ...]) -> Downgrade:
    different = [c for c in changes if c.cls != 'same-link']
    if changes and not different and 'called' in diff_types:
        return 'renumber-only'
    if different and all('hub' in c.flags for c in different):
        return 'hub-only'
    return 'none'


def _delta(snap: CallSnapshot, ctx: DeltaContext, match_id: str, older: list[Entry],
           newer: list[Entry]) -> CallDelta:
    types = ctx.diff_types.get(match_id, ())
    first_old, first_new = (older[0] if older else None), (newer[0] if newer else None)
    base = {'match_id': match_id, 'ghidriff_diff_types': types,
            'older_function_id': first_old.function_id if first_old else None,
            'newer_function_id': first_new.function_id if first_new else None,
            'older_label': sanitize(first_old.label) if first_old else None,
            'newer_label': sanitize(first_new.label) if first_new else None}
    if len(older) != 1 or len(newer) != 1:
        one_sided = not (older and newer)
        note = 'the function exists in only one build' if one_sided else 'several functions share the name'
        return CallDelta(state='one-sided' if one_sided else 'not-comparable', limitations=(note,), **base)
    old, new = older[0], newer[0]
    if not (old.callees or new.callees or old.callers or new.callers):
        return CallDelta(state='unavailable', limitations=('no call lists are stored for this pair',), **base)
    covered: set[str] = set()
    old_set, new_set, pair = set(old.callees), set(new.callees), _Pair(snap, ctx, old, new)
    changes = _old_changes(pair, sorted(old_set), new_set, covered)
    changes += _new_changes(pair, old_set, sorted(new_set), covered)
    shared = _shares_names(pair)
    downgrade = 'none' if shared else _downgrade(changes, types)
    ordered = sorted(changes, key=lambda c: (_ORDER[c.cls], c.newer_label or '', c.older_label or ''))
    return CallDelta(
        state='compared', downgrade=downgrade, changes=tuple(ordered[:MAX_CHANGES]),
        omitted=max(0, len(ordered) - MAX_CHANGES), limitations=(_NOTE, _SHARED_NOTE) if shared else (_NOTE,),
        callers_listed_older=len(set(old.callers)), callers_listed_newer=len(set(new.callers)), **base)


def _by_match(snap: CallSnapshot) -> dict[str, tuple[list[Entry], list[Entry]]]:
    grouped: dict[str, tuple[list[Entry], list[Entry]]] = {}
    for entry in snap.data.entries:
        older, newer = grouped.setdefault(entry.match_id, ([], []))
        (older if entry.side == 'older' else newer).append(entry)
    return grouped


def compute_delta(snap: CallSnapshot, match_id: str, ctx: DeltaContext | None = None) -> CallDelta:
    grouped = _by_match(snap).get(match_id)
    if grouped is None:
        raise GraphError('PT-GRAPH-INPUT', 'unknown match id')
    return _delta(snap, ctx or DeltaContext(), match_id, *grouped)


def compute_deltas(snap: CallSnapshot, ctx: DeltaContext | None = None,
                   cancel: CancelCheck = None) -> tuple[CallDelta, ...]:
    """Deltas of every emitted pair with a function on both sides, in emission order."""
    ctx = ctx or DeltaContext()
    grouped = _by_match(snap)
    out = []
    for count, pair in enumerate(snap.data.pairs):
        if cancel is not None and count % CANCEL_DELTA_INTERVAL == 0 and cancel():
            raise GraphError('PT-GRAPH-CANCEL', 'cancelled')
        if pair.older and pair.newer and pair.match_id in grouped:
            out.append(_delta(snap, ctx, pair.match_id, *grouped[pair.match_id]))
    return tuple(out)
