"""A5 blast radius and entry distance: honest upper bounds over the observed (stored-list) edges."""
from __future__ import annotations

from collections.abc import Iterable

from .algo import ancestor_counts, shortest_distance
from .contracts import Side
from .contracts_delta import Blast, EntryDistance, EntryPort
from .limits import CancelCheck, GraphError
from .snapshot import CallSnapshot, SideGraph
from .text import sanitize


def _position(graph: SideGraph, side: Side, node_id: str) -> int:
    position = graph.index.get(node_id)
    if position is None:
        raise GraphError('PT-GRAPH-INPUT', f'unknown {side} node id')
    return position


def observed_callers(snap: CallSnapshot, side: Side, node_ids: Iterable[str],
                     cancel: CancelCheck = None) -> dict[str, tuple[int, int]]:
    """For each node: the functions with an observed path to it, and those of them whose own lists are stored."""
    graph = snap.side(side)
    positions = {node_id: _position(graph, side, node_id) for node_id in node_ids}
    found = ancestor_counts(graph.graph, positions.values(), graph.listed, cancel)
    return {node_id: found[position] for node_id, position in positions.items()}


def blast(snap: CallSnapshot, side: Side, node_id: str, cancel: CancelCheck = None,
          listed: int | None = None, callers: tuple[int, int] | None = None) -> Blast:
    """`listed` is the length of the record's own callers list when it is known. Without it the edges are
    counted, which lack the callers whose name several functions can have. `callers` is the node's entry of
    `observed_callers`, for a caller that asks about many nodes."""
    graph = snap.side(side)
    position = _position(graph, side, node_id)
    direct = listed if listed is not None else sum(
        'calling' in graph.support[(caller, position)] for caller in graph.graph.predecessors(position))
    observed, known = callers or observed_callers(snap, side, [node_id], cancel)[node_id]
    return Blast(direct_callers=direct, observed_callers=observed, unknown_frontier=observed - known)


def entry_distance(snap: CallSnapshot, side: Side, node_id: str, entries: EntryPort | None,
                   cancel: CancelCheck = None) -> EntryDistance:
    """Hops on the shortest observed path from an entry (an upper bound), `not-reached`, or `unknown`
    when no entry label is present in the graph."""
    graph = snap.side(side)
    target = _position(graph, side, node_id)
    best: tuple[int, str] | None = None
    present = False
    for label in sorted(entries.entries(side)) if entries is not None else ():
        positions = graph.by_label.get(sanitize(label), ())
        if len(positions) != 1 or snap.pairs.names.several(side, label):  # it can be another of that name
            continue
        present = True
        hops = shortest_distance(graph.graph, positions[0], target, cancel)
        if hops >= 0 and (best is None or hops < best[0]):
            best = (hops, sanitize(label, 120))
    if best is not None:
        return EntryDistance(state='reached', hops=best[0], via=best[1])
    return EntryDistance(state='not-reached' if present else 'unknown')
