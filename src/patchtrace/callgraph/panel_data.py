"""Qt-free worker side of the Calls panel: build the snapshot, deltas and leads from an immutable project copy,
query a neighbourhood and lay it out. Workers get a deep copy of the project, never the live service."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from ..models import ComparisonProject
from .contracts import GraphView, Pairing, Side
from .contracts_delta import CallDelta, GraphLead
from .delta import DeltaContext, compute_deltas, diff_types_by_match
from .dot import render_dot
from .export_json import GraphExport, default_name
from .layout import Layout, layout_view
from .leads import build_leads
from .limits import GraphError
from .project_input import ProjectInput, read_project_input
from .query import QueryDirection, named_nodes, neighbourhood, partner
from .snapshot import CallSnapshot, GhidriffListSource, build_snapshot
from .text import sanitize
from .view_model import NeighbourRow, PanelFlag, neighbour_rows

Cancel = Callable[[], bool]
NEIGHBOUR_NODES = 500   # normal cap of the spec (the default query is 100)
NEIGHBOUR_EDGES = 2_000


@dataclass(frozen=True)
class GraphData:
    """Everything one project read produced; immutable once built, shared with workers read-only."""
    snapshot: CallSnapshot
    deltas: tuple[CallDelta, ...]
    leads: tuple[GraphLead, ...]
    raw_missing: bool  # preserved raw output unusable: missing, unreadable, malformed or hash mismatch
    raw_absent: bool = False  # nothing wrong with the file, but no unchanged-pair data to read


@dataclass(frozen=True)
class Failure:
    code: str
    message: str


@dataclass(frozen=True)
class QuerySpec:
    match_id: str
    side: Side
    direction: QueryDirection
    depth: int
    show_unresolved: bool


@dataclass(frozen=True)
class Neighbourhood:
    spec: QuerySpec
    view: GraphView
    focus_id: str
    rows: tuple[NeighbourRow, ...]
    total: int
    diagram: Layout | Failure
    empty: PanelFlag | None = None  # why there is no row, when there is none
    query_capped: bool = False  # the query reached its own limit; the project cap also sets `view.truncated`


def load_graph_data(project: ComparisonProject, root: Path | None, cancel: Cancel) -> GraphData | Failure:
    """Worker: the snapshot, deltas and leads of a project copy. A stored-data problem is a `Failure` value."""
    from ..nway.series import read_raw_matches
    try:
        data = read_project_input(project, root, read_raw_matches)
    except GraphError as exc:
        return Failure(exc.code, exc.message)
    return load_from_input(data, project, cancel)


def load_from_input(data: ProjectInput, project: ComparisonProject, cancel: Cancel) -> GraphData | Failure:
    try:
        snapshot = build_snapshot(data, cancel=cancel)
        deltas = compute_deltas(snapshot, DeltaContext(diff_types=diff_types_by_match(project)), cancel)
        leads = build_leads(snapshot, deltas, None, cancel)
    except GraphError as exc:
        return Failure(exc.code, exc.message)
    return GraphData(snapshot, deltas, leads, data.raw.status == 'degraded', data.raw.status == 'absent')


def seed_label(data: GraphData, spec: QuerySpec) -> str | None:
    delta = next((d for d in data.deltas if d.match_id == spec.match_id), None)
    if delta is None:
        return None
    return delta.newer_label if spec.side == 'newer' else delta.older_label


def query(data: GraphData, spec: QuerySpec, cancel: Cancel) -> Neighbourhood | Failure | PanelFlag | None:
    """Worker: the bounded neighbourhood of the seed row. None means the seed has no function on this side; a flag says
    why it has no node: no entry that was read names it (an import has no node of its own)."""
    label = seed_label(data, spec)
    if label is None:
        return None
    try:
        if (label not in data.snapshot.side(spec.side).by_label
                and (missing := _why_empty(data.snapshot, spec, label, cancel)) != 'not-tied'):
            return missing
        focus = named_nodes(data.snapshot, spec.side, label)[0]  # the record, not another function of its name
        view = neighbourhood(data.snapshot, spec.side, [focus.id], spec.direction, spec.depth,
                             NEIGHBOUR_NODES, NEIGHBOUR_EDGES, cancel)
        capped = _query_capped(data.snapshot, view)
        hidden = set() if spec.show_unresolved else _unresolved(view) - {focus.id}  # the centre is never filtered
        view = _only(view, {n.id for n in view.nodes} - hidden)
        delta = next((d for d in data.deltas if d.match_id == spec.match_id), None)
        pairings = {n.id: _pairing(data.snapshot, spec.side, n.id) for n in view.nodes}
        rows, total = neighbour_rows(view, focus.id, delta=delta, pairings=pairings)
        view = _only(view, {focus.id, *(row.node_id for row in rows)})  # the diagram and export show what the table lists
        empty = None if rows else 'all-hidden' if hidden else _why_empty(data.snapshot, spec, label, cancel)
        diagram = _diagram(view, focus.id, cancel)
    except GraphError as exc:
        return Failure(exc.code, exc.message)
    return Neighbourhood(spec, view, focus.id, rows, total, diagram, empty, capped)


def _query_capped(snapshot: CallSnapshot, view: GraphView) -> bool:
    """Whether the unfiltered `view` reached a limit of the query. A graph over the project cap marks every
    view as truncated, so the view's own size decides there; a view of exactly that size counts as capped."""
    if not snapshot.truncated:
        return view.truncated
    return bool(view.more) or len(view.nodes) >= NEIGHBOUR_NODES or len(view.edges) >= NEIGHBOUR_EDGES


def _diagram(view: GraphView, focus: str, cancel: Cancel) -> Layout | Failure:
    """A drawing limit must not discard the complete queried graph or its textual evidence."""
    try:
        return layout_view(view, focus, cancel=cancel)
    except GraphError as exc:
        if exc.code == 'PT-GRAPH-CANCEL':
            raise
        return Failure(exc.code, exc.message)


def _pairing(snapshot: CallSnapshot, side: Side, node_id: str) -> Pairing:
    return partner(snapshot, side, node_id)


def _named(snapshot: CallSnapshot, side: Side, label: str,
           cancel: Cancel) -> tuple[set[QueryDirection], set[QueryDirection]]:
    """The directions in which a stored list names `label`: in entries the graph read, also where they never became an
    edge, and in entries past its cap. The cap counts the entries of both sides, the older ones first."""
    source = GhidriffListSource(snapshot.data)
    before = 0 if side == 'older' else sum(1 for _ in source.claims('older', cancel))
    read: set[QueryDirection] = set()
    unread: set[QueryDirection] = set()
    for number, claim in enumerate(source.claims(side, cancel), before):
        found = read if number < snapshot.claims else unread
        found |= {d for d, name in (('in', claim.callee), ('out', claim.caller)) if sanitize(name) == label}
    return read, unread


def _why_empty(snapshot: CallSnapshot, spec: QuerySpec, label: str, cancel: Cancel) -> PanelFlag:
    """What the status line may say about a query without neighbours: names that are stored are never denied, and
    entries the cap left out are not blamed on the function."""
    read, unread = _named(snapshot, spec.side, label, cancel)
    graph = snapshot.side(spec.side)
    for position in graph.by_label.get(label, ()):
        read |= {d for d, linked in (('in', graph.graph.predecessors(position)),
                                     ('out', graph.graph.successors(position))) if len(linked)}
    chosen = {'in', 'out'} if spec.direction == 'both' else {spec.direction}
    if not read | unread:
        return 'no-lists'
    if chosen & unread:
        return 'not-read'
    if chosen & read:
        return 'not-tied'
    return 'no-callers' if spec.direction == 'in' else 'no-callees'


def _unresolved(view: GraphView) -> set[str]:
    return {n.id for n in view.nodes if n.kind in ('label-only', 'external')}


def _only(view: GraphView, keep: set[str]) -> GraphView:
    return view.model_copy(update={
        'nodes': tuple(n for n in view.nodes if n.id in keep),
        'edges': tuple(e for e in view.edges if e.src in keep and e.dst in keep)})


def layers(found: Neighbourhood) -> dict[str, int]:
    """Read the completed worker geometry; this never runs layout on a UI caller."""
    return {n.id: n.layer for n in found.diagram.nodes} if isinstance(found.diagram, Layout) else {}


def positions(found: Neighbourhood) -> dict[str, tuple[float, float]]:
    """Cached centres in normalized layout units; the GUI applies its actual font metrics."""
    return ({n.id: (n.x + n.w / 2, n.y + n.h / 2) for n in found.diagram.nodes}
            if isinstance(found.diagram, Layout) else {})


def diagram_notice(found: Neighbourhood) -> str:
    """Drawing-only limitations, independent of the source graph's truncation and more markers."""
    diagram = found.diagram
    if isinstance(diagram, Failure):
        return f'Diagram unavailable: {diagram.message}. Use the Neighbours table or narrow the depth.'
    reasons = {'nodes': 'nodes at the drawing limit', 'depth': 'nodes beyond the drawing depth',
               'disconnected': 'disconnected nodes', 'long-edges': 'long call routes at the drawing limit'}
    if not diagram.notes:
        return ''
    omissions = '; '.join(f'{note.dropped:,} {reasons[note.kind]}' for note in diagram.notes)
    return f'Diagram omits {omissions}. The Neighbours table and export retain the queried graph.'


# ---- DOT export of what is shown (docs/specs/panels/graph-inspection.md section 1) -------------------------------


def dot_export(data: GraphData, found: Neighbourhood) -> GraphExport:
    """The visible neighbourhood as a one-sided `GraphExport`; nothing outside the shown view is added."""
    ids = data.snapshot.data
    view = found.view
    shown = {found.spec.side: view}
    return GraphExport(
        project_id=ids.project_id, run_id=ids.run_id, match_id=found.spec.match_id, older_sha256=ids.older_sha256,
        newer_sha256=ids.newer_sha256, older=shown.get('older'), newer=shown.get('newer'), truncated=view.truncated,
        limitations=view.limitations)


def dot_text(data: GraphData, found: Neighbourhood) -> str:
    """DOT text of the visible graph. Raises `GraphError` (PT-GRAPH-EXPORT) over the size cap."""
    return render_dot(dot_export(data, found))


def dot_name(text: str) -> str:
    """Suggested file name: derived from the content, never from function names."""
    return default_name(text, 'dot')
