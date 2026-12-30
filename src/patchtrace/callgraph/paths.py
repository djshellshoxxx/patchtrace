"""A6 observed call paths between two nodes, over functions that have stored call lists."""
from __future__ import annotations

from .algo import simple_paths
from .contracts import Side
from .contracts_delta import ObservedPaths
from .limits import MAX_PATH_LENGTH, MAX_PATHS, CancelCheck, GraphError
from .snapshot import CallSnapshot

_NONE_NOTE = 'Not found among the {count} functions with stored call lists; this is not proof that no path exists.'
_NONE_SHARED_NOTE = ('Not found among {count} of the {total} functions with stored call lists; the calls of the other {shared} '
                     'are not followed, because their names are ambiguous. This is not proof that no path exists.')
_SHARED_SOURCE_NOTE = 'The calls of {label} are not followed: {reason}. This is not proof that no path exists.'
_FOUND_NOTE = 'The shortest observed path has {calls}; calls outside the stored lists are not seen.'
_LONG_NOTE = ('The shortest observed path has {calls}; paths longer than {limit} calls are not listed. Calls outside the '
              'stored lists are not seen.')
_SHARED_NOTE = ('The calls of {shared} functions with stored call lists are not followed, because their names are '
                'ambiguous.')
_SAME_NOTE = 'The source and the target are the same function.'
_SAME_NAME_NOTE = 'The source and the target are the same ambiguous name.'
_CAPPED_NOTE = 'Path search reached its work limit; more paths may exist.'


def find_paths(snap: CallSnapshot, side: Side, src_id: str, dst_id: str,
               cancel: CancelCheck = None, *, max_paths: int = MAX_PATHS) -> ObservedPaths:
    """`truncated` says that a limit hid a path or can hide one: the work limit, or a shortest path longer than
    `MAX_PATH_LENGTH`. `more_paths` says that more than `max_paths` paths of at most that length exist. The note names
    functions whose calls are not followed, because their names are ambiguous."""
    graph = snap.side(side)
    for node_id in (src_id, dst_id):
        if node_id not in graph.index:
            raise GraphError('PT-GRAPH-INPUT', f'unknown {side} node id')
    src, dst = graph.index[src_id], graph.index[dst_id]
    allowed = None if snap.completeness == 'whole-program' else graph.listed
    result = simple_paths(graph.graph, src, dst, max_paths, cancel=cancel, allowed=allowed)
    paths = tuple(tuple(graph.nodes[p].id for p in path) for path in result.paths)
    labels = {node_id: graph.nodes[graph.index[node_id]].label for path in paths for node_id in path}
    too_long = result.shortest is not None and result.shortest > MAX_PATH_LENGTH
    calls = f'{result.shortest} call' + ('' if result.shortest == 1 else 's')
    ambiguous, shared = graph.nodes[src].kind == 'ambiguous', graph.unfollowed
    if src == dst:
        note = _SAME_NAME_NOTE if ambiguous else _SAME_NOTE
    elif ambiguous:
        note = _SHARED_SOURCE_NOTE.format(label=graph.nodes[src].label, reason=graph.nodes[src].reason)
    elif too_long or paths:
        note = _LONG_NOTE.format(calls=calls, limit=MAX_PATH_LENGTH) if too_long else _FOUND_NOTE.format(calls=calls)
        note += ' ' + _SHARED_NOTE.format(shared=shared) if shared else ''
    elif shared:
        note = _NONE_SHARED_NOTE.format(count=len(graph.listed), total=len(graph.listed) + shared, shared=shared)
    else:
        note = _NONE_NOTE.format(count=len(graph.listed))
    if result.truncated:
        note += ' ' + _CAPPED_NOTE
    return ObservedPaths(side=side, paths=paths, labels=labels, truncated=result.truncated or too_long,
                         more_paths=result.more_paths, completeness=snap.completeness, note=note)
