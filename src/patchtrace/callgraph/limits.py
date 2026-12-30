"""Limits (GL-xx) and the error type shared by the call-graph kernel."""
from __future__ import annotations

from collections.abc import Callable

MAX_LABEL_STORED = 512  # GL-02
MAX_LABEL_SHOWN = 120
MAX_PATHS = 5  # GL-04
MAX_PATH_LENGTH = 12
PATH_VISIT_BUDGET = 200_000  # GL-04: shared adjacency examinations across all path-query phases
CANCEL_POP_INTERVAL = 4_096  # GL-12: queue pops; charged adjacency scans during path queries
CANCEL_CLAIM_INTERVAL = 200  # GL-12 (claims)
CANCEL_DELTA_INTERVAL = 10  # GL-12 (matches whose calls are compared)
LAYOUT_NODES_DEFAULT = 500  # GL-08 (visible nodes)
LAYOUT_NODES_HARD = 2_000  # also the raw node-entry admission cap
LAYOUT_EDGES_HARD = 8_000  # raw edge entries, including duplicate/dangling entries
LAYOUT_DUMMIES = 20_000
LAYOUT_SWEEPS = 8
LAYOUT_HALF_DEPTH = 4
LAYOUT_BUDGET_MS = 400

CancelCheck = Callable[[], bool] | None


class GraphError(Exception):
    """Call-graph failure with a stable `PT-GRAPH-*` code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f'{code}: {message}')
        self.code = code
        self.message = message
