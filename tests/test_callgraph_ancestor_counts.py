"""The callers of every lead are counted in one walk over the graph (docs/specs/program-e/WB2-integration-plan.md, A5)."""
from __future__ import annotations

import random

import pytest
from callgraph_delta_support import analysis

from patchtrace.callgraph import algo
from patchtrace.callgraph.algo import ancestor_counts, ancestors
from patchtrace.callgraph.csr import CSRGraph, build_csr
from patchtrace.callgraph.leads import build_leads
from patchtrace.callgraph.limits import GraphError


def _slow(graph: CSRGraph, nodes, marked) -> dict[int, tuple[int, int]]:
    found = {node: ancestors(graph, node) for node in nodes}
    return {node: (len(callers), sum(c in marked for c in callers)) for node, callers in found.items()}


@pytest.mark.parametrize('block', [1, 3, 4096])
@pytest.mark.parametrize('seed', range(25))
def test_counts_agree_with_one_walk_for_each_node(monkeypatch, seed, block):
    """Cycles, self calls, separate parts and unasked nodes included; the size of a block changes no count."""
    monkeypatch.setattr(algo, 'ANCESTOR_BLOCK', block)
    rng = random.Random(seed)
    n = rng.randint(1, 40)
    graph = build_csr(n, [(rng.randrange(n), rng.randrange(n)) for _ in range(rng.randint(0, 2 * n))])
    marked = {node for node in range(n) if rng.random() < .5}
    asked = [node for node in range(n) if rng.random() < .6]
    assert ancestor_counts(graph, asked, marked) == _slow(graph, asked, marked)


def test_no_asked_node_and_a_foreign_node():
    graph = build_csr(3, [(0, 1)])
    assert ancestor_counts(graph, [], {0}) == {}
    with pytest.raises(GraphError, match='PT-GRAPH-INPUT'):
        ancestor_counts(graph, [3], set())


def test_the_work_does_not_grow_with_the_number_of_asked_nodes(monkeypatch):
    """A chain of 2,000 calls: one walk for each node read 2,000,000 rows, half a minute for 10,000 real pairs."""
    n, reads = 2_000, []
    graph = build_csr(n, [(i, i + 1) for i in range(n - 1)])
    real = CSRGraph.predecessors
    monkeypatch.setattr(CSRGraph, 'predecessors', lambda self, node: reads.append(node) or real(self, node))
    assert ancestor_counts(graph, range(n), set()) == {node: (node, 0) for node in range(n)}
    assert len(reads) <= 4 * n


def test_a_cancelled_count_stops():
    graph = build_csr(10_000, [(i, i + 1) for i in range(9_999)])
    asked = iter([False] * 6 + [True] * 1_000)
    with pytest.raises(GraphError, match='PT-GRAPH-CANCEL'):
        ancestor_counts(graph, range(10_000), set(), lambda: next(asked))


@pytest.mark.parametrize('name', ['svc_pair', 'hostile_names', 'count_suffix', 'ambiguous_pair', 'cycle_hub'])
def test_a_lead_has_the_blast_of_its_own_function(name):
    snap, deltas = analysis(name)
    by_match = {delta.match_id: delta for delta in deltas}
    for lead in build_leads(snap, deltas):
        if lead.blast is None:
            continue
        side = snap.newer
        position = next(i for i, n in enumerate(side.nodes) if n.match_id == lead.match_id and n.kind != 'ambiguous')
        callers = ancestors(side.graph, position)
        assert (lead.blast.direct_callers, lead.blast.observed_callers, lead.blast.unknown_frontier) == (
            by_match[lead.match_id].callers_listed_newer, len(callers), sum(c not in side.listed for c in callers))
