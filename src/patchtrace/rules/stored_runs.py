"""What the stored test runs of one rule version say together. Pure: contracts in, plain facts out.

A stored run is one grid. The newest finished one describes a version (the export header and the panel say which), and cells of
different runs are never merged into one grid: they may come from other engine versions or from expectations that the analyst
has since corrected. What the described run leaves out is counted here, so that a later and narrower test cannot hide it.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta

from ..enrichment.identity import domain_id
from .contracts import MatrixRun

SCORED = 'score-'    # the id of a run that holds the cells of an earlier scan, scored with other expectations or roles


def _instant(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp.replace('Z', '+00:00'))


def _order(run: MatrixRun) -> tuple[datetime, str]:
    return _instant(run.finished_at), run.run_id


def stamp_after(runs: Iterable[MatrixRun], now: str) -> str:
    """`now`, or a microsecond after the newest of `runs` when `now` is not later: of two runs made in one second the one
    made last is the newest (the rule of `RuleStore.add_decision`)."""
    latest = max((_instant(run.finished_at) for run in runs), default=None)
    if latest is None or _instant(now) > latest:
        return now
    return (latest + timedelta(microseconds=1)).isoformat()


def _scores(run: MatrixRun) -> dict[tuple[str, str], tuple[str, str, str]]:
    width = len(run.rules)
    return {(target.sha256, rule.version_id): (target.role, target.expect, run.cells[i * width + j].verdict)
            for i, target in enumerate(run.targets) for j, rule in enumerate(run.rules)}


def same_scores(one: MatrixRun, other: MatrixRun) -> bool:
    """Whether both runs give every file and rule version the same role, expectation and verdict. Names and order do not
    count: they do not change what an export or the panel says about the rule."""
    return _scores(one) == _scores(other)


def scored_again(run: MatrixRun, stored: Sequence[MatrixRun], now: str) -> MatrixRun:
    """`run` (cells of a stored scan with new verdicts) as a run of its own, newer than every stored one. Nothing was scanned
    for it; its id says so and `scan_of` finds the scan its cells come from."""
    finished = stamp_after(stored, now)
    run_id = SCORED + domain_id('rule-test-score', 1, {'cache_key': run.cache_key, 'finished_at': finished})[:24]
    return MatrixRun.model_validate({**run.model_dump(), 'run_id': run_id, 'finished_at': finished})


def scan_of(run: MatrixRun, stored: Iterable[MatrixRun]) -> MatrixRun | None:
    """The run in which the engine produced the cells of `run`: itself, or for a run that was scored again the newest scan
    of the same cache key before it (None when that row is gone or could not be read)."""
    if not run.run_id.startswith(SCORED):
        return run
    scans = [r for r in stored if r.cache_key == run.cache_key and r.status == 'complete'
             and not r.run_id.startswith(SCORED) and _order(r) < _order(run)]
    return max(scans, key=_order, default=None)
