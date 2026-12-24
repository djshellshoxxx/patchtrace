"""What the stored test runs of one rule version say together. Pure: contracts in, plain facts out.

A stored run is one grid. The newest finished one describes a version (the export header and the panel say
which), and cells of different runs are never merged into one grid: they may come from other engine versions
or from expectations that the analyst has since corrected. What the described run leaves out is counted here,
so that a later and narrower test cannot hide it.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from ..enrichment.identity import domain_id
from .contracts import ENGINE_PIN, GRAMMAR, WORKER_CONTRACT, MatrixRun, RuleVersion

# the id of a run that holds the cells of an earlier scan, scored with other expectations or roles
SCORED = 'score-'


def _instant(stamp: str) -> datetime:
    return datetime.fromisoformat(stamp.replace('Z', '+00:00'))


def order(run: MatrixRun) -> tuple[datetime, str]:
    """The one meaning of "newest": the time, then the id (an older project can hold two runs of one second)."""
    return _instant(run.finished_at), run.run_id


def stamp_after(runs: Iterable[MatrixRun], now: str) -> str:
    """`now`, or a microsecond after the newest of `runs` when `now` is not later: of two runs made in one
    second the one made last is the newest (the rule of `RuleStore.add_decision`)."""
    latest = max((_instant(run.finished_at) for run in runs), default=None)
    if latest is None or _instant(now) > latest:
        return now
    return (latest + timedelta(microseconds=1)).isoformat()


def _scores(run: MatrixRun) -> dict[tuple[str, str], tuple[str, str, str]]:
    width = len(run.rules)
    return {(target.sha256, rule.version_id): (target.role, target.expect, run.cells[i * width + j].verdict)
            for i, target in enumerate(run.targets) for j, rule in enumerate(run.rules)}


def same_scores(one: MatrixRun, other: MatrixRun) -> bool:
    """Whether both runs give every file and rule version the same role, expectation and verdict. Names and
    order do not count: they do not change what an export or the panel says about the rule."""
    return _scores(one) == _scores(other)


def is_newest(run: MatrixRun, stored: Iterable[MatrixRun]) -> bool:
    """Whether no stored run with cells came after `run`. The export describes the newest finished run of a
    version, the panel the newest one of it and, as its grid, the newest one of any rule: only a run that is
    all of these is what all of them say."""
    return not any(other.status != 'failed' and order(other) > order(run) for other in stored)


def scored_again(run: MatrixRun, stored: Sequence[MatrixRun], now: str) -> MatrixRun:
    """`run` (cells of a stored scan with new verdicts) as a run of its own, newer than every stored one.
    Nothing was scanned for it; its id says so and `scan_of` finds the scan its cells come from."""
    finished = stamp_after(stored, now)
    run_id = SCORED + domain_id('rule-test-score', 1,
                                {'cache_key': run.cache_key, 'finished_at': finished})[:24]
    return MatrixRun.model_validate({**run.model_dump(), 'run_id': run_id, 'finished_at': finished})


def moved(run: MatrixRun) -> str | None:
    """What this release changed since the run was made: the pinned `engine`, the rule `format`, or nothing.
    The cells of such a run are kept and stale; the rules it tested are not (spec R-16)."""
    if run.engine.version != ENGINE_PIN:
        return 'engine'
    return None if (run.engine.grammar, run.engine.worker) == (GRAMMAR, WORKER_CONTRACT) else 'format'


def scan_of(run: MatrixRun, stored: Iterable[MatrixRun]) -> MatrixRun | None:
    """The run in which the engine produced the cells of `run`: itself, or for a run that was scored again the
    newest scan of the same cache key before it (None when that row is gone or could not be read)."""
    if not run.run_id.startswith(SCORED):
        return run
    scans = [r for r in stored if r.cache_key == run.cache_key and r.status == 'complete'
             and not r.run_id.startswith(SCORED) and order(r) < order(run)]
    return max(scans, key=order, default=None)


@dataclass(frozen=True)
class Unexpected:
    """Files whose newest scored result is unexpected and is not in the run that describes the version."""
    hits: int = 0
    misses: int = 0

    def __bool__(self) -> bool:
        return bool(self.hits or self.misses)


def column_of(run: MatrixRun, version: RuleVersion) -> int | None:
    """The column of exactly this version, with this text."""
    return next((i for i, rule in enumerate(run.rules)
                 if (rule.version_id, rule.rule_sha256) == (version.version_id, version.rule_sha256)), None)


def _scored(run: MatrixRun, column: int) -> dict[str, str]:
    """The verdict of each file (by content) that the run scored; a file it did not scan or had no expectation
    for is left out. Should one file ever stand in two rows, an unexpected verdict is the one kept."""
    found: dict[str, str] = {}
    for target, cell in zip(run.targets, run.cells[column::len(run.rules)], strict=True):
        if cell.verdict != 'unscored' and not found.get(target.sha256, '').startswith('unexpected'):
            found[target.sha256] = cell.verdict
    return found


def other_unexpected(version: RuleVersion, stored: Iterable[MatrixRun],
                     described: MatrixRun | None) -> Unexpected:
    """The unexpected results that `described` (the run an export or the panel shows) leaves out. The newest
    run that scored a file stands for it, a partial or cancelled one too: an expectation that the analyst
    corrected later is not brought back, and a later test without that file, or without an expectation for it,
    does not make its result go away."""
    newest: dict[str, str] = {}
    shown: dict[str, str] = {}
    for run in sorted(stored, key=order, reverse=True):
        column = None if run.status == 'failed' else column_of(run, version)
        if column is None:
            continue
        found = _scored(run, column)
        if described is not None and run.run_id == described.run_id:
            shown = found
        for sha, verdict in found.items():
            newest.setdefault(sha, verdict)
    left = [verdict for sha, verdict in newest.items() if shown.get(sha) != verdict]
    return Unexpected(left.count('unexpected-hit'), left.count('unexpected-miss'))
