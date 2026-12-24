"""What the stored test runs of one rule version say together (`rules.stored_runs`). Pure: hand-built records, no engine."""
from __future__ import annotations

from patchtrace.rules import stored_runs
from patchtrace.rules.contracts import CellResult, EngineStamp, MatrixRun, RunRule, TargetRef

ENGINE = EngineStamp(version='1.21.0', version_source='pin')
RULE = RunRule(version_id='a' * 64, rule_sha256='b' * 64)
AT = '2026-10-14T10:00:00+00:00'


def row(name: str, verdict: str, *, role: str = 'extra', expect: str = 'unknown', state: str = 'hit'):
    """One file (its content is its name) and its scored cell."""
    target = TargetRef(target_id=f't-{name}', label=f'{name}.dll', role=role, sha256=name.encode().hex().ljust(64, '0'), size=1,
                       expect=expect)
    cell = CellResult(state='hit', hits=1, offsets=(1,), rvas=(0x1000,), verdict=verdict) if state == 'hit' else \
        CellResult(state='no-hit', hits=0, verdict=verdict) if state == 'no-hit' else \
        CellResult(state='not-scanned', reason='cancelled')
    return target, cell


def run_of(run_id: str, *rows, at: str = AT, status: str = 'complete', key: str = '9', rule: RunRule = RULE) -> MatrixRun:
    return MatrixRun(run_id=run_id, cache_key=key * 64, engine=ENGINE, status=status, rules=(rule,),
                     targets=tuple(t for t, _ in rows), cells=tuple(c for _, c in rows), limits={}, finished_at=at)


def test_a_run_made_in_the_same_second_or_by_a_slow_clock_is_still_the_newest():
    first = run_of('test-1', row('x', 'unscored'))
    assert stored_runs.stamp_after([], AT) == AT == stored_runs.stamp_after([first], AT).replace('.000001', '')
    second = stored_runs.scored_again(first, [first], AT)
    third = stored_runs.scored_again(first, [second, first], '2026-10-14T09:00:00+00:00')
    assert first.finished_at < second.finished_at < third.finished_at        # the text order is the time order, as stored
    assert len({first.run_id, second.run_id, third.run_id}) == 3
    assert stored_runs.stamp_after([third], '2026-10-14T11:00:00+00:00') == '2026-10-14T11:00:00+00:00'


def test_a_scored_run_names_the_scan_its_cells_come_from():
    scan = run_of('test-1', row('x', 'unscored'))
    other = run_of('test-2', row('y', 'unscored'), key='8', at='2026-10-14T10:00:30+00:00')
    cancelled = run_of('test-3', row('x', 'unscored'), status='cancelled', at='2026-10-14T10:00:40+00:00')
    scored = stored_runs.scored_again(scan, [scan, other, cancelled], '2026-10-14T10:01:00+00:00')
    later = run_of('test-4', row('x', 'unscored'), at='2026-10-14T10:02:00+00:00')
    stored = [later, scored, cancelled, other, scan]
    assert stored_runs.scan_of(scored, stored) is scan and stored_runs.scan_of(later, stored) is later
    assert stored_runs.scan_of(scored, [later, scored]) is None               # its scan could not be read: say no time


def test_only_role_expectation_and_verdict_make_another_result():
    one = run_of('test-1', row('x', 'unscored'), row('y', 'unscored'))
    swapped = run_of('test-1', row('y', 'unscored'), row('x', 'unscored'))
    renamed = one.model_copy(update={'targets': tuple(t.model_copy(update={'label': 'z.dll'}) for t in one.targets)})
    assert stored_runs.same_scores(one, swapped) and stored_runs.same_scores(one, renamed)
    assert not stored_runs.same_scores(one, run_of('test-1', row('x', 'unscored', role='clean'), row('y', 'unscored')))
    assert not stored_runs.same_scores(one, run_of('test-1', row('x', 'unexpected-hit', expect='no-hit'), row('y', 'unscored')))
    other_version = RULE.model_copy(update={'version_id': 'c' * 64})
    assert not stored_runs.same_scores(one, run_of('test-1', row('x', 'unscored'), row('y', 'unscored'), rule=other_version))
