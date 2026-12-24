"""What the stored test runs of one rule version say together (`rules.stored_runs`). Pure: hand-built records,
no engine."""
from __future__ import annotations

from patchtrace.rules import stored_runs
from patchtrace.rules.contracts import CellResult, EngineStamp, MatrixRun, RuleVersion, RunRule, TargetRef

ENGINE = EngineStamp(version='1.21.0', version_source='pin')
RULE = RunRule(version_id='a' * 64, rule_sha256='b' * 64)
AT = '2026-10-14T10:00:00+00:00'


def row(name: str, verdict: str, *, role: str = 'extra', expect: str = 'unknown', state: str = 'hit'):
    """One file (its content is its name) and its scored cell."""
    target = TargetRef(target_id=f't-{name}', label=f'{name}.dll', role=role,
                       sha256=name.encode().hex().ljust(64, '0'), size=1,
                       expect=expect)
    cell = CellResult(state='hit', hits=1, offsets=(1,), rvas=(0x1000,),
                      verdict=verdict) if state == 'hit' else \
        CellResult(state='no-hit', hits=0, verdict=verdict) if state == 'no-hit' else \
        CellResult(state='not-scanned', reason='cancelled')
    return target, cell


def run_of(run_id: str, *rows, at: str = AT, status: str = 'complete', key: str = '9',
           rule: RunRule = RULE) -> MatrixRun:
    return MatrixRun(run_id=run_id, cache_key=key * 64, engine=ENGINE, status=status, rules=(rule,),
                     targets=tuple(t for t, _ in rows), cells=tuple(c for _, c in rows), limits={},
                     finished_at=at)


def test_a_run_made_in_the_same_second_or_by_a_slow_clock_is_still_the_newest():
    first = run_of('test-1', row('x', 'unscored'))
    assert stored_runs.stamp_after([], AT) == AT == stored_runs.stamp_after([first], AT).replace('.000001',
                                                                                                 '')
    second = stored_runs.scored_again(first, [first], AT)
    third = stored_runs.scored_again(first, [second, first], '2026-10-14T09:00:00+00:00')
    # the text order is the time order, as stored
    assert first.finished_at < second.finished_at < third.finished_at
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
    # its scan could not be read: say no time
    assert stored_runs.scan_of(scored, [later, scored]) is None


def test_a_run_is_the_newest_when_no_run_with_cells_came_after_it():
    first = run_of('test-1', row('x', 'unscored'))
    # the same second: the order of `RuleStore.tests`
    twin = run_of('test-2', row('x', 'unscored'))
    stopped = run_of('test-3', row('x', 'unscored'), status='cancelled', at='2026-10-14T10:01:00+00:00')
    failed = MatrixRun(run_id='test-4', cache_key='9' * 64, engine=ENGINE, status='failed', rules=(RULE,),
                       targets=(row('x', 'unscored')[0],), cells=(), limits={},
                       finished_at='2026-10-14T10:02:00+00:00')
    assert stored_runs.is_newest(first, [first]) and stored_runs.is_newest(first, [failed, first])
    assert not stored_runs.is_newest(first, [twin, first]) and stored_runs.is_newest(twin, [twin, first])
    # the panel shows a cancelled run
    assert not stored_runs.is_newest(twin, [stopped, twin])


def test_only_role_expectation_and_verdict_make_another_result():
    one = run_of('test-1', row('x', 'unscored'), row('y', 'unscored'))
    swapped = run_of('test-1', row('y', 'unscored'), row('x', 'unscored'))
    renamed = one.model_copy(update={'targets': tuple(t.model_copy(update={'label': 'z.dll'})
                                                      for t in one.targets)})
    assert stored_runs.same_scores(one, swapped) and stored_runs.same_scores(one, renamed)
    assert not stored_runs.same_scores(one, run_of('test-1', row('x', 'unscored', role='clean'),
                                                   row('y', 'unscored')))
    assert not stored_runs.same_scores(one, run_of('test-1', row('x', 'unexpected-hit', expect='no-hit'),
                                                   row('y', 'unscored')))
    other_version = RULE.model_copy(update={'version_id': 'c' * 64})
    assert not stored_runs.same_scores(one, run_of('test-1', row('x', 'unscored'), row('y', 'unscored'),
                                                   rule=other_version))


# its identity is all that is read
VERSION = RuleVersion.model_construct(version_id=RULE.version_id, rule_sha256=RULE.rule_sha256)


def left(described, *stored) -> tuple[int, int]:
    found = stored_runs.other_unexpected(VERSION, stored, described)
    return found.hits, found.misses


def test_unexpected_results_outside_the_described_run_are_counted_once_per_file():
    clean = run_of('test-1', row('x', 'unexpected-hit', role='clean'),
                   row('y', 'unexpected-miss', state='no-hit'))
    twice = run_of('test-2', row('x', 'unexpected-hit', role='clean'), at='2026-10-14T10:01:00+00:00')
    pair = run_of('test-3', row('p', 'as-expected'), at='2026-10-14T10:02:00+00:00')
    assert left(pair, pair, twice, clean) == (1, 1) and left(None, twice, clean) == (1, 1)
    # the same finding again is already counted above
    assert left(clean, clean, twice) == (0, 0)
    assert left(clean, clean) == (0, 0) and left(None) == (0, 0)
    assert not stored_runs.Unexpected() and stored_runs.Unexpected(misses=1)


def test_the_last_scored_result_of_a_file_is_the_one_that_counts():
    old = run_of('test-1', row('x', 'unexpected-hit'))
    corrected = run_of('test-2', row('x', 'as-expected'), at='2026-10-14T10:01:00+00:00')
    unset = run_of('test-3', row('x', 'unscored'), at='2026-10-14T10:02:00+00:00')
    unread = run_of('test-4', row('x', 'unscored', state='gone'), at='2026-10-14T10:03:00+00:00',
                    status='partial')
    assert left(corrected, old, corrected) == (0, 0) and left(unset, unset, corrected, old) == (0, 0)
    assert left(unset, unset, old) == (1, 0) and left(unread, unread, unset, old) == (1, 0)
    stopped = run_of('test-5', row('x', 'unexpected-hit'), at='2026-10-14T10:04:00+00:00', status='cancelled')
    # the described run is older and says otherwise
    assert left(corrected, stopped, corrected) == (1, 0)


def test_a_failed_run_or_another_rule_text_says_nothing():
    failed = MatrixRun(run_id='test-0', cache_key='9' * 64, engine=ENGINE, status='failed', rules=(RULE,),
                       targets=(row('x', 'unscored')[0],), cells=(), limits={}, finished_at=AT)
    other_text = run_of('test-1', row('x', 'unexpected-hit'),
                        rule=RULE.model_copy(update={'rule_sha256': 'd' * 64}))
    assert left(None, failed, other_text) == (0, 0)


def test_one_file_in_two_rows_keeps_its_unexpected_result():
    target, cell = row('x', 'as-expected')
    twin = (target.model_copy(update={'target_id': 't-again'}),
            cell.model_copy(update={'verdict': 'unexpected-hit'}))
    for rows in (((target, cell), twin), (twin, (target, cell))):
        assert left(None, run_of('test-1', *rows)) == (1, 0)
