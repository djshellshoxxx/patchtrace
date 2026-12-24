"""Constructed shard outcomes and real CLI retention-failure plumbing; no native engine runs."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from test_tier_r_output_persistence import provider, store_labels

from tools.calibration.tier_r import cli
from tools.calibration.tier_r import report_schemas as RS
from tools.calibration.tier_r import shard as S


def one_case_plan(case_id='suite:_template/tiny'):
    plan = {'contract': S.PLAN_CONTRACT, 'seed': 7, 'subset': 'full', 'engines': ['rz-diff'], 'of': 1,
            'cases_total': 1, 'shards': [{'shard': 0, 'cases': [case_id]}]}
    plan['plan_sha256'] = S.digest(plan, 'plan_sha256')
    return plan


@pytest.mark.parametrize(('case_id', 'command'), [
    ('card:zlib-v1-v2', 'fetch'),
    ('card:zlib-v1-v2', 'build-card'),
    ('suite:_template/tiny', 'build-suite'),
    ('mutate:_template/tiny:cmp-flip:7000', 'mutate'),
    ('aa:_template/tiny', 'aa'),
    ('noise:_template/tiny', 'noise'),
    ('suite:_template/tiny', 'evaluate'),
])
@pytest.mark.parametrize('reported', ['failed', 'error'])
@pytest.mark.parametrize('rc', [0, 1])
def test_explicit_command_failure_remains_nonpassing(case_id, command, reported, rc, monkeypatch):
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)

    def runner(argv, timeout, env):
        if argv[3] == command:
            return rc, json.dumps({'command': command, 'status': reported, 'error': 'authored command failure'}), None
        return 0, '{"status":"ok"}', None

    doc = S.run_shard(one_case_plan(case_id), 0, runner=runner, log=lambda _: None)
    failed_id = 'evaluate:rz-diff' if command == 'evaluate' else case_id
    result = next(case for case in doc['cases'] if case['id'] == failed_id)
    assert result['status'] == 'failed'
    assert 'authored command failure' in result['reason']
    assert S.merge([doc])[1]['failing_cases'] == [failed_id]


@pytest.mark.parametrize(('rc', 'reported', 'status', 'exit_code'), [
    (0, 'failed', 'failed', S.FINDINGS),
    (1, 'failed', 'failed', S.FINDINGS),
    (0, 'error', 'failed', S.FINDINGS),
    (1, 'error', 'failed', S.FINDINGS),
    (3, 'blocked', 'blocked', S.BLOCKED),
    (3, 'failed', 'blocked', S.BLOCKED),
    (None, 'failed', 'timeout', S.FINDINGS),
])
def test_evaluation_failure_reaches_shard_and_merge_cli(tmp_path, monkeypatch, capsys, rc, reported,
                                                       status, exit_code):
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)
    plan_path = tmp_path / 'plan.json'
    plan_path.write_text(json.dumps(one_case_plan()), encoding='utf-8')

    def runner(argv, timeout, env):
        if argv[3] == 'evaluate':
            return rc, json.dumps({'command': 'evaluate', 'status': reported,
                                   'error': 'authored evaluation failure'}), 'timeout' if rc is None else None
        return 0, '{"status":"ok"}', None

    monkeypatch.setattr(S, 'default_runner', runner)
    assert S.main(['run-shard', '--plan', str(plan_path), '--shard', '0', '--out', str(tmp_path / 'shards')]) == exit_code
    emitted = json.loads(capsys.readouterr().out)
    assert emitted['blocked' if status == 'blocked' else 'failed'] == ['evaluate:rz-diff']
    shard = json.loads((tmp_path / 'shards/shard-0.json').read_text())
    assert next(case for case in shard['cases'] if case['id'] == 'evaluate:rz-diff')['status'] == status
    assert S.main(['merge', '--in', str(tmp_path / 'shards'), '--plan', str(plan_path),
                   '--out', str(tmp_path / 'merge')]) == S.FINDINGS
    assert json.loads(capsys.readouterr().out)['failing_cases'] == 1
    provenance = json.loads((tmp_path / 'merge/tier-r-merge.json').read_text())
    assert provenance['failing_cases'] == ['evaluate:rz-diff']


@pytest.mark.parametrize(('case_id', 'command'), [
    ('card:zlib-v1-v2', 'build-card'),
    ('suite:_template/tiny', 'build-suite'),
    ('mutate:_template/tiny:cmp-flip:7000', 'mutate'),
])
def test_ordinary_findings_still_pass_shard_and_merge_cli(tmp_path, monkeypatch, capsys, case_id, command):
    monkeypatch.setenv('PATCHTRACE_TIER_R_NO_EVAL', '1')
    plan_path = tmp_path / 'plan.json'
    plan_path.write_text(json.dumps(one_case_plan(case_id)), encoding='utf-8')

    def runner(argv, timeout, env):
        if argv[3] == command:
            return 1, json.dumps({'command': command, 'status': 'findings', 'disagreements': 1}), None
        return 0, '{"status":"ok"}', None

    monkeypatch.setattr(S, 'default_runner', runner)
    assert S.main(['run-shard', '--plan', str(plan_path), '--shard', '0', '--out', str(tmp_path / 'shards')]) == S.OK
    assert json.loads(capsys.readouterr().out)['failed'] == []
    shard = json.loads((tmp_path / 'shards/shard-0.json').read_text())
    assert shard['cases'][0]['status'] == 'findings'
    assert S.main(['merge', '--in', str(tmp_path / 'shards'), '--plan', str(plan_path),
                   '--out', str(tmp_path / 'merge')]) == S.OK
    assert json.loads(capsys.readouterr().out)['failing_cases'] == 0


def test_real_evaluation_retention_failure_reaches_shard_and_merge(tmp_path, monkeypatch, capsys):
    store = store_labels(tmp_path)
    monkeypatch.setattr(cli.E, 'default_providers', lambda *args, **kwargs: [provider()])
    monkeypatch.setattr(RS, 'MAX_CREDIT_BYTES', 1)
    code = cli.main(['evaluate', '--store', str(store), '--engines', 'rz-diff'])
    output = capsys.readouterr().out
    emitted = json.loads(output)
    assert code == cli.FINDINGS and emitted['status'] == 'failed' and emitted['credited'] is False
    assert 'evaluation output completion failed' in emitted['error']
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)

    def runner(argv, timeout, env):
        if argv[3] == 'evaluate':
            return code, output, None
        return 0, '{"status":"ok"}', None

    doc = S.run_shard(one_case_plan(), 0, runner=runner, log=lambda _: None)
    evaluation = next(case for case in doc['cases'] if case['id'] == 'evaluate:rz-diff')
    assert evaluation['status'] == 'failed'
    assert 'evaluation output completion failed' in evaluation['reason']
    assert S.merge([doc])[1]['failing_cases'] == ['evaluate:rz-diff']


def _budget_plan(count):
    cases = [f'mutate:_template/tiny:cmp-flip:{7000 + n}' for n in range(count)]
    plan = {'contract': S.PLAN_CONTRACT, 'seed': 7, 'subset': 'full', 'engines': ['rz-diff'], 'of': 1,
            'cases_total': count, 'shards': [{'shard': 0, 'cases': cases}]}
    plan['plan_sha256'] = S.digest(plan, 'plan_sha256')
    return plan


def _budget_runner(seen, labels):
    """Each case leaves `labels` label documents in the shard store, like a noise control does."""
    def runner(argv, timeout, env):
        seen.setdefault(argv[3], []).append(timeout)
        if argv[3] != 'evaluate':
            folder = Path(env['PATCHTRACE_CALIB_ROOT']) / 'known-answer' / 'labels'
            folder.mkdir(parents=True, exist_ok=True)
            for n in range(labels):
                pair = f'pair-{argv[-1]}-{n}'
                (folder / f'{pair}.json').write_text(json.dumps(
                    {'contract': 'known-answer-labels/1', 'pair_id': pair}), encoding='utf-8')
        return 0, '{"status":"ok"}', None
    return runner


def test_evaluation_budget_scales_with_the_pairs_the_shard_built(monkeypatch):
    """One evaluate command scores every pair of the shard, so the per-case budget must not bound it."""
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)
    seen: dict = {}
    S.run_shard(_budget_plan(40), 0, timeout=100, runner=_budget_runner(seen, 5), log=lambda _: None)
    assert set(seen['mutate']) == {100}                          # a case keeps its own budget
    assert seen['evaluate'] == [200 * S.EVAL_PAIR_SECONDS]


def test_small_shard_keeps_the_case_budget_for_evaluation(monkeypatch):
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)
    seen: dict = {}
    S.run_shard(_budget_plan(1), 0, timeout=900, runner=_budget_runner(seen, 1), log=lambda _: None)
    assert seen['evaluate'] == [900]


def test_explicit_evaluation_budget_wins_and_a_timeout_still_fails(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)
    plan_path = tmp_path / 'plan.json'
    plan_path.write_text(json.dumps(_budget_plan(3)), encoding='utf-8')
    seen: dict = {}
    build = _budget_runner(seen, 2)

    def runner(argv, timeout, env):
        result = build(argv, timeout, env)
        return (None, '', f'timeout after {timeout}s') if argv[3] == 'evaluate' else result

    monkeypatch.setattr(S, 'default_runner', runner)
    assert S.main(['run-shard', '--plan', str(plan_path), '--shard', '0', '--out', str(tmp_path / 's'),
                   '--timeout', '900', '--eval-timeout', '77']) == S.FINDINGS
    assert seen['evaluate'] == [77]
    captured = capsys.readouterr()
    assert json.loads(captured.out)['failed'] == ['evaluate:rz-diff']
    shard = json.loads((tmp_path / 's/shard-0.json').read_text(encoding='utf-8'))
    evaluation = next(case for case in shard['cases'] if case['id'] == 'evaluate:rz-diff')
    assert evaluation['status'] == 'timeout' and evaluation['reason'] == 'timeout after 77s (6 pairs)'


@pytest.mark.parametrize('value', ['0', '-1'])
def test_nonpositive_evaluation_budget_is_a_usage_error(tmp_path, value, capsys):
    plan_path = tmp_path / 'plan.json'
    plan_path.write_text(json.dumps(_budget_plan(1)), encoding='utf-8')
    assert S.main(['run-shard', '--plan', str(plan_path), '--shard', '0', '--out', str(tmp_path / 's'),
                   f'--eval-timeout={value}']) == S.USAGE
    assert 'eval-timeout' in capsys.readouterr().err


@pytest.mark.parametrize(('docs', 'skipped', 'status'), [
    ([], ['mingw-gcc-O0 vs mingw-gcc-O1: compile a.c: fatal error', 'mingw-gcc-O2 vs mingw-gcc-O3: identical images'],
     'skipped'),
    ([{'pair_id': 'p'}], ['mingw-gcc-O2 vs mingw-gcc-O3: identical images'], 'ok'),
])
def test_noise_control_that_built_no_pair_is_not_reported_ok(tmp_path, monkeypatch, capsys, docs, skipped, status):
    monkeypatch.setattr(cli, '_session', lambda args: type('Session', (), {'store': tmp_path})())
    monkeypatch.setattr(cli, '_base', lambda args, session: None)
    monkeypatch.setattr(cli, '_write_pairs', lambda store, written: [d['pair_id'] for d in written])
    monkeypatch.setattr(cli.F, 'run_noise', lambda session, base: (docs, skipped))
    assert cli.main(['noise', '--store', str(tmp_path), '--suite', 'corpus/ours/_template/tiny']) == cli.OK
    output = capsys.readouterr().out
    emitted = json.loads(output)
    assert emitted['status'] == status and emitted['skipped'] == skipped

    monkeypatch.setenv('PATCHTRACE_TIER_R_NO_EVAL', '1')
    lines = []
    doc = S.run_shard(one_case_plan('noise:_template/tiny'), 0, runner=lambda *_: (0, output, None), log=lines.append)
    assert doc['cases'][0]['status'] == status
    if status == 'skipped':
        assert doc['cases'][0]['reason'] == f'no noise pair was built; 2 skipped, first: {skipped[0]}'
        assert lines and lines[0].startswith('[SKIPPED] noise:_template/tiny')
