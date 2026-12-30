"""Constructed shard outcomes and real CLI retention-failure plumbing; no native engine runs."""
from __future__ import annotations

import json
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_tier_r_output_persistence import LABELS, provider, store_labels
from test_tier_r_shard import make_report

from tools.calibration import ci_summary
from tools.calibration.tier_r import build as B
from tools.calibration.tier_r import cli
from tools.calibration.tier_r import contracts as C
from tools.calibration.tier_r import factory as F
from tools.calibration.tier_r import report_schemas as RS
from tools.calibration.tier_r import shard as S
from tools.calibration.tier_r import toolchain as T


def one_case_plan(case_id='suite:_template/tiny'):
    plan = {'contract': S.PLAN_CONTRACT, 'seed': 7, 'subset': 'full', 'engines': ['rz-diff'], 'of': 1,
            'cases_total': 1, 'shards': [{'shard': 0, 'cases': [case_id]}]}
    plan['plan_sha256'] = S.digest(plan, 'plan_sha256')
    return plan


def went_well(argv):
    """The result of a command that did its work. `evaluate` then leaves a report of its engine; without one the shard
    records it as failed, so a plain `ok` would not stand for a good evaluation."""
    return 0, json.dumps(make_report(argv[5])) if argv[3] == 'evaluate' else '{"status":"ok"}', None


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
        return went_well(argv)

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


@pytest.mark.parametrize(('case_id', 'command'), [
    ('suite:_template/tiny', 'build-suite'),
    ('mutate:_template/tiny:cmp-flip:7000', 'mutate'),
    ('noise:_template/tiny', 'noise'),
    ('suite:_template/tiny', 'evaluate'),
])
def test_a_command_that_crashed_is_not_a_finding(tmp_path, monkeypatch, capsys, case_id, command):
    """An uncaught exception also exits 1, but it leaves no JSON document. A real child process raises it here."""
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)
    plan_path, shards = tmp_path / 'plan.json', tmp_path / 'shards'
    plan_path.write_text(json.dumps(one_case_plan(case_id)), encoding='utf-8')
    real = S.default_runner

    def runner(argv, timeout, env):
        if argv[3] == command:
            return real([sys.executable, '-c', 'raise KeyError("authored crash")'], timeout, env)
        return went_well(argv)

    monkeypatch.setattr(S, 'default_runner', runner)
    assert S.main(['run-shard', '--plan', str(plan_path), '--shard', '0', '--out', str(shards)]) == S.FINDINGS
    crashed = 'evaluate:rz-diff' if command == 'evaluate' else case_id
    assert json.loads(capsys.readouterr().out)['failed'] == [crashed]
    row = next(c for c in json.loads((shards / 'shard-0.json').read_text(encoding='utf-8'))['cases'] if c['id'] == crashed)
    assert row['status'] == 'failed' and row['reason'] == "exit 1: KeyError: 'authored crash'"
    assert S.main(['merge', '--in', str(shards), '--plan', str(plan_path), '--out', str(tmp_path / 'merged')]) == S.FINDINGS
    assert ci_summary.summarize(shards)['status'] == 'failed'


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


@pytest.mark.parametrize(('cpus', 'jobs'), [(8, 4), (4, 4), (2, 2), (None, 1)])
def test_a_shard_evaluates_with_as_many_jobs_as_the_machine_has_cpus_up_to_four(monkeypatch, cpus, jobs):
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)
    monkeypatch.setattr(S.os, 'cpu_count', lambda: cpus)
    commands = []

    def runner(argv, timeout, env):
        commands.append(argv)
        return 0, '{"status":"ok"}', None

    S.run_shard(one_case_plan(), 0, runner=runner, log=lambda _: None)
    evaluate = next(argv for argv in commands if argv[3] == 'evaluate')
    assert cli.build_parser().parse_args(evaluate[3:]).jobs == jobs


class _Meeting:
    """A provider whose pairs wait for each other: all three must run at once, or the barrier breaks."""
    engine = 'rz-diff'

    def __init__(self):
        self.barrier = threading.Barrier(3)

    def __call__(self, labels, symbols):
        self.barrier.wait(timeout=5)
        return provider()(LABELS, symbols)


def test_the_evaluate_command_runs_the_pairs_of_its_jobs_option_at_once(tmp_path, monkeypatch, capsys):
    store = store_labels(tmp_path)
    document = json.loads(next((store / 'labels').glob('*.json')).read_text(encoding='utf-8'))
    for n in range(2):
        copy = C.finalize_labels(document | {'pair_id': f'{document["pair_id"]}-{n}', 'digest_sha256': '0' * 64})
        (store / 'labels' / f'{copy["pair_id"]}.json').write_bytes(C.dump_json(copy))
    monkeypatch.setattr(cli.E, 'default_providers', lambda *args, **kwargs: [_Meeting()])
    assert cli.main(['evaluate', '--store', str(store), '--engines', 'rz-diff', '--jobs', '3']) == cli.OK
    report = json.loads(Path(json.loads(capsys.readouterr().out)['report']).read_text(encoding='utf-8'))
    assert [pair['status'] for pair in report['pairs']] == ['ok'] * 3


# ---- the time limit of the whole shard: the job cap must not end the run before the shard file is written ----

class Clock:
    """`time` for the shard: every command takes its own number of seconds, or its whole budget when that is less."""

    def __init__(self, seconds):
        self.now, self.seconds, self.budgets = 1000.0, seconds, []

    def monotonic(self):
        return self.now

    def runner(self, argv, timeout, env):
        needed = self.seconds[argv[3]]
        self.budgets.append((argv[3], timeout))
        self.now += min(needed, timeout)
        return went_well(argv) if needed <= timeout else (None, '', f'timeout after {timeout}s')


def _limited(monkeypatch, seconds, limit):
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)
    clock = Clock(seconds)
    monkeypatch.setattr(S, 'time', clock)
    doc = S.run_shard(_budget_plan(3), 0, timeout=1000, eval_timeout=4000, runner=clock.runner, log=lambda _: None,
                      time_limit=limit)
    return clock, [(c['status'], c['reason']) for c in doc['cases']]


def test_the_shard_time_limit_cuts_the_evaluation_budget(monkeypatch):
    clock, rows = _limited(monkeypatch, {'mutate': 400, 'evaluate': 3900}, 5000)
    assert clock.budgets == [('mutate', 1000)] * 3 + [('evaluate', 3800)] and clock.now == 6000
    assert rows == [('ok', None)] * 3 + [
        ('timeout', 'timeout after 3800s, all that was left of the shard time limit of 5000s (0 pairs)')]


def test_a_command_without_time_left_is_not_started_and_the_shard_still_ends(monkeypatch):
    clock, rows = _limited(monkeypatch, {'mutate': 900, 'evaluate': 1}, 1500)
    assert clock.budgets == [('mutate', 1000), ('mutate', 600)]
    unstarted = 'not started: the shard time limit of 1500s is used up'
    assert rows == [('ok', None), ('timeout', 'timeout after 600s, all that was left of the shard time limit of 1500s'),
                    ('timeout', unstarted), ('timeout', f'{unstarted} (0 pairs)')]


def test_without_a_time_limit_every_budget_stays_its_own(monkeypatch):
    clock, rows = _limited(monkeypatch, {'mutate': 900, 'evaluate': 3900}, None)
    assert clock.budgets == [('mutate', 1000)] * 3 + [('evaluate', 4000)] and rows == [('ok', None)] * 4


@pytest.mark.parametrize('value', ['0', '-300'])
def test_nonpositive_time_limit_is_a_usage_error(tmp_path, value, capsys):
    plan_path = tmp_path / 'plan.json'
    plan_path.write_text(json.dumps(_budget_plan(1)), encoding='utf-8')
    assert S.main(['run-shard', '--plan', str(plan_path), '--shard', '0', '--out', str(tmp_path / 's'),
                   f'--time-limit={value}']) == S.USAGE
    assert '--time-limit must be' in capsys.readouterr().err


def test_the_time_limit_option_reaches_the_commands(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv('PATCHTRACE_TIER_R_NO_EVAL', '1')
    plan_path, seen = tmp_path / 'plan.json', {}
    plan_path.write_text(json.dumps(_budget_plan(1)), encoding='utf-8')
    monkeypatch.setattr(S, 'default_runner', _budget_runner(seen, 1))
    assert S.main(['run-shard', '--plan', str(plan_path), '--shard', '0', '--out', str(tmp_path / 's'),
                   '--timeout', '900', '--time-limit', '300']) == S.OK
    assert 200 < seen['mutate'][0] <= 300


# ---- noise controls: a variant without a pair is blocked, failed or identical, and only the last one is no problem ----

GCC = [f'mingw-gcc-{a} vs mingw-gcc-{b}' for a, b in F.NOISE_OPT_PAIRS]
MISSING_HEADER = 'compile library/psa_crypto.c: x86_64-w64-mingw32-gcc failed (1): fatal error: psa_wrappers.h'


def unbuilt(kind, *variants, reason='identical images (no noise to measure)'):
    return [F.Unbuilt(kind, variant, reason) for variant in variants]


def noise_command(tmp_path, monkeypatch, capsys, docs, missing):
    """The real `noise` command over a constructed factory result: (exit code, stdout, stderr)."""
    monkeypatch.setattr(cli, '_session', lambda args: type('Session', (), {'store': tmp_path})())
    monkeypatch.setattr(cli, '_base', lambda args, session: None)
    monkeypatch.setattr(cli, '_write_pairs', lambda store, written: [d['pair_id'] for d in written])
    monkeypatch.setattr(cli.F, 'run_noise', lambda session, base: (docs, missing))
    code = cli.main(['noise', '--store', str(tmp_path), '--suite', 'corpus/ours/_template/tiny'])
    return code, *capsys.readouterr()


@pytest.mark.parametrize(('docs', 'status'), [([], 'skipped'), ([{'pair_id': 'p'}], 'ok')])
def test_identical_images_alone_keep_a_noise_control_passing(tmp_path, monkeypatch, capsys, docs, status):
    """A control that measured nothing says `skipped`; one identical variant beside a built pair is still `ok`."""
    code, output, _ = noise_command(tmp_path, monkeypatch, capsys, docs, unbuilt('identical', *GCC[1:3]))
    skipped = [f'{v}: identical images (no noise to measure)' for v in GCC[1:3]]
    emitted = json.loads(output)
    reason = {'reason': f'no noise pair was built; 2 skipped, first: {skipped[0]}'} if not docs else {}
    assert code == cli.OK
    assert emitted == {'command': 'noise', 'status': status, 'written': [d['pair_id'] for d in docs],
                       'skipped': skipped, **reason}

    monkeypatch.setenv('PATCHTRACE_TIER_R_NO_EVAL', '1')
    lines = []
    doc = S.run_shard(one_case_plan('noise:_template/tiny'), 0, runner=lambda *_: (code, output, None),
                      log=lines.append)
    assert doc['cases'][0]['status'] == status and doc['cases'][0]['reason'] == reason.get('reason')
    if status == 'skipped':
        assert lines and lines[0].startswith('[SKIPPED] noise:_template/tiny')


@pytest.mark.parametrize(('docs', 'missing', 'code', 'status', 'named'), [
    ([], unbuilt('failed', *GCC, reason=MISSING_HEADER), cli.FINDINGS, 'failed', '4 of 4 noise variants failed'),
    ([{'pair_id': 'p'}], unbuilt('failed', GCC[0], reason=MISSING_HEADER) + unbuilt('identical', GCC[2]),
     cli.FINDINGS, 'failed', '1 of 3 noise variants failed'),
    ([], unbuilt('blocked', *GCC, reason='mingw-gcc: not installed (not on PATH)'), cli.BLOCKED, 'blocked',
     '4 of 4 noise variants blocked'),
    ([{'pair_id': 'p'}], unbuilt('blocked', GCC[0], reason='mingw-clang: not installed') +
     unbuilt('failed', GCC[1], reason=MISSING_HEADER), cli.FINDINGS, 'failed', '1 of 3 noise variants failed'),
], ids=['all-failed', 'one-failed', 'all-blocked', 'blocked-and-failed'])
def test_a_noise_variant_that_failed_or_was_blocked_reaches_every_report(tmp_path, monkeypatch, capsys, docs, missing,
                                                                         code, status, named):
    actual, output, diagnostics = noise_command(tmp_path, monkeypatch, capsys, docs, missing)
    emitted = json.loads(output)
    assert (actual, emitted['status']) == (code, status)
    assert emitted['written'] == [d['pair_id'] for d in docs]                   # what was built is kept
    for kind, key in (('blocked', 'blocked_variants'), ('failed', 'failed_variants'), ('identical', 'skipped')):
        listed = [f'{m.variant}: {m.reason}' for m in missing if m.kind == kind]
        assert emitted.get(key, []) == listed, key
        if kind != 'identical':
            assert all(line in diagnostics for line in listed)                  # the job log gets every reason

    monkeypatch.setenv('PATCHTRACE_TIER_R_NO_EVAL', '1')
    case = 'noise:_template/tiny'
    plan = one_case_plan(case)
    plan['shards'][0]['cases'] = [case, 'suite:_template/tiny']                 # a good case must not hide the bad one
    plan['plan_sha256'] = S.digest(plan, 'plan_sha256')
    plan_path, shards, merged = tmp_path / 'plan.json', tmp_path / 'shards', tmp_path / 'merged'
    plan_path.write_text(json.dumps(plan), encoding='utf-8')
    monkeypatch.setattr(S, 'default_runner', lambda argv, *_: (
        (actual, output, None, diagnostics) if argv[3] == 'noise' else (0, '{"status":"ok"}', None)))
    assert S.main(['run-shard', '--plan', str(plan_path), '--shard', '0', '--out', str(shards)]) == code
    captured = capsys.readouterr()
    assert json.loads(captured.out)[status] == [case]
    assert all(m.reason in captured.err for m in missing if m.kind != 'identical')
    assert S.main(['merge', '--in', str(shards), '--plan', str(plan_path), '--out', str(merged)]) == S.FINDINGS
    text = (merged / 'tier-r-report.md').read_text(encoding='utf-8')
    row = next(line for line in text.splitlines() if line.startswith(f'- `{case}`'))
    assert named in row and all(m.variant in row for m in missing if m.kind != 'identical')
    assert case in ' '.join(json.loads((merged / 'tier-r-aggregate.json').read_text(encoding='utf-8'))['notes'])

    summary = tmp_path / 'ci-summary.json'
    assert ci_summary.main(['summarize', '--shards', str(shards), '--plan', str(plan_path), '--out', str(summary)]) == (
        ci_summary.FINDINGS if status == 'failed' else ci_summary.OK)
    doc = json.loads(summary.read_text(encoding='utf-8'))
    assert doc['status'] == ('failed' if status == 'failed' else 'warning')
    assert [(c['id'], c['status']) for c in doc['failing_cases']] == [(case, status)]
    assert named in doc['failing_cases'][0]['reason']
    line = next(ln for ln in summary.with_suffix('.md').read_text(encoding='utf-8').splitlines() if case in ln)
    assert named in line and status in line


@pytest.mark.parametrize('exc', [B.BuildError(MISSING_HEADER), T.ToolError('llvm-pdbutil failed (1): bad image')],
                         ids=['build', 'inspector'])
def test_a_build_that_stops_a_command_is_a_failure_with_its_reason(tmp_path, monkeypatch, capsys, exc):
    """`build-card`, `build-suite`, `aa` and `mutate` have no pair to keep, so the first failed build ends them."""
    def stop(*_, **__):
        raise exc

    monkeypatch.setattr(cli, '_session', lambda args: None)
    monkeypatch.setattr(cli.F, 'run_suite', stop)
    code = cli.main(['build-suite', 'corpus/ours/_template/tiny'])
    emitted = json.loads(capsys.readouterr().out)
    assert code == cli.FINDINGS
    assert emitted == {'command': 'build-suite', 'status': 'failed', 'error': str(exc)}


class ScriptedSession:
    """Builds by optimisation level: an exception is raised, a string is the image digest of the base profile."""
    tools = T.Toolchain({})

    def __init__(self, images, sides=()):
        self.images, self.sides = images, dict(sides)

    def build(self, spec):
        image = self.images[spec.opt]
        if isinstance(image, Exception):
            raise image
        return SimpleNamespace(sha256=image if spec.profile == 'msvc-free' else f'{spec.profile}-{image}')

    def side(self, result, root):
        side = self.sides.get(result.sha256, result.sha256)
        if isinstance(side, Exception):
            raise side
        return side


@pytest.mark.parametrize(('images', 'sides', 'kinds'), [
    ({'O0': T.Blocked('clang: gone')}, {}, {'O0-O1': 'blocked'}),
    ({'O0': B.BuildError('compile a.c: no')}, {}, {'O0-O1': 'failed'}),
    ({'O0': T.ToolError('lld-link failed (1)')}, {}, {'O0-O1': 'failed'}),        # the helper archive
    ({'O3': 'O2'}, {}, {'O2-O3': 'identical'}),
    ({}, {'Os': T.ToolError('llvm-pdbutil failed (1)')}, {'O2-Os': 'failed'}),      # built, but not readable
    ({}, {'Os': C.ContractError('no project function')}, {'O2-Os': 'failed'}),      # built, but not labelled
    ({'O2': B.BuildError('x'), 'O0': T.Blocked('y')}, {},
     {'O0-O1': 'blocked', 'O1-O2': 'failed', 'O2-O3': 'failed', 'O2-Os': 'failed', 'O2-mingw-gcc-O2': 'failed'}),
], ids=['blocked', 'build', 'archive', 'identical', 'inspect', 'label', 'mixed'])
def test_every_noise_variant_is_a_pair_or_has_its_own_kind(monkeypatch, images, sides, kinds):
    monkeypatch.setattr(F, 'label_construction', lambda *a, **k: [])
    monkeypatch.setattr(F, 'finalize', lambda **fields: {'pair_id': fields['pid']})
    base = F.BaseSource(project='p', lineage='L-p', family='synthetic', source={}, root=Path('.'), files=('a.c',),
                        output='p.dll', tag='v1')
    session = ScriptedSession({o: o for o in ('O0', 'O1', 'O2', 'O3', 'Os')} | images, sides)
    docs, unbuilt = F.run_noise(session, base)
    assert {u.variant.replace('msvc-free-', '').replace(' vs ', '-'): u.kind for u in unbuilt} == kinds
    assert len(docs) + len(unbuilt) == len(F.NOISE_OPT_PAIRS) + 1       # and the variant of the other compiler


@pytest.mark.parametrize(('profile', 'host', 'missing', 'variant'), [
    ('msvc-free', 'posix', 'mingw-gcc', 'msvc-free-O2 vs mingw-gcc-O2'),
    ('msvc-free', 'posix', 'llvm-dwarfdump', 'msvc-free-O2 vs mingw-gcc-O2'),
    ('mingw-gcc', 'posix', 'clang', 'mingw-gcc-O2 vs mingw-clang-O2'),
    ('msvc', 'nt', 'clang', 'msvc-O2 vs msvc-free-O2'),
    ('msvc', 'nt', 'lld-link', 'msvc-O2 vs msvc-free-O2'),
])
def test_a_missing_compiler_blocks_its_noise_variant_and_never_removes_it(tmp_path, monkeypatch, capsys, profile, host,
                                                                          missing, variant):
    """The variants are the real list, and the refusal is the real builder's; only a finished build is constructed."""
    def build(spec, tools, store):
        if tools.profile_status(spec.profile):
            return B.build(spec, tools, store)      # raises Blocked before it touches a file
        return SimpleNamespace(sha256=f'{spec.profile}-{spec.opt}')

    monkeypatch.setattr(F, 'build', build)
    monkeypatch.setattr(F.Session, 'side', lambda self, result, root: result.sha256)
    monkeypatch.setattr(F, 'label_construction', lambda *a, **k: [])
    monkeypatch.setattr(F, 'finalize', lambda **fields: {'pair_id': fields['pid']})
    monkeypatch.setattr(cli, '_write_pairs', lambda store, written: [d['pair_id'] for d in written])
    base = F.BaseSource(project='p', lineage='L-p', family='synthetic', source={}, root=Path('.'), files=('a.c',),
                        output='p.dll', tag='v1', profile=profile)
    monkeypatch.setattr(cli, '_base', lambda args, session: base)
    ready = {n: T.Tool(n, f'/x/{n}', 'v') for names in T.PROFILE_TOOLS.values() for n in names}

    def noise(tools):
        monkeypatch.setattr(cli, '_session', lambda args: F.Session(T.Toolchain(tools, host=host), tmp_path))
        code = cli.main(['noise', '--store', str(tmp_path), '--suite', 'corpus/ours/_template/tiny'])
        captured = capsys.readouterr()
        return code, json.loads(captured.out), captured.err

    code, complete, err = noise(ready)
    assert (code, complete['status'], err) == (cli.OK, 'ok', '') and 'blocked_variants' not in complete
    code, partial, err = noise(ready | {missing: T.Tool(missing, None, reason='not installed')})
    assert (code, partial['status']) == (cli.BLOCKED, 'blocked')
    why = f'{variant}: {missing}: not installed'
    assert partial['blocked_variants'] == [why] and why in err and variant in partial['reason']
    assert set(complete['written']) - set(partial['written']) == {F.pair_id('noise', 'p', 'v1', *variant.split(' vs '))}
    assert len(partial['written']) == len(F.NOISE_OPT_PAIRS)        # the pairs of the other variants are kept
