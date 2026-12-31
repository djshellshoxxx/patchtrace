"""Tier R sharding (SPEC-32 s13): deterministic plan, fault-tolerant shard run, fail-loud merge. Hermetic: the runner is
a fake, no compiler/rizin/Ghidra/network is needed."""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.calibration import ci_summary as C  # noqa: E402
from tools.calibration.tier_r import shard as S  # noqa: E402
from tools.calibration.tier_r.contracts import load_report  # noqa: E402
from tools.calibration.tier_r.schemas import example_recipes, example_report  # noqa: E402


def write_tree(tmp_path: Path) -> Path:
    root = tmp_path / 'repo'
    for name in ('_template/tiny', 'cwe-patterns/arena', 'compiler-noise/loops'):
        d = root / 'corpus/ours' / name
        d.mkdir(parents=True)
        (d / 'suite.json').write_text('{}')
    cat = root / 'tools/calibration/tier_r/catalogue'
    cat.mkdir(parents=True)
    book = example_recipes()
    book['recipes'][0]['pins'] = [{'ref': ref, 'commit': char * 40, 'license_sha256': char * 64}
                                 for ref, char in [('v1', 'a'), ('v2', 'b')]]
    book['recipes'].append({**copy.deepcopy(book['recipes'][0]), 'project': 'gpl-thing'})
    (cat / 'recipes.json').write_text(json.dumps(book))
    card = {'contract': 'case-card/1', 'id': 'zlib-a-to-b', 'project': 'zlib', 'license_spdx': 'Zlib',
            'upstream_git': 'https://github.com/madler/zlib.git', 'license_evidence': 'synthetic fixture',
            'old': {'ref': 'v1', 'commit': 'a' * 40}, 'new': {'ref': 'v2', 'commit': 'b' * 40},
            'kind': 'release', 'semantic_change': True}
    gpl = {**card, 'id': 'gpl-a-to-b', 'project': 'gpl-thing', 'license_spdx': 'GPL-2.0-only'}
    norec = {**card, 'id': 'x-a-to-b', 'project': 'x', 'license_spdx': 'MIT'}
    (cat / 'releases.json').write_text(json.dumps([card, gpl, norec]))
    return root


def fake_runner(argv, timeout, env, *, fail=(), hang=()):
    step = argv[3:]
    text = ' '.join(step)
    if any(f in text for f in hang):
        return None, '', 'timeout'
    if any(f in text for f in fail):
        return 2, '', None
    if step[0] == 'evaluate':
        return 0, json.dumps(make_report(step[2], 'pair-' + env['PATCHTRACE_CALIB_ROOT'][-8:])), None
    pid = text.replace(' ', '-').replace('/', '_')
    summary = {'contract': 'known-answer-labels/1', 'pair_id': pid[:60], 'stratum': 'authored', 'project': 'p',
               'summary': {'records': 3}, 'digest_sha256': 'a' * 64, 'functions': [{'name': 'SECRET'}],
               'image': 'MZ-bytes'}
    return 0, 'noise line\n' + json.dumps(summary), None


def make_report(engine: str, pair='pair-a', version='0.9.1') -> dict:
    r = copy.deepcopy(example_report())
    r['inputs'] = [{'pair_id': pair, 'stratum': 'authored', 'labels_digest': 'f' * 64}]
    r['engines'] = [{'engine': engine, 'status': 'ok', 'version': version, 'reason': None, 'runs': 1, 'failures': 0}]
    m = r['strata']['authored']['rz-diff']
    r['strata'] = {'authored': {engine: m}}
    r['pairs'] = [{**r['pairs'][0], 'pair_id': pair, 'engine': engine}]
    r['report_sha256'] = S.digest(r, 'report_sha256')
    return r


@pytest.fixture
def tree(tmp_path):
    return write_tree(tmp_path)


def plan_for(tree, **kw):
    kw.setdefault('seed', 7)
    kw.setdefault('shards', 3)
    kw.setdefault('subset', 'full')
    return S.make_plan(tree, **kw)


def run_all(plan, out, **kw):
    runner = kw.pop('runner', fake_runner)
    for i in range(plan['of']):
        S.write_shard(S.run_shard(plan, i, runner=runner, **kw), out)


# ---- plan ------------------------------------------------------------------------------------------------------------

def test_plan_is_deterministic_and_partitions(tree):
    a, b = plan_for(tree), plan_for(tree)
    assert a == b
    flat = [c for s in a['shards'] for c in s['cases']]
    assert len(flat) == len(set(flat)) == a['cases_total']
    assert set(flat) == set(S.enumerate_cases(tree, subset='full', seed=7))
    sizes = [len(s['cases']) for s in a['shards']]
    assert max(sizes) - min(sizes) <= 1


def test_plan_seed_changes_assignment_not_membership(tree):
    a, b = plan_for(tree, seed=1), plan_for(tree, seed=2)
    assert a['shards'] != b['shards']
    assert a['plan_sha256'] != b['plan_sha256']


def test_matrix_shape_for_actions(tree):
    m = S.matrix(plan_for(tree))
    assert set(m) == {'include'}
    for i, item in enumerate(m['include']):
        assert item['shard'] == i and item['of'] == len(m['include']) and isinstance(item['cases'], list)
    json.dumps(m)


def test_shards_clamped_to_case_count(tree):
    plan = S.make_plan(tree, seed=1, shards=50, subset='smoke')
    assert plan['of'] == plan['cases_total'] == len(S.enumerate_cases(tree, subset='smoke', seed=1))


@pytest.mark.parametrize('kwargs', [{'shards': 0}, {'shards': 999}, {'subset': 'bogus'}, {'engines': 'ida'}],
                         ids=['zero', 'too-many', 'bad-subset', 'bad-engine'])
def test_plan_rejects_bad_arguments(tree, kwargs):
    with pytest.raises(S.ShardError):
        plan_for(tree, **kwargs)


def test_cards_filtered_by_recipe_and_licence(tree):
    cards = [c for c in S.enumerate_cases(tree, subset='cards', seed=1)]
    assert cards == ['aa-card:zlib-a-to-b:new', 'aa-card:zlib-a-to-b:old', 'card:zlib-a-to-b']


def test_subset_smoke_contents(tree):
    cases = S.enumerate_cases(tree, subset='smoke', seed=3)
    assert 'suite:_template/tiny' in cases and 'card:zlib-a-to-b' in cases
    assert any(c.startswith('mutate:_template/tiny:cmp-flip:3000') for c in cases)


# ---- refusal ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('case', ['card:ntoskrnl.exe', 'suite:tier-w/afd', 'card:Microsoft-thing', 'aa:tw.pair',
                                  'suite:x/system32'], ids=['kernel', 'tier-w', 'microsoft', 'tw-pair', 'system32'])
def test_microsoft_cases_refused(case):
    with pytest.raises(S.ShardError, match='refused'):
        S.case_steps(case)


def test_family_names_refused():
    with pytest.raises(S.ShardError, match='refused'):
        S.refuse_microsoft('corpus/ours/g/afd.sys')


def test_output_inside_tier_w_refused(tmp_path):
    with pytest.raises(S.ShardError, match='tier-w'):
        S.write_shard({'shard': 0}, tmp_path / 'tier-w' / 'out')


@pytest.mark.parametrize('case', ['bogus', 'suite:../etc', 'mutate:g/n:nope:1', 'card:'], ids=['junk', 'dotdot', 'op', 'empty'])
def test_malformed_case_ids(case):
    with pytest.raises(S.ShardError):
        S.case_steps(case)


def test_case_steps_argv():
    assert S.case_steps('card:zlib-a') == [['fetch', 'zlib-a'], ['build-card', 'zlib-a']]
    assert S.case_steps('mutate:g/n:cmp-flip:12')[0][-4:] == ['--operator', 'cmp-flip', '--seed', '12']


# ---- run-shard -------------------------------------------------------------------------------------------------------

def test_run_shard_aggregate_only_and_deterministic(tree, tmp_path):
    plan = plan_for(tree)
    doc = S.run_shard(plan, 0, runner=fake_runner, scratch=tmp_path / 'scratch')
    again = S.run_shard(plan, 0, runner=fake_runner, scratch=tmp_path / 'scratch')
    assert doc == again
    text = json.dumps(doc)
    assert 'SECRET' not in text and 'MZ-bytes' not in text
    assert doc['labels'] and doc['reports']
    path = S.write_shard(doc, tmp_path / 'out')
    assert path.name == 'shard-0.json'


def test_run_shard_survives_failure_and_timeout(tree):
    plan = plan_for(tree, shards=1)
    doc = S.run_shard(plan, 0, runner=lambda a, t, e: fake_runner(a, t, e, fail=['arena'], hang=['loops']))
    status = {c['id']: c['status'] for c in doc['cases']}
    assert status['suite:cwe-patterns/arena'] == 'failed'
    assert status['suite:compiler-noise/loops'] == 'timeout'
    assert status['suite:_template/tiny'] == 'ok'


def noisy_runner(argv, timeout, env):
    text = ' '.join(argv[3:])
    if 'build-suite corpus/ours/cwe-patterns/arena' in text:
        err = '\n'.join(f'line {i}' for i in range(60)) + '\nclang: error: boom\n'
        return 2, json.dumps({'command': 'x', 'status': 'error', 'error': 'bad  thing\nsecond line'}), None, err
    if 'build-suite corpus/ours/compiler-noise/loops' in text:
        return 3, json.dumps({'command': 'x', 'status': 'blocked', 'reason': 'BLOCKED: no lld-link'}), None, 'tool x'
    if 'build-suite corpus/ours/_template/tiny' in text:
        return 0, json.dumps({'command': 'x', 'status': 'skipped', 'reason': 'identical images'}), None, ''
    return fake_runner(argv, timeout, env)


def test_run_shard_logs_reason_and_bounded_stderr_but_keeps_json_aggregate_only(tree):
    plan = plan_for(tree, shards=1)
    log = []
    doc = S.run_shard(plan, 0, runner=noisy_runner, log=log.append)
    status = {c['id']: c for c in doc['cases']}
    assert status['suite:cwe-patterns/arena']['status'] == 'failed'
    assert status['suite:cwe-patterns/arena']['reason'] == 'exit 2: bad thing second line'
    assert status['suite:compiler-noise/loops']['status'] == 'blocked'
    assert status['suite:compiler-noise/loops']['reason'] == 'exit 3: BLOCKED: no lld-link'
    assert status['suite:_template/tiny']['status'] == 'skipped'
    text = '\n'.join(log)
    assert '[FAILED] suite:cwe-patterns/arena: exit 2: bad thing second line' in text
    assert '[BLOCKED] suite:compiler-noise/loops' in text and 'clang: error: boom' in text
    assert 'line 39' not in text and 'line 41' in text            # only the last 20 lines
    assert all(len(entry) < S.STDERR_CHARS + 500 for entry in log)
    assert 'clang: error' not in json.dumps(doc)                  # stderr never enters the shard JSON


def test_stderr_tail_and_reason_are_bounded():
    assert S.stderr_tail('\n'.join(map(str, range(100))), 3) == '97\n98\n99'
    assert len(S.stderr_tail('x' * 100_000)) == S.STDERR_CHARS
    assert len(S.failure_reason(1, None, {'error': 'e' * 5000}, '')) == S.REASON_CHARS
    assert S.failure_reason(1, None, None, 'a\nlast line') == 'exit 1: last line'
    assert S.failure_reason(3, None, {'blocked': {'rz-diff': 'not found'}}, '') == 'exit 3: rz-diff: not found'


def test_summary_parses_the_pretty_printed_cli_output():
    pretty = 'warning line\n' + json.dumps({'command': 'x', 'status': 'ok', 'written': ['a']}, indent=1)
    assert S._summary(pretty)['written'] == ['a']
    assert S._summary('noise\n{"a": 1}') == {'a': 1}
    assert S._summary('no json here') is None


def test_report_file_and_labels_are_collected_from_the_shard_scratch(tree, tmp_path):
    plan = plan_for(tree, shards=1, subset='suites')
    scratch = tmp_path / 'scratch'
    (scratch / 'known-answer' / 'labels').mkdir(parents=True)
    (scratch / 'known-answer' / 'labels' / 'p1.json').write_text(json.dumps(
        {'contract': 'known-answer-labels/1', 'pair_id': 'p1', 'stratum': 'authored', 'functions': [{'name': 'SECRET'}]}))
    report = scratch / 'known-answer' / 'reports' / 'r.json'
    report.parent.mkdir(parents=True)
    report.write_text(json.dumps(make_report('rz-diff', 'p1')))
    outside = tmp_path / 'outside.json'
    outside.write_text(json.dumps(make_report('rz-diff', 'evil')))

    def runner(argv, timeout, env):
        if argv[3] == 'evaluate':
            return 0, json.dumps({'command': 'evaluate', 'report': str(report), 'status': 'ok'}, indent=1), None
        return 0, json.dumps({'command': 'x', 'status': 'ok'}), None
    doc = S.run_shard(plan, 0, runner=runner, scratch=scratch, engines=['rz-diff'])
    assert [r['inputs'][0]['pair_id'] for r in doc['reports']] == ['p1']
    assert doc['labels'] == [{'pair_id': 'p1', 'stratum': 'authored'}] and 'SECRET' not in json.dumps(doc)
    assert S._scratch_json(scratch, outside) is None             # files outside the shard scratch are never read


def test_main_exit_codes_distinguish_failed_blocked_and_skipped(tree, tmp_path, monkeypatch, capsys):
    plan = plan_for(tree, shards=1)
    plan_path = tmp_path / 'plan.json'
    plan_path.write_text(json.dumps(plan))
    monkeypatch.setenv('PATCHTRACE_TIER_R_NO_EVAL', '1')

    def go(runner):
        monkeypatch.setattr(S, 'default_runner', runner)
        code = S.main(['run-shard', '--plan', str(plan_path), '--shard', '0', '--out', str(tmp_path / 'o')])
        return code, json.loads(capsys.readouterr().out.strip().splitlines()[-1])

    code, summary = go(noisy_runner)
    assert code == S.FINDINGS and summary['failed'] == ['suite:cwe-patterns/arena']
    assert summary['blocked'] == ['suite:compiler-noise/loops']

    def only_blocked(argv, timeout, env):
        return noisy_runner(argv, timeout, env) if 'build-suite corpus/ours/compiler-noise/loops' in ' '.join(argv) else fake_runner(argv, timeout, env)
    code, summary = go(only_blocked)
    assert code == S.BLOCKED and summary['failed'] == []
    code, summary = go(fake_runner)
    assert code == S.OK and summary['blocked'] == []


def test_merge_treats_skipped_as_non_failing(tree, tmp_path):
    plan = plan_for(tree, shards=1)
    doc = S.run_shard(plan, 0, runner=noisy_runner, log=lambda t: None)
    docs = [doc]
    _, prov = S.merge(docs)
    assert 'suite:_template/tiny' not in prov['failing_cases']
    assert 'suite:cwe-patterns/arena' in prov['failing_cases'] and 'suite:compiler-noise/loops' in prov['failing_cases']


def test_run_shard_rejects_tampered_plan(tree):
    plan = plan_for(tree)
    plan['seed'] = 99
    with pytest.raises(S.ShardError, match='digest'):
        S.run_shard(plan, 0, runner=fake_runner)


def test_sanitize_limits():
    assert S.sanitize({'functions': [1], 'a': {'image': 'x', 'b': 1}}) == {'a': {'b': 1}}
    with pytest.raises(S.ShardError):
        S.sanitize({'a': 'x' * 3000})
    with pytest.raises(S.ShardError):
        S.sanitize({'a': float('nan')})


def test_result_text_with_microsoft_marker_refused(tree):
    plan = plan_for(tree, shards=1)

    def bad(argv, timeout, env):
        return 0, json.dumps({'note': 'Microsoft Corporation'}), None
    with pytest.raises(S.ShardError, match='refused'):
        S.run_shard(plan, 0, runner=bad)


# ---- merge -----------------------------------------------------------------------------------------------------------

def shard_dir(tree, tmp_path, **kw):
    plan = plan_for(tree, **kw)
    out = tmp_path / 'shards'
    run_all(plan, out)
    return plan, out


def test_merge_roundtrip_and_digest_stability(tree, tmp_path):
    plan, out = shard_dir(tree, tmp_path)
    r1, p1 = S.merge(S.load_shards(out, plan=plan))
    r2, p2 = S.merge(S.load_shards(out, plan=plan))
    assert r1 == r2 and p1 == p2
    load_report(json.dumps(r1).encode())
    assert [e['engine'] for e in r1['engines']] == ['rz-diff']
    assert r1['engines'][0]['runs'] == plan['of']
    assert r1['strata']['authored']['rz-diff']['pairs'] == plan['of']
    paths = S.write_merge(r1, p1, tmp_path / 'merged')
    assert {p.name for p in paths} == {'tier-r-aggregate.json', 'tier-r-merge.json', 'tier-r-report.md'}
    assert 'Aggregate metrics only' in paths[2].read_text()


def test_merge_sums_counts_and_recomputes_ratios():
    a, b = make_report('rz-diff', 'p1'), make_report('rz-diff', 'p2')
    docs = [shard_doc(0, [a]), shard_doc(1, [b])]
    report, _ = S.merge(docs)
    m = report['strata']['authored']['rz-diff']
    assert m['pairs'] == 2 and m['identity_tp'] == 6 and m['changed_fp'] == 2
    assert m['changed_precision'] == 0.5 and m['identity_recall'] == 1.0 and m['fp_rate'] == 0.5
    assert [p['pair_id'] for p in report['pairs']] == ['p1', 'p2']


def shard_doc(i, reports, of=2, cases=()):
    doc = {'contract': S.SHARD_CONTRACT, 'shard': i, 'of': of, 'seed': 1, 'plan_sha256': 'b' * 64, 'subset': 'smoke',
           'engines': ['rz-diff'], 'cases': list(cases), 'labels': [], 'features': [], 'reports': reports}
    doc['shard_sha256'] = S.digest(doc, 'shard_sha256')
    return doc


def test_merge_rejects_duplicate_pair_across_shards():
    docs = [shard_doc(0, [make_report('rz-diff', 'same')]), shard_doc(1, [make_report('rz-diff', 'same')])]
    with pytest.raises(S.ShardError, match='more than one shard'):
        S.merge(docs)


def test_merge_rejects_mixed_engine_versions():
    docs = [shard_doc(0, [make_report('rz-diff', 'a', '0.9.1')]), shard_doc(1, [make_report('rz-diff', 'b', '0.8.0')])]
    with pytest.raises(S.ShardError, match='different versions'):
        S.merge(docs)


def test_merge_marks_engine_without_results_blocked():
    report, _ = S.merge([shard_doc(0, []), shard_doc(1, [])])
    assert report['engines'][0]['status'] == 'blocked'


@pytest.mark.parametrize('damage', ['missing', 'duplicate', 'foreign-plan', 'tamper', 'rename', 'empty'])
def test_load_shards_fails_loud(tree, tmp_path, damage):
    plan, out = shard_dir(tree, tmp_path)
    files = sorted(out.glob('shard-*.json'))
    if damage == 'missing':
        files[1].unlink()
    elif damage == 'duplicate':
        (out / 'shard-9.json').write_bytes(files[0].read_bytes())
    elif damage == 'foreign-plan':
        other = S.run_shard(plan_for(tree, seed=8), 0, runner=fake_runner)
        S.write_shard(other, out)
    elif damage == 'tamper':
        doc = json.loads(files[0].read_text())
        doc['cases'][0]['status'] = 'ok' if doc['cases'][0]['status'] != 'ok' else 'failed'
        files[0].write_text(json.dumps(doc))
    elif damage == 'rename':
        files[0].rename(out / 'shard-5.json')
    else:
        for f in files:
            f.unlink()
    with pytest.raises(S.ShardError):
        S.load_shards(out, plan=plan)


def test_load_shards_checks_planned_cases(tree, tmp_path):
    plan, out = shard_dir(tree, tmp_path)
    doc = json.loads((out / 'shard-0.json').read_text())
    doc['cases'].pop(0)
    doc['shard_sha256'] = S.digest(doc, 'shard_sha256')
    (out / 'shard-0.json').write_text(json.dumps(doc))
    with pytest.raises(S.ShardError, match='planned cases'):
        S.load_shards(out, plan=plan)


# ---- CLI -------------------------------------------------------------------------------------------------------------

def test_cli_plan_run_merge(tree, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(S, 'default_runner', fake_runner)
    monkeypatch.setattr(S, 'run_shard', _bind_fake(S.run_shard))
    gh = tmp_path / 'gh_out'
    monkeypatch.setenv('GITHUB_OUTPUT', str(gh))
    assert S.main(['plan', '--root', str(tree), '--seed', '5', '--shards', '2', '--subset', 'suites',
                   '--plan-out', str(tmp_path / 'plan.json')]) == 0
    matrix = json.loads(capsys.readouterr().out)
    assert len(matrix['include']) == 2 and gh.read_text().startswith('matrix=')
    for entry in matrix['include']:
        assert S.main(['run-shard', '--shard', str(entry['shard']), '--of', '2', '--seed', '5',
                       '--plan-sha256', entry['plan'], '--cases', json.dumps(entry['cases']),
                       '--subset', 'suites', '--out', str(tmp_path / 'sh')]) == 0
    assert S.main(['merge', '--in', str(tmp_path / 'sh'), '--plan', str(tmp_path / 'plan.json'),
                   '--out', str(tmp_path / 'm')]) == 0
    assert (tmp_path / 'm' / 'tier-r-aggregate.json').is_file()


def _bind_fake(real):
    def run(plan, shard, **kw):
        kw.setdefault('runner', fake_runner)
        return real(plan, shard, **kw)
    return run


WORKFLOW = ROOT / '.github/workflows/corpus-tier-r.yml'
REVIEWED_ACTIONS = {
    'actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
    'actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065',
    'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02',
    'actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830',
    'actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3',
    'actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093',
    'ilammy/msvc-dev-cmd@0b201ec74fa43914dc39ae48a89fd1d8cb592756',
}


def test_workflow_structure_and_pins():
    text = WORKFLOW.read_text()
    assert '9102249a9f0b6319c5334a2e5cf8d9cc3f2035e1d3def027c41f6a90f647e8cf' in text
    assert 'c3b458661d69e26e203d739c0c82d143cc8a4a29d9e571f099c2cf4bda62a120' in text
    used = set()
    for line in text.splitlines():
        if line.lstrip().startswith(('- uses:', 'uses:')):
            action = line.split('uses:', 1)[1].split('#', 1)[0].strip()
            assert action in REVIEWED_ACTIONS, line
            used.add(action)
    assert used == REVIEWED_ACTIONS
    yaml = pytest.importorskip('yaml')
    doc = yaml.safe_load(text)
    assert set(doc['jobs']) == {'plan', 'shard', 'merge', 'windows-advisory', 'msvc-advisory'}
    assert doc[True]['workflow_dispatch']['inputs'].keys() == {'shards', 'seed', 'engines', 'subset'}
    assert 'tools/calibration/**' in doc[True]['push']['paths']
    assert doc['jobs']['windows-advisory']['continue-on-error'] is True
    assert doc['jobs']['shard']['needs'] == 'plan' and set(doc['jobs']['merge']['needs']) == {'plan', 'shard'}
    assert doc['permissions'] == {'contents': 'read'}
    step = next(st for st in doc['jobs']['shard']['steps'] if st.get('name', '').startswith('Install compilers'))
    for pkg in ('gcc-mingw-w64-x86-64', 'llvm', 'lld', 'clang'):
        assert pkg in step['run'].split()


def test_workflow_bounds_the_shard_by_the_job_time_that_is_left():
    """The shard file is written last, so the shard must end before `timeout-minutes` ends the job and loses it."""
    yaml = pytest.importorskip('yaml')
    job = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))['jobs']['shard']
    runs = [step.get('run', '') for step in job['steps']]
    command = next(run for run in runs if 'run-shard' in run)
    start = next(i for i, run in enumerate(runs) if 'echo "JOB_START=$(date +%s)" >> "$GITHUB_ENV"' in run)
    assert start == next(i for i, run in enumerate(runs) if run), 'the clock starts with the first command of the job'
    cap, reserve = map(int, re.search(r'--time-limit "\$\(\(\((\d+) - (\d+)\) \* 60 '
                                      r'- \$\(date \+%s\) \+ JOB_START\)\)"', command).groups())
    assert cap == job['timeout-minutes'] and reserve * 60 >= 300 + S.STOP_GRACE
    if os.name != 'nt':
        words = command[command.index('--time-limit'):].split('"')[1]
        elapsed = subprocess.run(['bash', '-c', f'JOB_START=$(( $(date +%s) - 600 )); echo {words}'], capture_output=True,
                                 text=True, check=True).stdout
        assert 0 <= (cap - reserve) * 60 - 600 - int(elapsed) <= 5


def test_the_two_nightly_runs_do_not_cancel_each_other():
    """Scheduled runs start late and wait for runners, so the smoke run may still be at work when the noise run
    comes. A newer run may cancel only one of the same schedule."""
    yaml = pytest.importorskip('yaml')
    doc = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))
    crons = [entry['cron'] for entry in doc[True]['schedule']]

    def group(event, schedule, ref):
        values = {'github.workflow': doc['name'], 'github.event_name': event, 'github.event.schedule': schedule,
                  'github.ref': ref}
        return re.sub(r'\$\{\{ (\S+) \}\}', lambda name: values[name[1]], doc['concurrency']['group'])

    main = 'refs/heads/main'
    assert len({group('schedule', cron, main) for cron in crons}) == len(crons) == 2
    assert group('push', '', main) not in {group('schedule', cron, main) for cron in crons}
    assert group('pull_request', '', 'refs/pull/1/merge') != group('pull_request', '', 'refs/pull/2/merge')


def test_cli_merge_missing_shard_exit_code(tree, tmp_path):
    plan, out = shard_dir(tree, tmp_path)
    next(iter(sorted(out.glob('shard-*.json')))).unlink()
    assert S.main(['merge', '--in', str(out), '--out', str(tmp_path / 'm')]) == 2


@pytest.mark.parametrize(('case_status', 'failures'), [('timeout', 1), ('failed', 1), ('blocked', 0)])
def test_an_evaluation_that_did_not_finish_in_one_shard_is_never_an_ok_engine(case_status, failures):
    """The shard keeps no report of such an evaluation: the engine row and the CI table still have to show it."""
    done = {'id': 'evaluate:rz-diff', 'status': 'ok', 'reason': None, 'digest': None}
    lost = {'id': 'evaluate:rz-diff', 'status': case_status, 'reason': 'no result within 900s', 'digest': None}
    second = shard_doc(1, [], cases=[lost])
    second['labels'] = [{'pair_id': f'lost-{i}', 'stratum': 'authored'} for i in range(20)]
    second['shard_sha256'] = S.digest(second, 'shard_sha256')
    docs = [shard_doc(0, [make_report('rz-diff', 'a')], cases=[done]), second]
    report, prov = S.merge(docs)
    [engine] = report['engines']
    assert engine['status'] == 'partial' and engine['failures'] == failures and engine['runs'] == 1
    assert 'shard 1' in engine['reason'] and 'no result within 900s' in engine['reason']
    assert '| rz-diff | partial |' in S.render_markdown(report, prov)
    summary = C._status_document(docs)
    [row] = summary['engines']
    lost_as = 'blocked' if case_status == 'blocked' else 'failed'
    assert (row['attempted'], row['completed'], row[lost_as]) == (21, 1, 20)
    assert {s['stratum']: s['attempted'] for s in row['strata']}['authored'] == 21
    assert any('below 90%' in w for w in summary['warnings'])


@pytest.mark.parametrize(('rc', 'status'), [(0, 'ok'), (0, 'skipped'), (1, 'ok')])
def test_an_evaluation_that_ends_without_a_report_the_shard_can_take_is_never_an_ok_engine(tree, tmp_path, rc, status):
    """A report over the size cap, unreadable or outside the scratch store leaves the pairs unscored."""
    plan = plan_for(tree)

    def runner(argv, timeout, env):
        if argv[3] == 'evaluate':
            missing = str(tmp_path / 'outside-the-scratch.json')
            return rc, json.dumps({'command': 'evaluate', 'status': status, 'report': missing}), None
        return fake_runner(argv, timeout, env)

    docs = [S.run_shard(plan, shard['shard'], runner=runner, log=lambda _: None) for shard in plan['shards']]
    report, prov = S.merge(docs)
    assert report['engines'] and all(e['status'] == 'failed' and e['runs'] == 0 and e['reason'] for e in report['engines'])
    summary = C._status_document(docs)
    assert all(row['completed'] == 0 and row['attempted'] == row['failed'] > 0 for row in summary['engines'])


@pytest.mark.parametrize(('case_status', 'lost_as'), [('ok', 'failed'), ('findings', 'failed'), ('skipped', 'blocked')])
def test_a_shard_file_with_a_finished_evaluation_and_no_report_counts_its_pairs_as_lost(case_status, lost_as):
    lost = {'id': 'evaluate:rz-diff', 'status': case_status, 'reason': None, 'digest': None}
    second = shard_doc(1, [], cases=[lost])
    second['labels'] = [{'pair_id': f'lost-{i}', 'stratum': 'authored'} for i in range(20)]
    second['shard_sha256'] = S.digest(second, 'shard_sha256')
    docs = [shard_doc(0, [make_report('rz-diff', 'a')]), second]
    report, _ = S.merge(docs)
    [engine] = report['engines']
    assert engine['status'] == 'partial' and 'left no report' in engine['reason']
    [row] = C._status_document(docs)['engines']
    assert (row['attempted'], row['completed'], row[lost_as]) == (21, 1, 20)
