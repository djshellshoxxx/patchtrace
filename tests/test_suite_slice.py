"""tests/suite_slice.py: CI deals the suite over several jobs, and no test file may be left out of all of them."""
from __future__ import annotations

import gc
import subprocess
import sys
from pathlib import Path

import pytest
import suite_slice
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github' / 'workflows' / 'qa-windows.yml'
SUITE = 'python -m pytest -q --suite-slice {} --junitxml=qa-results.xml'


@pytest.mark.parametrize('count', [1, 2, 3, 7])
def test_every_test_file_is_in_exactly_one_slice(count):
    files = suite_slice.test_files()
    assert {'test_suite_slice.py', 'test_ui.py'} <= set(files) and any(name.startswith('stress/') for name in files)
    kept = [name for k in range(1, count + 1) for name in set(files) - suite_slice.other_slices(f'{k}/{count}', files)]
    assert sorted(kept) == files


@pytest.mark.parametrize('spec', ['0/3', '4/3', '1/0', '-1/3', 'x', '1-3', '', '1/3/5'])
def test_a_wrong_slice_is_refused(spec):
    with pytest.raises(ValueError, match='--suite-slice'):
        suite_slice.other_slices(spec, ['test_a.py'])


def test_only_the_files_that_no_argument_names_are_left_out(tmp_path):
    files, tests = ['stress/test_c.py', 'test_suite_slice.py', 'test_ui.py'], ROOT / 'tests'
    for listed in (['tests/test_ui.py', 'tests/test_ui.py'], ['tests/test_ui.py::test_x'], [str(tests / 'test_ui.py')]):
        assert suite_slice.not_listed(listed, files, ROOT) == {'stress/test_c.py', 'test_suite_slice.py'}
    # A folder, a missing file, or no argument at all: pytest searches by itself, or reports the wrong name.
    for listed in (['tests'], ['tests/test_ui.py', 'tests'], ['tests/test_missing.py'], []):
        assert suite_slice.not_listed(listed, files, ROOT) == frozenset()
    assert suite_slice.not_listed(['test_ui.py'], files, tests) == {'stress/test_c.py', 'test_suite_slice.py'}


def collect(*options):
    done = subprocess.run([sys.executable, '-m', 'pytest', '--collect-only', '-q', '-p', 'no:cacheprovider', *options],
                          cwd=ROOT, capture_output=True, text=True, timeout=120, check=False)
    return done.returncode, [line for line in done.stdout.splitlines() if '::' in line], done.stderr


def test_pytest_obeys_the_options():
    files = suite_slice.test_files()
    mine, other = files.index('test_suite_slice.py') + 1, 'tests/test_live_harness.py'
    arguments = ['tests/test_suite_slice.py', other, 'tests/test_suite_slice.py', '--keep-duplicates']
    (code, plain, _), (code_fast, fast, _) = collect(*arguments), collect(*arguments, '--listed-files-only')
    assert code == code_fast == 0 and fast == plain and len({line.split('::')[0] for line in plain}) == 2
    code, only, _ = collect('--suite-slice', f'{mine}/{len(files)}')  # of the whole suite
    assert code == 0 and only and {line.split('::')[0] for line in only} == {'tests/test_suite_slice.py'}
    for wrong, text in (('4/3', '1 <= K <= N'), ('', "must look like K/N, got ''")):  # empty: an unset variable in CI
        code, _, error = collect('--suite-slice', wrong)
        assert code == pytest.ExitCode.USAGE_ERROR and text in error


@pytest.mark.parametrize(('job', 'runner', 'system', 'variable'), [
    ('qa-windows-suite', 'windows-latest', 'Windows', 'SUITE_RESULT'),
    ('qa-linux-suite', 'ubuntu-latest', 'Linux', 'LINUX_SUITE_RESULT')])
def test_the_workflow_runs_all_slices_on_both_systems_and_the_release_waits_for_them(job, runner, system, variable):
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))['jobs']
    qa, suite = jobs['qa'], jobs[job]
    assert runner in qa['strategy']['matrix']['os']
    [first] = [step for step in qa['steps'] if '--suite-slice' in step.get('run', '')]
    assert first == {'run': SUITE.format('1/3')}
    assert suite['runs-on'] == runner and suite['strategy'] == {'fail-fast': False, 'matrix': {'slice': ['2/3', '3/3']}}
    assert 'if' not in suite and 'continue-on-error' not in suite and 'needs' not in suite
    [rest] = [step for step in suite['steps'] if '--suite-slice' in step.get('run', '')]
    assert rest == {'run': SUITE.format('${{ matrix.slice }}')}
    installs = [[s['run'] for s in each['steps'] if 'pip install' in s.get('run', '')] for each in (qa, suite)]
    assert installs[0] == installs[1]
    assert job in jobs['release']['needs']
    notes = next(step for step in jobs['release']['steps'] if step.get('name') == 'Generate release notes')
    assert notes['env'][variable] == f'${{{{ needs.{job}.result }}}}'
    assert f'if [ "${variable}" != success ]; then QA_{system.upper()}=${variable}; fi' in notes['run']
    [upload] = [step['with']['name'] for step in suite['steps'] if 'upload-artifact' in step.get('uses', '')]
    assert upload == f'qa-{system}-suite-${{{{ strategy.job-index }}}}'
    for index in (0, 1):
        assert f'--junit {system.lower()}=qa-results/qa-{system}-suite-{index}/qa-results.xml' in notes['run']


def test_the_collected_suite_is_out_of_the_garbage_collectors_sight():
    # A full collection follows every Qt test (conftest). With 31,800 collected tests it took 982 ms, now 33 ms.
    assert gc.get_freeze_count() > 10_000  # Python alone starts with 375
