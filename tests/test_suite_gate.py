"""tools/suite_gate.py: CI deals the suite over jobs and processes, and no test file may be left out of all of them."""
from __future__ import annotations

import gc
import io
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace

import pytest
import suite_slice
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import suite_gate  # noqa: E402

sys.path.pop(0)
WORKFLOW = ROOT / '.github' / 'workflows' / 'qa-windows.yml'
SUITE = 'python tools/suite_gate.py --slice {} --processes 3 --junitxml qa-results.xml'


@pytest.mark.parametrize('jobs, processes', [(1, 1), (1, 3), (2, 1), (3, 3)])
def test_every_test_file_runs_in_exactly_one_process(jobs, processes):
    files = suite_gate.test_files()
    assert {'tests/test_suite_gate.py', 'tests/test_ui.py'} <= set(files) and any('/stress/' in file for file in files)
    assert [file.removeprefix('tests/') for file in files] == suite_slice.test_files()
    shares = [suite_gate.share(files, f'{job}/{jobs}', '--slice', processes) for job in range(1, jobs + 1)]
    assert [label for part in shares for label in part] == [f'{number}/{jobs * processes}'
                                                            for number in range(1, jobs * processes + 1)]
    assert sorted(file for part in shares for each in part.values() for file in each) == files


def test_each_process_gets_the_same_work():
    files, seconds = suite_gate.test_files(), suite_gate.seconds_of()
    assert set(seconds) <= set(files), 'remove a renamed or deleted file from tools/test_seconds.json'
    work = [sum(seconds.get(file, suite_gate.OTHER_SECONDS) for file in part)
            for part in suite_gate.deal(files, 9, seconds)]
    assert max(work) - min(work) <= suite_gate.OTHER_SECONDS


@pytest.mark.parametrize('spec', ['0/3', '4/3', '1/0', '-1/3', 'x', '1-3', '', '1/3/5'])
def test_a_wrong_slice_is_refused(spec, capsys):
    with pytest.raises(SystemExit) as stopped:
        suite_gate.main(['--slice', spec, '--print-files'])
    assert stopped.value.code == 2 and '--slice' in capsys.readouterr().err


@pytest.mark.parametrize('arguments, text', [(['--processes', '0'], 'at least 1'), (['--processes', '5000'], 'too few')])
def test_a_wrong_number_of_processes_is_refused(arguments, text, capsys):
    with pytest.raises(SystemExit) as stopped:
        suite_gate.main(arguments)
    assert stopped.value.code == 2 and text in capsys.readouterr().err


def test_processes_run_side_by_side_and_each_line_names_its_own(monkeypatch, tmp_path):
    shown = io.BytesIO()
    monkeypatch.setattr(sys, 'stdout', SimpleNamespace(buffer=shown, flush=lambda: None))
    # Each process waits for a line that only the other one can write: one after the other would never end.
    script = ('import os, sys, time\n'
              'own, other = sys.argv[1:]\n'
              'open(own, "w").close()\n'
              'end = time.monotonic() + 60\n'
              'while not os.path.exists(other) and time.monotonic() < end: time.sleep(.01)\n'
              'print("met" if os.path.exists(other) else "alone"); sys.stdout.buffer.write(b"\\xff\\r\\n")\n'
              'sys.exit(int(own[-1]))\n')
    a, b = (str(tmp_path / name) for name in ('end-0', 'end-3'))
    statuses = suite_gate.run_together({'1/2': [sys.executable, '-c', script, a, b],
                                        '2/2': [sys.executable, '-c', script, b, a]})
    assert statuses == {'1/2': 0, '2/2': 3}
    assert sorted(shown.getvalue().splitlines()) == [b'[1/2] met', b'[1/2] \xff', b'[2/2] met', b'[2/2] \xff']


@pytest.mark.parametrize('statuses, code, text', [
    ({'1/2': 0, '2/2': 0}, 0, ''), ({'1/2': 0, '2/2': 1}, 1, '[2/2] pytest ended with status 1'),
    ({'1/2': 5, '2/2': 0}, 5, '[1/2] pytest ended with status 5'),       # nothing collected is no success
    ({'1/2': -6, '2/2': 0}, 1, '[1/2] ABORT'), ({'1/2': 0, '2/2': 0xC0000409}, 1, '[2/2] ABORT')])
def test_one_failed_process_fails_the_job(statuses, code, text, capsys):
    assert suite_gate.verdict(statuses, 'suite_gate') == code
    assert text in capsys.readouterr().err


def test_a_child_does_not_outlive_an_interrupt(monkeypatch):
    children = []
    real = subprocess.Popen

    def start(*args, **options):
        if children:
            raise KeyboardInterrupt
        children.append(real(*args, **options))
        return children[0]
    monkeypatch.setattr(suite_gate.subprocess, 'Popen', start)
    sleep = [sys.executable, '-c', 'import time; time.sleep(120)']
    with pytest.raises(KeyboardInterrupt):
        suite_gate.run_together({'1/2': sleep, '2/2': sleep})
    assert children[0].wait(timeout=30) != 0
    children[0].stdout.close()


def test_a_run_writes_one_result_file_and_its_times_can_be_recorded(tmp_path, monkeypatch, capfd):
    """Two real processes over two small files of the suite."""
    files = ['tests/test_live_harness.py', 'tests/test_nav_messages.py']
    files = [file for file in files if (ROOT / file).is_file()] or suite_gate.test_files()[:2]
    monkeypatch.setattr(suite_gate, 'test_files', lambda: files)
    result = tmp_path / 'qa-results.xml'
    assert suite_gate.main(['--processes', str(len(files)), '--junitxml', str(result)]) == 0
    root = ET.parse(result).getroot()
    assert root.tag == 'testsuites' and len(root.findall('testsuite')) == len(files)
    times = suite_gate.recorded([result], files)
    assert set(times) <= set(files)
    out = capfd.readouterr().out
    assert all(f'[{number}/{len(files)}] ' in out for number in range(1, len(files) + 1))


def test_a_process_that_died_leaves_the_results_of_the_others(tmp_path):
    (tmp_path / '0.xml').write_text('<testsuites><testsuite tests="2" failures="1"/></testsuites>', encoding='utf-8')
    suite_gate.join_results([tmp_path / '0.xml', tmp_path / '1.xml'], tmp_path / 'all.xml')
    assert [suite.attrib for suite in ET.parse(tmp_path / 'all.xml').getroot()] == [{'tests': '2', 'failures': '1'}]


def test_the_seconds_of_a_file_are_those_of_all_its_tests(tmp_path):
    cases = [('tests.test_a', 5), ('tests.test_a.TestClass', 4.4), ('tests.stress.test_b', 7), ('tests.gone', 90)]
    (tmp_path / 'r.xml').write_text('<testsuites><testsuite>' + ''.join(
        f'<testcase classname="{name}" time="{time}"/>' for name, time in cases) + '</testsuite></testsuites>',
        encoding='utf-8')
    files = ['tests/test_a.py', 'tests/stress/test_b.py']
    assert suite_gate.recorded([tmp_path / 'r.xml'], files) == {'tests/test_a.py': 9}


def test_only_the_files_that_no_argument_names_are_left_out(tmp_path):
    files, tests = ['stress/test_c.py', 'test_suite_gate.py', 'test_ui.py'], ROOT / 'tests'
    for listed in (['tests/test_ui.py', 'tests/test_ui.py'], ['tests/test_ui.py::test_x'], [str(tests / 'test_ui.py')]):
        assert suite_slice.not_listed(listed, files, ROOT) == {'stress/test_c.py', 'test_suite_gate.py'}
    # A folder, a missing file, or no argument at all: pytest searches by itself, or reports the wrong name.
    for listed in (['tests'], ['tests/test_ui.py', 'tests'], ['tests/test_missing.py'], []):
        assert suite_slice.not_listed(listed, files, ROOT) == frozenset()
    assert suite_slice.not_listed(['test_ui.py'], files, tests) == {'stress/test_c.py', 'test_suite_gate.py'}


def collect(*options):
    done = subprocess.run([sys.executable, '-m', 'pytest', '--collect-only', '-q', '-p', 'no:cacheprovider', *options],
                          cwd=ROOT, capture_output=True, text=True, timeout=120, check=False)
    return done.returncode, [line for line in done.stdout.splitlines() if '::' in line], done.stderr


def test_pytest_obeys_the_option():
    arguments = ['tests/test_suite_gate.py', 'tests/test_live_harness.py', 'tests/test_suite_gate.py', '--keep-duplicates']
    (code, plain, _), (code_fast, fast, _) = collect(*arguments), collect(*arguments, '--listed-files-only')
    assert code == code_fast == 0 and fast == plain and len({line.split('::')[0] for line in plain}) == 2


@pytest.mark.parametrize(('job', 'runner', 'system', 'variable'), [
    ('qa-windows-suite', 'windows-latest', 'Windows', 'SUITE_RESULT'),
    ('qa-linux-suite', 'ubuntu-latest', 'Linux', 'LINUX_SUITE_RESULT')])
def test_the_workflow_runs_all_slices_on_both_systems_and_the_release_waits_for_them(job, runner, system, variable):
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))['jobs']
    qa, suite = jobs['qa'], jobs[job]
    assert runner in qa['strategy']['matrix']['os']
    [first] = [step for step in qa['steps'] if 'suite_gate.py' in step.get('run', '')]
    assert first == {'run': SUITE.format('1/3')}
    assert suite['runs-on'] == runner and suite['strategy'] == {'fail-fast': False, 'matrix': {'slice': ['2/3', '3/3']}}
    assert 'if' not in suite and 'continue-on-error' not in suite and 'needs' not in suite
    [rest] = [step for step in suite['steps'] if 'suite_gate.py' in step.get('run', '')]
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
