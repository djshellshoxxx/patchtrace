"""Hermetic workflow contract checks; hosted native Rizin evidence is separate."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from tools.rzdiff.patch_producer import UPSTREAM_BLOB, UPSTREAM_COMMIT, UPSTREAM_SHA256

yaml = pytest.importorskip('yaml')

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/rzdiff-producer.yml'
HEAD_EXPRESSION = "${{ github.event_name == 'pull_request' && github.event.pull_request.head.sha || github.sha }}"
ACTION_PINS = {
    'actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
    'actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065',
    'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02',
}


CHECKOUT_HEAD = 'a' * 40
NATIVE_STEP_STUBS = r'''
git() {
    if [ "$#" -eq 2 ] && [ "$1" = rev-parse ] && [ "$2" = HEAD ]; then
        printf '%s\n' checkout >> checkout-checks.txt
        printf '%s\n' "$CHECKOUT_HEAD"
    elif [ "$#" -eq 4 ] && [ "$1" = -C ] && [ "$2" = "$RUNNER_TEMP/rizin" ] &&
         [ "$3" = rev-parse ] && [ "$4" = HEAD ]; then
        printf '%s\n' upstream >> checkout-checks.txt
        printf '%s\n' "$UPSTREAM_HEAD"
    else
        printf 'Unexpected Git arguments: %s\n' "$*" >&2
        return 97
    fi
}
python() {
    printf '%s\0' "$@" >> invocations.bin
    printf '\0' >> invocations.bin
}
'''


def workflow_bash(*, windows: bool) -> str:
    if not windows:
        if bash := shutil.which('bash'):
            return bash
        pytest.fail('Bash is required to run the native workflow contract.')

    # Windows may resolve bare bash to the WSL launcher. Resolve Git for Windows instead.
    git = shutil.which('git')
    roots = Path(git).resolve().parents[1:3] if git else ()
    if program_files := os.environ.get('ProgramFiles'):
        roots = (*roots, Path(program_files) / 'Git')
    for root in roots:
        bash = root / 'bin' / 'bash.exe'
        if bash.is_file():
            return str(bash)
    pytest.fail('Git Bash is required to run the native workflow contract on Windows.')


@pytest.fixture(scope='module')
def bash():
    return workflow_bash(windows=os.name == 'nt')


def run_native_step(bash, script, workdir, variant, checkout_head, *, check, upstream_head=UPSTREAM_COMMIT):
    env = {
        **os.environ,
        'BASH_ENV': '',
        'CHECKOUT_HEAD': checkout_head,
        'PATCHTRACE_SOURCE_HEAD': CHECKOUT_HEAD,
        'RIZIN_PIN': UPSTREAM_COMMIT,
        'UPSTREAM_HEAD': upstream_head,
        'PRODUCER_VARIANT': variant,
        'RUNNER_TEMP': workdir.as_posix(),
    }
    # Use Bash-local stubs and UTF-8 stdin on both platforms. No executable
    # permission, PATH separator or Windows command-line quoting is involved.
    return subprocess.run(
        [bash, '--noprofile', '--norc', '-euo', 'pipefail', '-s'],
        input=(NATIVE_STEP_STUBS + script).encode('utf-8'),
        cwd=workdir, env=env, check=check,
    )


@pytest.fixture(scope='module')
def doc():
    return yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))


def step(doc, name):
    return next(item for item in doc['jobs']['producer']['steps'] if item.get('name') == name)


def test_read_only_exact_head_and_source_pins(doc):
    triggers = doc.get('on', doc.get(True))  # PyYAML 1.1 treats `on` as true.
    assert set(triggers) == {'pull_request', 'push'}
    assert triggers['push']['branches'] == ['main']
    assert triggers['push']['paths'] == triggers['pull_request']['paths']
    assert 'tools/rzdiff/**' in triggers['pull_request']['paths']
    assert 'tests/test_rzdiff_io_evidence.py' in triggers['pull_request']['paths']
    assert 'tests/test_rzdiff_producer_workflow.py' in triggers['pull_request']['paths']
    assert doc['permissions'] == {'contents': 'read'}
    assert doc['env']['RIZIN_PIN'] == UPSTREAM_COMMIT
    assert doc['env']['RIZIN_SIMILARITY_SHA256'] == UPSTREAM_SHA256
    assert doc['env']['RIZIN_SIMILARITY_BLOB'] == UPSTREAM_BLOB

    job = doc['jobs']['producer']
    assert job['strategy']['matrix']['variant'] == ['stock', 'corrected']
    assert job['env']['PATCHTRACE_SOURCE_HEAD'] == HEAD_EXPRESSION
    checkout = job['steps'][0]
    assert checkout['with'] == {'ref': HEAD_EXPRESSION, 'persist-credentials': False}
    fetch = step(doc, 'Fetch exact pinned producer')
    assert 'git rev-parse HEAD' in fetch['run']
    assert '"$PATCHTRACE_SOURCE_HEAD"' in fetch['run']
    assert '"$RIZIN_PIN"' in fetch['run']
    assert 'sha256sum -c -' in fetch['run']
    assert 'hash-object' in fetch['run']
    assert '"$RIZIN_SIMILARITY_BLOB"' in fetch['run']


def test_boundary_tests_native_evidence_and_artifacts_are_fail_closed(doc):
    job = doc['jobs']['producer']
    steps = job['steps']
    uses = {item['uses'] for item in steps if 'uses' in item}
    assert uses == ACTION_PINS
    assert all(re.fullmatch(r'[\w./-]+@[0-9a-f]{40}', used) for used in uses)
    boundary = step(doc, 'Run compiled boundary and evidence-runner tests')['run']
    for test in ('test_rzdiff_producer_patch.py', 'test_rzdiff_native_evidence.py',
                 'test_rzdiff_io_evidence.py', 'test_rzdiff_producer_workflow.py'):
        assert test in boundary
    assert 'set -euo pipefail' in boundary
    native = step(doc, 'Run pinned native API controls')['run']
    assert 'set -euo pipefail' in native
    assert 'python tools/rzdiff/native_evidence.py' in native
    assert '--output "evidence/native/$mode"' in native
    assert '--mode "$mode"' in native
    assert 'git rev-parse HEAD' in native and '"$PATCHTRACE_SOURCE_HEAD"' in native
    upload = steps[-1]
    assert upload['if'] == 'always()'
    assert upload['with']['path'] == 'evidence/'
    assert upload['with']['if-no-files-found'] == 'error'
    assert upload['with']['include-hidden-files'] is True
    assert not any('continue-on-error' in item for item in steps)


@pytest.mark.parametrize('git_directory', ['cmd', 'mingw64/bin'])
def test_windows_workflow_selects_git_bash_over_the_wsl_launcher(tmp_path, monkeypatch, git_directory):
    git_root = tmp_path / 'Portable Git'
    bash = git_root / 'bin' / 'bash.exe'
    bash.parent.mkdir(parents=True)
    bash.touch()
    tools = {'git': str(git_root / git_directory / 'git.exe'), 'bash': r'C:\Windows\System32\bash.exe'}
    monkeypatch.setattr(shutil, 'which', tools.get)

    assert workflow_bash(windows=True) == str(bash)


def test_windows_workflow_refuses_a_wsl_launcher_without_git_bash(monkeypatch):
    monkeypatch.delenv('ProgramFiles', raising=False)
    monkeypatch.setattr(shutil, 'which', {'bash': r'C:\Windows\System32\bash.exe'}.get)

    with pytest.raises(pytest.fail.Exception, match='Git Bash is required'):
        workflow_bash(windows=True)


@pytest.mark.parametrize('variant,modes', [
    ('stock', ('matrix', 'io')),
    ('corrected', ('matrix', 'io', 'io-wrong-bytes', 'io-wrong-io')),
])
def test_native_step_dispatches_each_mode_once_in_fresh_directory(doc, tmp_path, variant, modes, bash):
    script = step(doc, 'Run pinned native API controls')['run']
    subprocess.run([bash, '-n'], input=script.encode('utf-8'), check=True)
    workdir = tmp_path / 'native work with spaces'
    workdir.mkdir()
    run_native_step(bash, script, workdir, variant, CHECKOUT_HEAD, check=True)

    raw_calls = (workdir / 'invocations.bin').read_bytes()
    assert raw_calls.endswith(b'\0\0')
    calls = [call.split(b'\0') for call in raw_calls[:-2].split(b'\0\0')]
    checks = (workdir / 'checkout-checks.txt').read_text(encoding='utf-8').splitlines()
    assert checks == ['checkout', 'upstream'] * len(modes)
    assert len(calls) == len(modes)
    for call, mode in zip(calls, modes, strict=True):
        expected = ['tools/rzdiff/native_evidence.py', '--variant', variant, '--mode', mode,
                    '--executable', (workdir / 'native-control').as_posix(),
                    '--output', 'evidence/native/' + mode]
        assert call == [argument.encode('utf-8') for argument in expected]


@pytest.mark.parametrize('mismatch', ['checkout', 'upstream'])
def test_native_step_refuses_wrong_pin_before_execution(doc, tmp_path, bash, mismatch):
    script = step(doc, 'Run pinned native API controls')['run']
    workdir = tmp_path / 'native work with spaces'
    workdir.mkdir()
    result = run_native_step(
        bash, script, workdir, 'stock',
        'wrong-head' if mismatch == 'checkout' else CHECKOUT_HEAD,
        upstream_head='wrong-upstream' if mismatch == 'upstream' else UPSTREAM_COMMIT,
        check=False,
    )

    assert result.returncode == 1
    checks = workdir / 'checkout-checks.txt'
    assert checks.is_file(), 'Bash did not reach the checkout verification'
    expected_checks = ['checkout'] if mismatch == 'checkout' else ['checkout', 'upstream']
    assert checks.read_text(encoding='utf-8').splitlines() == expected_checks
    assert not (workdir / 'invocations.bin').exists()
