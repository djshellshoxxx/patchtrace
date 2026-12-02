"""Hermetic workflow contract checks; hosted native Rizin evidence is separate."""
from __future__ import annotations

import os
import re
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


@pytest.mark.parametrize('variant,modes', [
    ('stock', ('matrix', 'io')),
    ('corrected', ('matrix', 'io', 'io-wrong-bytes', 'io-wrong-io')),
])
def test_native_step_dispatches_each_mode_once_in_fresh_directory(doc, tmp_path, variant, modes, monkeypatch):
    script = step(doc, 'Run pinned native API controls')['run']
    subprocess.run(['bash', '-n'], input=script, text=True, check=True)
    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    git = fake_bin / 'git'
    git.write_text('#!/bin/sh\nif [ "$1" = "-C" ]; then echo "$RIZIN_PIN"; '
                   'else echo "$PATCHTRACE_SOURCE_HEAD"; fi\n', encoding='utf-8')
    git.chmod(0o755)
    python = fake_bin / 'python'
    python.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$INVOCATIONS"\n', encoding='utf-8')
    python.chmod(0o755)
    log = tmp_path / 'invocations.txt'
    monkeypatch.setenv('PATH', f'{fake_bin}:{os.environ["PATH"]}')
    monkeypatch.setenv('PATCHTRACE_SOURCE_HEAD', 'a' * 40)
    monkeypatch.setenv('RIZIN_PIN', UPSTREAM_COMMIT)
    monkeypatch.setenv('PRODUCER_VARIANT', variant)
    monkeypatch.setenv('RUNNER_TEMP', str(tmp_path))
    monkeypatch.setenv('INVOCATIONS', str(log))
    subprocess.run(['bash', '-euo', 'pipefail', '-c', script], cwd=tmp_path, check=True)
    calls = log.read_text(encoding='utf-8').splitlines()
    assert len(calls) == len(modes)
    for call, mode in zip(calls, modes, strict=True):
        assert call == ('tools/rzdiff/native_evidence.py --variant ' + variant
                        + ' --mode ' + mode + ' --executable ' + str(tmp_path / 'native-control')
                        + ' --output evidence/native/' + mode)


def test_native_step_refuses_wrong_checkout_before_execution(doc, tmp_path, monkeypatch):
    script = step(doc, 'Run pinned native API controls')['run']
    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    git = fake_bin / 'git'
    git.write_text('#!/bin/sh\necho wrong-head\n', encoding='utf-8')
    git.chmod(0o755)
    python = fake_bin / 'python'
    python.write_text('#!/bin/sh\necho executed > "$INVOCATIONS"\n', encoding='utf-8')
    python.chmod(0o755)
    log = tmp_path / 'invocations.txt'
    monkeypatch.setenv('PATH', f'{fake_bin}:{os.environ["PATH"]}')
    monkeypatch.setenv('PATCHTRACE_SOURCE_HEAD', 'a' * 40)
    monkeypatch.setenv('PRODUCER_VARIANT', 'stock')
    monkeypatch.setenv('RUNNER_TEMP', str(tmp_path))
    monkeypatch.setenv('INVOCATIONS', str(log))
    result = subprocess.run(['bash', '-euo', 'pipefail', '-c', script], cwd=tmp_path, check=False)
    assert result.returncode != 0
    assert not log.exists()
