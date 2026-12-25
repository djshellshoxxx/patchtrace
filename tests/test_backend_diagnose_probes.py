"""Diagnose: Java version against the pinned JDK, and probe timeouts reported as timeouts.

Spec: docs/specs/runtime-discovery.md, "Dependency diagnosis". Fake shell scripts only; no real Java,
Ghidra or target binary is run.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from patchtrace import backend
from patchtrace.backend import BackendConfig, diagnose

PROBE = {'python': '3.12.0', 'ghidriff': 'fake-test-only', 'pyghidra': '3.0.2', 'available': True}
posix_only = pytest.mark.skipif(os.name == 'nt', reason='fake tools are POSIX shell scripts')


def script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f'#!/bin/sh\n{body}\n', encoding='utf-8')
    path.chmod(0o755)
    return path


def configured(tmp_path: Path, java_body: str, **kwargs) -> BackendConfig:
    ghidra = tmp_path / 'ghidra'
    (ghidra / 'Ghidra').mkdir(parents=True)
    (ghidra / 'Ghidra' / 'application.properties').write_text('application.version=12.0.4')
    script(tmp_path / 'jdk' / 'bin' / 'java', java_body)
    python = kwargs.pop('python', str(Path(sys.executable).resolve()))
    return BackendConfig(python, str(ghidra), java_home=str(tmp_path / 'jdk'), **kwargs)


def version_script(text: str) -> str:
    return f"""[ "$1" = -version ] || exit 9\necho 'openjdk version "{text}" 2024-01-16' >&2"""


def java_lines(lines: list[str]) -> list[str]:
    return [line for line in lines if 'Java' in line]


@pytest.fixture
def probed(monkeypatch):
    monkeypatch.setattr(backend, '_probe_backend', lambda *_: PROBE)


def test_required_major_is_the_repository_pin():
    pin = json.loads((Path(__file__).resolve().parents[1] / 'tools' / 'backend_pin.json').read_text('utf-8'))
    assert backend.REQUIRED_JAVA_MAJOR == int(pin['jdk_decision']['selected'])
    for name in ('jdk-windows', 'jdk-linux'):
        assert pin['components'][name]['version'].split('.')[0] == str(backend.REQUIRED_JAVA_MAJOR)


@posix_only
@pytest.mark.parametrize('version', ['21', '21.0.12.1', '25-ea'])
def test_supported_java_is_accepted(tmp_path, probed, version):
    lines = diagnose(configured(tmp_path, version_script(version)))
    assert not [line for line in lines if line.startswith('PT-')]
    assert any(line.startswith(f'Java {version} ') and 'JDK 21' in line for line in lines)


@posix_only
@pytest.mark.parametrize('version', ['17.0.9', '1.8.0_401', '20'])
def test_old_java_is_a_problem(tmp_path, probed, version):
    line, = java_lines(diagnose(configured(tmp_path, version_script(version))))
    assert line.startswith(f'PT-BACKEND: Java {version} ') and 'JDK 21 or newer' in line


@posix_only
@pytest.mark.parametrize('body', ['exit 3', 'echo nothing-useful >&2'], ids=['exit', 'unparsed'])
def test_unusable_java_is_a_problem(tmp_path, probed, body):
    line, = java_lines(diagnose(configured(tmp_path, body)))
    assert line.startswith('PT-BACKEND: Java version check failed')


@posix_only
def test_java_probe_is_an_argument_array_with_restricted_env(tmp_path, probed, monkeypatch):
    monkeypatch.setenv('PATCHTRACE_TEST_SECRET', 'leak')
    body = '[ -z "$PATCHTRACE_TEST_SECRET" ] || exit 7\n' + version_script('21.0.2')
    lines = diagnose(configured(tmp_path, body))
    assert not [line for line in lines if line.startswith('PT-')]


@posix_only
def test_java_probe_timeout_is_reported_as_timeout(tmp_path, probed, monkeypatch):
    monkeypatch.setattr(backend, 'JAVA_PROBE_TIMEOUTS', (1, 1))
    line, = java_lines(diagnose(configured(tmp_path, 'exec sleep 30')))
    assert line.startswith('PT-BACKEND: Java version check timed out')


@posix_only
def test_python_probe_timeout_is_not_a_bad_interpreter(tmp_path, monkeypatch):
    monkeypatch.setattr(backend, 'PYTHON_PROBE_TIMEOUT', 1)
    python = script(tmp_path / 'fake-python', 'exec sleep 30')
    lines = diagnose(configured(tmp_path, version_script('21.0.2'), python=str(python)))
    problem, = [line for line in lines if line.startswith('PT-')]
    assert 'timed out after 1 seconds' in problem and 'verify the selected interpreter' not in problem


@posix_only
def test_python_probe_failure_still_names_the_interpreter(tmp_path):
    python = script(tmp_path / 'fake-python', 'exit 1')
    lines = diagnose(configured(tmp_path, version_script('21.0.2'), python=str(python)))
    assert any('verify the selected interpreter' in line for line in lines)
