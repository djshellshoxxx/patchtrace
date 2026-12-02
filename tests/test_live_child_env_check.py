"""H7 sentinel acceptance on real authored Python children; no native engine or target executes."""
from __future__ import annotations

import json
import os
import sys

import pytest

from patchtrace import backend
from tools import live_child_env_check as probe


def config(tmp_path, **kwargs):
    return backend.BackendConfig(sys.executable, str(tmp_path / 'authored-ghidra'), **kwargs)


def test_default_and_positive_control_are_observed_in_real_children(tmp_path):
    receipt = probe.run_probe(config(tmp_path), tmp_path)
    assert receipt['status'] == 'passed'
    assert all(receipt['checks'].values())
    control, restricted = receipt['control'], receipt['restricted']
    assert all(control['sentinels'].values())
    assert not any(restricted['sentinels'].values())
    assert all(restricted['required'].values())
    assert os.getpid() not in (control['pid'], restricted['pid'])
    assert control['platform'] == restricted['platform'] == sys.platform


def test_parent_mapping_contains_only_named_launch_settings_and_authored_sentinels():
    parent = {'PATH': '/authored/path', 'SystemRoot': r'C:\Windows',
              'JAVA_HOME': '/authored/jdk', 'PATCHTRACE_CHILD_ENV': 'inherit',
              'GITHUB_TOKEN': 'real-secret-must-never-reach-the-child',
              'UNRELATED_CREDENTIAL': 'another-real-secret', 'PYTHONSTARTUP': '/untrusted/startup.py'}
    authored = probe.authored_parent(parent)
    assert authored['PATH'] == parent['PATH'] and authored['SystemRoot'] == parent['SystemRoot']
    assert authored['JAVA_HOME'] == parent['JAVA_HOME']
    assert authored['GITHUB_TOKEN'] == probe.SENTINELS['GITHUB_TOKEN']
    assert authored['JAVA_TOOL_OPTIONS'] == '-Dx=1'
    assert not {'PATCHTRACE_CHILD_ENV', 'UNRELATED_CREDENTIAL', 'PYTHONSTARTUP'} & authored.keys()
    assert not any('real-secret' in value for value in authored.values())
    assert parent['GITHUB_TOKEN'] == 'real-secret-must-never-reach-the-child'


@pytest.mark.parametrize('leaked', ('GITHUB_TOKEN', 'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS'))
def test_a_single_sentinel_leak_fails_from_the_child_observation(tmp_path, monkeypatch, leaked):
    original = backend._environment

    def leaking(config, settings=None):
        result = original(config, settings)
        result[leaked] = probe.SENTINELS[leaked]
        return result

    monkeypatch.setattr(backend, '_environment', leaking)
    receipt = probe.run_probe(config(tmp_path), tmp_path)
    assert receipt['status'] == 'failed'
    assert receipt['checks']['positive_control_received_all_sentinels'] is True
    assert receipt['checks']['restricted_child_excludes_all_sentinels'] is False
    assert receipt['restricted']['sentinels'][leaked] is True


def test_a_false_restriction_default_cannot_pass_the_gate(tmp_path):
    receipt = probe.run_probe(config(tmp_path, restrict_env=False), tmp_path)
    assert receipt['status'] == 'failed'
    assert receipt['checks']['default_is_restricted'] is False
    assert receipt['checks']['restricted_child_excludes_all_sentinels'] is False


def test_missing_required_child_setting_fails_even_when_sentinels_are_filtered(tmp_path, monkeypatch):
    original = backend._environment

    def missing(config, settings=None):
        result = original(config, settings)
        del result['PYTHONNOUSERSITE']
        return result

    monkeypatch.setattr(backend, '_environment', missing)
    receipt = probe.run_probe(config(tmp_path), tmp_path)
    assert receipt['status'] == 'failed'
    assert receipt['checks']['restricted_child_excludes_all_sentinels'] is True
    assert receipt['checks']['required_settings_received'] is False


def test_positive_control_cannot_pass_without_seeded_values(tmp_path, monkeypatch):
    original = probe.authored_parent

    def unseeded(parent):
        return {name: value for name, value in original(parent).items() if name not in probe.SENTINELS}

    monkeypatch.setattr(probe, 'authored_parent', unseeded)
    receipt = probe.run_probe(config(tmp_path), tmp_path)
    assert receipt['status'] == 'failed'
    assert receipt['checks']['positive_control_received_all_sentinels'] is False
    assert receipt['checks']['restricted_child_excludes_all_sentinels'] is True


def test_cli_writes_only_presence_receipt_and_preserves_existing_files(tmp_path, monkeypatch, capsys):
    output = tmp_path / 'child-env.json'
    monkeypatch.setenv('GITHUB_TOKEN', 'ambient-credential-must-not-be-recorded')
    args = ['--ghidra-dir', str(tmp_path / 'authored-ghidra'), '--output', str(output)]
    assert probe.main(args) == 0
    before = output.read_bytes()
    receipt = json.loads(before)
    assert receipt['status'] == 'passed'
    emitted = before.decode() + capsys.readouterr().out
    assert 'ambient-credential-must-not-be-recorded' not in emitted
    assert all(value not in emitted for value in probe.SENTINELS.values())
    assert len(before) < 4096
    with pytest.raises(FileExistsError):
        probe.main(args)
    assert output.read_bytes() == before


def test_cli_preserves_a_failed_receipt_without_emitting_child_output(tmp_path, monkeypatch, capsys):
    from patchtrace.jobs import ProcessResult

    calls = []

    def failed(argv, **kwargs):
        calls.append((argv, kwargs))
        return ProcessResult(1, 'must-not-emit-raw-child-output', reason='timeout')

    monkeypatch.setattr(probe, 'run_process', failed)
    output = tmp_path / 'failure.json'
    assert probe.main(['--ghidra-dir', str(tmp_path), '--output', str(output)]) == 1
    receipt = json.loads(output.read_text())
    assert receipt['status'] == 'failed' and receipt['failure_class'] == 'ProbeFailure'
    assert 'must-not-emit-raw-child-output' not in output.read_text() + capsys.readouterr().out
    assert len(calls) == 1 and calls[0][0][0] == sys.executable
    assert calls[0][0][1:5] == ['-I', '-X', 'utf8', '-c']
    assert calls[0][1]['timeout_seconds'] == 15 and calls[0][1]['log_limit'] == 4096


def test_probe_rejects_partial_or_nonboolean_child_observations(tmp_path, monkeypatch):
    from patchtrace.jobs import ProcessResult

    monkeypatch.setattr(probe, 'run_process', lambda *_a, **_k: ProcessResult(0, '{"sentinels": {}}'))
    with pytest.raises(probe.ProbeFailure, match='invalid observation'):
        probe.run_probe(config(tmp_path), tmp_path)
