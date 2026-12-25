"""Bundle runtime-policy.json is read at a trust boundary and applied (synthetic bundles only).

Spec: docs/specs/runtime-discovery.md, "Bundle runtime policy". Hermetic: no real Ghidra/JDK/Python payload.
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest
from test_backend_bundle import make_bundle

from patchtrace import backend
from patchtrace.backend import BackendConfig, _config_errors, effective_timeout
from patchtrace.backend_bundle import bundle_backend_kwargs, find_bundled_runtime
from patchtrace.runtime_discovery import bundle_config

HOST = 'windows' if os.name == 'nt' else 'linux'
GOOD = {'schema': 'patchtrace-runtime-policy/1', 'ghidriff_args': ['--no-symbols'],
        'symbol_servers': 'disabled', 'analysis_timeout_s': 7200, 'timeout_enforced_by': 'process'}
POLICY_PATH = 'backend/payload/config/runtime-policy.json'


def bundle(tmp_path: Path, raw: bytes | None):
    exe = tmp_path / 'app dir é'
    exe.mkdir()
    make_bundle(exe, HOST)
    if raw is not None:
        target = exe / POLICY_PATH
        target.parent.mkdir(parents=True)
        target.write_bytes(raw)
    return exe, find_bundled_runtime(exe, host=HOST)


def encoded(**changes) -> bytes:
    return json.dumps(GOOD | changes).encode('utf-8')


def config_for(tmp_path, ref, **kwargs) -> BackendConfig:
    return BackendConfig(**bundle_backend_kwargs(ref, tmp_path / 'work'), **kwargs)


def policy_errors(config: BackendConfig) -> list[str]:
    return [e for e in _config_errors(config) if 'runtime-policy.json' in e]


def test_absent_policy_keeps_current_behaviour(tmp_path):
    _, ref = bundle(tmp_path, None)
    config = config_for(tmp_path, ref)
    assert effective_timeout(config) == 3600 and not policy_errors(config)
    assert set(bundle_backend_kwargs(ref, tmp_path / 'work')) == {
        'python_executable', 'ghidra_dir', 'java_home', 'restrict_env', 'bundle', 'cache_dir'}


def test_policy_timeout_applies_when_the_user_chose_none(tmp_path):
    _, ref = bundle(tmp_path, encoded())
    config = config_for(tmp_path, ref)
    assert effective_timeout(config) == 7200 and not policy_errors(config)


@pytest.mark.parametrize('seconds', [120, 3600, 86400])
def test_explicit_timeout_wins_over_policy(tmp_path, seconds):
    exe, ref = bundle(tmp_path, encoded())
    assert effective_timeout(config_for(tmp_path, ref, timeout_seconds=seconds)) == seconds
    switched = bundle_config(BackendConfig('', '', timeout_seconds=seconds),
                             {'PATCHTRACE_BUNDLE_DIR': str(exe)}, tmp_path / 'work')
    assert switched.bundle and effective_timeout(switched) == seconds


def test_bundle_config_carries_the_policy(tmp_path):
    exe, _ = bundle(tmp_path, encoded())
    switched = bundle_config(BackendConfig('', ''), {'PATCHTRACE_BUNDLE_DIR': str(exe)}, tmp_path / 'work')
    assert effective_timeout(switched) == 7200


def test_policy_is_ignored_outside_bundle_mode():
    assert effective_timeout(BackendConfig('/p', '/g', bundle_timeout_seconds=7200)) == 3600


def test_producer_output_is_accepted(tmp_path):
    spec = importlib.util.spec_from_file_location(
        'policy_producer', Path(__file__).resolve().parents[1] / 'tools' / 'build_backend_bundle.py')
    producer = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = producer
    spec.loader.exec_module(producer)
    exe, ref = bundle(tmp_path, None)
    producer.write_runtime_policy(exe / 'backend' / 'payload')
    config = config_for(tmp_path, ref)
    assert effective_timeout(config) == producer.RUNTIME_POLICY['analysis_timeout_s']
    assert not policy_errors(config)


@pytest.mark.parametrize('raw', [
    b'', b'{oops', b'[]', b'"x"', b'\xff\xfe', b'{"analysis_timeout_s": NaN}',
    encoded()[:-1] + b', "analysis_timeout_s": 60}', encoded() + b' ' * 4096,
    encoded(extra=1), json.dumps({k: v for k, v in GOOD.items() if k != 'analysis_timeout_s'}).encode(),
    encoded(schema='patchtrace-runtime-policy/2'), encoded(analysis_timeout_s=True),
    encoded(analysis_timeout_s=7200.0), encoded(analysis_timeout_s='7200'), encoded(analysis_timeout_s=9),
    encoded(analysis_timeout_s=86401), encoded(analysis_timeout_s=None), encoded(ghidriff_args=['--symbols']),
    encoded(ghidriff_args='--no-symbols'), encoded(symbol_servers='enabled'), encoded(timeout_enforced_by=1),
], ids=['empty', 'not-json', 'list', 'string', 'not-utf8', 'nan', 'duplicate', 'oversize', 'extra-key',
        'missing-key', 'schema', 'bool', 'float', 'str', 'low', 'high', 'null', 'args-value', 'args-type',
        'symbols', 'enforced'])
def test_bad_policy_fails_clearly_and_stays_in_bundle_mode(tmp_path, raw):
    exe, ref = bundle(tmp_path, raw)
    config = config_for(tmp_path, ref)
    errors = policy_errors(config)
    assert len(errors) == 1 and errors[0].startswith('PT-BUNDLE-MANIFEST: runtime-policy.json')
    assert config.bundle and config.restrict_env and effective_timeout(config) == 3600
    switched = bundle_config(BackendConfig('', ''), {'PATCHTRACE_BUNDLE_DIR': str(exe)}, tmp_path / 'work')
    assert switched.bundle and policy_errors(switched)  # no silent fall back to a non-isolated config


@pytest.mark.parametrize('where', ['file', 'folder'])
def test_linked_policy_is_refused(tmp_path, where):
    _, ref = bundle(tmp_path, None)
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'runtime-policy.json').write_bytes(encoded())
    folder = ref.root / 'payload' / 'config'
    try:
        if where == 'folder':
            os.symlink(outside, folder, target_is_directory=True)
        else:
            folder.mkdir()
            os.symlink(outside / 'runtime-policy.json', folder / 'runtime-policy.json')
    except (OSError, NotImplementedError):
        pytest.skip('symlinks unavailable on this platform or account')
    config = config_for(tmp_path, ref)
    assert policy_errors(config) and effective_timeout(config) == 3600


def test_directory_in_place_of_policy_is_refused(tmp_path):
    _, ref = bundle(tmp_path, None)
    (ref.root / 'payload' / 'config' / 'runtime-policy.json').mkdir(parents=True)
    assert policy_errors(config_for(tmp_path, ref))


@pytest.mark.parametrize('value', [None, 1])
def test_timeout_validation_accepts_unset(value):
    errors = backend._config_errors(BackendConfig('/p', '/g', timeout_seconds=value))
    assert not any('timeout_seconds' in e for e in errors)


@pytest.mark.parametrize('value', [0, -1, True, '60'])
def test_timeout_validation_still_rejects_bad_values(value):
    errors = backend._config_errors(BackendConfig('/p', '/g', timeout_seconds=value))
    assert any('timeout_seconds' in e for e in errors)
