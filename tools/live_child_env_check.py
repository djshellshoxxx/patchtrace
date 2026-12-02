"""CI-only H7 acceptance through real authored Python children; never starts a native engine or target.

The parent mapping contains named OS launch settings and authored dummy sentinels only. A positive-control
child receives those sentinels, then a second child observes the default primary environment builder's result.
Receipts contain presence/equality booleans, never environment values or raw child output.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import threading
from collections.abc import Mapping
from pathlib import Path
from unittest.mock import patch

from patchtrace import backend
from patchtrace.jobs import run_process

CONTRACT = 'native-child-environment/1'
SENTINELS = {
    'GITHUB_TOKEN': 'AUTHORED_GITHUB_TOKEN_NOT_A_CREDENTIAL',
    'NVD_API_KEY': 'AUTHORED_NVD_KEY_NOT_A_CREDENTIAL',
    'OPENAI_API_KEY': 'AUTHORED_OPENAI_KEY_NOT_A_CREDENTIAL',
    'AWS_SECRET_ACCESS_KEY': 'AUTHORED_AWS_KEY_NOT_A_CREDENTIAL',
    'JAVA_TOOL_OPTIONS': '-Dx=1',
    '_JAVA_OPTIONS': '-Dx=1',
    'JDK_JAVA_OPTIONS': '-Dx=1',
}
# Deliberately independent of the product allowlist: a regression must not admit ambient credentials to
# either probe child. Only launch paths, locale and JDK selection may come from the runner environment.
LAUNCH_NAMES = frozenset(name.casefold() for name in (
    'SystemRoot', 'SystemDrive', 'windir', 'ComSpec', 'PATH', 'PATHEXT', 'TEMP', 'TMP', 'TMPDIR',
    'HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'APPDATA', 'LOCALAPPDATA', 'ProgramData',
    'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'JAVA_HOME', 'JDK_HOME',
))
CHILD = '''import json, os, sys
spec = json.loads(sys.argv[1])
environment = {name.upper(): value for name, value in os.environ.items()}
print(json.dumps({
    'sentinels': {name: name in environment for name in spec['sentinels']},
    'required': {name: environment.get(name) == value for name, value in spec['required'].items()},
    'pid': os.getpid(), 'platform': sys.platform,
}))
'''


class ProbeFailure(RuntimeError):
    """A fixed, value-free probe failure that is safe to retain in a CI receipt."""


def authored_parent(parent: Mapping[str, str]) -> dict[str, str]:
    return {**{name: value for name, value in parent.items() if name.casefold() in LAUNCH_NAMES}, **SENTINELS}


def _observe(python: str, work: Path, environment: Mapping[str, str], required: dict[str, str]) -> dict:
    spec = json.dumps({'sentinels': list(SENTINELS), 'required': required})
    result = run_process([python, '-I', '-X', 'utf8', '-c', CHILD, spec], cwd=work, env=environment,
                         cancel=threading.Event(), timeout_seconds=15, log_limit=4096, separate_streams=True)
    if result.reason or result.returncode:
        raise ProbeFailure('authored Python child did not complete')
    try:
        observed = json.loads(result.log_tail)
        valid = (isinstance(observed, dict) and set(observed) == {'sentinels', 'required', 'pid', 'platform'}
                 and isinstance(observed['sentinels'], dict) and set(observed['sentinels']) == set(SENTINELS)
                 and isinstance(observed['required'], dict) and set(observed['required']) == set(required)
                 and all(type(value) is bool for value in (*observed['sentinels'].values(),
                                                          *observed['required'].values()))
                 and type(observed['pid']) is int and observed['pid'] > 0
                 and observed['platform'] == sys.platform)
        if not valid:
            raise ValueError('shape')
    except (TypeError, ValueError, KeyError):
        raise ProbeFailure('authored Python child returned an invalid observation') from None
    return observed


def run_probe(config: backend.BackendConfig, work: Path) -> dict:
    settings = work / 'settings'
    settings.mkdir()
    base = authored_parent(os.environ)
    required = {'GHIDRA_INSTALL_DIR': str(Path(config.ghidra_dir).resolve()),
                'XDG_CONFIG_HOME': str(settings), 'PYTHONIOENCODING': 'utf-8', 'PYTHONNOUSERSITE': '1'}
    normalized = {name.upper(): value for name, value in base.items()}
    for name in ('JAVA_HOME', 'JDK_HOME'):
        if normalized.get(name):
            required[name] = normalized[name]
    if os.name == 'nt':
        if not normalized.get('SYSTEMROOT'):
            raise ProbeFailure('Windows launch environment has no SystemRoot')
        required['SYSTEMROOT'] = normalized['SYSTEMROOT']
    # Exercise the same default-policy wrapper as backend probes, Ghidriff and unified extraction. The mapping
    # replacement is scoped to the pure builder call; neither the real runner environment nor its secrets enter it.
    with patch.object(backend.os, 'environ', base):
        restricted = backend._environment(config, settings)
    control = _observe(config.python_executable, work, base, required)
    isolated = _observe(config.python_executable, work, restricted, required)
    checks = {
        'default_is_restricted': config.restrict_env is True,
        'positive_control_received_all_sentinels': all(control['sentinels'].values()),
        'restricted_child_excludes_all_sentinels': not any(isolated['sentinels'].values()),
        'required_settings_received': all(isolated['required'].values()),
        'separate_children_observed': all(item['pid'] != os.getpid() for item in (control, isolated)),
    }
    return {'contract': CONTRACT, 'host_platform': sys.platform,
            'status': 'passed' if all(checks.values()) else 'failed',
            'checks': checks, 'control': control, 'restricted': isolated}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ghidra-dir', type=Path, default=os.environ.get('GHIDRA_INSTALL_DIR'),
                        help='configured Ghidra directory; no Ghidra code executes in this probe')
    parser.add_argument('--output', type=Path, required=True, help='create a new presence-only JSON receipt')
    args = parser.parse_args(argv)
    if args.ghidra_dir is None:
        parser.error('--ghidra-dir or GHIDRA_INSTALL_DIR is required')
    # Refuse to replace an existing receipt before launching either child.
    with args.output.open('x', encoding='utf-8') as output:
        try:
            config = backend.BackendConfig(sys.executable, str(args.ghidra_dir.resolve()))
            with tempfile.TemporaryDirectory(prefix='pt-child-env-') as directory:
                receipt = run_probe(config, Path(directory))
        except Exception as exc:
            receipt = {'contract': CONTRACT, 'host_platform': sys.platform, 'status': 'failed',
                       'failure_class': type(exc).__name__}
            if isinstance(exc, ProbeFailure):
                receipt['reason'] = str(exc)
        json.dump(receipt, output, indent=2)
        output.write('\n')
    print(f'Child environment probe {receipt["status"]}')
    return 0 if receipt['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
