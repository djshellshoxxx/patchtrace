"""Bounded review controls; authored Python children and inert checksum fixtures only."""
import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import yaml
from patchtrace import backend
from patchtrace.jobs import ProcessResult

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent / 'patchtrace-env-acceptance'
COMPOSED = ROOT.parent / 'patchtrace-env-defaults'
BASE = '665b4c80f20b1993ed3fc9d29747dbd6fd543bfa'
HEAD = 'de2be1b50edcb183ee839987defabae69fb1a4a1'
PATHS = ['.github/workflows/live-backend.yml', 'docs/modules.md', 'tools/live_child_env_check.py',
         'tests/test_live_child_env_check.py', 'tests/test_live_child_env_workflow.py']

def git(*args):
    return subprocess.run(['git', *args], cwd=REPO, capture_output=True, check=True, timeout=10).stdout

assert git('rev-parse', 'HEAD').decode().strip() == HEAD and not git('status', '--porcelain')
assert git('rev-parse', 'HEAD^').decode().strip() == BASE
assert set(git('diff', '--name-only', BASE, HEAD).decode().splitlines()) == set(PATHS)
assert Path(backend.__file__).resolve() == REPO / 'src/patchtrace/backend.py'
assert all((REPO / name).read_bytes() == (COMPOSED / name).read_bytes() for name in PATHS)
spec = importlib.util.spec_from_file_location('reviewed_child_probe', REPO / 'tools/live_child_env_check.py')
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
original = yaml.safe_load(git('show', f'{BASE}:.github/workflows/live-backend.yml'))
current = yaml.safe_load((REPO / '.github/workflows/live-backend.yml').read_text())
old, new = original['jobs']['native'], current['jobs']['native']
assert {k: v for k, v in old.items() if k != 'steps'} == {k: v for k, v in new.items() if k != 'steps'}
after = -1
for step in old['steps']:
    expected = copy.deepcopy(step)
    if expected.get('with', {}).get('name') == 'native-static-acceptance-${{ matrix.variant }}':
        expected['with']['path'] += 'live-child-env.json\n'
    matches = [i for i, candidate in enumerate(new['steps']) if candidate == expected and i > after]
    assert matches, step
    after = matches[0]
assert len(new['steps']) == len(old['steps']) + 3
linux = current['jobs']['native-linux']
assert linux['needs'] == 'native' and linux['runs-on'] == 'ubuntu-latest'
assert linux['strategy']['matrix']['variant'] == ['patchtrace-clean', 'raw-cache-hit']
assert 'if' not in linux and 'continue-on-error' not in linux
assert all('continue-on-error' not in step for step in linux['steps'])
download = next(step for step in linux['steps'] if step.get('uses', '').startswith('actions/download-artifact@'))
assert download['with'] == {'name': 'native-env-fixtures-${{ github.sha }}', 'path': 'tests/fixtures'}
install = next(step['run'] for step in linux['steps'] if 'unzip -q' in step.get('run', ''))
assert subprocess.run(['bash', '-n'], input=install, text=True, capture_output=True, timeout=5).returncode == 0
controls = ['exact five-file source scope, isolated import and composed-root byte identity',
            'all original Windows matrix fields and steps preserved in order',
            'Linux matrix dependency and source-named download have no bypass',
            'exact Linux installation scalar passes bash syntax check']
with tempfile.TemporaryDirectory(prefix='authored-review-', dir=ROOT) as temporary:
    work = Path(temporary)
    env = {'PATH': os.defpath, 'HOME': str(work), 'LANG': 'C.UTF-8',
           'GHIDRA_INSTALL_DIR': str(work / 'authored-ghidra'),
           'JAVA_HOME': str(work / 'authored-jdk'), 'JDK_HOME': str(work / 'authored-jdk'),
           'GITHUB_TOKEN': 'AUTHORED_AMBIENT_SENTINEL',
           'UNRELATED_CREDENTIAL': 'AUTHORED_NEVER_FORWARD', 'PATCHTRACE_CHILD_ENV': 'inherit'}
    output = ROOT / 'cli-pass.json'
    argv = [sys.executable, '-I', str(REPO / 'tools/live_child_env_check.py'), '--output', str(output)]
    result = subprocess.run(argv, cwd=work, env=env, text=True, capture_output=True, timeout=45)
    assert result.returncode == 0, result.stderr
    payload = output.read_bytes()
    receipt = json.loads(payload)
    assert receipt['status'] == 'passed' and all(receipt['checks'].values())
    assert receipt['restricted']['required']['JAVA_HOME'] is True
    assert receipt['restricted']['required']['JDK_HOME'] is True
    text = payload.decode() + result.stdout + result.stderr
    assert 'AUTHORED_AMBIENT_SENTINEL' not in text and 'AUTHORED_NEVER_FORWARD' not in text
    assert all(value not in text for value in probe.SENTINELS.values())
    controls.append('actual CLI real positive/restricted children pass without serialized values')
    assert subprocess.run(argv, cwd=work, env=env, capture_output=True, timeout=10).returncode != 0
    assert output.read_bytes() == payload
    controls.append('CLI refuses to overwrite an existing receipt')
    real_environment = backend._environment
    def leaking(config, settings=None):
        child = real_environment(config, settings)
        child['NVD_API_KEY'] = probe.SENTINELS['NVD_API_KEY']
        return child
    leak_work = work / 'leak'
    leak_work.mkdir()
    with patch.object(backend.os, 'environ', env), patch.object(backend, '_environment', leaking):
        leaked = probe.run_probe(backend.BackendConfig(sys.executable, str(work)), leak_work)
    assert leaked['status'] == 'failed' and leaked['checks']['positive_control_received_all_sentinels']
    assert leaked['checks']['restricted_child_excludes_all_sentinels'] is False
    (ROOT / 'injected-leak-failed.json').write_text(json.dumps(leaked, indent=2) + '\n')
    controls.append('induced NVD sentinel leak fails using real child observations')
    invalid = {'sentinels': dict.fromkeys(probe.SENTINELS, 0), 'required': {},
               'pid': os.getpid() + 1, 'platform': sys.platform}
    with patch.object(probe, 'run_process', return_value=ProcessResult(0, json.dumps(invalid))):
        try:
            probe._observe(sys.executable, work, {}, {})
        except probe.ProbeFailure:
            pass
        else:
            raise AssertionError('Nonboolean observation must fail')
    controls.append('nonboolean child observation fails closed')
    fixtures = work / 'fixtures'
    fixtures.mkdir()
    records = []
    for name in ('old.dll', 'new.dll'):
        data = f'Authored inert checksum fixture {name}\n'.encode()
        (fixtures / name).write_bytes(data)
        records.append(f'{hashlib.sha256(data).hexdigest()}  {name}\r\n')
    (fixtures / 'native-fixture-sha256.txt').write_bytes(''.join(records).encode('ascii'))
    verify = ['sha256sum', '-c', 'native-fixture-sha256.txt']
    assert subprocess.run(verify, cwd=fixtures, capture_output=True, timeout=5).returncode == 0
    (fixtures / 'old.dll').write_bytes(b'Changed inert fixture')
    assert subprocess.run(verify, cwd=fixtures, capture_output=True, timeout=5).returncode != 0
    controls.append('Windows CRLF checksum manifest verifies on Linux and altered bytes fail')
assert git('rev-parse', 'HEAD').decode().strip() == HEAD and not git('status', '--porcelain')
observations = {'head': HEAD, 'tree': git('rev-parse', 'HEAD^{tree}').decode().strip(), 'base': BASE,
                'interpreter': sys.executable, 'backend_import': backend.__file__,
                'controls': controls, 'control_count': len(controls), 'actual_authored_python_children': 4,
                'source_hashes': {p: hashlib.sha256((REPO / p).read_bytes()).hexdigest() for p in PATHS},
                'native_windows_or_ghidra_execution': False}
(ROOT / 'independent-controls.json').write_text(json.dumps(observations, indent=2) + '\n')
print(json.dumps({k: observations[k] for k in ('head', 'tree', 'control_count', 'actual_authored_python_children')}, indent=2))
