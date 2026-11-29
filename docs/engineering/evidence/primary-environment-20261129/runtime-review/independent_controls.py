"""Bounded reviewer controls: authored dummy environment and Python children only."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

from patchtrace import backend

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent / 'patchtrace-env-defaults'
BASE = '609be82437883ef5116c8f9b48f1b2184a1bcb00'
HEAD = '665b4c80f20b1993ed3fc9d29747dbd6fd543bfa'
DONOR_BASE = '58fc130631f602b6e907bb054d30c21d810551d4'
DONOR = '09b032f205f4ffa1838bef56007ebdb7a2308420'
EVIDENCE = REPO / 'docs/engineering/evidence/primary-environment-20261129'


def git(*args: str) -> bytes:
    return subprocess.run(['git', *args], cwd=REPO, capture_output=True, check=True, timeout=15).stdout


def patch_changes(old: str, new: str, path: str) -> list[str]:
    diff = git('diff', '--no-ext-diff', '--unified=0', old, new, '--', path).decode()
    return [line for line in diff.splitlines()
            if line.startswith(('+', '-')) and not line.startswith(('+++', '---'))]


def main() -> None:
    assert git('rev-parse', 'HEAD').decode().strip() == HEAD
    assert not git('status', '--porcelain'), 'Candidate checkout must be clean.'
    assert git('rev-parse', 'HEAD^').decode().strip() == BASE
    assert Path(backend.__file__).resolve() == REPO / 'src/patchtrace/backend.py'
    manifest = json.loads((EVIDENCE / 'source-manifest.json').read_text())
    for path, expected in manifest['source_paths'].items():
        assert hashlib.sha256((REPO / path).read_bytes()).hexdigest() == expected['sha256'], path
        assert git('rev-parse', f'HEAD:{path}').decode().strip() == expected['git_blob'], path

    donor_equivalence = {}
    for path in manifest['source_paths']:
        if path == 'tests/test_primary_environment_defaults.py':
            assert git('show', f'{DONOR}:{path}') == (REPO / path).read_bytes()
            donor_equivalence[path] = 'complete file byte-identical to donor'
        else:
            assert patch_changes(DONOR_BASE, DONOR, path) == patch_changes(BASE, HEAD, path), path
            donor_equivalence[path] = 'added/removed hunk lines identical to donor on current main'

    evidence_matches = []
    for path, expected in manifest['evidence'].items():
        data = (EVIDENCE / path).read_bytes()
        assert len(data) == expected['bytes'] and hashlib.sha256(data).hexdigest() == expected['sha256'], path
        evidence_matches.append(path)
    receipts = {}
    for name in ('defaults-red', 'defaults-green', 'affected'):
        suites = ET.parse(EVIDENCE / f'{name}.xml').findall('testsuite')
        receipts[name] = {key: sum(int(suite.attrib.get(key, '0')) for suite in suites)
                          for key in ('tests', 'failures', 'errors', 'skipped')}
    assert receipts['defaults-red'] == {'tests': 13, 'failures': 9, 'errors': 0, 'skipped': 0}
    assert receipts['defaults-green'] == {'tests': 13, 'failures': 0, 'errors': 0, 'skipped': 0}
    assert receipts['affected'] == {'tests': 362, 'failures': 0, 'errors': 0, 'skipped': 3}

    controls = []
    secrets = {'GITHUB_TOKEN', 'OPENAI_API_KEY'}
    injection = {'JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS', 'PYTHONPATH', 'PYTHONHOME', 'LD_PRELOAD'}
    network = {'HTTPS_PROXY', 'https_proxy', 'SSL_CERT_FILE'}
    real_runner = backend.run_process
    child_code = ('import json,os;print(json.dumps({"python":"3.12.0","ghidriff":"authored-fake-only",'
                  '"pyghidra":"authored-fake-only","available":True,"child_keys":sorted(os.environ)}))')
    with tempfile.TemporaryDirectory(prefix='review-authored-', dir=ROOT) as scratch:
        parent = {'PATH': os.defpath, 'HOME': scratch, 'LANG': 'C.UTF-8',
                  'AUTHORED_REVIEW_COMPAT': 'dummy-compatible-extension',
                  'AUTHORED_REVIEW_OTHER': 'dummy-unselected-extension',
                  **{name: 'AUTHORED_DUMMY_VALUE' for name in secrets | injection | network}}
        config = backend.BackendConfig(sys.executable, scratch)
        assert config.restrict_env is True
        controls.append('BackendConfig default is True')
        with patch.object(backend.os, 'environ', parent):
            for mode in ('off', 'local', 'online'):
                active = dataclasses.replace(config, symbol_mode=mode, allow_symbol_downloads=mode == 'online')

                def dummy_runner(argv, **kwargs):
                    stage = 'jvm-version' if argv[-1] == '-version' else 'dependency-metadata'
                    if stage == 'dependency-metadata':
                        assert '-I' in argv and '-c' in argv
                    child_env = kwargs['env']
                    assert not (secrets | injection) & child_env.keys()
                    assert network & child_env.keys() == (network if mode == 'online' else set())
                    assert 'AUTHORED_REVIEW_COMPAT' not in child_env
                    # Only an authored bounded Python child executes; no Java, Ghidriff, or target binaries.
                    result = real_runner([sys.executable, '-I', '-c', child_code],
                                         **{**kwargs, 'timeout_seconds': 5})
                    assert result.returncode == 0 and result.reason is None
                    child_keys = set(json.loads(result.log_tail)['child_keys'])
                    assert not (secrets | injection) & child_keys
                    assert network & child_keys == (network if mode == 'online' else set())
                    assert {'GHIDRA_INSTALL_DIR', 'PYTHONNOUSERSITE'} <= child_keys
                    controls.append(f'{stage}: {mode}: constructed environment reached authored child')
                    return (dataclasses.replace(result, log_tail='openjdk version "25-authored"')
                            if stage == 'jvm-version' else result)

                with patch.object(backend, 'run_process', dummy_runner), patch.object(
                    backend, '_java_executable', lambda _config: '/authored/dummy-java-not-executed'
                ):
                    assert backend._probe_backend(active)['available'] is True
                    assert backend._java_version(active) == '25-authored'

            for restrict in (False, True):
                for override in (None, 'inherit'):
                    if override is None:
                        parent.pop('PATCHTRACE_CHILD_ENV', None)
                    else:
                        parent['PATCHTRACE_CHILD_ENV'] = override
                    bundled = dataclasses.replace(config, restrict_env=restrict, bundle=True, java_home=scratch)
                    child = backend._environment(bundled, Path(scratch) / 'settings')
                    assert 'AUTHORED_REVIEW_COMPAT' not in child and not (secrets | injection) & child.keys()
                    assert child['JAVA_HOME_OVERRIDE'] == scratch
                    controls.append(f'bundle restrict_env={restrict}, override={override}: restriction enforced')
            parent.pop('PATCHTRACE_CHILD_ENV', None)
            child = backend._environment(dataclasses.replace(config, env_passthrough=('AUTHORED_REVIEW_COMPAT',)))
            assert child['AUTHORED_REVIEW_COMPAT'] == 'dummy-compatible-extension'
            assert 'AUTHORED_REVIEW_OTHER' not in child and not (secrets | injection | network) & child.keys()
            controls.append('named passthrough admits only the selected authored extension')

    assert git('rev-parse', 'HEAD').decode().strip() == HEAD and not git('status', '--porcelain')
    result = {
        'head': HEAD, 'tree': git('rev-parse', 'HEAD^{tree}').decode().strip(), 'base': BASE,
        'source_binding': str(Path(backend.__file__).resolve()), 'interpreter': sys.executable,
        'reviewer_controls': controls, 'reviewer_control_count': len(controls),
        'actual_authored_python_child_count': 6,
        'source_manifest_verified': manifest['source_paths'], 'donor_equivalence': donor_equivalence,
        'retained_evidence_hashes_verified': evidence_matches,
        'implementation_xml_receipts_inspected_not_rerun': receipts,
        'native_engine_or_target_execution': False,
        'remaining_gates': ['exact-candidate full hosted Linux/Windows QA',
                            'native Linux and Windows primary-engine H7 qualification',
                            'native raw-cache hit and authored secret/injection sentinel receipts',
                            'exact-source package qualification'],
    }
    (ROOT / 'independent-controls.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: result[key] for key in ('head', 'tree', 'reviewer_control_count',
                                                  'actual_authored_python_child_count')}, indent=2))


if __name__ == '__main__':
    main()
