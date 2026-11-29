"""H7 PR gate wiring and same-run fixture binding; parsing does not prove a hosted native run."""
from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/live-backend.yml'
PROBE = 'python tools/live_child_env_check.py --output live-child-env.json'
CACHE = 'python tools/live_cache_check.py --diagnostics-dir live-cache-diagnostics'
FIXTURES = 'native-env-fixtures-${{ github.sha }}'


def workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))


def test_pr_path_filters_cover_the_new_probe_and_gate_tests():
    doc = workflow()
    events = doc.get('on', doc.get(True))
    for event in ('pull_request', 'push'):
        assert {'src/**', 'tools/live_child_env_check.py', 'tests/test_live_child_env_check.py',
                'tests/test_live_child_env_workflow.py', '.github/workflows/live-backend.yml'} <= set(
                    events[event]['paths'])
    assert doc['permissions'] == {'contents': 'read'}


def test_windows_raw_cache_leg_runs_a_real_sentinel_probe_before_publishing_fixtures():
    job = workflow()['jobs']['native']
    steps = job['steps']
    cache = next(step for step in steps if step.get('run') == CACHE)
    probe = next(step for step in steps if step.get('run') == PROBE)
    publish = next(step for step in steps if step.get('with', {}).get('name') == FIXTURES)
    assert cache['if'] == probe['if'] == publish['if'] == "matrix.variant == 'raw-cache-hit'"
    assert steps.index(cache) < steps.index(probe) < steps.index(publish)
    assert publish['uses'] == 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02'
    assert publish['with']['if-no-files-found'] == 'error'
    assert publish['with']['retention-days'] == 3
    assert set(publish['with']['path'].splitlines()) == {
        'tests/fixtures/old.dll', 'tests/fixtures/new.dll', 'tests/fixtures/native-fixture-sha256.txt'}
    diagnostics = next(step for step in steps if step.get('with', {}).get('name') ==
                       'native-static-acceptance-${{ matrix.variant }}')
    assert 'live-child-env.json' in diagnostics['with']['path']


def test_linux_is_a_required_clean_and_cache_matrix_using_the_same_run_and_source_fixtures():
    job = workflow()['jobs']['native-linux']
    assert job['needs'] == 'native'
    assert job['runs-on'] == 'ubuntu-latest'
    assert job['strategy'] == {'fail-fast': False,
                              'matrix': {'variant': ['patchtrace-clean', 'raw-cache-hit']}}
    assert 'if' not in job and 'continue-on-error' not in job
    assert job['timeout-minutes'] == 25
    assert all('continue-on-error' not in step for step in job['steps'])
    checkout = next(step for step in job['steps'] if step.get('uses', '').startswith('actions/checkout@'))
    assert 'ref' not in checkout.get('with', {})
    download = next(step for step in job['steps'] if step.get('uses', '').startswith('actions/download-artifact@'))
    # No token, repository or run-id: download-artifact must remain bound to this exact workflow run.
    assert download['uses'] == 'actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093'
    assert download['with'] == {'name': FIXTURES, 'path': 'tests/fixtures'}
    verify = next(step for step in job['steps'] if step.get('run') == 'sha256sum -c native-fixture-sha256.txt')
    assert verify['working-directory'] == 'tests/fixtures'
    probe = next(step for step in job['steps'] if step.get('run') == PROBE)
    assert 'if' not in probe
    clean = next(step for step in job['steps'] if step.get('run') == 'python tools/live_backend_check.py')
    cache = next(step for step in job['steps'] if step.get('run') == CACHE)
    assert clean['if'] == "matrix.variant == 'patchtrace-clean'"
    assert cache['if'] == "matrix.variant == 'raw-cache-hit'"
    assert job['steps'].index(download) < job['steps'].index(verify) < job['steps'].index(probe)
    assert job['steps'].index(probe) < min(job['steps'].index(clean), job['steps'].index(cache))


def test_linux_uses_the_existing_native_pins_and_verifies_cached_archive_before_extraction():
    doc = workflow()
    windows, linux = [doc['jobs'][name] for name in ('native', 'native-linux')]
    for job in (windows, linux):
        java = next(step for step in job['steps'] if step.get('uses', '').startswith('actions/setup-java@'))
        assert java['uses'] == 'actions/setup-java@cf277c60eb25467037889841efdb72551f06f6c3'
        assert java['with'] == {'distribution': 'temurin', 'java-version': '25'}

    def pip(job):
        return next(step['run'] for step in job['steps']
                    if step.get('run', '').startswith('python -m pip install'))

    assert pip(linux) == pip(windows)
    restore = next(step for step in linux['steps'] if step.get('uses', '').startswith('actions/cache@'))
    assert restore['with'] == {'path': 'ghidra-archive', 'key': 'ghidra-archive-v1-${{ env.GHIDRA_SHA256 }}'}
    install = next(step for step in linux['steps'] if 'unzip -q' in step.get('run', ''))
    script = install['run']
    assert 'set -euo pipefail' in script and '[[ "$GHIDRA_SHA256" =~ ^[0-9a-f]{64}$ ]]' in script
    assert 'if [[ ! -f "$archive" ]]' in script
    assert script.index('sha256sum -c -') < script.index('rm -rf -- ghidra-runtime') < script.index('unzip -q')
    assert all('if' not in step and 'continue-on-error' not in step for step in (restore, install))
    assert 'PATCHTRACE_CHILD_ENV' not in WORKFLOW.read_text(encoding='utf-8')
