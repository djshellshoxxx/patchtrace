"""H7 PR gate wiring and same-run fixture binding; parsing does not prove a hosted native run."""
from __future__ import annotations

import json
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


def test_both_native_jobs_report_original_h7_and_fixture_check_outcomes():
    jobs = workflow()['jobs']
    expected = {
        'native': {
            'Reproduce cached-PDB FileExistsError with plain Ghidriff --no-symbols': 'mergify_check_1',
            'Native raw-output cache hit is byte-identical': 'mergify_check_2',
            'PatchTrace offline analysis succeeds despite persisted symbol store': 'mergify_check_3',
            'Default child environment excludes authored secret and JVM option sentinels': 'mergify_check_4',
        },
        'native-linux': {
            'Verify the same synthetic DLL bytes accepted by Windows': 'mergify_check_1',
            'Default child environment excludes authored secret and JVM option sentinels': 'mergify_check_2',
            'Native clean Ghidriff analysis succeeds with the default allowlist': 'mergify_check_3',
            'Native raw-output cache hit is byte-identical with the default allowlist': 'mergify_check_4',
        },
    }
    for name, ids in expected.items():
        job = jobs[name]
        assert job['permissions'] == {'contents': 'read', 'id-token': 'write'}
        steps = job['steps']
        for label, check_id in ids.items():
            step = next(item for item in steps if item.get('name') == label)
            assert step['id'] == check_id
        report, upload = steps[-2:]
        assert report['name'] == 'Prepare coarse Mergify check results'
        assert report['id'] == 'mergify_checks'
        assert report['run'] == 'python tools/ci/mergify_junit.py --output build/mergify/checks.xml'
        assert upload['uses'] == 'mergifyio/gha-mergify-ci@2b8ec4bcd7ef231030755a0283008321e878fa4b'
        assert upload['with']['report_path'] == 'build/mergify/checks.xml'
        assert upload['with']['test_step_outcome'] == '${{ steps.mergify_checks.outputs.outcome }}'
        assert upload['with']['job_name'] == report['env']['MERGIFY_CHECK_SUITE']
        assert 'token' not in upload['with']
        for guard in (report['if'], upload['if']):
            assert '(success() || failure())' in guard
            assert 'github.event.pull_request.head.repo.full_name == github.repository' in guard
        cases = json.loads(report['env']['MERGIFY_CHECKS'])
        assert [case['outcome'] for case in cases] == [
            '${{ steps.mergify_check_1.outcome }}', '${{ steps.mergify_check_2.outcome }}',
            '${{ steps.mergify_check_3.outcome }}', '${{ steps.mergify_check_4.outcome }}',
        ]
        assert all(check_id + '.outcome' in report['if'] for check_id in ids.values())
        assert 'Default child environment sentinel' in [case['name'] for case in cases]
    assert 'Same-run synthetic fixture bytes' in [
        case['name'] for case in json.loads(jobs['native-linux']['steps'][-2]['env']['MERGIFY_CHECKS'])
    ]
    assert 'MERGIFY_TOKEN' not in WORKFLOW.read_text(encoding='utf-8')
