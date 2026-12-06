"""Authored scanner/receipt controls only; no advisory service or native credit."""
from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SHA = 'a' * 40
PROFILES = ('runtime', 'packaging')
PLATFORMS = ('ubuntu-latest', 'windows-latest')


@pytest.fixture
def scan():
    return importlib.import_module('tools.dependency_security')


@pytest.fixture
def project():
    return {
        'build-system': {'requires': ['setuptools>=75,<100']},
        'project': {
            'name': 'patchtrace', 'version': '0.1.0', 'dependencies': ['widget==2.0'],
            'optional-dependencies': {'search': ['finder==1.2'], 'rules': ['rule-engine==3.0'],
                                      'dev': ['builder>=6,<7']},
        },
    }


def inspected(root, *, packaging=False):
    packages = [('patchtrace', '0.1.0'), ('widget', '2.0'), ('finder', '1.2'),
                ('rule-engine', '3.0'), ('pip', '26.2'), ('setuptools', '85.0')]
    if packaging:
        packages.append(('builder', '6.2'))
    result = {'version': '1', 'pip_version': '26.2',
              'environment': {'platform_system': 'Linux', 'python_version': '3.12'},
              'installed': [{'metadata': {'name': name, 'version': version}}
                            for name, version in packages]}
    result['installed'][0]['direct_url'] = {'url': root.as_uri(), 'dir_info': {'editable': True}}
    return result


def encoded(data):
    return json.dumps(data).encode()


def test_workflow_has_every_native_inventory_and_mandatory_unsuppressed_step():
    workflow = ROOT / '.github/workflows/dependency-security.yml'
    document = yaml.safe_load(workflow.read_text())
    triggers = document.get('on', document.get(True))
    assert set(triggers) == {'push', 'pull_request', 'workflow_dispatch'}
    assert not triggers['push'].get('paths')
    assert not triggers['pull_request'] or not triggers['pull_request'].get('paths')
    assert document['permissions'] == {'contents': 'read'}
    dependency = document['jobs']['dependency-audit']
    assert dependency['name'] == 'dependency-audit (${{ matrix.os }}, ${{ matrix.profile }})'
    assert dependency['strategy']['matrix'] == {'os': list(PLATFORMS), 'profile': list(PROFILES)}
    assert dependency['strategy']['fail-fast'] is False
    assert dependency['runs-on'] == '${{ matrix.os }}'
    for name, job in document['jobs'].items():
        assert 0 < job['timeout-minutes'] <= 30
        assert not job.get('continue-on-error') and not job.get('if')
        critical = 'Audit installed dependencies' if name == 'dependency-audit' else 'Static security scan'
        critical_steps = [s for s in job['steps'] if s.get('name') == critical]
        assert len(critical_steps) == 1
        step = critical_steps[0]
        assert 'tools.dependency_security' in step['run']
        assert ' validate ' in step['run']
        assert not step.get('if') and not step.get('continue-on-error')
        assert '||' not in step['run'] and 'continue-on-error' not in workflow.read_text()
        upload = next(s for s in job['steps'] if 'upload-artifact@' in s.get('uses', ''))
        assert upload['if'] == 'always()'
        assert upload['with']['if-no-files-found'] == 'error'
        for action in (s['uses'] for s in job['steps'] if 'uses' in s):
            assert len(action.rsplit('@', 1)[1]) == 40


def test_release_policy_requires_four_native_profiles_and_static():
    gate = importlib.import_module('tools.release_qualification')
    required = gate.requirements('desktop', ('windows', 'linux'))['.github/workflows/dependency-security.yml']
    assert required == {
        **{f'dependency-audit ({platform}, {profile})': ('Audit installed dependencies',)
           for platform in PLATFORMS for profile in PROFILES},
        'security-scan': ('Static security scan',),
    }


@pytest.mark.parametrize('profile', PROFILES)
def test_complete_actual_inventory_preserves_owned_distribution_and_audits_all_others(scan, tmp_path,
                                                                                     project, profile):
    inventory = inspected(tmp_path, packaging=profile == 'packaging')
    result = scan.validate_inventory(inventory, tmp_path, project, profile, 'Linux', 0)
    assert result['repository_owned']['name'] == 'patchtrace'
    assert result['repository_owned']['origin'] == tmp_path.as_uri()
    assert {d['name'] for d in result['auditable']} == {
        d['metadata']['name'] for d in inventory['installed'] if d['metadata']['name'] != 'patchtrace'}
    assert result['selected_extras'] == (['search', 'rules'] if profile == 'runtime' else ['dev', 'search', 'rules'])


@pytest.mark.parametrize('unapproved', ['25.0.1', '26.2.1', '26.2rc1', '26.2.post1', '26.2+modified', '26.3'])
def test_profile_inventory_refuses_other_pip_releases_and_rebuilds(scan, tmp_path, project, unapproved):
    inventory = inspected(tmp_path)
    inventory['pip_version'] = unapproved
    pip = next(row for row in inventory['installed'] if row['metadata']['name'] == 'pip')
    pip['metadata']['version'] = unapproved
    with pytest.raises(scan.EvidenceError, match='profile pip is not the pinned audited version'):
        scan.validate_inventory(inventory, tmp_path, project, 'runtime', 'Linux', 0)


@pytest.mark.parametrize('mutation', [
    'missing-owner', 'wrong-origin', 'not-editable', 'owner-version', 'duplicate',
    'foreign-direct', 'missing-extra', 'wrong-production-version', 'wrong-platform',
    'missing-build-backend', 'out-of-range-dev', 'unsafe-version', 'schema', 'broken-pip-check',
])
def test_inventory_refuses_unowned_or_incomplete_closure(scan, tmp_path, project, mutation):
    inventory = inspected(tmp_path, packaging=True)
    owner = inventory['installed'][0]
    check_exit = 0
    if mutation == 'missing-owner':
        inventory['installed'].pop(0)
    elif mutation == 'wrong-origin':
        owner['direct_url']['url'] = (tmp_path / 'unrelated').as_uri()
    elif mutation == 'not-editable':
        owner['direct_url']['dir_info']['editable'] = False
    elif mutation == 'owner-version':
        owner['metadata']['version'] = '0.2.0'
    elif mutation == 'duplicate':
        inventory['installed'].append({'metadata': {'name': 'Rule_Engine', 'version': '3.0'}})
    elif mutation == 'foreign-direct':
        inventory['installed'][1]['direct_url'] = {'url': 'https://example.invalid/widget.whl'}
    elif mutation == 'missing-extra':
        inventory['installed'].pop(2)
    elif mutation == 'wrong-production-version':
        inventory['installed'][1]['metadata']['version'] = '1.0'
    elif mutation == 'wrong-platform':
        inventory['environment']['platform_system'] = 'Windows'
    elif mutation == 'missing-build-backend':
        inventory['installed'] = [p for p in inventory['installed'] if p['metadata']['name'] != 'setuptools']
    elif mutation == 'out-of-range-dev':
        inventory['installed'][-1]['metadata']['version'] = '7.0'
    elif mutation == 'unsafe-version':
        inventory['installed'][1]['metadata']['version'] = '2.0\n--index-url=https://example.invalid/'
    elif mutation == 'schema':
        inventory['version'] = 1
    elif mutation == 'broken-pip-check':
        check_exit = 1
    with pytest.raises(scan.EvidenceError):
        scan.validate_inventory(inventory, tmp_path, project, 'packaging', 'Linux', check_exit)


def clean_audit():
    return {'dependencies': [{'name': 'widget', 'version': '2.0', 'vulns': []},
                             {'name': 'pip', 'version': '26.0', 'vulns': []}], 'fixes': []}


def test_audit_requires_exact_complete_inventory_and_empty_findings(scan):
    expected = [{'name': 'widget', 'version': '2.0'}, {'name': 'pip', 'version': '26.0'}]
    assert scan.validate_audit(clean_audit(), expected, 0) == 2


@pytest.mark.parametrize('mutation', [
    'nonzero', 'missing', 'unexpected', 'duplicate', 'wrong-version', 'skipped',
    'finding', 'fixed', 'shape', 'bool-exit', 'missing-exit',
])
def test_audit_never_treats_failure_skips_or_incomplete_coverage_as_clean(scan, mutation):
    result = clean_audit()
    exit_code = 0
    if mutation == 'nonzero':
        exit_code = 1
    elif mutation == 'missing':
        result['dependencies'].pop()
    elif mutation == 'unexpected':
        result['dependencies'].append({'name': 'extra', 'version': '1', 'vulns': []})
    elif mutation == 'duplicate':
        result['dependencies'].append(copy.deepcopy(result['dependencies'][0]))
    elif mutation == 'wrong-version':
        result['dependencies'][0]['version'] = '1.0'
    elif mutation == 'skipped':
        result['dependencies'][0] = {'name': 'widget', 'skip_reason': 'advisory lookup unavailable'}
    elif mutation == 'finding':
        result['dependencies'][0]['vulns'] = [{'id': 'AUTHORED-1', 'fix_versions': ['3']}]
    elif mutation == 'fixed':
        result['fixes'] = [{'name': 'widget', 'old_version': '2.0', 'new_version': '3'}]
    elif mutation == 'shape':
        result = []
    elif mutation == 'bool-exit':
        exit_code = False
    elif mutation == 'missing-exit':
        exit_code = None
    with pytest.raises(scan.EvidenceError):
        scan.validate_audit(result, [{'name': 'widget', 'version': '2.0'}, {'name': 'pip', 'version': '26.0'}],
                            exit_code)


@pytest.mark.parametrize(('data', 'exit_code'), [([], 1), ([{'code': 'S314'}], 0), ({}, 0), ([], None), ([], False)])
def test_static_scanner_failure_or_findings_cannot_be_overridden_by_empty_json(scan, data, exit_code):
    with pytest.raises(scan.EvidenceError):
        scan.validate_static(data, exit_code)


def test_static_empty_real_success_is_accepted(scan):
    scan.validate_static([], 0)


@pytest.mark.parametrize('raw', [b'{"x": 1, "x": 2}', b'{"x": 1e999}', b'{"x": -1e999}',
                                b'{"x": NaN}', b'[] trailing', b'\xff', b'[' * 100 + b']' * 100])
def test_receipts_refuse_ambiguous_nonfinite_or_deep_json(scan, tmp_path, raw):
    path = tmp_path / 'evidence.json'
    path.write_bytes(raw)
    with pytest.raises(scan.EvidenceError):
        scan.read_json(path)


def test_receipts_refuse_missing_and_oversized_json(scan, tmp_path):
    with pytest.raises(scan.EvidenceError):
        scan.read_json(tmp_path / 'missing.json')
    path = tmp_path / 'large.json'
    path.write_bytes(b' ' * (scan.MAX_JSON + 1))
    with pytest.raises(scan.EvidenceError):
        scan.read_json(path)


@pytest.mark.parametrize('field', ['repository', 'source_sha', 'source_tree', 'workflow', 'run_id',
                                   'run_attempt', 'platform', 'profile', 'origin', 'event'])
def test_receipt_identity_must_match_each_actual_owner_field(scan, field):
    expected = {'repository': 'owner/repo', 'source_sha': SHA, 'source_tree': 'b' * 40,
                'workflow': '.github/workflows/dependency-security.yml', 'run_id': 123, 'run_attempt': 2,
                'platform': 'ubuntu-latest', 'profile': 'runtime', 'origin': 'github-actions', 'event': 'push'}
    changed = copy.deepcopy(expected)
    changed[field] = 'wrong'
    with pytest.raises(scan.EvidenceError):
        scan.validate_context(changed, expected)
    with pytest.raises(scan.EvidenceError):
        scan.validate_context({key: value for key, value in expected.items() if key != field}, expected)


def test_missing_evidence_cannot_qualify_even_with_a_passed_verdict(scan, tmp_path, project):
    (tmp_path / 'verdict.json').write_text('{"status": "passed"}')
    with pytest.raises(scan.EvidenceError):
        scan.validate_evidence(tmp_path, {}, tmp_path, project)


@pytest.mark.parametrize(('stdout', 'stderr'), [
    (b'raw\n', b'failure\n'), (b'raw\r\n\x00\xff', b'failure\r\n\x00\xfe'),
])
def test_raw_command_failure_and_output_are_preserved(scan, tmp_path, stdout, stderr):
    code = f'import sys; sys.stdout.buffer.write({stdout!r}); sys.stderr.buffer.write({stderr!r}); sys.exit(3)'
    argv = [sys.executable, '-I', '-c', code]
    result = scan.run_logged(argv, tmp_path, 'authored', timeout=10)
    assert result['exit_code'] == 3
    assert result['argv'] == argv
    assert (tmp_path / 'authored.stdout').read_bytes() == stdout
    assert (tmp_path / 'authored.stderr').read_bytes() == stderr
    assert scan.read_json(tmp_path / 'authored.process.json') == result


@pytest.mark.parametrize('profile', [*PROFILES, 'static'])
def test_each_isolated_scan_command_preserves_unicode(scan, tmp_path, project, monkeypatch, profile):
    # A real non-UTF-8 POSIX locale models the Windows redirected-code-page failure;
    # it does not supply native Windows qualification. No package/network call runs.
    for key in ('LC_ALL', 'LC_CTYPE', 'LANG'):
        monkeypatch.setenv(key, 'C')
    monkeypatch.setenv('PYTHONUTF8', '0')
    monkeypatch.setenv('PYTHONIOENCODING', 'ascii')
    payload = 'Package metadata: caf\u00e9 \U0001f44b'
    code = (f'import sys; sys.stdout.write({ascii(payload)}); sys.stderr.write({ascii(payload)}); '
            'assert sys.flags.isolated == 1 and sys.flags.utf8_mode == 1')
    for name, planned in scan.commands(tmp_path, tmp_path, project, profile).items():
        entry = next(i for i, arg in enumerate(planned) if arg in {'-c', '-m'})
        # CPython 3.12 initializes this mode from the first -X utf8 option. The
        # trailing legacy default applies only when the plan omitted its option.
        argv = [sys.executable, *planned[1:entry], '-X', 'utf8=0', '-c', code]
        record = scan.run_logged(argv, tmp_path, name, timeout=10)
        assert record['exit_code'] == 0, (name, (tmp_path / f'{name}.stderr').read_bytes())
        for stream in ('stdout', 'stderr'):
            assert (tmp_path / f'{name}.{stream}').read_bytes() == payload.encode('utf-8')
        assert scan.process_receipt(tmp_path, name, argv) == record


def test_real_pip_inspect_preserves_unicode_metadata(scan, tmp_path, project, monkeypatch):
    # ensurepip is local: inspect authored distribution metadata without downloads.
    for key in ('LC_ALL', 'LC_CTYPE', 'LANG'):
        monkeypatch.setenv(key, 'C')
    plan = scan.commands(tmp_path, tmp_path, project, 'runtime')
    scan.successful(scan.run_logged(plan['scanner-venv'], tmp_path, 'unicode-venv', timeout=60))
    env = tmp_path / 'scanner-env'
    site = env / ('Lib/site-packages' if os.name == 'nt' else
                  f'lib/python{sys.version_info.major}.{sys.version_info.minor}/site-packages')
    metadata = site / 'unicode_probe-1.0.dist-info'
    metadata.mkdir()
    summary = 'Package metadata: caf\u00e9 \U0001f44b'
    (metadata / 'METADATA').write_bytes(
        f'Metadata-Version: 2.1\nName: unicode-probe\nVersion: 1.0\nSummary: {summary}\n\n'.encode())
    planned = plan['scanner-inspect']
    entry = planned.index('-m')
    argv = [*planned[:entry], '-X', 'utf8=0', *planned[entry:]]
    record = scan.run_logged(argv, tmp_path, 'unicode-inspect', timeout=30)
    assert record['exit_code'] == 0, (tmp_path / 'unicode-inspect.stderr').read_bytes()
    raw = (tmp_path / 'unicode-inspect.stdout').read_bytes()
    data = scan.read_json(tmp_path / 'unicode-inspect.stdout')
    row = next(item for item in data['installed'] if item['metadata']['name'] == 'unicode-probe')
    assert row['metadata']['summary'] == summary
    assert summary.encode('utf-8') in raw
    assert record['stdout_sha256'] == hashlib.sha256(raw).hexdigest()
    assert scan.process_receipt(tmp_path, 'unicode-inspect', argv) == record


def test_command_refuses_to_replace_prior_receipts(scan, tmp_path):
    prior = tmp_path / 'authored.stdout'
    prior.write_bytes(b'preserved evidence')
    with pytest.raises(scan.EvidenceError):
        scan.run_logged([sys.executable, '-I', '-c', 'print("replacement")'], tmp_path, 'authored', timeout=10)
    assert prior.read_bytes() == b'preserved evidence'


def test_command_output_limit_is_failed_and_retains_bounded_raw_bytes(scan, tmp_path):
    result = scan.run_logged([sys.executable, '-I', '-c', 'print("x" * 100000)'], tmp_path,
                             'bounded', timeout=10, limit=1000)
    assert result['output_limited'] is True
    assert result['exit_code'] != 0 or result['output_limited']
    assert 0 < (tmp_path / 'bounded.stdout').stat().st_size <= 1000


def test_scanner_commands_are_pinned_strict_and_have_no_suppression(scan, tmp_path):
    audit = scan.audit_argv('python', tmp_path)
    for flag in ('--strict', '--no-deps', '--disable-pip'):
        assert flag in audit
    assert audit[audit.index('--vulnerability-service') + 1] == 'pypi'
    assert audit[audit.index('--timeout') + 1] == '15'
    assert not {'--ignore-vuln', '--skip-editable', '--fix', '--dry-run'}.intersection(audit)
    static = scan.static_argv('python', tmp_path)
    for flag in ('--isolated', '--ignore-noqa', '--no-cache', '--no-respect-gitignore'):
        assert flag in static
    assert static[static.index('--select') + 1] == 'S'
    assert not {'--ignore', '--per-file-ignores', '--exit-zero', '--fix', '--unsafe-fixes'}.intersection(static)
    assert scan.PINS == {'pip-audit': '2.10.1', 'ruff': '0.17.5'}


def test_profile_pip_upgrade_precedes_resolution_and_remains_audited(scan, tmp_path, project):
    plan = scan.commands(tmp_path, tmp_path, project, 'runtime')
    names = list(plan)
    assert names.index('profile-bootstrap-identity') < names.index('profile-pip-upgrade')
    assert names.index('profile-bootstrap-inspect') < names.index('profile-pip-upgrade')
    assert names.index('profile-pip-upgrade') < names.index('build-install')
    assert plan['profile-pip-upgrade'] == scan.pip_install(
        scan.python_path(tmp_path, 'profile-env'), tmp_path / 'profile-pip-upgrade.json', ['pip==26.2'])
    inventory = inspected(tmp_path)
    inventory['installed'] = [row for row in inventory['installed'] if row['metadata']['name'] != 'pip']
    with pytest.raises(scan.EvidenceError):
        scan.validate_inventory(inventory, tmp_path, project, 'runtime', 'Linux', 0)


def test_identity_does_not_accept_boolean_or_float_as_integer(scan):
    for changed in (True, 1.0):
        with pytest.raises(scan.EvidenceError):
            scan.validate_context({'run_attempt': changed}, {'run_attempt': 1})


def test_missing_command_timing_cannot_be_fabricated_as_a_pass(scan, tmp_path):
    argv = [sys.executable, '-I', '-c', 'pass']
    scan.run_logged(argv, tmp_path, 'authored', timeout=10)
    path = tmp_path / 'authored.process.json'
    receipt = scan.read_json(path)
    receipt.pop('elapsed_s')
    path.write_text(json.dumps(receipt))
    with pytest.raises(scan.EvidenceError):
        scan.process_receipt(tmp_path, 'authored', argv)


def test_stale_command_receipt_cannot_be_counted_as_current(scan, tmp_path):
    argv = [sys.executable, '-I', '-c', 'pass']
    scan.run_logged(argv, tmp_path, 'authored', timeout=10)
    path = tmp_path / 'authored.process.json'
    receipt = scan.read_json(path)
    receipt['started_at'] = (dt.datetime.now(dt.UTC) - dt.timedelta(days=2)).isoformat()
    path.write_text(json.dumps(receipt))
    with pytest.raises(scan.EvidenceError):
        scan.process_receipt(tmp_path, 'authored', argv)


def test_changed_command_raw_output_is_not_a_pass(scan, tmp_path):
    argv = [sys.executable, '-I', '-c', 'pass']
    scan.run_logged(argv, tmp_path, 'authored', timeout=10)
    (tmp_path / 'authored.stdout').write_bytes(b'changed')
    with pytest.raises(scan.EvidenceError):
        scan.process_receipt(tmp_path, 'authored', argv)


def installation_report(packages, root, *, pip_version='26.2'):
    rows = []
    for name, version in packages:
        info = ({'url': root.as_uri(), 'dir_info': {'editable': True}} if name == 'patchtrace' else
                {'url': f'https://files.pythonhosted.org/packages/{name}-{version}-py3-none-any.whl',
                 'archive_info': {'hashes': {'sha256': 'f' * 64}}})
        rows.append({'metadata': {'name': name, 'version': version}, 'download_info': info, 'is_yanked': False})
    return {'version': '1', 'pip_version': pip_version, 'install': rows}


def authored_evidence(scan, out, root, project, *, static=False):
    """Complete positive schema fixture; it is explicitly not an executed scan."""
    expected = {'profile': 'static' if static else 'runtime', 'platform': 'ubuntu-latest', 'source_sha': SHA}
    plan = scan.commands(out, root, project, expected['profile'])
    for name, argv in plan.items():
        stdout, stderr = out / f'{name}.stdout', out / f'{name}.stderr'
        stdout.write_bytes(b'')
        stderr.write_bytes(b'')
        receipt = {'argv': argv, 'exit_code': 0, 'timed_out': False, 'output_limited': False, 'error': None,
                   'started_at': dt.datetime.now(dt.UTC).isoformat(), 'timeout_s': 600, 'elapsed_s': 0.1}
        (out / f'{name}.process.json').write_text(json.dumps(receipt))
    tooling = {'version': '1', 'pip_version': '26.0',
               'environment': {'platform_system': 'Linux', 'python_version': '3.12'},
               'installed': [{'metadata': {'name': name, 'version': version}}
                             for name, version in [('pip', '26.0'), ('ruff', '0.17.5'), ('pip-audit', '2.10.1')]]}
    (out / 'scanner-inspect.stdout').write_bytes(encoded(tooling))
    (out / 'scanner-install.json').write_bytes(encoded(installation_report(
        [('ruff', '0.17.5'), ('pip-audit', '2.10.1')], root, pip_version='26.0')))
    (out / 'unaudited.json').write_bytes(encoded(scan.UNAUDITED))
    (out / 'context.json').write_bytes(encoded(expected))
    environments = ['scanner'] if static else ['scanner', 'profile']
    for label in environments:
        identity = {'executable': scan.python_path(out, f'{label}-env'), 'version': '3.12.14',
                    'prefix': str(out / f'{label}-env'), 'base_prefix': str(out / 'controller'),
                    'implementation': 'CPython', 'system': 'Linux', 'ensurepip': '26.0'}
        (out / f'{label}-identity.stdout').write_bytes(encoded(identity))
    if static:
        (out / 'static.stdout').write_bytes(b'[]')
    else:
        bootstrap = {'version': '1', 'pip_version': '26.0',
                     'environment': {'platform_system': 'Linux', 'python_version': '3.12'},
                     'installed': [{'metadata': {'name': 'pip', 'version': '26.0'}}]}
        (out / 'profile-bootstrap-inspect.stdout').write_bytes(encoded(bootstrap))
        (out / 'profile-bootstrap-identity.stdout').write_bytes(
            (out / 'profile-identity.stdout').read_bytes())
        (out / 'profile-pip-upgrade.json').write_bytes(encoded(installation_report(
            [('pip', '26.2')], root, pip_version='26.0')))
        inspect = inspected(root)
        inventory = scan.validate_inventory(inspect, root, project, 'runtime', 'Linux', 0)
        (out / 'profile-inspect.stdout').write_bytes(encoded(inspect))
        (out / 'inventory.json').write_bytes(encoded(inventory))
        (out / 'audit-requirements.txt').write_bytes(scan.requirements_text(inventory).encode('utf-8'))
        (out / 'build-install.json').write_bytes(encoded(installation_report([('setuptools', '85.0')], root)))
        pairs = [(row['metadata']['name'], row['metadata']['version']) for row in inspect['installed']
                 if row['metadata']['name'] not in {'setuptools', 'pip'}]
        (out / 'profile-install.json').write_bytes(encoded(installation_report(pairs, root)))
        (out / 'audit.stdout').write_bytes(encoded({'dependencies': [dict(row, vulns=[])
                                                                    for row in inventory['auditable']], 'fixes': []}))
    for name in plan:
        path = out / f'{name}.process.json'
        receipt = json.loads(path.read_text())
        receipt.update({f'{stream}_sha256': hashlib.sha256((out / f'{name}.{stream}').read_bytes()).hexdigest()
                        for stream in ('stdout', 'stderr')})
        path.write_bytes(encoded(receipt))
    return expected


@pytest.mark.parametrize('static', [False, True])
def test_independent_validation_requires_all_raw_evidence(scan, tmp_path, project, static):
    out = tmp_path / 'evidence'
    out.mkdir()
    expected = authored_evidence(scan, out, tmp_path, project, static=static)
    assert scan.validate_evidence(out, expected, tmp_path, project)['kind'] == ('static' if static else 'dependency')
    (out / 'scanner-install.json').unlink()
    with pytest.raises(scan.EvidenceError):
        scan.validate_evidence(out, expected, tmp_path, project)


def test_independent_validation_refuses_reencoded_audit_requirements(scan, tmp_path, project):
    out = tmp_path / 'evidence'
    out.mkdir()
    expected = authored_evidence(scan, out, tmp_path, project)
    path = out / 'audit-requirements.txt'
    canonical = path.read_bytes()
    assert b'\n' in canonical and b'\r' not in canonical
    path.write_bytes(canonical.replace(b'\n', b'\r\n'))
    with pytest.raises(scan.EvidenceError, match='audit requirements differ from complete installed closure'):
        scan.validate_evidence(out, expected, tmp_path, project)


@pytest.mark.parametrize('mutation', [
    'missing-upgrade', 'old-upgrade', 'foreign-wheel', 'old-resolution-pip',
    'old-final-pip', 'wrong-bootstrap',
])
def test_profile_pip_upgrade_provenance_is_mandatory(scan, tmp_path, project, mutation):
    out = tmp_path / 'evidence'
    out.mkdir()
    expected = authored_evidence(scan, out, tmp_path, project)

    def rewrite(name, change, *, stdout=False):
        path = out / name
        data = json.loads(path.read_text())
        change(data)
        path.write_bytes(encoded(data))
        if stdout:
            receipt = out / name.replace('.stdout', '.process.json')
            record = json.loads(receipt.read_text())
            record['stdout_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
            receipt.write_bytes(encoded(record))

    if mutation == 'missing-upgrade':
        (out / 'profile-pip-upgrade.json').unlink()
    elif mutation == 'old-upgrade':
        rewrite('profile-pip-upgrade.json', lambda data: data['install'][0]['metadata'].update(version='25.0.1'))
    elif mutation == 'foreign-wheel':
        rewrite('profile-pip-upgrade.json', lambda data: data['install'][0]['download_info'].update(
            url='https://example.invalid/pip.whl'))
    elif mutation == 'old-resolution-pip':
        rewrite('build-install.json', lambda data: data.update(pip_version='25.0.1'))
    elif mutation == 'old-final-pip':
        rewrite('profile-inspect.stdout', lambda data: data['installed'][4]['metadata'].update(version='25.0.1'),
                stdout=True)
    else:
        rewrite('profile-bootstrap-inspect.stdout',
                lambda data: data['installed'][0]['metadata'].update(version='25.0.1'), stdout=True)
    with pytest.raises(scan.EvidenceError):
        scan.validate_evidence(out, expected, tmp_path, project)


@pytest.mark.parametrize('mutation', ['missing', 'different-version', 'yanked', 'foreign-origin', 'no-hash',
                                     'bootstrap', 'duplicate', 'wrong-owner'])
def test_installation_proof_refuses_incomplete_or_foreign_origins(scan, tmp_path, project, mutation):
    out = tmp_path / 'evidence'
    out.mkdir()
    expected = authored_evidence(scan, out, tmp_path, project)
    path = out / 'profile-install.json'
    report = json.loads(path.read_text())
    if mutation == 'missing':
        report['install'].pop()
    elif mutation == 'different-version':
        report['install'][-1]['metadata']['version'] = '999'
    elif mutation == 'yanked':
        report['install'][-1]['is_yanked'] = True
    elif mutation == 'foreign-origin':
        report['install'][-1]['download_info']['url'] = 'https://example.invalid/foreign.whl'
    elif mutation == 'no-hash':
        report['install'][-1]['download_info']['archive_info']['hashes'].clear()
    elif mutation == 'bootstrap':
        report['install'].append(installation_report([('pip', '25.0')], tmp_path)['install'][0])
    elif mutation == 'duplicate':
        report['install'].append(copy.deepcopy(report['install'][-1]))
    elif mutation == 'wrong-owner':
        report['install'][0]['download_info']['url'] = (tmp_path / 'foreign').as_uri()
    path.write_bytes(encoded(report))
    with pytest.raises(scan.EvidenceError):
        scan.validate_evidence(out, expected, tmp_path, project)


def authored_repository(root):
    def git(*args):
        return subprocess.run(['git', '-C', str(root), *args], check=True, capture_output=True).stdout.decode().strip()

    root.mkdir()
    git('init', '-q')
    git('config', 'core.autocrlf', 'false')
    git('config', 'user.name', 'Authored control')
    git('config', 'user.email', 'authored@example.invalid')
    (root / 'src').mkdir()
    (root / 'src' / 'example.py').write_text('VALUE = 1\n')
    git('add', 'src')
    git('commit', '-qm', 'Authored scan source [no release]')
    return git, git('rev-parse', 'HEAD')


def test_scanning_a_held_commit_does_not_change_publication_hold(scan, tmp_path):
    root = tmp_path / 'repo'
    git, sha = authored_repository(root)
    assert scan.checked_tree(root, sha) == git('rev-parse', 'HEAD^{tree}')
    with pytest.raises(scan.EvidenceError, match=r'\[no release\]'):
        importlib.import_module('tools.release_qualification').checked_source(root, sha)


@pytest.mark.parametrize('hide', ['assume-unchanged', 'skip-worktree', 'replace', 'untracked'])
def test_source_identity_never_uses_hidden_index_or_replacement_bytes(scan, tmp_path, hide):
    root = tmp_path / 'repo'
    git, sha = authored_repository(root)
    if hide in {'assume-unchanged', 'skip-worktree'}:
        git('update-index', f'--{hide}', 'src/example.py')
    if hide == 'untracked':
        (root / 'src' / 'extra.py').write_text('EXTRA = True\n')
    else:
        (root / 'src' / 'example.py').write_text('VALUE = 2\n')
    if hide == 'replace':
        git('add', 'src')
        git('commit', '-qm', 'Different authored source')
        replacement = git('rev-parse', 'HEAD')
        git('update-ref', 'HEAD', sha)
        git('replace', sha, replacement)
    with pytest.raises(scan.EvidenceError):
        scan.checked_tree(root, sha)


@pytest.mark.skipif(os.name == 'nt', reason='POSIX-created symlink control; native Windows inventory remains required')
def test_source_scanner_does_not_follow_tracked_outside_symlink(scan, tmp_path):
    root = tmp_path / 'repo'
    git, _ = authored_repository(root)
    external = tmp_path / 'outside.py'
    external.write_text('VALUE = 1\n')
    (root / 'src' / 'example.py').unlink()
    (root / 'src' / 'example.py').symlink_to(external)
    git('add', 'src')
    git('commit', '-qm', 'Authored external symlink')
    with pytest.raises(scan.EvidenceError):
        scan.checked_tree(root, git('rev-parse', 'HEAD'))


def windows_stat_views(monkeypatch, scan, path, observe=lambda view, info: None):
    """Model CPython 3.12's two Windows stat views, with real file I/O."""
    from types import SimpleNamespace

    lstat, fstat = Path.lstat, os.fstat
    file_id = lstat(path).st_ino

    def snapshot(view, real):
        values = {field: getattr(real, field) for field in
                  ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns')}
        values.update(st_birthtime_ns=100, st_ctime_ns=100 if view == 'path' else 200,
                      st_file_attributes=0x20)
        info = SimpleNamespace(**values)
        info.st_mode &= ~0o111
        if view == 'path' and path.suffix.lower() == '.cmd':
            info.st_mode |= 0o111
        observe(view, info)
        return info

    def path_view(candidate):
        real = lstat(candidate)
        return snapshot('path', real) if candidate == path else real

    def descriptor_view(fd):
        real = fstat(fd)
        return snapshot('descriptor', real) if real.st_ino == file_id else real

    windows = SimpleNamespace(**(vars(os) | {'name': 'nt', 'fstat': descriptor_view}))
    monkeypatch.setattr(scan.gate, 'os', windows)
    monkeypatch.setattr(scan, 'os', windows)
    monkeypatch.setattr(Path, 'lstat', path_view)


def read_authored_file(scan, path, reader, expected):
    if reader == 'evidence':
        assert scan.read_bytes(path, len(expected)) == expected
    else:
        digest, _ = scan.gate.source_blob(path, b'100644', len(expected))
        assert digest.decode() == hashlib.sha1(
            b'blob ' + str(len(expected)).encode() + b'\0' + expected, usedforsecurity=False).hexdigest()


@pytest.mark.parametrize('reader', ['source', 'evidence'])
@pytest.mark.parametrize('simulate', [False, True], ids=['host', 'windows-views'])
def test_rewritten_cmd_bytes_are_read_without_execution(scan, tmp_path, monkeypatch, reader, simulate):
    path = tmp_path / 'authored.cmd'
    path.write_bytes(b'first contents')
    raw = b'rewritten \x1a bytes\r\n'
    path.write_bytes(raw)
    if simulate:
        windows_stat_views(monkeypatch, scan, path)
    read_authored_file(scan, path, reader, raw)


@pytest.mark.parametrize('reader', ['source', 'evidence'])
@pytest.mark.parametrize(('view', 'field', 'change'), [
    ('both', 'st_dev', lambda n: 0), ('both', 'st_ino', lambda n: 0),
    ('descriptor', 'st_ino', lambda n: n + 1), ('descriptor', 'st_dev', lambda n: n + 1),
    ('descriptor', 'st_birthtime_ns', lambda n: n + 1), ('descriptor', 'st_mtime_ns', lambda n: n + 1),
    ('descriptor', 'st_size', lambda n: n + 1), ('descriptor', 'st_file_attributes', lambda n: n | 0x400),
    ('path', 'st_file_attributes', lambda n: n | 0x400), ('descriptor', 'st_mode', lambda n: 0o040777),
    ('descriptor', 'st_mode', lambda n: n ^ 0o200),
], ids=['zero-volume', 'zero-file-id', 'file-id', 'volume', 'birthtime', 'mtime', 'size',
        'descriptor-reparse', 'path-reparse', 'type', 'write-bit'])
def test_windows_file_and_handle_must_identify_same_regular_file(scan, tmp_path, monkeypatch, reader,
                                                                view, field, change):
    path = tmp_path / 'record.cmd'
    path.write_bytes(b'data')

    def alter(observed, info):
        if view in (observed, 'both'):
            setattr(info, field, change(getattr(info, field)))

    windows_stat_views(monkeypatch, scan, path, alter)
    with pytest.raises(scan.EvidenceError):
        read_authored_file(scan, path, reader, b'data')


@pytest.mark.parametrize('reader', ['source', 'evidence'])
@pytest.mark.parametrize(('view', 'field', 'occurrence'), [
    ('descriptor', 'st_ctime_ns', 2), ('descriptor', 'st_ctime_ns', 3),
    ('descriptor', 'st_ctime_ns', 4), ('path', 'st_ctime_ns', 2),
    ('path', 'st_mode', 3),
], ids=['during-read', 'at-reopen', 'during-reopen', 'path-ctime', 'path-execute-bit'])
def test_windows_same_view_state_must_remain_stable(scan, tmp_path, monkeypatch, reader, view, field, occurrence):
    path = tmp_path / 'record.cmd'
    path.write_bytes(b'data')
    calls = 0

    def alter(observed, info):
        nonlocal calls
        if observed == view:
            calls += 1
            if calls >= occurrence:
                setattr(info, field, getattr(info, field) ^ 1)

    windows_stat_views(monkeypatch, scan, path, alter)
    with pytest.raises(scan.EvidenceError):
        read_authored_file(scan, path, reader, b'data')
    assert calls >= occurrence


@pytest.mark.parametrize('reader', ['publication', 'scanner'])
def test_windows_final_tree_pass_rechecks_descriptor_change_time(scan, tmp_path, monkeypatch, reader):
    root = tmp_path / 'repo'
    git, _ = authored_repository(root)
    path = root / 'src' / 'example.py'
    git('commit', '--amend', '-qm', 'Authored source identity fixture')
    sha = git('rev-parse', 'HEAD')
    changed = False

    def updated_descriptor(view, info):
        if changed and view == 'descriptor':
            info.st_ctime_ns += 1

    windows_stat_views(monkeypatch, scan, path, updated_descriptor)
    original = scan.gate.source_blob

    def change_after_hash(entry, mode, size):
        nonlocal changed
        result = original(entry, mode, size)
        before = path.stat()
        path.write_bytes(path.read_bytes().replace(b'1', b'2'))
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        changed = True
        return result

    monkeypatch.setattr(scan.gate, 'source_blob', change_after_hash)
    with pytest.raises(scan.EvidenceError):
        (scan.gate.checked_source if reader == 'publication' else scan.checked_tree)(root, sha)
    assert changed


@pytest.mark.parametrize('reader', ['publication', 'scanner'])
@pytest.mark.parametrize('damage', ['unknown-volume', 'unknown-file-id', 'late-reparse'])
def test_windows_tracked_parent_identity_check(scan, tmp_path, monkeypatch, reader, damage):
    from types import SimpleNamespace

    root = tmp_path / 'repo'
    git, _ = authored_repository(root)
    path = root / 'src' / 'example.py'
    git('commit', '--amend', '-qm', 'Authored directory identity fixture')
    sha = git('rev-parse', 'HEAD')
    windows_stat_views(monkeypatch, scan, path)
    lstat = Path.lstat
    original = scan.gate.source_blob
    hashed = False

    def mark_hashed(entry, mode, size):
        nonlocal hashed
        result = original(entry, mode, size)
        hashed = True
        return result

    def directory_view(candidate):
        info = lstat(candidate)
        if candidate != path.parent:
            return info
        return SimpleNamespace(st_mode=info.st_mode,
                               st_dev=0 if damage == 'unknown-volume' else info.st_dev,
                               st_ino=0 if damage == 'unknown-file-id' else info.st_ino,
                               st_file_attributes=0x400 if damage == 'late-reparse' and hashed else 0)

    monkeypatch.setattr(Path, 'lstat', directory_view)
    monkeypatch.setattr(scan.gate, 'source_blob', mark_hashed)
    with pytest.raises(scan.EvidenceError):
        (scan.gate.checked_source if reader == 'publication' else scan.checked_tree)(root, sha)
    assert hashed == (damage == 'late-reparse')


@pytest.mark.parametrize('reader', ['source', 'evidence'])
@pytest.mark.parametrize('field', ['st_ctime_ns', 'st_mode'])
def test_posix_path_and_handle_still_require_exact_state(scan, tmp_path, monkeypatch, reader, field):
    path = tmp_path / 'record.txt'
    path.write_bytes(b'data')

    def altered_descriptor(view, info):
        info.st_ctime_ns = 100
        if view == 'descriptor':
            setattr(info, field, getattr(info, field) ^ 1)

    windows_stat_views(monkeypatch, scan, path, altered_descriptor)
    scan.gate.os.name = 'posix'
    with pytest.raises(scan.EvidenceError, match='changed at open'):
        read_authored_file(scan, path, reader, b'data')


@pytest.mark.parametrize('reader', ['publication', 'scanner'])
def test_windows_tracked_content_still_matches_canonical_blob(scan, tmp_path, monkeypatch, reader):
    root = tmp_path / 'repo'
    git, _ = authored_repository(root)
    git('commit', '--amend', '-qm', 'Authored source content fixture')
    sha = git('rev-parse', 'HEAD')
    path = root / 'src' / 'example.py'
    path.write_bytes(path.read_bytes().replace(b'1', b'2'))
    windows_stat_views(monkeypatch, scan, path)
    with pytest.raises(scan.EvidenceError, match='bytes differ from canonical commit'):
        (scan.gate.checked_source if reader == 'publication' else scan.checked_tree)(root, sha)


@pytest.fixture(params=['scanner', 'publication'])
def app_source_check(request, scan):
    return scan.checked_tree if request.param == 'scanner' else scan.gate.checked_source


def app_source_fixture(tmp_path, *, without_src=False):
    root = tmp_path / 'repo'
    git, _ = authored_repository(root)
    if without_src:
        git('mv', 'src', 'data')
    git('commit', '--amend', '-qm', 'Authored application-source census fixture')
    return root, git('rev-parse', 'HEAD')


def authored_link(path, target, *, directory=False):
    try:
        path.symlink_to(target, target_is_directory=directory)
    except OSError as exc:
        if getattr(exc, 'winerror', None) == 1314:
            pytest.skip('Windows runner lacks permission to create this fixture symlink')
        raise


@pytest.mark.parametrize('location', ['src-root', 'descendant'])
def test_app_census_refuses_directory_link(scan, tmp_path, app_source_check, location):
    root, sha = app_source_fixture(tmp_path, without_src=location == 'src-root')
    outside = tmp_path / 'outside'
    outside.mkdir()
    link = root / 'src'
    if location == 'descendant':
        (outside / 'module.py').write_bytes(b'# Inert census fixture.\n')
        link = link / 'alias'
    authored_link(link, outside, directory=True)
    with pytest.raises(scan.EvidenceError):
        app_source_check(root, sha)


@pytest.mark.parametrize('damage', ['untracked-python', 'reparse-directory', 'scandir-error', 'lstat-error',
                                    'all-entry-limit', 'directory-replaced', 'late-directory-change'])
def test_app_census_checks_every_entry(scan, tmp_path, monkeypatch, app_source_check, damage):
    from types import SimpleNamespace

    root, sha = app_source_fixture(tmp_path)
    nested = root / 'src' / 'nested'
    nested.mkdir()
    (nested / 'deep').mkdir()
    extra = nested / ('untracked.py' if damage == 'untracked-python' else 'notes.txt')
    extra.write_bytes(b'# Authored text fixture.\n')
    if damage == 'all-entry-limit':
        monkeypatch.setattr(scan.gate, 'MAX_SOURCE_FILES', 3)
    scandir, lstat = os.scandir, Path.lstat
    visited = set()

    def list_directory(path):
        if path == nested and damage == 'scandir-error':
            raise PermissionError('authored directory read failure')
        visited.add(path)
        return scandir(path)

    def read_metadata(path):
        if path == extra and damage == 'lstat-error':
            raise PermissionError('authored metadata read failure')
        info = lstat(path)
        if path != nested:
            return info
        if damage == 'reparse-directory' or (damage == 'directory-replaced' and nested in visited) or (
                damage == 'late-directory-change' and nested / 'deep' in visited):
            return SimpleNamespace(st_dev=info.st_dev, st_mode=info.st_mode, st_ctime_ns=info.st_ctime_ns,
                                   st_file_attributes=0x400 if damage == 'reparse-directory' else 0,
                                   st_ino=info.st_ino + (damage == 'directory-replaced'),
                                   st_mtime_ns=info.st_mtime_ns + (damage == 'late-directory-change'))
        return info

    monkeypatch.setattr(os, 'scandir', list_directory)
    monkeypatch.setattr(Path, 'lstat', read_metadata)
    with pytest.raises(scan.EvidenceError):
        app_source_check(root, sha)


@pytest.mark.parametrize('without_src', [False, True], ids=['ordinary', 'absent'])
def test_app_census_accepts_ordinary_checkout(tmp_path, app_source_check, without_src):
    root, sha = app_source_fixture(tmp_path, without_src=without_src)
    if not without_src:
        notes = root / 'src' / 'notes'
        notes.mkdir()
        (notes / 'readme.txt').write_bytes(b'Authored non-module fixture.\n')
    app_source_check(root, sha)


def test_app_census_preserves_tracked_link_outside_src(tmp_path, app_source_check):
    root = tmp_path / 'repo'
    git, _ = authored_repository(root)
    (root / 'note.txt').write_bytes(b'Ordinary note.\n')
    authored_link(root / 'note-link', Path('note.txt'))
    git('config', 'core.symlinks', 'true')
    git('add', 'note.txt', 'note-link')
    git('commit', '-qm', 'Authored non-application link fixture')
    assert git('ls-tree', 'HEAD', 'note-link').startswith('120000 blob ')
    app_source_check(root, git('rev-parse', 'HEAD'))


@pytest.mark.parametrize('suffix', ['.py', '.PY', '.pyw', '.PYW'])
def test_app_census_refuses_untracked_portable_source_suffixes(scan, tmp_path, app_source_check, suffix):
    root, sha = app_source_fixture(tmp_path)
    (root / 'src' / ('inert' + suffix)).write_bytes(b'# Authored source; never executed.\n')
    with pytest.raises(scan.EvidenceError, match='untracked application Python source'):
        app_source_check(root, sha)


@pytest.mark.parametrize('name', ['reference.py', 'reference.pyw'])
def test_app_census_allows_tracked_data_in_source_named_directory(tmp_path, app_source_check, name):
    root = tmp_path / 'repo'
    git, _ = authored_repository(root)
    directory = root / 'src' / name
    directory.mkdir()
    (directory / 'note.txt').write_bytes(b'Authored data; never executed.\n')
    git('add', 'src')
    git('commit', '-qm', 'Authored source-named directory fixture')
    app_source_check(root, git('rev-parse', 'HEAD'))


@pytest.mark.parametrize('suffix', ['.py', '.PY', '.pyw', '.PYW'])
def test_app_census_accepts_committed_portable_source_suffixes(tmp_path, app_source_check, suffix):
    root = tmp_path / 'repo'
    git, _ = authored_repository(root)
    (root / 'src' / ('inert' + suffix)).write_bytes(b'# Authored source; never executed.\n')
    git('add', 'src')
    git('commit', '-qm', 'Authored portable source suffix fixture')
    app_source_check(root, git('rev-parse', 'HEAD'))
