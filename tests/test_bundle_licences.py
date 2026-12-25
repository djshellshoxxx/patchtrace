"""docs/specs/bundle-licence-verifier.md: tools/check_bundle_licences.py.

The bundles come from the builder's own pipeline with its synthetic components (tests/test_build_backend_bundle
World); that is evidence for the verifier logic, not for a real release artifact.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import shutil
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fake = _load('bundle_licence_fake_world', ROOT / 'tests' / 'test_build_backend_bundle.py')
check = _load('check_bundle_licences_under_test', ROOT / 'tools' / 'check_bundle_licences.py')

SYMLINKS = pytest.mark.skipif(sys.platform == 'win32', reason='symlink creation needs privileges')
THIRD = 'LICENSES/THIRD-PARTY.json'
JPYPE = 'LICENSES/jpype1/LICENSE'
TARBALL = 'SOURCES/ghidriff-4f5d895.tar.gz'
OFFER = 'SOURCES/SOURCE-OFFER.txt'


@pytest.fixture(scope='module')
def built(tmp_path_factory):
    """One importer ZIP per platform from the builder, extracted."""
    roots = {}
    for platform in ('windows', 'linux'):
        work = tmp_path_factory.mktemp(platform)
        result = fake.build(fake.World(work, platform), work)
        roots[platform] = work / 'extracted'
        with zipfile.ZipFile(result.archive) as archive:
            archive.extractall(roots[platform])
        roots[platform + '-backend'] = result.backend_dir
    return roots


@pytest.fixture
def bundle(built, tmp_path):
    root = tmp_path / 'bundle'
    shutil.copytree(built['windows'], root)
    return root


def run(root, capsys) -> tuple[int, dict]:
    code = check.main([str(root)])
    return code, json.loads(capsys.readouterr().out)


def manifest_of(root: Path) -> dict:
    return json.loads((root / 'manifest.json').read_text(encoding='utf-8'))


def write_manifest(root: Path, manifest: dict) -> None:
    (root / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')


def put(root: Path, relative: str, body: bytes) -> None:
    """Write a payload file and make the manifest agree with it (a self-consistent altered bundle)."""
    path = root / 'payload' / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(body)
    manifest = manifest_of(root)
    manifest['files'] = [r for r in manifest['files'] if r['path'] != relative]
    manifest['files'].append({'path': relative, 'size': len(body), 'sha256': hashlib.sha256(body).hexdigest()})
    write_manifest(root, manifest)


def unlist(root: Path, relative: str) -> None:
    manifest = manifest_of(root)
    manifest['files'] = [r for r in manifest['files'] if r['path'] != relative]
    write_manifest(root, manifest)


def edit_inventory(root: Path, change) -> None:
    doc = json.loads((root / 'payload' / THIRD).read_text(encoding='utf-8'))
    change(doc)
    put(root, THIRD, json.dumps(doc).encode())


def component(doc: dict, name: str) -> dict:
    return next(item for item in doc['components'] if item['id'] == name)


def assert_finding(root, capsys, code: str, path_part: str = '') -> dict:
    status, report = run(root, capsys)
    assert status == 1 and report['status'] == 'findings', report
    assert any(f['code'] == code and path_part in f['path'] for f in report['findings']), report['findings']
    return report


@pytest.mark.parametrize('name', ['windows', 'linux', 'windows-backend', 'linux-backend'])
def test_bundle_from_the_builder_passes(built, capsys, name):
    status, report = run(built[name], capsys)
    assert (status, report['status'], report['findings']) == (0, 'ok', []), report
    assert report['schema'] == 'patchtrace-bundle-licence-check/1'
    assert 'not a legal review' in report['disclaimer']
    assert {item['id'] for item in report['components']} == {
        'python', 'ghidra', 'jdk', 'jpype1', 'pyghidra', 'packaging', 'mdutils', 'ghidriff'}


def test_missing_licence_file(bundle, capsys):
    (bundle / 'payload' / JPYPE).unlink()
    assert_finding(bundle, capsys, 'file-missing', JPYPE)


def test_licence_dropped_from_the_manifest(bundle, capsys):
    unlist(bundle, JPYPE)
    report = assert_finding(bundle, capsys, 'not-in-manifest', JPYPE)
    assert any(f['code'] == 'undeclared-file' for f in report['findings'])


def test_empty_licence_file(bundle, capsys):
    put(bundle, JPYPE, b'')
    assert_finding(bundle, capsys, 'empty-file', JPYPE)


def test_altered_licence_file(bundle, capsys):
    path = bundle / 'payload' / JPYPE
    path.write_bytes(b'X' * path.stat().st_size)
    assert_finding(bundle, capsys, 'hash-mismatch', JPYPE)


def test_oversized_licence_file(bundle, capsys, monkeypatch):
    monkeypatch.setattr(check, 'MAX_LICENCE_BYTES', 4)
    assert_finding(bundle, capsys, 'too-large', 'LICENSES/')


@SYMLINKS
def test_symlinked_licence_is_not_followed(bundle, tmp_path, capsys):
    path = bundle / 'payload' / JPYPE
    outside = tmp_path / 'outside'
    outside.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(outside)
    assert_finding(bundle, capsys, 'not-regular-file', JPYPE)


@SYMLINKS
def test_symlinked_licence_directory_is_not_followed(bundle, tmp_path, capsys):
    folder = bundle / 'payload' / 'LICENSES' / 'jpype1'
    shutil.move(folder, tmp_path / 'outside')
    folder.symlink_to(tmp_path / 'outside', target_is_directory=True)
    assert_finding(bundle, capsys, 'not-regular-file', 'LICENSES/jpype1')


@pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason='no FIFOs')
def test_fifo_in_place_of_a_licence_does_not_block(bundle, capsys):
    path = bundle / 'payload' / JPYPE
    path.unlink()
    os.mkfifo(path)
    assert_finding(bundle, capsys, 'not-regular-file', JPYPE)


@pytest.mark.parametrize('escape', ['../../outside', '/etc/passwd', 'LICENSES/../../outside',
                                    'LICENSES\\..\\x', 'python/python.exe'])
def test_licence_path_escape_is_refused(bundle, capsys, escape):
    edit_inventory(bundle, lambda doc: component(doc, 'jpype1').update(license_files=[escape]))
    assert_finding(bundle, capsys, 'unsafe-path')


def test_component_without_licence_files(bundle, capsys):
    edit_inventory(bundle, lambda doc: component(doc, 'jpype1').update(license_files=[]))
    assert_finding(bundle, capsys, 'inventory-invalid')


@pytest.mark.parametrize('body', [b'{"schema": 1, "schema": 2}', b'{"components": NaN}', b'\xff', b'[]',
                                  b'[' * 100_000, b'{}'])
def test_hostile_inventory_json(bundle, capsys, body):
    put(bundle, THIRD, body)
    assert_finding(bundle, capsys, 'inventory-invalid', THIRD)


@pytest.mark.parametrize('change', [
    lambda doc: component(doc, 'ghidra').update(modified=True),
    lambda doc: component(doc, 'ghidra').update(extra=1),
    lambda doc: component(doc, 'ghidra').update(license_files='LICENSES/ghidra/LICENSE'),
    lambda doc: component(doc, 'ghidra').update(source=None),
    lambda doc: doc['components'].append(dict(component(doc, 'ghidra'))),
])
def test_malformed_component(bundle, capsys, change):
    edit_inventory(bundle, change)
    assert_finding(bundle, capsys, 'inventory-invalid')


def test_missing_inventory(bundle, capsys):
    (bundle / 'payload' / THIRD).unlink()
    unlist(bundle, THIRD)
    assert_finding(bundle, capsys, 'inventory-invalid', THIRD)


@pytest.mark.parametrize('name', ['python', 'ghidra', 'jdk', 'ghidriff'])
def test_required_component_not_declared(bundle, capsys, name):
    edit_inventory(bundle, lambda doc: doc['components'].remove(component(doc, name)))
    assert_finding(bundle, capsys, 'component-absent', name)


def test_component_left_out_of_the_inventory_is_undeclared(bundle, capsys):
    edit_inventory(bundle, lambda doc: doc['components'].remove(component(doc, 'jpype1')))
    report = assert_finding(bundle, capsys, 'undeclared-component', 'LICENSES/jpype1')
    assert any('jpype1-1.5.2.dist-info' in f['path'] for f in report['findings'])


def test_declared_distribution_that_is_not_installed(bundle, capsys):
    site = bundle / 'payload/python/Lib/site-packages'
    for path in sorted((site / 'jpype1-1.5.2.dist-info').iterdir()):
        unlist(bundle, path.relative_to(bundle / 'payload').as_posix())
    shutil.rmtree(site / 'jpype1-1.5.2.dist-info')
    assert_finding(bundle, capsys, 'component-absent', 'jpype1')


@pytest.mark.parametrize('relative', [
    'extra-tool/bin/tool.exe', 'config/other.json', 'SOURCES/other.tar.gz', 'LICENSES/surprise/LICENSE',
    'LICENSES/EXTRA.txt', 'python/Lib/site-packages/evil-1.0.dist-info/METADATA',
    'python/Lib/site-packages/evil/__init__.py', 'python/Lib/site-packages/evil.py',
    'python/Lib/site-packages/jpype1-9.9.9.dist-info/METADATA'])
def test_listed_but_undeclared_component(bundle, capsys, relative):
    put(bundle, relative, b'x')
    assert_finding(bundle, capsys, 'undeclared-component')


@pytest.mark.parametrize('site', ['python/lib/site-packages', 'python/LIB/Site-Packages'])
@pytest.mark.parametrize('relative', ['evil.py', 'evil-1.0.dist-info/METADATA'])
def test_windows_site_packages_is_matched_whatever_its_case(bundle, capsys, site, relative):
    put(bundle, f'{site}/{relative}', b'x')
    assert_finding(bundle, capsys, 'undeclared-component', 'evil')


@pytest.mark.parametrize('name,field,value', [
    ('jdk', 'sha256', 'a'), ('jdk', 'sha256', 'c' * 63), ('jdk', 'sha256', 'g' * 64),
    ('jdk', 'url', 'h'), ('jdk', 'url', 'http://example.invalid/jdk'), ('jdk', 'url', 'https://'),
    ('ghidriff', 'sha256', 'a'), ('python', 'url', 'h'), ('jpype1', 'sha256', 'a')])
def test_source_digest_and_url_must_be_well_formed(bundle, capsys, name, field, value):
    edit_inventory(bundle, lambda doc: component(doc, name)['source'].update({field: value}))
    assert_finding(bundle, capsys, 'inventory-invalid')


def test_offer_must_quote_the_whole_url(bundle, capsys):
    edit_inventory(bundle, lambda doc: component(doc, 'jdk')['source'].update(
        url=component(doc, 'jdk')['source']['url'][:-3]))
    assert_finding(bundle, capsys, 'offer-mismatch', OFFER)


def test_record_claims_extra_site_packages_entries(bundle, capsys):
    site = 'python/Lib/site-packages'
    put(bundle, f'{site}/_jpype.pyd', b'MZ')
    put(bundle, f'{site}/__pycache__/x.pyc', b'x')
    put(bundle, f'{site}/jpype1-1.5.2.dist-info/RECORD', b'_jpype.pyd,sha256=x,2\n../../bin/tool,,\n')
    assert run(bundle, capsys)[0] == 0


def test_file_on_disk_but_not_in_the_manifest(bundle, capsys):
    (bundle / 'payload/ghidra/dropped.jar').write_bytes(b'x')
    assert_finding(bundle, capsys, 'undeclared-file', 'ghidra/dropped.jar')


def test_entry_beside_the_manifest(bundle, capsys):
    (bundle / 'dropped.txt').write_bytes(b'x')
    assert_finding(bundle, capsys, 'undeclared-file', 'dropped.txt')


def test_offer_without_the_shipped_digest(bundle, capsys):
    path = bundle / 'payload' / TARBALL
    put(bundle, TARBALL, path.read_bytes() + b'x')
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    edit_inventory(bundle, lambda doc: component(doc, 'ghidriff')['source'].update(sha256=digest))
    assert_finding(bundle, capsys, 'offer-mismatch', OFFER)


def test_source_digest_differs_from_the_manifest(bundle, capsys):
    edit_inventory(bundle, lambda doc: component(doc, 'ghidriff')['source'].update(sha256='0' * 64))
    assert_finding(bundle, capsys, 'hash-mismatch', TARBALL)


def test_offer_without_the_jdk_url(bundle, capsys):
    edit_inventory(bundle, lambda doc: component(doc, 'jdk')['source'].update(url='https://elsewhere/x'))
    assert_finding(bundle, capsys, 'offer-mismatch', OFFER)


def test_notice_without_a_component(bundle, capsys):
    put(bundle, 'LICENSES/NOTICE.txt', b'nothing here\n')
    assert_finding(bundle, capsys, 'notice-missing-component', 'NOTICE.txt')


@pytest.mark.parametrize('name', ['python', 'ghidra', 'jdk'])
def test_component_version_differs_from_the_manifest(bundle, capsys, name):
    edit_inventory(bundle, lambda doc: component(doc, name).update(version='0.0.1'))
    assert_finding(bundle, capsys, 'version-mismatch')


def test_findings_are_bounded(bundle, capsys, monkeypatch):
    monkeypatch.setattr(check, 'MAX_LISTED', 3)
    for index in range(10):
        (bundle / f'junk{index}').write_bytes(b'x')
    status, report = run(bundle, capsys)
    assert status == 1 and len(report['findings']) == 3 and report['finding_count'] >= 10


def _blocked(root, capsys):
    status, report = run(root, capsys)
    assert status == 2 and report['status'] == 'blocked' and report['error'], report


def test_blocked_without_a_bundle(tmp_path, capsys):
    _blocked(tmp_path, capsys)
    _blocked(tmp_path / 'absent', capsys)


@pytest.mark.parametrize('body', [b'not json', b'{"a": 1, "a": 2}', b'{}', b'\xff'])
def test_blocked_on_an_invalid_manifest(bundle, capsys, body):
    (bundle / 'manifest.json').write_bytes(body)
    _blocked(bundle, capsys)


def test_blocked_on_a_traversal_path_in_the_manifest(bundle, capsys):
    manifest = manifest_of(bundle)
    manifest['files'].append({'path': '../x', 'size': 1, 'sha256': '0' * 64})
    write_manifest(bundle, manifest)
    _blocked(bundle, capsys)


def test_blocked_on_an_oversized_manifest(bundle, capsys, monkeypatch):
    monkeypatch.setattr(check.policy, 'MAX_MANIFEST', 10)
    _blocked(bundle, capsys)


def test_blocked_on_too_many_entries_counting_directories(bundle, capsys, monkeypatch):
    monkeypatch.setattr(check, 'MAX_ENTRIES', sum(1 for _ in bundle.rglob('*')))
    assert run(bundle, capsys)[0] == 0
    (bundle / 'payload' / 'ghidra' / 'empty').mkdir()
    _blocked(bundle, capsys)


@SYMLINKS
@pytest.mark.parametrize('name', ['manifest.json', 'payload', '.'])
def test_blocked_on_linked_root_manifest_or_payload(bundle, tmp_path, capsys, name):
    target = bundle / name if name != '.' else bundle
    moved = tmp_path / 'moved'
    shutil.move(target, moved)
    target.symlink_to(moved)
    _blocked(bundle, capsys)


def test_usage_error_exit_code(capsys):
    with pytest.raises(SystemExit) as error:
        check.main([])
    assert error.value.code == 2
