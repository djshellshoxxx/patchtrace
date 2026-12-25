"""Check an extracted offline backend bundle for licence files and undeclared components.

Contract: docs/specs/bundle-licence-verifier.md. Presence and integrity against the bundle's own manifest only;
NOT a legal review. Read-only, offline, executes nothing, never follows a link. Exit 0 ok, 1 findings,
2 usage or blocked.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import stat
from pathlib import Path

from patchtrace import offline_bundle as policy

SCHEMA = 'patchtrace-bundle-licence-check/1'
THIRD_PARTY_SCHEMA = 'patchtrace-third-party/1'
DISCLAIMER = 'Presence and integrity check only. This is not a legal review and not legal clearance.'
EXIT_OK, EXIT_FINDINGS, EXIT_BLOCKED = 0, 1, 2

MAX_INVENTORY_BYTES = MAX_NOTICE_BYTES = 2 * 1024 * 1024
MAX_OFFER_BYTES = 64 * 1024
MAX_LICENCE_BYTES = 8 * 1024 * 1024
MAX_RECORD_BYTES = 4 * 1024 * 1024
MAX_COMPONENTS = 500
MAX_ENTRIES = 2 * policy.MAX_MEMBERS  # files plus directories
MAX_LISTED = 200

INVENTORY = 'LICENSES/THIRD-PARTY.json'
NOTICE = 'LICENSES/NOTICE.txt'
GPL_TEXT = 'LICENSES/GPL-3.0.txt'
OFFER = 'SOURCES/SOURCE-OFFER.txt'
TREE_COMPONENTS = ('python', 'ghidra', 'jdk')
PAYLOAD_TOP = {*TREE_COMPONENTS, 'LICENSES', 'SOURCES', 'config'}
DOC_KEYS = {'schema', 'generated_by', 'pin_sha256', 'built_at', 'git_commit', 'components'}
COMPONENT_KEYS = {'id', 'name', 'version', 'spdx', 'role', 'upstream_url', 'artifact', 'license_files',
                  'source', 'modified', 'process_boundary'}
ARTIFACT_KEYS = {'name', 'sha256', 'size', 'url'}
SOURCE_NEEDS = {'in-bundle': ('path', 'sha256'), 'offer': ('url', 'sha256'), 'upstream-public': ('url',)}
SITE_PACKAGES = r'^(python/(?:Lib|lib/python3\.\d+)/site-packages)/([^/]+)'
HTTPS_URL = re.compile(r'https://[^\s/]\S*')
DIST_DIR = re.compile(r'^([^-]+)-([^-]+)(?:-py[\d.]+)?\.(?:dist|egg)-info$')


class Blocked(Exception):
    """The bundle cannot be trusted enough to check it against its manifest."""


def _strict_json(raw: bytes) -> object:
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError('duplicate JSON field')
        return result

    def constant(_):
        raise ValueError('non-finite JSON number')

    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=constant)
    except RecursionError:
        raise ValueError('JSON is nested too deeply') from None


def _linked(info: os.stat_result) -> bool:
    reparse = getattr(info, 'st_file_attributes', 0) & 0x400  # Windows junctions and reparse points
    return stat.S_ISLNK(info.st_mode) or bool(reparse)


def _open(path: Path):
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
    stream = os.fdopen(os.open(path, flags), 'rb')
    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
        stream.close()
        raise Blocked(f'{path.name} is not a regular file')
    return stream


class _Check:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.found: dict[tuple[str, str], str] = {}
        self.disk: dict[str, str] = {}  # payload-relative path -> 'file' or 'other'
        self.seen: dict[str, bytes | None] = {}
        self.records: dict[str, policy.BundleFile] = {}
        self.manifest: dict = {}

    def add(self, code: str, path: str, detail: str = '') -> None:
        self.found.setdefault((code, path[:600]), detail[:300])

    # ----- manifest and tree ------------------------------------------------------------------------------
    def load_manifest(self) -> str:
        info = os.lstat(self.root)
        if _linked(info) or not stat.S_ISDIR(info.st_mode):
            raise Blocked('the bundle root is not a real directory')
        for name, kind in (('manifest.json', stat.S_ISREG), ('payload', stat.S_ISDIR)):
            info = os.lstat(self.root / name)
            if _linked(info) or not kind(info.st_mode):
                raise Blocked(f'{name} is linked or has the wrong type')
        with _open(self.root / 'manifest.json') as stream:
            raw = stream.read(policy.MAX_MANIFEST + 1)
        if len(raw) > policy.MAX_MANIFEST:
            raise Blocked('manifest.json exceeds the size limit')
        self.manifest = _strict_json(raw)
        runtime_id, files = policy.validate_manifest(self.manifest, platforms=('windows', 'linux'))
        self.records = {item.path: item for item in files}
        return runtime_id

    def walk(self) -> None:
        """Inventory the tree with lstat; links are reported and never entered."""
        pending, count = [''], 0
        while pending:
            folder = pending.pop()
            with os.scandir(self.root / folder) as entries:
                for entry in entries:
                    count += 1
                    if count > MAX_ENTRIES:
                        raise Blocked('the bundle tree has too many entries')
                    relative = f'{folder}/{entry.name}' if folder else entry.name
                    if not folder and entry.name not in ('manifest.json', 'payload'):
                        self.add('undeclared-file', relative, 'beside manifest.json and payload/')
                        continue
                    if relative == 'manifest.json':
                        continue
                    info = os.lstat(entry.path)
                    short = relative.removeprefix('payload/')
                    if stat.S_ISDIR(info.st_mode) and not _linked(info):
                        pending.append(relative)
                    elif stat.S_ISREG(info.st_mode) and not _linked(info):
                        self.disk[short] = 'file'
                    else:
                        self.disk[short] = 'other'
                        self.add('not-regular-file', short, 'link or special file')
        for path in self.records:
            if path not in self.disk:
                self.add('file-missing', path, 'listed in the manifest')
        for path, kind in self.disk.items():
            if kind == 'file' and path not in self.records:
                self.add('undeclared-file', path, 'not in the manifest')

    def verify(self, path: str, limit: int) -> bytes | None:
        """Hash one manifest file; returns its bytes (up to MAX_INVENTORY_BYTES) when it is readable."""
        if path not in self.seen:
            self.seen[path] = self._verify(path, limit)
        return self.seen[path]

    def _verify(self, path: str, limit: int) -> bytes | None:
        record = self.records.get(path)
        if record is None:
            self.add('not-in-manifest', path)
            return None
        if self.disk.get(path) != 'file':
            return None  # already reported as file-missing or not-regular-file
        hasher, size, body = hashlib.sha256(), 0, bytearray()
        with _open(self.root / 'payload' / path) as stream:
            if os.fstat(stream.fileno()).st_size > limit:
                self.add('too-large', path, f'above {limit} bytes')
                return None
            while chunk := stream.read(policy.CHUNK):
                size += len(chunk)
                if size > limit:
                    self.add('too-large', path, f'above {limit} bytes')
                    return None
                hasher.update(chunk)
                if size <= MAX_INVENTORY_BYTES:
                    body += chunk
        if size == 0:
            self.add('empty-file', path)
        if size != record.size or hasher.hexdigest() != record.sha256:
            self.add('hash-mismatch', path, 'differs from the manifest')
        return bytes(body)

    # ----- inventory --------------------------------------------------------------------------------------
    def load_components(self) -> list[dict] | None:
        raw = self.verify(INVENTORY, MAX_INVENTORY_BYTES)
        try:
            if raw is None:
                raise ValueError('not readable')
            doc = _strict_json(raw)
            if not (isinstance(doc, dict) and set(doc) == DOC_KEYS and doc['schema'] == THIRD_PARTY_SCHEMA
                    and isinstance(doc['components'], list) and 0 < len(doc['components']) <= MAX_COMPONENTS):
                raise ValueError(f'not a {THIRD_PARTY_SCHEMA} document')
        except ValueError as error:
            self.add('inventory-invalid', INVENTORY, str(error))
            return None
        components: dict[str, dict] = {}
        for index, item in enumerate(doc['components']):
            problem = _component_problem(item)
            if not problem and item['id'] in components:
                problem = f'duplicate component id {item["id"]}'
            if problem:
                self.add('inventory-invalid', f'{INVENTORY}#{index}', problem)
            else:
                components[item['id']] = item
        return list(components.values())

    def check_components(self, components: list[dict]) -> set[str]:
        """Licence files, notice lines, versions and sources; returns the declared in-bundle source paths."""
        versions = self.manifest['versions']
        ids = {item['id'] for item in components}
        for name in (*TREE_COMPONENTS, 'ghidriff'):
            if name not in ids:
                self.add('component-absent', name, 'not declared in THIRD-PARTY.json')
        notice = (self.verify(NOTICE, MAX_NOTICE_BYTES) or b'').decode('utf-8', errors='replace')
        if 'ghidriff' in ids:
            self.verify(GPL_TEXT, MAX_LICENCE_BYTES)
        sources: set[str] = set()
        for item in components:
            name, source = item['id'], item['source']
            wanted = re.escape(f'{item["name"]} {item["version"]}')
            if not re.search(rf'(?m)^[ \t]*{wanted}(?=\s|$)', notice):
                self.add('notice-missing-component', NOTICE, name)
            if name in TREE_COMPONENTS and item['version'] != versions[name]:
                self.add('version-mismatch', name, f'{item["version"]} but the manifest says {versions[name]}')
            for path in item['license_files']:
                if _inside(path, 'LICENSES'):
                    self.verify(path, MAX_LICENCE_BYTES)
                else:
                    self.add('unsafe-path', path, f'licence file of {name}')
            if source['kind'] == 'upstream-public':
                continue
            offer = (self.verify(OFFER, MAX_OFFER_BYTES) or b'').decode('utf-8', errors='replace')
            if source['kind'] == 'offer':
                if source['url'] not in offer.split() or source['sha256'] not in offer:
                    self.add('offer-mismatch', OFFER, f'URL or digest of {name} is not quoted')
                continue
            path = source['path']
            if not _inside(path, 'SOURCES'):
                self.add('unsafe-path', path, f'source of {name}')
                continue
            sources.add(path)
            if name == 'ghidriff' and path != f'SOURCES/ghidriff-{versions["ghidriff_revision"][:7]}.tar.gz':
                self.add('version-mismatch', path, 'source name differs from ghidriff_revision')
            self.verify(path, policy.MAX_FILE)
            record = self.records.get(path)
            if record:
                if record.sha256 != source['sha256']:
                    self.add('hash-mismatch', path, 'differs from source.sha256')
                if record.sha256 not in offer:
                    self.add('offer-mismatch', OFFER, f'shipped digest of {path} is not quoted')
        return sources

    # ----- undeclared components --------------------------------------------------------------------------
    def check_undeclared(self, components: list[dict], sources: set[str]) -> None:
        ids = {item['id'] for item in components}
        paths = set(self.records) | {path for path, kind in self.disk.items() if kind == 'file'}
        site: dict[str, set[str]] = {}
        # Windows finds Lib/site-packages under any spelling of its case, so the check must too.
        folding = re.IGNORECASE if self.manifest['platform'] == 'windows' else 0
        for path in paths:
            parts = path.split('/')
            if parts[0] not in PAYLOAD_TOP or len(parts) == 1:
                self.add('undeclared-component', parts[0], 'unexpected payload entry')
            elif parts[0] == 'config' and path != 'config/runtime-policy.json':
                self.add('undeclared-component', path)
            elif parts[0] == 'SOURCES' and path != OFFER and path not in sources:
                self.add('undeclared-component', path, 'source of no declared component')
            elif parts[0] == 'LICENSES':
                if len(parts) == 2 and path not in (NOTICE, INVENTORY, GPL_TEXT):
                    self.add('undeclared-component', path)
                elif len(parts) > 2 and parts[1] not in ids:
                    self.add('undeclared-component', f'LICENSES/{parts[1]}', 'licences of no declared component')
            elif found := re.match(SITE_PACKAGES, path, folding):
                site.setdefault(found[1], set()).add(found[2])
        declared = {_dist_name(item['id']): item for item in components if item['id'] not in TREE_COMPONENTS}
        installed: set[str] = set()
        for folder, entries in site.items():
            claimed, modules = set(), set(declared)
            for entry in entries:
                if not entry.endswith(('.dist-info', '.egg-info')):
                    continue
                found = DIST_DIR.match(entry)
                item = declared.get(_dist_name(found[1])) if found else None
                if item is None or item['version'] != found[2]:
                    self.add('undeclared-component', f'{folder}/{entry}', 'distribution is not declared')
                    continue
                installed.add(item['id'])
                claimed.add(entry)
                modules.update(self._lines(f'{folder}/{entry}/top_level.txt'))
                claimed.update(self._record_roots(f'{folder}/{entry}/RECORD'))
            for entry in entries - claimed:
                if (entry not in ('__pycache__', 'README.txt') and not entry.endswith(('.dist-info', '.egg-info'))
                        and entry not in modules and entry.split('.')[0] not in modules):
                    self.add('undeclared-component', f'{folder}/{entry}', 'claimed by no declared distribution')
        for item in declared.values():
            if item['id'] not in installed:
                self.add('component-absent', item['id'], 'no dist-info in site-packages')

    def _lines(self, path: str) -> list[str]:
        if path not in self.records or self.disk.get(path) != 'file':
            return []
        with _open(self.root / 'payload' / path) as stream:
            raw = stream.read(MAX_RECORD_BYTES + 1)
        if len(raw) > MAX_RECORD_BYTES:
            self.add('too-large', path)
            return []
        return raw.decode('utf-8', errors='replace').splitlines()

    def _record_roots(self, path: str) -> set[str]:
        try:
            return {row[0].split('/')[0] for row in csv.reader(self._lines(path)) if row}
        except csv.Error:
            return set()


def _dist_name(name: str) -> str:
    return re.sub(r'[-_.]+', '_', name).lower()


def _inside(path: str, folder: str) -> bool:
    parts = path.split('/')
    return (len(parts) > 1 and parts[0] == folder and '\\' not in path
            and not any(part in ('', '.', '..') for part in parts))


def _text(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value) <= 2048


def _component_problem(item: object) -> str:
    if not isinstance(item, dict) or set(item) != COMPONENT_KEYS:
        return 'unexpected or missing component fields'
    if not (isinstance(item['id'], str) and policy.ID.fullmatch(item['id'])):
        return 'invalid component id'
    if not all(_text(item[key]) for key in ('name', 'version', 'spdx', 'role', 'upstream_url', 'process_boundary')):
        return 'empty or non-string component field'
    artifact, files, source = item['artifact'], item['license_files'], item['source']
    if not isinstance(artifact, dict) or set(artifact) != ARTIFACT_KEYS:
        return 'invalid artifact'
    if not (isinstance(files, list) and files and all(_text(path) for path in files)):
        return 'license_files must be a non-empty list of paths'
    if item['modified'] is not False:
        return 'modified must be false'
    if not (isinstance(source, dict) and source.get('kind') in SOURCE_NEEDS
            and set(source) <= {'kind', 'path', 'url', 'sha256'}
            and all(_text(source.get(key)) for key in SOURCE_NEEDS[source['kind']])):
        return 'invalid source'
    if 'sha256' in source and not (_text(source['sha256']) and policy.HEX.fullmatch(source['sha256'])):
        return 'source.sha256 must be 64 lowercase hex digits'
    if 'url' in source and not (_text(source['url']) and HTTPS_URL.fullmatch(source['url'])):
        return 'source.url must be an https:// URL'
    return ''


def check_bundle(root: Path) -> dict:
    """The JSON report for one extracted bundle; never raises for a bad bundle."""
    report = {'schema': SCHEMA, 'status': 'blocked', 'disclaimer': DISCLAIMER, 'root': str(root),
              'runtime_id': None, 'platform': None, 'components': [], 'finding_count': 0, 'findings': [],
              'error': None}
    check = _Check(Path(root))
    try:
        report['runtime_id'] = check.load_manifest()
        report['platform'] = check.manifest['platform']
        check.walk()
        components = check.load_components()
        if components is not None:
            check.check_undeclared(components, check.check_components(components))
    except (Blocked, OSError, ValueError) as error:  # OfflineBundleError is a ValueError
        report['error'] = str(error)[:600]
        return report
    report['components'] = [{'id': item['id'], 'version': item['version'], 'spdx': item['spdx'],
                             'license_files': len(item['license_files'])} for item in components or []]
    findings = sorted(check.found.items())
    report['finding_count'] = len(findings)
    report['findings'] = [{'code': code, 'path': path, 'detail': detail}
                          for (code, path), detail in findings[:MAX_LISTED]]
    report['status'] = 'findings' if findings else 'ok'
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f'Check an extracted offline backend bundle. {DISCLAIMER}')
    parser.add_argument('root', type=Path, help='directory holding manifest.json and payload/')
    args = parser.parse_args(argv)
    report = check_bundle(args.root)
    print(json.dumps(report, indent=2, ensure_ascii=True))
    return {'ok': EXIT_OK, 'findings': EXIT_FINDINGS}.get(report['status'], EXIT_BLOCKED)


if __name__ == '__main__':
    raise SystemExit(main())
