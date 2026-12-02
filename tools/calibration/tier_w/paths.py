"""Local layout, atomic writes, identifiers and typed errors for Tier W (SPEC-33 s2).

Every document written under the root carries `"tier": "W"`; that marker (plus the `tw.` pair-id prefix) is what
the repository guard looks for, so a misplaced copy is caught even if someone renames it.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path

from .. import corpus

TIER = 'W'
REPO_ROOT = Path(__file__).resolve().parents[3]
CORPUS_ID = re.compile(r'tier-w-[A-Za-z0-9._-]{1,57}')
STEM = re.compile(r'[^A-Za-z0-9._-]')
WINDOWS_PATH_LIMIT = 240

# Exit codes shared by every subcommand (spec s11).
OK, PARTIAL, CONFIG, BLOCKED, CANCELLED = 0, 1, 2, 3, 5
ERROR_EXIT = {'PT-TIERW-INPUT': CONFIG, 'PT-TIERW-CONFIG': CONFIG, 'PT-TIERW-LIMIT': CONFIG,
              'PT-TIERW-VERIFY': PARTIAL, 'PT-TIERW-NETWORK': PARTIAL, 'PT-TIERW-BLOCKED': BLOCKED,
              'PT-TIERW-CANCEL': CANCELLED}


class TierWError(Exception):
    """Typed, user-safe failure. `code` maps to an exit code through ERROR_EXIT."""

    def __init__(self, code: str, message: str):
        super().__init__(f'{code}: {message}')
        self.code = code
        self.message = message


def calib_root(environ=None) -> Path:
    env = os.environ if environ is None else environ
    return Path(env.get(corpus.ROOT_ENV) or corpus.DEFAULT_ROOT).expanduser()


def inside(path: Path, tree: Path) -> bool:
    return corpus._inside(path, tree)


def check_root(root: Path, worktree: Path = REPO_ROOT) -> Path:
    """The corpus root must never be inside a git work tree (spec s2)."""
    root = Path(os.path.abspath(Path(root).expanduser()))
    admit_output_path(root / 'tier-w' / '.admission')
    if inside(root, worktree):
        raise TierWError('PT-TIERW-CONFIG', f'{corpus.ROOT_ENV} ({root}) is inside the work tree {worktree}; '
                                            'choose a directory outside the repository')
    return root


def admit_output_path(path: Path) -> None:
    """Refuse output path aliases, including Windows reparse ancestors, before a write."""
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:-1]:
        current /= part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or
                getattr(info, 'st_file_attributes', 0) & 0x400):
            raise TierWError('PT-TIERW-CONFIG', 'Tier-W output parent is linked, reparse or not a directory')
    try:
        leaf = absolute.lstat()
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(leaf.st_mode) or stat.S_ISLNK(leaf.st_mode) or
            getattr(leaf, 'st_file_attributes', 0) & 0x400):
        raise TierWError('PT-TIERW-CONFIG', 'Tier-W output is linked, reparse or not a regular file')


def check_corpus_id(value: str) -> str:
    if not isinstance(value, str) or not CORPUS_ID.fullmatch(value):
        raise TierWError('PT-TIERW-INPUT', 'corpus id must look like tier-w-<letters, digits, . _ -> (<= 64)')
    return value


def stem(file_name: str, limit: int = 24) -> str:
    """Identifier-safe short form of a file name for ids (`afd.sys` -> `afd.sys`)."""
    return STEM.sub('-', file_name)[:limit] or 'x'


def tool_safe_path(path: Path) -> list[str]:
    """Problems that stop Ghidra from using `path` as a project/output location (backend rule)."""
    resolved = Path(path).resolve()
    problems = []
    dotted = [p for p in resolved.parts if p.startswith('.')]
    if dotted:
        problems.append(f'path component {dotted[0]!r} starts with a dot, which Ghidra rejects; '
                        'use a short root such as D:\\ptcal or /srv/ptcal')
    if os.name == 'nt' and len(str(resolved)) >= WINDOWS_PATH_LIMIT - 60:
        problems.append('path is too long for reliable Ghidra runs on Windows; use a short root such as D:\\ptcal')
    return problems


class Layout:
    """Paths under `<root>/tier-w/` (binaries stay at the corpus tool's `<root>/binaries/<sha256>/<name>`)."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.base = self.root / 'tier-w'

    def catalogue(self, file_name: str) -> Path:
        return self.base / 'catalogue' / f'{file_name}.json'

    def manifest(self, corpus_id: str) -> Path:
        return self.base / 'manifests' / f'{check_corpus_id(corpus_id)}.json'

    def pairs(self, corpus_id: str) -> Path:
        return self.base / 'manifests' / f'{check_corpus_id(corpus_id)}.pairs.json'

    def ledger(self, corpus_id: str) -> Path:
        return self.base / 'ledger' / f'{check_corpus_id(corpus_id)}.jsonl'

    def pdb(self, name: str, guid_age: str) -> Path:
        lower = name.lower()
        return self.base / 'pdbs' / lower / guid_age.upper() / lower

    def symbols(self, sha256: str, producer: str) -> Path:
        return self.base / 'symbols' / f'{sha256}.{producer}.json'

    def labels_dir(self, corpus_id: str) -> Path:
        return self.base / 'labels' / check_corpus_id(corpus_id)

    def review_dir(self, corpus_id: str) -> Path:
        return self.base / 'review' / check_corpus_id(corpus_id)

    def run_dir(self, corpus_id: str, pair_id: str, condition: str) -> Path:
        return self.base / 'runs' / check_corpus_id(corpus_id) / pair_id / {'symbols-hidden': 'h',
                                                                           'symbols-visible': 'v'}[condition]

    def matches(self, corpus_id: str) -> Path:
        return self.base / 'runs' / check_corpus_id(corpus_id) / 'matches.jsonl'

    def report(self, corpus_id: str) -> Path:
        return self.base / 'reports' / f'{check_corpus_id(corpus_id)}.evaluation.json'

    @property
    def cancel_file(self) -> Path:
        return self.base / 'CANCEL'

    @property
    def staging(self) -> Path:
        return self.base / 'staging'


def atomic_write(path: Path, data: bytes, *, read_only: bool = False) -> Path:
    """Write via a temporary file in the same directory, fsync, then os.replace (Windows-safe)."""
    path = Path(path)
    admit_output_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and not os.access(path, os.W_OK):
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    fd, name = tempfile.mkstemp(prefix='.tmp-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise
    if read_only:
        os.chmod(path, stat.S_IREAD)
    return path


class PublicationGroup:
    """Stage a related set of outputs, retaining old bytes until the whole selection commits.

    The exclusive marker is claimed before reading any prior output. On process
    death it remains with the backup directory, so consumers reject an incomplete set.
    """

    def __init__(self, layout: Layout, corpus_id: str, phase: str):
        self.layout = layout
        self.corpus_id = check_corpus_id(corpus_id)
        self.phase = phase
        self.marker = layout.base / 'publication' / 'active.json'
        if self.marker.exists():
            raise TierWError('PT-TIERW-BLOCKED', 'an incomplete Tier-W publication needs recovery')
        admit_output_path(layout.base / '.publication-stage')
        layout.base.mkdir(parents=True, exist_ok=True)
        self.stage_dir = Path(tempfile.mkdtemp(prefix='.publication-', dir=layout.base))
        descriptor = None
        claimed = False
        try:
            admit_output_path(self.marker)
            self.marker.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(self.marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                                 getattr(os, 'O_BINARY', 0), 0o600)
            claimed = True
            with os.fdopen(descriptor, 'wb') as marker:
                descriptor = None
                marker.write(dumps({'tier': TIER, 'corpus_id': self.corpus_id, 'phase': self.phase,
                                    'backup': self.stage_dir.name}))
                marker.flush()
                os.fsync(marker.fileno())
        except BaseException as exc:
            if descriptor is not None:
                os.close(descriptor)
            if claimed:
                self.marker.unlink(missing_ok=True)
            shutil.rmtree(self.stage_dir, ignore_errors=True)
            if isinstance(exc, FileExistsError):
                raise TierWError('PT-TIERW-BLOCKED', 'another Tier-W publication is in progress') from None
            raise
        self.entries: list[tuple[Path, Path, Path | None]] = []
        self.targets: set[Path] = set()
        self.closed = False

    def stage(self, target: Path, data: bytes) -> None:
        if self.closed:
            raise TierWError('PT-TIERW-CONFIG', 'publication is closed')
        target = Path(target)
        if not inside(target, self.layout.base) or target in self.targets:
            raise TierWError('PT-TIERW-CONFIG', 'publication target is outside Tier-W or repeated')
        admit_output_path(target)
        number = len(self.entries)
        fresh = self.stage_dir / f'new-{number}'
        atomic_write(fresh, data)
        backup = self.stage_dir / f'old-{number}' if target.exists() else None
        if backup is not None:
            with target.open('rb') as source, backup.open('xb') as destination:
                shutil.copyfileobj(source, destination, 1 << 20)
                destination.flush()
                os.fsync(destination.fileno())
        self.entries.append((target, fresh, backup))
        self.targets.add(target)

    def commit(self) -> None:
        changed: list[tuple[Path, Path | None]] = []
        try:
            for target, fresh, backup in self.entries:
                admit_output_path(target)
                target.parent.mkdir(parents=True, exist_ok=True)
                os.replace(fresh, target)
                changed.append((target, backup))
            self.marker.unlink()
        except BaseException:
            restored = True
            for target, backup in reversed(changed):
                try:
                    if backup is None:
                        target.unlink()
                    else:
                        os.replace(backup, target)
                except BaseException:
                    restored = False
            if restored:
                self.marker.unlink(missing_ok=True)
            raise
        finally:
            self.closed = True
            if not self.marker.exists():
                shutil.rmtree(self.stage_dir, ignore_errors=True)

    def abandon(self) -> None:
        if not self.closed:
            self.closed = True
            self.marker.unlink(missing_ok=True)
            shutil.rmtree(self.stage_dir, ignore_errors=True)

    def __enter__(self) -> PublicationGroup:
        return self

    def __exit__(self, typ, value, traceback) -> None:
        if self.closed:
            return
        if typ is None:
            self.commit()
        else:
            self.abandon()


def check_publication(layout: Layout, corpus_id: str) -> None:
    check_corpus_id(corpus_id)
    folder = layout.base / 'publication'
    admit_output_path(folder / '.admission')
    if folder.is_dir() and any(folder.glob('*.json')):
        raise TierWError('PT-TIERW-BLOCKED', 'an incomplete Tier-W publication needs recovery')


def dumps(document) -> bytes:
    """Stable, readable JSON (sorted keys, UTF-8, no NaN) with a trailing newline."""
    return (json.dumps(document, sort_keys=True, indent=1, ensure_ascii=False, allow_nan=False) + '\n').encode()


def write_json(path: Path, document) -> Path:
    if not isinstance(document, dict) or document.get('tier') not in (TIER, 'R', 'test'):
        raise TierWError('PT-TIERW-INPUT', 'every Tier-W document must carry a tier marker')
    return atomic_write(path, dumps(document))


def write_jsonl(path: Path, records) -> Path:
    lines = [json.dumps(r, sort_keys=True, ensure_ascii=False, allow_nan=False) for r in records]
    return atomic_write(path, ('\n'.join(lines) + ('\n' if lines else '')).encode())


def read_bytes(path: Path, limit: int) -> bytes:
    """Read an unchanged regular file through one descriptor within the caller's byte budget."""
    if type(limit) is not int or limit < 0:
        raise TierWError('PT-TIERW-INPUT', 'the byte limit must be a nonnegative integer')
    path = Path(path)
    descriptor = None
    try:
        # Nonblocking admission refuses FIFOs before any read can wait for a writer.
        flags = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0)
        descriptor = os.open(path, flags)
        stream = os.fdopen(descriptor, 'rb', buffering=0)
        descriptor = None  # FileIO now owns exactly this descriptor.
        with stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise TierWError('PT-TIERW-INPUT', f'{path.name} is not a regular file')
            if before.st_size > limit:
                raise TierWError('PT-TIERW-LIMIT', f'{path.name} exceeds the {limit}-byte cap')
            remaining = min(before.st_size, limit) + 1
            parts = []
            while remaining:
                part = os.read(stream.fileno(), min(remaining, 64 * 1024))
                if not part:
                    break
                parts.append(part)
                remaining -= len(part)
            data = b''.join(parts)
            after = os.fstat(stream.fileno())
            if len(data) > limit or after.st_size > limit:
                raise TierWError('PT-TIERW-LIMIT', f'{path.name} exceeds the {limit}-byte cap')
            fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
            if (len(data) != before.st_size
                    or any(getattr(before, field) != getattr(after, field) for field in fields)):
                raise TierWError('PT-TIERW-INPUT', f'{path.name} changed while it was read')
            return data
    except OSError as exc:
        raise TierWError('PT-TIERW-INPUT', f'cannot read {path.name}: {exc.strerror or exc}') from None
    finally:
        if descriptor is not None:
            os.close(descriptor)
