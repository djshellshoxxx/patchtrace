"""Ordinary cancellation observes real PE reads and the actual first SQLite transaction."""
from __future__ import annotations

import hashlib
import stat
import struct
from pathlib import Path

import pytest

from patchtrace import ingestion, persistence
from patchtrace import service as core
from patchtrace.input_readers import InputReadError
from patchtrace.persistence import ProjectStore
from patchtrace.sample import synthetic_pe
from patchtrace.service import ProjectService


@pytest.fixture
def pair(tmp_path):
    paths = tmp_path / 'older.dll', tmp_path / 'newer.dll'
    for path, variant in zip(paths, (0, 1), strict=True):
        path.write_bytes(synthetic_pe(variant))
    return paths


def retained(root):
    result = {}
    for path in root.rglob('*'):
        if path.name == '.patchtrace.lock':
            continue
        info = path.stat()
        result[path.relative_to(root).as_posix()] = (
            'directory' if path.is_dir() else path.read_bytes(),
            stat.S_IMODE(info.st_mode), info.st_dev, info.st_ino)
    return result


class Reader:
    """Observe actual file reads while retaining the real descriptor and context lifecycle."""

    def __init__(self, stream, read):
        self.stream, self.observe = stream, read

    def __getattr__(self, name):
        return getattr(self.stream, name)

    def __enter__(self):
        self.stream.__enter__()
        return self

    def __exit__(self, *args):
        return self.stream.__exit__(*args)

    def read(self, size=-1):
        return self.observe(self.stream, size)


@pytest.mark.parametrize('callback', [False, 0, 'cancel', []])
def test_invalid_callback_is_refused_before_path_resolution_or_store(pair, tmp_path, monkeypatch, callback):
    root = tmp_path / 'new'
    original = Path.resolve

    def resolve(path, *args, **kwargs):
        assert path != root, 'invalid callback reached destination resolution'
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, 'resolve', resolve)
    with pytest.raises(InputReadError) as caught:
        ProjectService.create(*pair, 'invalid', root, checkpoint=callback)
    assert caught.value.reason == 'invalid' and not root.exists()


def test_falsey_callback_can_stop_before_destination_work(pair, tmp_path):
    primary = InputReadError('cancelled')
    root = tmp_path / 'new'

    class Stop:
        def __bool__(self):
            return False

        def __call__(self, count):
            assert count == 0
            raise primary

    with pytest.raises(InputReadError) as caught:
        ProjectService.create(*pair, 'cancelled', root, checkpoint=Stop())
    assert caught.value is primary and not root.exists()


@pytest.mark.parametrize('database', ['new', 'zero-byte', 'empty-current'])
@pytest.mark.parametrize('phase', ['copy', 'precommit'])
def test_first_save_stop_preserves_preexisting_state_and_allows_retry(pair, tmp_path, monkeypatch, database, phase):
    root = tmp_path / 'project'
    root.mkdir()
    db = root / 'project.sqlite3'
    if database == 'zero-byte':
        db.write_bytes(b'')
    elif database == 'empty-current':
        with ProjectStore(root, create=True):
            pass
    (root / 'analyst.txt').write_bytes(b'Preexisting evidence')
    before = retained(root)
    primary = InputReadError('cancelled')
    stores, statements, counts = [], [], []
    original_init = ProjectStore.__init__

    def initialize(store, *args, **kwargs):
        original_init(store, *args, **kwargs)
        stores.append(store)
        store.connection.set_trace_callback(statements.append)

    def checkpoint(count):
        counts.append(count)
        if phase == 'copy' and count > 0:
            raise primary
        if (phase == 'precommit' and stores and stores[0].connection.in_transaction
                and any(sql.startswith('INSERT INTO current_snapshot') for sql in statements)):
            raise primary

    monkeypatch.setattr(ProjectStore, '__init__', initialize)
    with pytest.raises(InputReadError) as caught:
        ProjectService.create(*pair, 'stopped', root, checkpoint=checkpoint)
    assert caught.value is primary and retained(root) == before
    assert any(count > 0 for count in counts)
    assert stores[0].closed and stores[0].connection is None and stores[0].lock is None
    if phase == 'precommit':
        assert 'ROLLBACK' in statements and 'COMMIT' not in statements
    with ProjectService.create(*pair, 'healthy retry', root) as made:
        identity = made.project.id
    with ProjectService.open(root, maintenance=False) as reopened:
        assert reopened.project.id == identity


def test_every_actual_read_is_prechecked_and_charged_once(pair, tmp_path, monkeypatch):
    expected = [hashlib.sha256(path.read_bytes()).hexdigest() for path in pair]
    events, reads = [], []
    original_open = Path.open

    def checkpoint(count):
        events.append(('checkpoint', count))

    def open_file(path, mode='r', *args, **kwargs):
        stream = original_open(path, mode, *args, **kwargs)
        if mode != 'rb':
            return stream

        def read(real, size):
            assert 0 < size <= ingestion.CHUNK_SIZE
            assert events[-1] == ('checkpoint', 0), 'actual read lacked its preceding checkpoint'
            data = real.read(size)
            events.append(('read', len(data)))
            reads.append((path, size, len(data)))
            return data

        return Reader(stream, read)

    root = tmp_path / 'project'
    with monkeypatch.context() as patch:
        patch.setattr(Path, 'open', open_file)
        with ProjectService.create(*pair, 'accounted', root, checkpoint=checkpoint) as made:
            assert [a.sha256 for a in made.project.artifacts] == expected
    for index, event in enumerate(events):
        if event[0] == 'read':
            assert events[index + 1] == ('checkpoint', event[1])
    assert sum(n for kind, n in events if kind == 'checkpoint') == sum(n for _path, _size, n in reads)
    assert set(pair) <= {p for p, _size, _n in reads}
    assert any(p.name.startswith('.input-') for p, _size, _n in reads)
    assert any(p.suffix == '.bin' for p, _size, _n in reads)
    assert {64, 26, 4, 40} <= {size for _path, size, _n in reads}
    with ProjectService.open(root, maintenance=False) as reopened:
        assert [a.sha256 for a in reopened.project.artifacts] == expected


@pytest.mark.parametrize('phase', ['stage-validation', 'reuse-hash', 'save-verification'])
def test_stop_before_validation_or_reuse_reads_preserves_ownership(pair, tmp_path, monkeypatch, phase):
    root = tmp_path / 'project'
    root.mkdir()
    if phase == 'reuse-hash':
        ingestion.inspect_artifact(pair[0], 'older', root)
    (root / 'analyst.txt').write_bytes(b'Keep this file')
    before = retained(root)
    armed, reads = [], []
    primary = InputReadError('limited')
    original_open = Path.open

    def open_file(path, mode='r', *args, **kwargs):
        stream = original_open(path, mode, *args, **kwargs)
        if mode != 'rb':
            return stream

        def read(real, size):
            if armed:
                reads.append(path)
            return real.read(size)

        return Reader(stream, read)

    def checkpoint(_count):
        if armed:
            raise primary

    owner, name = ((ingestion, 'validate_pe') if phase == 'stage-validation' else
                   (ingestion, 'sha256_file') if phase == 'reuse-hash' else
                   (ProjectStore, '_verify_files'))
    original = getattr(owner, name)

    def arm(*args, **kwargs):
        armed.append(True)
        return original(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(owner, name, arm)
        patch.setattr(Path, 'open', open_file)
        with pytest.raises(InputReadError) as caught:
            ProjectService.create(*pair, 'stopped', root, checkpoint=checkpoint)
    assert caught.value is primary and armed and not reads
    assert retained(root) == before


def test_pe_section_read_can_be_stopped_before_it_occurs(pair, monkeypatch):
    path = pair[0]
    data = path.read_bytes()
    pe_offset = struct.unpack_from('<I', data, 0x3c)[0]
    sections = pe_offset + 24 + struct.unpack_from('<H', data, pe_offset + 20)[0]
    primary = InputReadError('cancelled')
    armed, reads = [], []
    original_open = Path.open

    class SectionReader(Reader):
        def seek(self, offset, *args):
            result = self.stream.seek(offset, *args)
            if offset == sections:
                armed.append(True)
            return result

    def open_file(source, mode='r', *args, **kwargs):
        stream = original_open(source, mode, *args, **kwargs)

        def read(real, size):
            assert not armed, 'section bytes read after cancellation became visible'
            reads.append(size)
            return real.read(size)

        return SectionReader(stream, read) if source == path and mode == 'rb' else stream

    def checkpoint(_count):
        if armed:
            raise primary

    monkeypatch.setattr(Path, 'open', open_file)
    with pytest.raises(InputReadError) as caught:
        ingestion.validate_pe(path, checkpoint=checkpoint)
    assert caught.value is primary and reads == [64, 26, 4]


def test_verified_cache_checks_stop_without_rehash_or_callback_retention(pair, tmp_path, monkeypatch):
    with ProjectService.create(*pair, 'cached', tmp_path / 'project') as made:
        before = made.store.connection.execute('SELECT payload,sha256 FROM current_snapshot').fetchone()
        checked, counts = [], []
        original = made.store.file_fingerprint
        primary = InputReadError('cancelled')

        def fingerprint(path):
            value = original(path)
            checked.append(path)
            return value

        def checkpoint(count):
            counts.append(count)
            if checked:
                raise primary

        def unexpected(*args, **kwargs):
            raise AssertionError('a verified cache hit was rehashed')

        with monkeypatch.context() as patch:
            patch.setattr(made.store, 'file_fingerprint', fingerprint)
            patch.setattr(persistence, 'verify_artifact', unexpected)
            with pytest.raises(InputReadError) as caught:
                made.store.save(made.project, checkpoint=checkpoint)
        assert caught.value is primary and len(checked) == 1
        assert counts and all(count == 0 for count in counts)
        assert made.store.connection.execute('SELECT payload,sha256 FROM current_snapshot').fetchone() == before
        recorded = list(counts)
        made.store.save(made.project)
        made.store.load(recover_interrupted=False)
        assert counts == recorded


def test_callback_does_not_bypass_corrupt_immutable_verification(pair, tmp_path):
    with ProjectService.create(*pair, 'retained', tmp_path / 'project') as made:
        before = made.store.connection.execute('SELECT payload,sha256 FROM current_snapshot').fetchone()
        artifact = made.root / made.project.artifacts[0].relative_path
        artifact.chmod(0o600)
        artifact.write_bytes(b'X' * artifact.stat().st_size)
        counts = []
        with pytest.raises(ValueError, match='immutable input'):
            made.store.save(made.project, checkpoint=counts.append)
        assert any(count > 0 for count in counts)
        assert made.store.connection.execute('SELECT payload,sha256 FROM current_snapshot').fetchone() == before


def test_no_callback_after_committed_save_or_on_later_reopen(pair, tmp_path, monkeypatch):
    saved, counts = [], []
    original = ProjectStore.save

    def save(store, project, **kwargs):
        result = original(store, project, **kwargs)
        saved.append(result.id)
        return result

    def checkpoint(count):
        assert not saved, 'callback ran after successful save returned'
        counts.append(count)

    monkeypatch.setattr(ProjectStore, 'save', save)
    root = tmp_path / 'project'
    with ProjectService.create(*pair, 'committed', root, checkpoint=checkpoint) as made:
        identity = made.project.id
    assert saved == [identity] and any(count > 0 for count in counts)
    recorded = list(counts)
    with ProjectService.open(root, maintenance=False) as reopened:
        assert reopened.project.id == identity
    assert counts == recorded


def test_omitted_callback_keeps_existing_injected_call_shapes(pair, tmp_path, monkeypatch):
    inspect, save = core.inspect_artifact, ProjectStore.save
    files, verify = ProjectStore._verify_files, persistence.verify_artifact
    digest, pe = ingestion.sha256_file, ingestion.validate_pe
    calls = []

    def inspect_old(path, side, root, *, created):
        calls.append('inspect')
        return inspect(path, side, root, created=created)

    def save_old(store, project):
        calls.append('save')
        return save(store, project)

    def files_old(store, project):
        return files(store, project)

    def verify_old(artifact, root):
        calls.append('verify')
        return verify(artifact, root)

    monkeypatch.setattr(core, 'inspect_artifact', inspect_old)
    monkeypatch.setattr(ProjectStore, 'save', save_old)
    monkeypatch.setattr(ProjectStore, '_verify_files', files_old)
    monkeypatch.setattr(persistence, 'verify_artifact', verify_old)
    monkeypatch.setattr(ingestion, 'sha256_file', lambda path: digest(path))
    monkeypatch.setattr(ingestion, 'validate_pe', lambda path: pe(path))
    with ProjectService.create(*pair, 'ordinary', tmp_path / 'project'):
        pass
    assert calls.count('inspect') == 2 and calls.count('save') == 1 and 'verify' in calls
