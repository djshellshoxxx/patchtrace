"""Source capture controls use authored bytes, independent of any decompressor."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from contextlib import contextmanager
from pathlib import PureWindowsPath
from threading import Event

import pytest

from patchtrace import cli
from patchtrace.acquisition import package_source as capture
from patchtrace.acquisition.contracts import AcquisitionError
from patchtrace.acquisition.package_budget import PackageBudget
from patchtrace.acquisition.package_contracts import PackageLimits


@pytest.mark.parametrize('path', [r'\\server\share\update.msu', r'\\?\C:\update.cab',
                                  r'\\.\pipe\test', r'C:drive-relative.cab', r'\rooted.cab',
                                  r'C:\updates\..\update.cab', r'C:\updates\update.cab:stream',
                                  r'C:\updates\NUL.cab', r'C:\updates\bad.\file.msu', r'..\update.cab',
                                  r'C:\con\update.cab', r'C:\bad*\update.cab', 'C:\\up\x01\\update.cab',
                                  'C:\\up\udfff\\update.cab', '\ud800.cab', r'C:\updates\ update.cab',
                                  'C:\\updates\\up\u200bdate.cab', 'a' * 256 + '.cab', 'b' * 256 + r'\update.cab'])
def test_source_path_requires_ordinary_local_spelling(path):
    with pytest.raises(AcquisitionError, match='PT-ACQ-INPUT') as refusal:
        capture._local_path(PureWindowsPath(path))
    assert 'member' not in str(refusal.value)  # the user selected a path, not a package member


@pytest.mark.parametrize('path', [r'C:\Updates\Monthly Update.msu', r'inputs\épreuve.cab',
                                  'C:\\ leading space\\update.cab', 'C:\\\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645\\update.cab',
                                  'C:\\\U0001f469\u200d\U0001f4bb\\update.cab'])
def test_local_source_accepts_absolute_or_working_directory_path(path):
    capture._local_path(PureWindowsPath(path))


@pytest.mark.parametrize('step', [1, 3, 99, 262144])
def test_hash_observes_entire_file_and_rewinds(tmp_path, step, monkeypatch):
    raw = b'MSCF' + bytes(range(53)) * 29
    path = tmp_path / 'input.cab'
    path.write_bytes(raw)
    real_read = os.read
    monkeypatch.setattr(capture.os, 'read', lambda fd, size: real_read(fd, min(size, step)))
    budget = PackageBudget(PackageLimits())
    with path.open('rb') as file:
        assert capture._hash_cabinet(file.fileno(), len(raw), budget) == hashlib.sha256(raw).hexdigest()
        assert file.tell() == 0
    assert budget.snapshot().hashed_input_bytes == len(raw)


@pytest.mark.parametrize(('delta', 'error'), [(-1, 'exceeds its captured size'), (1, 'ended before')])
def test_hash_rejects_length_disagreement(tmp_path, delta, error):
    raw = b'MSCF' + bytes(67)
    path = tmp_path / 'input'
    path.write_bytes(raw)
    budget = PackageBudget(PackageLimits())
    with path.open('rb') as file, pytest.raises(AcquisitionError, match=error):
        capture._hash_cabinet(file.fileno(), len(raw) + delta, budget)
    assert budget.snapshot().hashed_input_bytes == len(raw)


def test_hash_rejects_wrong_magic(tmp_path):
    path = tmp_path / 'renamed.msu'
    path.write_bytes(b'wrong prefix' + bytes(60))
    with path.open('rb') as file, pytest.raises(AcquisitionError, match='signature'):
        capture._hash_cabinet(file.fileno(), path.stat().st_size, PackageBudget(PackageLimits()))


def test_hash_observes_cancellation_before_next_read(tmp_path, monkeypatch):
    cancel = Event()
    budget = PackageBudget(PackageLimits(), cancel=cancel)
    cancel.set()
    monkeypatch.setattr(capture.os, 'read', lambda *_: pytest.fail('read after cancellation'))
    with pytest.raises(AcquisitionError, match='PT-ACQ-CANCEL'):
        capture._hash_cabinet(42, 64, budget)


def test_cli_waits_for_final_source_check(monkeypatch, capsys):
    class SyntheticSource:
        def model_dump(self, **kwargs):
            return {'authored': 'pending'}

    @contextmanager
    def changed(*_):
        yield SyntheticSource(), 42
        raise AcquisitionError('PT-ACQ-VERIFY', 'source identity changed')

    monkeypatch.setattr(capture, 'open_package_source', changed)
    assert cli.main(['package-source', 'irrelevant', '--json']) == 3
    output = json.loads(capsys.readouterr().out)
    assert output['status'] == 'failed' and output['result'] is None


@pytest.mark.skipif(sys.platform == 'win32', reason='unsupported-system refusal')
def test_nonwindows_cli_refuses_before_accessing_path(monkeypatch, capsys):
    monkeypatch.setattr(capture, 'WindowsPublication', lambda: pytest.fail('opened native library'))
    assert cli.main(['package-source', 'missing.cab', '--json']) == 2
    body = json.loads(capsys.readouterr().out)
    assert body['result'] is None and 'PT-ACQ-UNSUPPORTED' in body['error']


@pytest.mark.skipif(sys.platform != 'win32', reason='native Windows file identity and sharing')
def test_native_source_is_held_until_completion_and_released(tmp_path, capsys):
    raw = b'MSCF' + bytes(range(256)) * 2048
    package = tmp_path / 'authored package.msu'
    package.write_bytes(raw)
    with capture.open_package_source(package, PackageBudget(PackageLimits())) as (source, handle):
        assert handle > 0 and source.sha256 == hashlib.sha256(raw).hexdigest()
        assert source.file_identity.size == len(raw) and int(source.file_identity.file_id, 16)
        with pytest.raises(PermissionError), package.open('r+b'):
            pass
        with pytest.raises(PermissionError):
            package.rename(tmp_path / 'moved.msu')
    assert cli.main(['package-source', str(package), '--json']) == 0
    body = json.loads(capsys.readouterr().out)
    assert body['result'] == source.model_dump(mode='json')
    assert tmp_path.name not in json.dumps(body)  # the folder name has no backslash for JSON to escape
    renamed = package.rename(tmp_path / 'after.cab')
    with capture.open_package_source(renamed, PackageBudget(PackageLimits())) as (later, _):
        assert later.file_identity == source.file_identity and later.source_id == source.source_id


@pytest.mark.skipif(sys.platform != 'win32', reason='native Windows size limit and handle cleanup')
def test_native_overlimit_refuses_and_releases_original(tmp_path):
    package = tmp_path / 'authored.cab'
    package.write_bytes(b'MSCF' + bytes(68))
    with pytest.raises(AcquisitionError, match='PT-ACQ-LIMIT'), capture.open_package_source(
        package, PackageBudget(PackageLimits(max_source_bytes=64))
    ):
        pytest.fail('source exceeded caller limit')
    package.unlink()


@pytest.mark.parametrize('fault', ['none', 'identity-after-hash', 'identity-at-close', 'parent-at-close', 'crt'])
def test_capture_transfers_or_closes_each_held_file_once(tmp_path, monkeypatch, fault):
    from types import SimpleNamespace

    data = b'MSCF' + bytes(64)
    leaf = tmp_path / 'payload.cab'
    leaf.write_bytes(data)
    handles = []
    native_closes = []

    class NativePath(PureWindowsPath):
        def absolute(self):
            return self

    class Win:
        def __init__(self):
            self.kernel = SimpleNamespace(GetDriveTypeW=lambda _: 3, CloseHandle=self.close)
            self.wt = SimpleNamespace(LPCWSTR=object, UINT=object)

        def directory(self, path, stack, *, create):
            assert not create
            return 'parent'

        def open_child(self, parent, name, *, directory, create):
            assert parent == 'parent' and name == 'input.cab' and not directory and not create
            fd = os.open(leaf, os.O_RDONLY | getattr(os, 'O_BINARY', 0))
            handles.append(fd)
            return fd

        def close(self, handle):
            native_closes.append(handle)
            os.close(handle)
            return True

        def check_parent(self, *_):
            if fault == 'parent-at-close':
                raise capture.OwnedPublicationError('private path')

    class Descriptor:
        @staticmethod
        def open_osfhandle(handle, flags):
            if fault == 'crt':
                raise OSError('private path')
            return handle

    calls = 0

    def identity(_win, _handle, maximum):
        nonlocal calls
        calls += 1
        changed = (fault, calls) in {('identity-after-hash', 2), ('identity-at-close', 4)}
        return capture.PackageFileIdentity(volume_serial=1, file_id=('b' if changed else 'a') * 32,
                                           size=len(data), last_write_ticks=1)

    monkeypatch.setattr(capture, 'require_supported_platform', lambda: 'windows-amd64')
    monkeypatch.setattr(capture, 'WindowsPublication', Win)
    monkeypatch.setattr(capture, '_identity', identity)
    monkeypatch.setattr(os, 'O_BINARY', getattr(os, 'O_BINARY', 0), raising=False)
    monkeypatch.setitem(sys.modules, 'msvcrt', Descriptor)
    path = NativePath('C:/fixture/input.cab')
    if fault == 'none':
        assert capture.inspect_source(path).sha256 == hashlib.sha256(data).hexdigest()
    else:
        budget = PackageBudget(PackageLimits())
        with pytest.raises(AcquisitionError, match='PT-ACQ-VERIFY') as failure, capture.open_package_source(path, budget):
            pass
        assert budget.snapshot().failure_code == 'PT-ACQ-VERIFY'
        with pytest.raises(AcquisitionError) as retry:
            budget.check()
        assert failure.value is retry.value
        assert 'private path' not in str(failure.value)
    assert len(handles) == (2 if fault in ('none', 'identity-at-close') else 1)
    assert native_closes == (handles[-1:] if fault in ('none', 'identity-at-close', 'crt') else [])
    for fd in handles:
        with pytest.raises(OSError):
            os.fstat(fd)


@pytest.mark.parametrize(('stage', 'raised', 'code', 'exit_code', 'text'), [
    ('directory', FileNotFoundError(2, 'private path'), 'PT-ACQ-INPUT', 2, 'was not found'),
    ('open_child', FileNotFoundError(2, 'private path'), 'PT-ACQ-INPUT', 2, 'was not found'),
    ('directory', capture.OwnedPublicationError('private path'), 'PT-ACQ-INPUT', 2, 'not a link or a folder'),
    ('directory', capture.FileIdentityUnavailableError('private path'), 'PT-ACQ-INPUT', 2, 'NTFS or ReFS drive'),
    ('open_child', capture.OwnedPublicationError('private path'), 'PT-ACQ-INPUT', 2, 'not a link or a folder'),
    ('open_child', PermissionError(13, 'private path'), 'PT-ACQ-VERIFY', 3, 'in use by another program'),
    ('open_child', OSError(5, 'private path'), 'PT-ACQ-VERIFY', 3, 'could not capture'),
])
def test_a_source_that_cannot_be_opened_says_why(monkeypatch, capsys, stage, raised, code, exit_code, text):
    from types import SimpleNamespace

    class NativePath(PureWindowsPath):
        def absolute(self):
            return self

    def refuse(*_, **__):
        raise raised

    native = SimpleNamespace(kernel=SimpleNamespace(GetDriveTypeW=lambda _: 3), wt=SimpleNamespace(LPCWSTR=object, UINT=object),
                             directory=lambda *_, **__: 'parent', open_child=lambda *_, **__: 7)
    setattr(native, stage, refuse)
    monkeypatch.setattr(capture, 'require_supported_platform', lambda: 'windows-amd64')
    monkeypatch.setattr(capture, 'WindowsPublication', lambda: native)
    monkeypatch.setitem(sys.modules, 'msvcrt', SimpleNamespace())
    monkeypatch.setattr('patchtrace.acquisition.package_cli.Path', NativePath)
    assert cli.main(['package-source', r'C:\fixture\input.cab', '--json']) == exit_code
    body = json.loads(capsys.readouterr().out)
    assert body['result'] is None and code in body['error'] and text in body['error']
    assert 'private path' not in body['error'] and 'fixture' not in body['error']


@pytest.mark.parametrize(('native_id', 'last_error', 'error'), [
    (b'\x05' * 16, 0, None),
    (bytes(16), 0, 'NTFS or ReFS drive'),  # MS-FSCC: no 128-bit identifiers on this file system
    (b'\xff' * 16, 0, 'NTFS or ReFS drive'),  # MS-FSCC: no unique identifier for this file
    (None, 87, 'NTFS or ReFS drive'), (None, 50, 'NTFS or ReFS drive'), (None, 1, 'NTFS or ReFS drive'),
    (None, 1117, OSError),  # a device error says nothing about the file system
])
def test_a_drive_without_native_file_identities_is_named(native_id, last_error, error):
    import ctypes
    from types import SimpleNamespace

    class Info(ctypes.Structure):
        _fields_ = [('Attributes', ctypes.c_uint32), ('High', ctypes.c_uint32), ('Low', ctypes.c_uint32),
                    ('SizeHigh', ctypes.c_uint32), ('SizeLow', ctypes.c_uint32)]

        class Write:
            dwHighDateTime, dwLowDateTime = 0, 9

    class Call:
        def __init__(self, function):
            self.function = function

        def __call__(self, *arguments):
            return self.function(*arguments)

    def basic(_handle, reference):
        reference._obj.SizeLow = 72
        return 1

    def extended(_handle, information_class, reference, size):
        assert (information_class, size) == (18, 24)
        if native_id is None:
            return 0
        reference._obj.identifier[:] = native_id
        return 1

    def fail(code=None):
        raise OSError(5, 'native error')

    win = SimpleNamespace(
        ct=SimpleNamespace(get_last_error=lambda: last_error), error=fail, FileInfo=Info,
        wt=SimpleNamespace(HANDLE=ctypes.c_void_p, DWORD=ctypes.c_uint32, BOOL=ctypes.c_int),
        kernel=SimpleNamespace(GetFileType=Call(lambda _: 1), GetFileInformationByHandle=Call(basic),
                               GetFileInformationByHandleEx=Call(extended)))
    if error is None:
        assert capture._identity(win, 7, 1000).file_id == native_id.hex()
    elif error is OSError:
        with pytest.raises(OSError, match='native error'):
            capture._identity(win, 7, 1000)
    else:
        with pytest.raises(AcquisitionError, match='PT-ACQ-INPUT.*' + error):
            capture._identity(win, 7, 1000)


@pytest.mark.parametrize('sentinel', ['0' * 32, 'f' * 32])
def test_a_file_identity_record_refuses_the_no_identity_sentinels(sentinel):
    with pytest.raises(ValueError, match='native file identity'):
        capture.PackageFileIdentity(volume_serial=1, file_id=sentinel, size=64, last_write_ticks=1)


@pytest.mark.skipif(sys.platform != 'win32', reason='native Windows open refusals')
def test_native_missing_linked_and_busy_sources_say_why(tmp_path, capsys):
    import _winapi

    def error(path):
        code = cli.main(['package-source', str(path), '--json'])
        return code, json.loads(capsys.readouterr().out)['error']

    held = tmp_path / 'folder' / 'authored.cab'
    held.parent.mkdir()
    held.write_bytes(b'MSCF' + bytes(68))
    _winapi.CreateJunction(str(held.parent), str(tmp_path / 'junction'))
    for path, text in ((tmp_path / 'missing.cab', 'was not found'), (tmp_path / 'none' / 'a.cab', 'was not found'),
                       (tmp_path / 'junction' / held.name, 'not a link or a folder'), (held.parent, 'not a link or a folder')):
        code, message = error(path)
        assert code == 2 and 'PT-ACQ-INPUT' in message and text in message, (path.name, message)
    with held.open('r+b'):
        code, message = error(held)
    assert code == 3 and 'in use by another program' in message
    assert cli.main(['package-source', str(held)]) == 0


@pytest.mark.parametrize('fault', ['none', 'digest', 'no-signature', 'missing-claims', 'nonempty-claims',
                                   'renamed', 'warnings', 'stderr', 'mutated'])
def test_frozen_source_smoke_requires_complete_unchanged_fixture(tmp_path, monkeypatch, fault):
    from types import SimpleNamespace

    from tools import frozen_smoke

    def run(launcher, command, path, option):
        assert (launcher, command, option) == (['frozen-exe'], 'package-source', '--json')
        raw = path.read_bytes()
        identity = dict(volume_serial=1, file_id='a' * 32, size=len(raw), last_write_ticks=1)
        result = dict(sha256=hashlib.sha256(raw).hexdigest(), size=len(raw), display_name=path.name,
                      file_identity=identity, source_claims=[], signature_state='signature-unknown')
        if fault == 'digest':
            result['sha256'] = 'b' * 64
        if fault == 'no-signature':
            del result['signature_state']
        if fault == 'missing-claims':
            del result['source_claims']
        if fault == 'nonempty-claims':
            result['source_claims'] = ['authored claim']
        if fault == 'renamed':
            result['display_name'] = 'other.cab'
        if fault == 'mutated':
            path.write_bytes(b'changed')
        body = dict(contract='enrichment-cli/1', command=command, warnings=['warning'] if fault == 'warnings' else [],
                    status='complete', result=result)
        return SimpleNamespace(returncode=0, stdout=json.dumps(body) + '\n', stderr='warning' if fault == 'stderr' else '')

    monkeypatch.setattr(frozen_smoke, 'run', run)
    outcomes = []
    frozen_smoke.package_source_check(['frozen-exe'], tmp_path, lambda label, ok, detail: outcomes.append(ok))
    assert outcomes == [fault == 'none']
