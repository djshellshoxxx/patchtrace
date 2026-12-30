"""Explicit handle list of the Windows launcher (architecture.md "Windows child handle inheritance").

A fake kernel32 records ownership, pointer lifetimes and call order on every OS. It does not show that Windows
accepts the structures or enforces the list: that evidence comes only from test_jobs_windows_handles_native.py
in the hosted Windows CI job."""
from __future__ import annotations

import ctypes as c
import io
import os
import sys
import weakref
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from patchtrace import jobs

PYTHON = str(Path(sys.executable).resolve())
ATTRIBUTE_BYTES = 48
INVALID_HANDLE = c.c_void_p(-1).value


class Kernel:
    """Handle table that refuses to close what it did not issue, or to close it twice."""

    def __init__(self, fail: str | None = None):
        self.fail, self.error = fail, 0
        self.calls, self.created, self.closed, self.records = [], [], [], []
        self.count, self.inheritable = Counter(), {}
        self.array = self.buffer = None  # weak references: the launcher alone must keep both alive

    def __getattr__(self, name):
        if name.startswith('call_'):
            raise AttributeError(name)

        def function(*args):
            self.calls.append(name)
            self.count[name] += 1
            if self.fail in (name, f'{name}:{self.count[name]}'):
                self.error = 5
                return {'CreateFileW': INVALID_HANDLE, 'ResumeThread': 0xffffffff}.get(name, 0)
            method = getattr(type(self), 'call_' + name, None)
            return method(self, *args) if method else 1

        self.__dict__[name] = function  # ctypes sets argtypes/restype on one object per function
        return function

    def new(self, inherit: bool = False) -> int:
        handle = 101 + len(self.created)
        self.created.append(handle)
        self.inheritable[handle] = inherit
        return handle

    def call_CreatePipe(self, read, write, _security, _size):
        read._obj.value, write._obj.value = self.new(True), self.new(True)
        return 1

    def call_SetHandleInformation(self, handle, mask, flags):
        assert (mask, flags) == (1, 0)
        self.inheritable[handle.value] = False
        return 1

    def call_CreateFileW(self, *_args):
        return self.new(True)

    def call_InitializeProcThreadAttributeList(self, buffer, count, flags, size):
        assert (count, flags) == (1, 0)
        if buffer is None:
            size._obj.value, self.error = ATTRIBUTE_BYTES, 122  # ERROR_INSUFFICIENT_BUFFER
            return 0
        if size._obj.value < ATTRIBUTE_BYTES:
            self.error = 122
            return 0
        assert len(buffer) >= ATTRIBUTE_BYTES
        self.buffer = weakref.ref(buffer)
        return 1

    def call_UpdateProcThreadAttribute(self, buffer, flags, attribute, value, size, previous, returned):
        assert buffer is self.buffer()
        assert (flags, attribute, previous, returned) == (0, 0x20002, None, None)
        assert size == c.sizeof(value) == len(value) * c.sizeof(c.c_void_p)
        self.array = weakref.ref(value)
        return 1

    def call_CreateProcessW(self, _exe, _command, _process, _thread, inherit, flags, _env, _cwd, startup, info):
        extended = startup._obj
        assert self.array is not None, 'CreateProcessW was called without a handle list'
        assert self.array() is not None and self.buffer() is not None, 'released before CreateProcessW'
        assert extended.attributes == c.addressof(self.buffer())
        listed = tuple(self.array())
        assert all(self.inheritable[h] and h not in self.closed for h in listed)
        basic = extended.startup
        self.records.append({'inherit': inherit, 'flags': flags, 'cb': basic.cb, 'size': c.sizeof(extended),
                             'listed': listed, 'stdio': (basic.stdin, basic.stdout, basic.stderr)})
        info._obj.process, info._obj.thread, info._obj.pid = self.new(), self.new(), 42
        return 1

    def call_DeleteProcThreadAttributeList(self, buffer):
        assert buffer is self.buffer() and (self.array is None or self.array() is not None)

    def call_CreateJobObjectW(self, *_args):
        return self.new()

    def call_CloseHandle(self, handle):
        handle = getattr(handle, 'value', handle)
        assert handle in self.created and handle not in self.closed, f'foreign or double close: {handle}'
        self.closed.append(handle)
        return 1


def fake_native(monkeypatch, fail: str | None = None) -> Kernel:
    kernel = Kernel(fail)
    monkeypatch.setattr(c, 'WinDLL', lambda *_args, **_kwargs: kernel, raising=False)
    monkeypatch.setattr(c, 'WinError', lambda code: OSError(code, 'fake Win32 failure'), raising=False)
    monkeypatch.setattr(c, 'get_last_error', lambda: kernel.error, raising=False)

    def open_osfhandle(handle, _flags):
        kernel.count['open_osfhandle'] += 1
        if fail == f'open_osfhandle:{kernel.count["open_osfhandle"]}':
            raise OSError('fake CRT ownership failure')
        return handle

    class Stream(io.BytesIO):
        def __init__(self, handle, *_args, **_kwargs):
            super().__init__()
            self.handle = handle

        def close(self):
            if not self.closed:
                kernel.CloseHandle(self.handle)
            super().close()

    monkeypatch.setitem(sys.modules, 'msvcrt', SimpleNamespace(open_osfhandle=open_osfhandle))
    monkeypatch.setattr(jobs, 'os', SimpleNamespace(**{**vars(os), 'O_BINARY': 0, 'fdopen': Stream}))
    return kernel


@pytest.mark.parametrize('separate', [False, True], ids=['merged', 'separate'])
def test_child_inherits_exactly_its_stdio_handles(tmp_path, monkeypatch, separate):
    kernel = fake_native(monkeypatch)
    child = jobs._windows_process([PYTHON], tmp_path, {}, separate)
    [record] = kernel.records
    stdin, stdout, stderr = record['stdio']
    assert (stdout == stderr) is not separate
    # Windows rejects a repeated handle, so the merged pipe is listed once.
    assert record['listed'] == ((stdin, stdout, stderr) if separate else (stdin, stdout))
    assert record['inherit'] is True
    assert record['flags'] == 0x4 | 0x400 | 0x08000000 | 0x80000  # EXTENDED_STARTUPINFO_PRESENT
    assert record['cb'] == record['size']  # cb covers STARTUPINFOEXW, not only STARTUPINFOW
    assert kernel.count['InitializeProcThreadAttributeList'] == 2
    assert kernel.count['DeleteProcThreadAttributeList'] == 1
    assert kernel.calls.index('CreateProcessW') < kernel.calls.index('DeleteProcThreadAttributeList')
    child.stdout.close()
    if child.stderr:
        child.stderr.close()
    child.close()
    assert sorted(kernel.closed) == sorted(kernel.created)


@pytest.mark.parametrize('failure', [
    'CreatePipe:1', 'CreatePipe:2', 'SetHandleInformation:1', 'SetHandleInformation:2', 'CreateFileW',
    'InitializeProcThreadAttributeList:1', 'InitializeProcThreadAttributeList:2', 'UpdateProcThreadAttribute',
    'CreateProcessW', 'CreateJobObjectW', 'SetInformationJobObject', 'AssignProcessToJobObject', 'ResumeThread',
    'open_osfhandle:1', 'open_osfhandle:2',
])
def test_launch_failure_closes_owned_handles_and_starts_nothing_unrestricted(tmp_path, monkeypatch, failure):
    kernel = fake_native(monkeypatch, failure)
    with pytest.raises(OSError):
        jobs._windows_process([PYTHON], tmp_path, {}, True)
    assert sorted(kernel.closed) == sorted(kernel.created)
    assert not jobs._WINDOWS_SPAWN_LOCK.locked()
    # At most one attempt, and only with the list in place: there is no retry without the restriction.
    assert kernel.count['CreateProcessW'] <= 1
    if kernel.records:
        assert kernel.records[0]['listed'] and 'TerminateProcess' in kernel.calls
    # A sizing call that reports no size leaves a list that cannot be initialised.
    unlisted = failure.startswith(('InitializeProcThreadAttributeList', 'UpdateProcThreadAttribute'))
    initialised = (kernel.count['InitializeProcThreadAttributeList'] == 2
                   and not failure.startswith('InitializeProcThreadAttributeList'))
    assert kernel.count['DeleteProcThreadAttributeList'] == int(initialised)
    if unlisted:
        assert not kernel.count['CreateProcessW']
