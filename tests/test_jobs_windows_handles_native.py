"""Real Win32 handle inheritance (architecture.md "Windows child handle inheritance").

Skipped off Windows: only the hosted Windows CI job produces this evidence."""
from __future__ import annotations

import ctypes as c
import os
import struct
import sys
import threading
from ctypes import wintypes as w
from pathlib import Path

import pytest

from patchtrace import jobs

pytestmark = pytest.mark.skipif(os.name != 'nt', reason='native Windows handle inheritance')
PYTHON = str(Path(sys.executable).resolve())


@pytest.fixture
def kernel():
    native = c.WinDLL('kernel32', use_last_error=True)
    for name, args, result in [
        ('CreateEventW', [c.c_void_p, w.BOOL, w.BOOL, w.LPCWSTR], w.HANDLE),
        ('SetHandleInformation', [w.HANDLE, w.DWORD, w.DWORD], w.BOOL),
        ('WaitForSingleObject', [w.HANDLE, w.DWORD], w.DWORD),
        ('CloseHandle', [w.HANDLE], w.BOOL),
    ]:
        fn = getattr(native, name)
        fn.argtypes, fn.restype = args, result
    return native


def run(tmp_path, code, *, env=None, **kwargs):
    return jobs.run_process([PYTHON, '-c', code], cwd=tmp_path, env={**os.environ, **(env or {})},
                            cancel=threading.Event(), timeout_seconds=60, **kwargs)


def test_child_cannot_signal_an_unlisted_inheritable_parent_event(tmp_path, kernel):
    event = kernel.CreateEventW(None, True, False, None)
    assert event
    try:
        assert kernel.SetHandleInformation(event, 1, 1)  # HANDLE_FLAG_INHERIT
        code = '''import ctypes as c, os
from ctypes import wintypes as w
k = c.WinDLL('kernel32')
k.SetEvent.argtypes = [w.HANDLE]
k.SetEvent(int(os.environ['UNLISTED_HANDLE']))
print('done')
'''
        result = run(tmp_path, code, env={'UNLISTED_HANDLE': str(event)})
        assert (result.returncode, result.reason, result.log_tail.strip()) == (0, None, 'done')
        # The child may reuse the number for a handle of its own, so only the parent's object is evidence.
        assert kernel.WaitForSingleObject(event, 0) == 258  # WAIT_TIMEOUT: never signalled
    finally:
        assert kernel.CloseHandle(event)


@pytest.mark.parametrize('separate', [False, True], ids=['merged', 'separate'])
def test_listed_stdio_reaches_the_child(tmp_path, separate):
    code = 'import sys;print(len(sys.stdin.read()),flush=True);print("err",file=sys.stderr)'
    result = run(tmp_path, code, separate_streams=separate)
    assert (result.returncode, result.reason) == (0, None)
    assert result.log_tail.split() == (['0'] if separate else ['0', 'err'])
    assert result.stderr_tail.split() == (['err'] if separate else [])


class Kernel:
    """The real kernel32 with chosen functions replaced."""

    def __init__(self, real, **replaced):
        self.real, self.replaced = real, replaced

    def __getattr__(self, name):
        return self.replaced.get(name) or getattr(self.real, name)


def test_startup_structure_has_the_documented_win32_size(tmp_path, monkeypatch):
    real, sizes = c.WinDLL('kernel32', use_last_error=True), []

    class Spy:
        """Forward CreateProcessW, keeping the prototype the launcher assigns."""

        def __setattr__(self, name, value):
            setattr(real.CreateProcessW, name, value)

        def __call__(self, *args):
            sizes.append(args[8]._obj.startup.cb)
            return real.CreateProcessW(*args)

    spy = Spy()
    with monkeypatch.context() as patch:
        patch.setattr(c, 'WinDLL', lambda *_args, **_kwargs: Kernel(real, CreateProcessW=spy))
        assert run(tmp_path, 'pass').returncode == 0
    assert sizes == [112 if struct.calcsize('P') == 8 else 72]  # sizeof(STARTUPINFOEXW)


def test_a_refused_handle_list_starts_no_child(tmp_path, monkeypatch):
    real = c.WinDLL('kernel32', use_last_error=True)

    def refuse(*_args):
        c.set_last_error(87)
        return 0

    class Refused:
        def __setattr__(self, name, value):
            pass

        def __call__(self, *args):
            return refuse(*args)

    marker = tmp_path / 'must-not-run.txt'
    with monkeypatch.context() as patch:
        patch.setattr(c, 'WinDLL', lambda *_args, **_kwargs: Kernel(real, UpdateProcThreadAttribute=Refused()))
        with pytest.raises(OSError):
            run(tmp_path, f'import pathlib;pathlib.Path({str(marker)!r}).write_text("ran")')
    assert not marker.exists()
