"""SIGTERM and SIGHUP take the Ctrl+C cancellation path (docs/specs/cli-umbrella.md section 4.1).

The children are Python scripts that only sleep, standing in for the engines; no target binary is ever run. Every
child leaves a marker named after its pid and also exits by itself when the test ends, so a failing test cannot
leave processes behind.
"""
from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fake_exe import make_fake_exe
from intel_tools_support import fake_engine
from test_compare_cli import new_project, runs_of
from test_jobs import fake_runtime  # noqa: F401  (fixture reuse: never real Ghidra)
from test_nway_series import builds  # noqa: F401

from patchtrace import cli
from patchtrace.service import ProjectService

pytestmark = pytest.mark.skipif(os.name != 'posix', reason='POSIX signals; Windows behaviour is unchanged')

SRC = Path(cli.__file__).resolve().parents[1]
CHILD_LIFETIME = 60  # backstop only; also the --timeout used, so an orphan outlives every assertion

# The real CLI entry point with the backend's `-m ghidriff` redirected to the sleeping script.
FAKE_BACKEND_DRIVER = """import signal, sys
from patchtrace import backend, cli
script, ignore_sigint = sys.argv.pop(1), sys.argv.pop(1)
if ignore_sigint == 'yes':
    signal.signal(signal.SIGINT, signal.SIG_IGN)
backend._probe_backend = lambda *_: {'python': '3.12.0', 'ghidriff': 'fake-test-only',
                                     'pyghidra': 'fake-test-only', 'available': True}
real = backend.run_process
def run_fake(argv, **kwargs):
    if '-m' in argv and argv[argv.index('-m') + 1] == 'ghidriff':
        index = argv.index('-m')
        argv = [*argv[:index], script, *argv[index + 2:]]
    return real(argv, **kwargs)
backend.run_process = run_fake
sys.exit(cli.main(sys.argv[1:]))
"""


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


class Harness:
    def __init__(self, tmp: Path):
        self.tmp, self.marks, self.stop = tmp, tmp / 'children', tmp / 'stop'
        self.marks.mkdir()
        self.parents: list[subprocess.Popen] = []
        self.stderr = tmp / 'stderr.txt'
        self.stdout = tmp / 'stdout.txt'

    def sleeper(self) -> str:
        return ('import os, pathlib, time\n'
                f'pathlib.Path({str(self.marks)!r}, str(os.getpid())).touch()\n'
                f'end = time.monotonic() + {CHILD_LIFETIME}\n'
                f'while time.monotonic() < end and not os.path.exists({str(self.stop)!r}):\n'
                '    time.sleep(0.05)\n')

    def children(self) -> list[int]:
        return [int(mark.name) for mark in self.marks.iterdir()]

    def interrupt(self, argv: list, signum: int, *, hang_up: bool = False) -> int:
        """Start the CLI, wait for a sleeping child, signal only the parent and require that no child survives.
        With `hang_up` the output is a terminal that is closed before the signal, so every later write fails."""
        env = dict(os.environ, PYTHONPATH=str(SRC))
        with self.stdout.open('wb') as out, self.stderr.open('wb') as err:
            master = None
            if hang_up:
                master, slave = os.openpty()  # not the parent's controlling terminal: the kernel sends no signal
            try:
                parent = subprocess.Popen(
                    [sys.executable, *map(str, argv)], env=env, stdout=slave if hang_up else out,
                    stderr=slave if hang_up else err, stdin=subprocess.DEVNULL,
                    # pytest itself may run with these ignored (nohup, background job)
                    preexec_fn=lambda: [signal.signal(s, signal.SIG_DFL) for s in (signal.SIGTERM, signal.SIGHUP)])
            finally:
                if hang_up:
                    os.close(slave)
        self.parents.append(parent)
        deadline = time.monotonic() + 30
        while not self.children():
            assert parent.poll() is None and time.monotonic() < deadline, self.stderr.read_text()
            time.sleep(0.02)
        if master is not None:
            os.close(master)
        parent.send_signal(signum)
        code = parent.wait(timeout=30)
        deadline = time.monotonic() + 5
        while any(map(alive, self.children())) and time.monotonic() < deadline:
            time.sleep(0.02)
        orphans = [pid for pid in self.children() if alive(pid)]
        assert not orphans, f'parent exited {code} and orphaned {orphans}; stderr: {self.stderr.read_text()}'
        for mark in self.marks.iterdir():
            mark.unlink()  # confirmed dead: cleanup must not signal a recycled pid
        return code

    def close(self) -> None:
        self.stop.touch()
        for parent in self.parents:
            if parent.poll() is None:
                parent.kill()
                parent.wait(timeout=10)
        for pid in self.children():
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(pid, signal.SIGKILL)


@pytest.fixture
def harness(tmp_path):
    made = Harness(tmp_path)
    try:
        yield made
    finally:
        made.close()


def fake_backend_argv(harness, fake_runtime, ignore_sigint='no'):  # noqa: F811
    tmp, package, _, config = fake_runtime
    script = package / '__main__.py'
    script.write_text(harness.sleeper())
    driver = tmp / 'driver.py'
    driver.write_text(FAKE_BACKEND_DRIVER)
    return ([driver, script, ignore_sigint],
            ['--python', config.python_executable, '--ghidra-dir', config.ghidra_dir,
             '--timeout', CHILD_LIFETIME])


@pytest.mark.parametrize('ignore_sigint', ['no', 'yes'])
@pytest.mark.parametrize('signum', [signal.SIGTERM, getattr(signal, 'SIGHUP', None)])
def test_compare_is_cancelled_and_recorded(harness, fake_runtime, signum, ignore_sigint):  # noqa: F811
    """A verb with its own SIGINT handler: same outcome as the first Ctrl+C."""
    root = new_project(harness.tmp)
    prefix, flags = fake_backend_argv(harness, fake_runtime, ignore_sigint)
    assert harness.interrupt([*prefix, 'compare', root, *flags, '--json'], signum) == 5
    assert '"status": "cancelled"' in harness.stdout.read_text()
    assert [run.status for run in runs_of(root).runs] == ['cancelled']


@pytest.mark.parametrize('output', [[], ['--json']], ids=['text', 'json'])
@pytest.mark.parametrize('signum', [signal.SIGTERM, getattr(signal, 'SIGHUP', None)])
def test_compare_on_a_closed_terminal_is_still_cancelled(harness, fake_runtime, signum, output):  # noqa: F811
    root = new_project(harness.tmp)
    prefix, flags = fake_backend_argv(harness, fake_runtime)
    assert harness.interrupt([*prefix, 'compare', root, *flags, *output], signum, hang_up=True) == 5
    assert [run.status for run in runs_of(root).runs] == ['cancelled']


@pytest.mark.parametrize('output', [[], ['--json']], ids=['text', 'json'])
def test_interrupted_verb_on_a_closed_terminal_is_still_cancelled(harness, output):
    service = ProjectService.sample(harness.tmp / 'case')
    root = service.root
    service.close()
    exe = fake_engine(harness.tmp / 'bin', 'capa', run_body=harness.sleeper())
    argv = ['-m', 'patchtrace', 'intel-tools', 'run', root, '--engines', 'capa', '--capa', exe,
            '--capa-accept-untested', '--timeout', CHILD_LIFETIME, *output]
    assert harness.interrupt(argv, signal.SIGHUP, hang_up=True) == 5


def test_series_run_is_cancelled(harness, fake_runtime, builds):  # noqa: F811
    """A verb without a handler of its own: the KeyboardInterrupt path."""
    prefix, flags = fake_backend_argv(harness, fake_runtime)
    argv = [*prefix, 'series', 'create', '--builds', *builds[:3], '--root', harness.tmp / 'series', '--run', *flags]
    assert harness.interrupt(argv, signal.SIGTERM) == 5


def test_secondary_run_engine_thread_is_cancelled(harness):
    service = ProjectService.sample(harness.tmp / 'case')
    root = service.root
    service.close()
    source = ("import sys\nif sys.argv[1:] == ['-v']:\n    print('rz-diff 0.9.1')\n    sys.exit(0)\n"
              + harness.sleeper())
    exe = make_fake_exe(harness.tmp / 'bin', 'rz-diff', source)
    argv = ['-m', 'patchtrace', 'secondary', 'run', root, '--engine', 'rz-diff', '--rz-diff', exe,
            '--timeout', CHILD_LIFETIME]
    assert harness.interrupt(argv, signal.SIGTERM) == 5


def test_intel_tools_run_pool_is_cancelled(harness):
    """This pool never sets the cancel event itself, so the signal has to."""
    service = ProjectService.sample(harness.tmp / 'case')
    root = service.root
    service.close()
    exe = fake_engine(harness.tmp / 'bin', 'capa', run_body=harness.sleeper())
    argv = ['-m', 'patchtrace', 'intel-tools', 'run', root, '--engines', 'capa', '--capa', exe,
            '--capa-accept-untested', '--timeout', CHILD_LIFETIME]
    assert harness.interrupt(argv, signal.SIGHUP) == 5


# --- disposition handling (in process) ----------------------------------------------------------------------

SIGNALS = (signal.SIGTERM, getattr(signal, 'SIGHUP', signal.SIGTERM))


@pytest.fixture
def default_signals():
    previous = {s: signal.getsignal(s) for s in SIGNALS}
    for s in SIGNALS:
        signal.signal(s, signal.SIG_DFL)
    yield
    for s, handler in previous.items():
        signal.signal(s, handler)


def dispositions():
    return [signal.getsignal(s) for s in SIGNALS]


def run_verb(monkeypatch, tmp_path, verb, argv=None):
    monkeypatch.setitem(cli.HANDLERS, 'cache', verb)
    return cli.main(argv or ['cache', 'status', '--cache-dir', str(tmp_path)])


def test_handlers_are_installed_for_the_run_and_restored(default_signals, monkeypatch, tmp_path):
    seen = []
    assert run_verb(monkeypatch, tmp_path, lambda args, cancel: seen.extend(dispositions()) or 0) == 0
    assert all(map(callable, seen)) and dispositions() == [signal.SIG_DFL] * 2


def test_later_signals_do_not_interrupt_cleanup(default_signals, monkeypatch, tmp_path):
    cleaned = []

    def verb(args, cancel):
        assert all(map(callable, dispositions()))  # never raise a signal that would end the test run
        try:
            signal.raise_signal(signal.SIGTERM)
        finally:
            signal.raise_signal(signal.SIGHUP)
            signal.raise_signal(signal.SIGTERM)
            cleaned.append(cancel.wait(5))

    assert run_verb(monkeypatch, tmp_path, verb) == 5
    assert cleaned == [True] and dispositions() == [signal.SIG_DFL] * 2


def test_ignored_and_foreign_handlers_are_left_alone(default_signals, monkeypatch, tmp_path):
    def foreign(signum, frame):
        pass

    signal.signal(signal.SIGHUP, signal.SIG_IGN)  # nohup
    signal.signal(signal.SIGTERM, foreign)
    seen = []
    assert run_verb(monkeypatch, tmp_path, lambda args, cancel: seen.extend(dispositions()) or 0) == 0
    assert seen == [foreign, signal.SIG_IGN] == dispositions()


def test_nothing_is_installed_off_the_main_thread(default_signals, monkeypatch, tmp_path):
    seen, codes = [], []
    thread = threading.Thread(target=lambda: codes.append(
        run_verb(monkeypatch, tmp_path, lambda args, cancel: seen.extend(dispositions()) or 0)))
    thread.start()
    thread.join(timeout=30)
    assert codes == [0] and seen == [signal.SIG_DFL] * 2


def test_hidden_workers_keep_the_default_disposition(default_signals, monkeypatch, tmp_path):
    seen = []
    monkeypatch.setitem(cli.HANDLERS, 'secondary', lambda args, cancel: seen.extend(dispositions()) or 0)
    assert cli.main(['secondary', '_binexport-worker', '--request', str(tmp_path / 'req.json')]) == 0
    assert seen == [signal.SIG_DFL] * 2


class Gone:
    """A stream whose terminal has been closed."""
    def write(self, _text):
        raise OSError(5, 'Input/output error')

    def flush(self):
        raise OSError(5, 'Input/output error')


@pytest.mark.parametrize('cancelled,code', [(True, 5), (False, 3)])
def test_output_error_is_cancellation_only_after_a_cancel(monkeypatch, tmp_path, cancelled, code):
    def verb(args, cancel):
        if cancelled:
            cancel.set()
        monkeypatch.setattr(sys, 'stdout', Gone())
        monkeypatch.setattr(sys, 'stderr', Gone())
        print('result')
        return 0

    assert run_verb(monkeypatch, tmp_path, verb) == code


# A stream that still holds unwritten text makes the interpreter's last flush fail: exit 120 instead of 5.
# Whether a failed write stays buffered differs between Python builds, so the dead pipe is made here.
_DEAD_STREAMS = '''
import os, sys
from patchtrace import cli
def verb(args, cancel):
    read, write = os.pipe()  # swapped in here: main() has already configured the streams
    os.close(read)
    os.dup2(write, 1)
    os.dup2(write, 2)
    cancel.set()
    sys.stdout.write('unwritten')
    sys.stderr.write('unwritten')
    return cli.CANCELLED
cli.HANDLERS['cache'] = verb
sys.exit(cli.main(['cache', 'status', '--cache-dir', '.']))
'''


def test_text_left_for_a_dead_stream_does_not_replace_the_cancel_code():
    # buffered on purpose: an unbuffered child fails in write() and never reaches the shutdown flush
    env = {k: v for k, v in _child_env().items() if k != 'PYTHONUNBUFFERED'}
    done = subprocess.run([sys.executable, '-c', _DEAD_STREAMS], env=env, capture_output=True, timeout=60)
    assert done.returncode == cli.CANCELLED


def _child_env():
    return os.environ | {'PYTHONPATH': str(Path(cli.__file__).parents[1])}
