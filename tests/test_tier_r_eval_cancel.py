"""An interrupted or timed-out evaluation stops its engine processes and is never credited. The engine is a synthetic
script that only writes a heartbeat; no target and no real rz-diff runs."""
from __future__ import annotations

import json
import os
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from liveness_support import heartbeat_code, wait_for
from test_evalcore_report import _many, _output
from test_tier_r_eval_engines import LABELS, _store, posix_only
from test_tier_r_shard_outcomes import one_case_plan

from tools.calibration.tier_r import contracts as C
from tools.calibration.tier_r import evaluate as E
from tools.calibration.tier_r import shard as S
from tools.calibration.tier_r import toolchain as T

ROOT = Path(__file__).resolve().parents[1]
BOUND = 15.0        # far above a loaded machine's cancel latency, far below the 20 s heartbeat and the 1800 s pair deadline


class _Waiting:
    """Every pair waits for the shared cancel event, except the first one when `first` gives its answer."""
    engine = 'rz-diff'

    def __init__(self, first):
        self.first, self.cancel = first, threading.Event()
        self.started, self.released = threading.Semaphore(0), []

    def __call__(self, labels, symbols):
        if labels.pair_id.endswith('0'):
            for _ in range(2):
                assert self.started.acquire(timeout=BOUND)
            return self.first()
        self.started.release()
        self.released.append(self.cancel.wait(30))
        return _output('rz-diff')


def _interrupt(*_):
    raise KeyboardInterrupt


@pytest.mark.parametrize('where', ['waiting', 'consumer'])
def test_an_interrupt_cancels_the_running_pairs(tmp_path, monkeypatch, where):
    """Ctrl-C reaches the consumer while it waits for a pair, or while it scores and retains one."""
    if where == 'consumer':
        monkeypatch.setattr(E.OS.OutputStore, 'write', _interrupt)
    provider = _Waiting(_interrupt if where == 'waiting' else lambda: _output('rz-diff'))
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        E.evaluate(_many(3), [provider], b_count=20, output_dir=tmp_path / 'outputs', jobs=3)
    assert provider.released == [True, True] and time.monotonic() - started < BOUND


def test_a_finished_evaluation_does_not_cancel_its_provider():
    provider = _Waiting(lambda: _output('rz-diff'))
    for _ in range(2):
        provider.started.release()
    E.evaluate(_many(1), [provider], b_count=20, jobs=2)
    assert not provider.cancel.is_set()


def _slow_rz(folder: Path) -> tuple[Path, Path]:
    """(script, beat folder): each run appends to its own heartbeat file for up to 20 seconds."""
    beats, script = folder / 'beats', folder / 'rz-diff'
    beats.mkdir()
    code = heartbeat_code(Path('BEAT')).replace(repr('BEAT'), f'{str(beats)!r}+"/"+str(os.getpid())')
    script.write_text(f'#!{sys.executable}\nimport os, sys\nif sys.argv[1:] == ["-v"]:\n'
                      f'    print("rz-diff 0.9.1 (synthetic fake)"); sys.exit(0)\n{code}', encoding='utf-8')
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script, beats


TIER_R, KNOWN_ANSWER = ('tools.calibration.tier_r',), ('tools.calibration.corpus', 'known-answer')


def _evaluate_command(folder: Path, jobs: int, entry=TIER_R):
    """(the real evaluate command and its environment), (beat folder, store, scratch folder) for four slow pairs."""
    store, (script, beats), scratch = _store(folder), _slow_rz(folder), folder / 'tmp'
    scratch.mkdir()
    (store / 'labels').mkdir()
    for name in ('p0', 'p1', 'p2', 'p3'):
        doc = C.finalize_labels(LABELS.model_dump(mode='json') | {'pair_id': f'syn-{name}', 'digest_sha256': '0' * 64})
        (store / 'labels' / f'syn-{name}.json').write_bytes(C.dump_json(doc))
    argv = [sys.executable, '-m', *entry, 'evaluate', '--store', str(store), '--engines', 'rz-diff',
            '--rz-diff', str(script), '--jobs', str(jobs)]
    return (argv, {**os.environ, 'PYTHONPATH': str(ROOT / 'src'), 'TMPDIR': str(scratch)}), (beats, store, scratch)


def _left_nothing(store: Path, scratch: Path) -> None:
    assert not list(store.glob('reports/*')), 'a stopped evaluation has no report'
    assert not list(scratch.glob('patchtrace-engine-*'))


def _grew(beats: Path, settle: float = 0.5) -> int:
    """Bytes the heartbeats gained in `settle` seconds; every engine that still runs adds some."""
    sizes = sum(f.stat().st_size for f in beats.iterdir())
    time.sleep(settle)
    return sum(f.stat().st_size for f in beats.iterdir()) - sizes


@posix_only
@pytest.mark.parametrize(('sig', 'jobs', 'entry'), [
    ('SIGINT', 4, TIER_R), ('SIGTERM', 4, TIER_R), ('SIGTERM', 1, TIER_R), ('SIGTERM', 4, KNOWN_ANSWER)],
    ids=['ctrl-c', 'sigterm', 'one-job', 'known-answer'])
def test_a_signal_stops_the_evaluate_command_and_its_engines(tmp_path, sig, jobs, entry):
    """Both documented entries of the command (SPEC-32 s12) end in the same way."""
    (argv, env), (beats, store, scratch) = _evaluate_command(tmp_path, jobs, entry)
    child = subprocess.Popen(argv, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert wait_for(lambda: len(list(beats.iterdir())) == jobs, timeout=30)
        child.send_signal(getattr(signal, sig))
        out, _ = child.communicate(timeout=BOUND)
        assert child.returncode not in (0, 1, 3) and out == b''
        assert _grew(beats) == 0
        _left_nothing(store, scratch)
    finally:
        child.kill()
        child.communicate()


SHARD = '''
import shutil, sys
from pathlib import Path
from tools.calibration.tier_r import shard as S
real = S.default_runner
def runner(argv, timeout, env):
    if argv[3] == "evaluate":
        return real(argv, timeout, env)
    shutil.copytree(sys.argv[1], Path(env["PATCHTRACE_CALIB_ROOT"], "known-answer"))
    return 0, '{"status":"ok"}', None
S.default_runner = runner
sys.exit(S.main(sys.argv[2:]))
'''


@posix_only
@pytest.mark.parametrize('whole_group', [False, True], ids=['shard', 'group'])
def test_a_terminated_shard_stops_its_evaluation_and_writes_no_file(tmp_path, whole_group):
    """Only the build of the four pairs is constructed; the evaluation and its engines are processes of the shard. A signal
    to the whole group (`timeout` sends one) reaches the evaluation twice: from outside, and from the shard."""
    (_, env), (beats, store, scratch) = _evaluate_command(tmp_path, 1)
    env = {k: v for k, v in env.items() if k not in ('TMPDIR', 'PATCHTRACE_TIER_R_NO_EVAL')}
    env |= {'TMP': str(scratch), 'RZ_DIFF': str(tmp_path / 'rz-diff')}
    plan, out = tmp_path / 'plan.json', tmp_path / 'out'
    plan.write_text(json.dumps(one_case_plan()), encoding='utf-8')
    child = subprocess.Popen([sys.executable, '-c', SHARD, str(store), 'run-shard', '--plan', str(plan), '--shard', '0',
                              '--out', str(out)], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             start_new_session=True)
    try:
        assert wait_for(lambda: len(list(beats.iterdir())) == max(1, min(4, os.cpu_count() or 1)), timeout=60)
        os.killpg(child.pid, signal.SIGTERM) if whole_group else child.terminate()
        stdout, _ = child.communicate(timeout=S.STOP_GRACE + 2 * BOUND)
        assert child.returncode == 128 + signal.SIGTERM and stdout == b''
        assert _grew(beats) == 0
        assert not list(scratch.iterdir()) and not out.exists()
    finally:
        child.kill()
        child.communicate()


def test_a_second_stop_request_does_not_interrupt_the_clean_up():
    before = signal.getsignal(signal.SIGTERM)
    cleaned = []

    @T.exits_on_sigterm()
    def command():
        try:
            signal.raise_signal(signal.SIGTERM)
        finally:
            signal.raise_signal(signal.SIGTERM)
            cleaned.append(True)

    with pytest.raises(SystemExit) as stopped:
        command()
    assert stopped.value.code == 128 + signal.SIGTERM and cleaned == [True]
    assert signal.getsignal(signal.SIGTERM) is before
    thread = threading.Thread(target=T.exits_on_sigterm()(lambda: cleaned.append(signal.getsignal(signal.SIGTERM))))
    thread.start()
    thread.join()
    assert cleaned == [True, before], 'only the main thread may set a handler; elsewhere the command just runs'


def _timed_out(argv, env, beats: Path):
    """The shard runner's answer for a command whose budget ends after its engines started (a slow machine gets more)."""
    for budget in (4, 12, 40):
        result = S.default_runner(argv, budget, env)
        if list(beats.iterdir()):
            return budget, result
    raise AssertionError('the engines never started')


@posix_only
def test_a_timed_out_evaluation_leaves_no_engine_and_no_report(tmp_path):
    (argv, env), (beats, store, scratch) = _evaluate_command(tmp_path, 4)
    budget, (rc, out, reason, _) = _timed_out(argv, env, beats)
    assert (rc, out, reason) == (None, '', f'timeout after {budget}s')
    assert _grew(beats) == 0
    _left_nothing(store, scratch)


NESTED = '''
import os, signal, sys, threading
from pathlib import Path
from patchtrace.jobs import run_process
if sys.argv[1] == "ignores":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
def engine(name):
    run_process([sys.executable, "-c", Path(sys.argv[2], name).read_text()], cwd=Path(sys.argv[2]), env=dict(os.environ),
                cancel=threading.Event(), timeout_seconds=60)
print("started", file=sys.stderr, flush=True)
threads = [threading.Thread(target=engine, args=(name,)) for name in ("a.py", "b.py")]
[t.start() for t in threads]
[t.join() for t in threads]
'''


@pytest.mark.skipif(not sys.platform.startswith(('linux', 'win')), reason='descendants are listed through /proc or a job')
def test_a_command_that_ignores_the_stop_request_is_killed_with_its_engines(tmp_path, monkeypatch):
    """The same containment `run_process` gives each engine (own session, or nested job) must not hide it from the shard."""
    monkeypatch.setattr(S, 'STOP_GRACE', 1.0, raising=False)
    beats = tmp_path / 'beats'
    beats.mkdir()
    for name in ('a', 'b'):
        (tmp_path / f'{name}.py').write_text(heartbeat_code(beats / name), encoding='utf-8')
    env = {**os.environ, 'PYTHONPATH': str(ROOT / 'src')}
    started = time.monotonic()
    budget, (rc, out, reason, err) = _timed_out([sys.executable, '-c', NESTED, 'ignores', str(tmp_path)], env, beats)
    assert (rc, out, reason) == (None, '', f'timeout after {budget}s') and err.strip() == 'started'
    assert _grew(beats) == 0 and time.monotonic() - started < 60


@posix_only
@pytest.mark.parametrize('moment', ['while-it-may-end-well', 'while-it-is-frozen'])
def test_a_stop_request_during_the_stop_of_a_command_still_kills_it(monkeypatch, moment):
    """The runner waits for the command when it unwinds, so a command that survives would hold it for as long as it lives."""
    monkeypatch.setattr(S, 'STOP_GRACE', 40.0 if moment == 'while-it-may-end-well' else 0.5)
    children, timers, terminate, listed = [], [], subprocess.Popen.terminate, S._children

    def later(seconds, action):
        timers.append(threading.Timer(seconds, action))
        timers[-1].start()

    def stop(child):
        children.append(child)
        terminate(child)
        later(25, child.kill)       # so that a runner which waits for ever fails the test instead
        if moment == 'while-it-may-end-well':
            later(0.5, lambda: os.kill(os.getpid(), signal.SIGTERM))

    def children_of(pid):
        if moment == 'while-it-is-frozen':
            signal.raise_signal(signal.SIGTERM)
        return listed(pid)
    monkeypatch.setattr(subprocess.Popen, 'terminate', stop)
    monkeypatch.setattr(S, '_children', children_of)
    code = 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print(1, flush=True); time.sleep(60)'
    before, started = signal.getsignal(signal.SIGTERM), time.monotonic()
    try:
        with pytest.raises(SystemExit), T.exits_on_sigterm():
            S.default_runner([sys.executable, '-c', code], 2, dict(os.environ))
        assert time.monotonic() - started < BOUND and children[0].returncode == -signal.SIGKILL
    finally:
        for timer in timers:
            timer.cancel()
    assert signal.getsignal(signal.SIGTERM) is before


@posix_only
def test_a_stop_request_during_the_start_of_a_command_does_not_lose_it(monkeypatch):
    """The signal can arrive when only the operating system knows the new process."""
    children, spawn = [], subprocess.Popen

    def interrupted(*args, **kwargs):
        children.append(spawn(*args, **kwargs))
        signal.raise_signal(signal.SIGTERM)
        return children[0]
    monkeypatch.setattr(S.subprocess, 'Popen', interrupted)
    try:
        with pytest.raises(SystemExit), T.exits_on_sigterm():
            S.default_runner([sys.executable, '-c', 'import time; time.sleep(60)'], 30, dict(os.environ))
        assert children[0].returncode is not None and children[0].stdout.closed and children[0].stderr.closed
    finally:
        children[0].kill()
        children[0].wait()


SURVIVOR = '''
import subprocess, sys, time
print("said", file=sys.stderr, flush=True)
subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"], start_new_session=True)
time.sleep(float(sys.argv[1]))
'''


@posix_only
@pytest.mark.parametrize('lives', ['60', '0'], ids=['ends-on-the-stop-request', 'ended-before'])
def test_a_command_that_is_gone_while_a_descendant_holds_its_pipes_is_a_timeout(monkeypatch, lives):
    """The runner reaps the command while it still waits for the end of its output; that must not raise."""
    monkeypatch.setattr(S, 'STOP_GRACE', 1.0)
    started = time.monotonic()
    rc, out, reason, err = S.default_runner([sys.executable, '-c', SURVIVOR, lives], 3, dict(os.environ))
    assert (rc, out, reason) == (None, '', 'timeout after 3s') and err.strip() == 'said'
    assert time.monotonic() - started < BOUND


def test_the_contained_runner_answers_like_the_other_one(tmp_path):
    """Windows runs shard commands in a job object through `run_process`; its answers must have the same shape."""
    env = {**os.environ, 'PYTHONPATH': str(ROOT / 'src')}
    code = 'import sys; print("out"); print("err", file=sys.stderr); sys.exit(3)'
    for run in (S.default_runner, S._run_in_job):
        rc, out, reason, err = run([sys.executable, '-c', code], 60, env)
        assert (rc, out.strip(), reason, err.strip()) == (3, 'out', None, 'err')
        rc, out, reason, err = run([sys.executable, '-c', 'import time; print("part", flush=True); time.sleep(60)'], 1, env)
        assert (rc, out, reason, err) == (None, '', 'timeout after 1s', '')
        rc, out, reason, err = run([str(tmp_path / 'missing')], 5, env)
        assert (rc, out, err) == (127, '', '') and reason.startswith('cannot start: ')


@pytest.mark.parametrize('rc', [None, -signal.SIGTERM, 128 + signal.SIGTERM, 137, 2])
def test_a_stopped_evaluation_is_not_credited_even_when_it_printed_its_result(monkeypatch, rc):
    """The document may be complete before the command dies; its report is still not the result of a finished run."""
    monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)
    report = E.evaluate(_many(1), [E.StaticProvider('rz-diff', {'synergy-1-n0': _output('rz-diff')})], b_count=20)
    answer = {'command': 'evaluate', 'status': 'ok', 'report': report}

    def runner(argv, timeout, env):
        if argv[3] == 'evaluate':
            return rc, json.dumps(answer), 'timeout after 5s' if rc is None else None
        return 0, '{"status":"ok"}', None

    doc = S.run_shard(one_case_plan(), 0, runner=runner, log=lambda _: None)
    row = next(c for c in doc['cases'] if c['id'] == 'evaluate:rz-diff')
    assert row['status'] == ('timeout' if rc is None else 'failed') and doc['reports'] == []
    merged, prov = S.merge([doc])
    assert merged['pairs'] == [] and prov['failing_cases'] == ['evaluate:rz-diff']
