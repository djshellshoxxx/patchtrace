"""An interrupted or timed-out evaluation stops its engine processes and is never credited. The engine is a synthetic
script that only writes a heartbeat; no target and no real rz-diff runs."""
from __future__ import annotations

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

from tools.calibration.tier_r import contracts as C
from tools.calibration.tier_r import evaluate as E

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


def _grew(beats: Path, settle: float = 0.5) -> int:
    """Bytes the heartbeats gained in `settle` seconds; every engine that still runs adds some."""
    sizes = sum(f.stat().st_size for f in beats.iterdir())
    time.sleep(settle)
    return sum(f.stat().st_size for f in beats.iterdir()) - sizes


@posix_only
@pytest.mark.parametrize(('sig', 'jobs'), [('SIGINT', 4), ('SIGTERM', 4), ('SIGTERM', 1)])
def test_a_signal_stops_the_evaluate_command_and_its_engines(tmp_path, sig, jobs):
    store, (script, beats) = _store(tmp_path), _slow_rz(tmp_path)
    (store / 'labels').mkdir()
    for name in ('p0', 'p1', 'p2', 'p3'):
        doc = C.finalize_labels(LABELS.model_dump(mode='json') | {'pair_id': f'syn-{name}', 'digest_sha256': '0' * 64})
        (store / 'labels' / f'syn-{name}.json').write_bytes(C.dump_json(doc))
    scratch = tmp_path / 'tmp'
    scratch.mkdir()
    env = {**os.environ, 'PYTHONPATH': str(ROOT / 'src'), 'TMPDIR': str(scratch)}
    child = subprocess.Popen([sys.executable, '-m', 'tools.calibration.tier_r', 'evaluate', '--store', str(store), '--engines',
                              'rz-diff', '--rz-diff', str(script), '--jobs', str(jobs)], cwd=ROOT, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        assert wait_for(lambda: len(list(beats.iterdir())) == jobs, timeout=30)
        child.send_signal(getattr(signal, sig))
        out, _ = child.communicate(timeout=BOUND)
        assert child.returncode not in (0, 1, 3) and out == b''
        assert _grew(beats) == 0
        assert not list((store).glob('reports/*')), 'an interrupted evaluation has no report'
        assert not list(scratch.glob('patchtrace-engine-*'))
    finally:
        child.kill()
        child.communicate()
