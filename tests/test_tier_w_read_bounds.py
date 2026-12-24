"""Tier W document reads stay inside the caller's byte cap on the opened file, not on an earlier stat (SPEC-33 s2)."""
from __future__ import annotations

import os
import threading
from pathlib import Path

import pytest

from tools.calibration.tier_w import paths


def after_first_stat(monkeypatch, change):
    """Run `change` right after the reader's first size check, whichever stat call performs it."""
    done = []

    def hook(real):
        def call(*args, **kwargs):
            info = real(*args, **kwargs)
            if not done:
                done.append(True)
                change()
            return info
        return call

    monkeypatch.setattr(Path, 'stat', hook(Path.stat))
    monkeypatch.setattr(os, 'fstat', hook(os.fstat))
    return done


@pytest.mark.skipif(not hasattr(os, 'mkfifo'), reason='needs POSIX named pipes')
def test_fifo_is_refused_without_waiting_for_a_writer(tmp_path):
    fifo = tmp_path / 'input.json'
    os.mkfifo(fifo)
    outcome = []

    def read():
        try:
            outcome.append(paths.read_bytes(fifo, 100))
        except paths.TierWError as exc:
            outcome.append(exc.code)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    reader.join(5)
    blocked = reader.is_alive()
    if blocked:                                         # release the reader so the failure does not leak a thread
        os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        reader.join(5)
    assert not blocked, 'read_bytes waited for a FIFO writer'
    assert outcome == ['PT-TIERW-INPUT']


def test_growth_after_the_size_check_is_refused(tmp_path, monkeypatch):
    path = tmp_path / 'input.json'
    path.write_bytes(b'{}')

    def grow():
        with path.open('ab') as out:
            out.write(b'x' * 128)

    done = after_first_stat(monkeypatch, grow)
    with pytest.raises(paths.TierWError) as caught:
        paths.read_bytes(path, 64)
    assert done and caught.value.code == 'PT-TIERW-LIMIT'


@pytest.mark.parametrize('new', [b'{"a": 1}  ', b'{'], ids=['grown-within-cap', 'truncated'])
def test_file_changed_while_it_is_read_is_refused(tmp_path, monkeypatch, new):
    path = tmp_path / 'input.json'
    path.write_bytes(b'{"a": 1}')
    done = after_first_stat(monkeypatch, lambda: path.write_bytes(new))
    with pytest.raises(paths.TierWError, match='changed while it was read') as caught:
        paths.read_bytes(path, 64)
    assert done and caught.value.code == 'PT-TIERW-INPUT'


def test_directory_and_missing_file_are_typed_input_errors(tmp_path):
    for path in (tmp_path, tmp_path / 'absent.json'):
        with pytest.raises(paths.TierWError) as caught:
            paths.read_bytes(path, 1 << 20)
        assert caught.value.code == 'PT-TIERW-INPUT'


def test_empty_file_exact_limit_and_multi_block_file(tmp_path):
    path = tmp_path / 'input.bin'
    path.write_bytes(b'')
    assert paths.read_bytes(path, 0) == b''
    data = os.urandom(200_000)
    path.write_bytes(data)
    assert paths.read_bytes(path, len(data)) == data
    with pytest.raises(paths.TierWError, match='200000 bytes') as caught:
        paths.read_bytes(path, len(data) - 1)
    assert caught.value.code == 'PT-TIERW-LIMIT'
