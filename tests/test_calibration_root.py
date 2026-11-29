"""Calibration root selection and CLI imports with no Windows home directory."""
from __future__ import annotations

import importlib.util
import json
import ntpath
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.calibration.tier_r import shard  # noqa: E402

HOME_KEYS = ('HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH')


def fresh_corpus():
    spec = importlib.util.spec_from_file_location('tools.calibration._root_probe',
                                                ROOT / 'tools/calibration/corpus.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize('name', ['scratch', 'spaced Unicode é root'])
def test_explicit_root_needs_no_home_lookup(tmp_path, monkeypatch, name):
    def no_home_lookup(*_args):
        raise AssertionError('an explicit root must not inspect the home directory')

    monkeypatch.setattr(Path, 'home', no_home_lookup)
    monkeypatch.setattr(os.path, 'expanduser', no_home_lookup)
    corpus = fresh_corpus()
    selected = tmp_path / name
    assert corpus.calib_root({corpus.ROOT_ENV: str(selected)}) == selected.resolve()
    assert not selected.exists()


def test_default_root_expands_the_current_home_only_when_requested(tmp_path, monkeypatch):
    corpus = fresh_corpus()
    selected_home = tmp_path / 'home with spaces'
    monkeypatch.setenv('HOME', str(selected_home))
    monkeypatch.setenv('USERPROFILE', str(selected_home))
    expected = selected_home / '.patchtrace-calibration'
    assert corpus.calib_root({}) == expected.resolve()
    assert corpus.calib_root({corpus.ROOT_ENV: ''}) == expected.resolve()
    assert not expected.exists()


def test_explicit_tilde_root_still_expands(tmp_path, monkeypatch):
    selected_home = tmp_path / 'home'
    monkeypatch.setenv('HOME', str(selected_home))
    monkeypatch.setenv('USERPROFILE', str(selected_home))
    corpus = fresh_corpus()
    assert corpus.calib_root({corpus.ROOT_ENV: '~/chosen'}) == (selected_home / 'chosen').resolve()


@pytest.mark.parametrize('selected', [None, '', '~/chosen'])
def test_missing_home_refuses_only_a_root_that_needs_expansion(monkeypatch, selected):
    for key in HOME_KEYS:
        monkeypatch.delenv(key, raising=False)
    # The real Windows lookup has no passwd fallback. This exercises pathlib's
    # own missing-home RuntimeError on POSIX too, without claiming native QA.
    monkeypatch.setattr(os.path, 'expanduser', ntpath.expanduser)
    corpus = fresh_corpus()
    env = {} if selected is None else {corpus.ROOT_ENV: selected}
    with pytest.raises(RuntimeError, match='Could not determine home directory'):
        corpus.calib_root(env)


@pytest.mark.parametrize('module', ['tools.calibration.corpus', 'tools.calibration.tier_r'])
def test_cli_help_imports_in_the_actual_shard_environment_without_a_home(tmp_path, monkeypatch, module):
    for key in HOME_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv('PATCHTRACE_TEST_PRIVATE_TOKEN', 'must-not-be-inherited')
    scratch = tmp_path / 'explicit Unicode é root'
    env = shard._env(scratch)
    assert not set(HOME_KEYS).intersection(env)
    assert 'PATCHTRACE_TEST_PRIVATE_TOKEN' not in env
    script = (
        'import ntpath, os.path, runpy, sys; '
        'os.path.expanduser = ntpath.expanduser; '
        'sys.argv = [sys.argv[1], "--help"]; '
        'runpy.run_module(sys.argv[0], run_name="__main__")'
    )
    rc, stdout, reason, stderr = shard.default_runner([sys.executable, '-c', script, module], 20, env)
    assert (rc, reason, stderr) == (0, None, '')
    assert 'usage:' in stdout
    assert not scratch.exists()


def test_shard_child_uses_its_explicit_root_without_home_or_scratch_creation(tmp_path, monkeypatch):
    for key in HOME_KEYS:
        monkeypatch.delenv(key, raising=False)
    scratch = tmp_path / 'explicit Unicode é root'
    script = (
        'import json, ntpath, os.path; os.path.expanduser = ntpath.expanduser; '
        'from tools.calibration import corpus; from tools.calibration.tier_r import factory; '
        'print(json.dumps([str(corpus.calib_root()), str(factory.store_dir())]))'
    )
    rc, stdout, reason, stderr = shard.default_runner([sys.executable, '-c', script], 20, shard._env(scratch))
    assert (rc, reason, stderr) == (0, None, '')
    assert json.loads(stdout) == [str(scratch.resolve()), str(scratch.resolve() / 'known-answer')]
    assert not scratch.exists()
