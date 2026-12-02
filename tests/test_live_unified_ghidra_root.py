"""Live unified Linux extraction selects one real, safe Ghidra archive root."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/live-unified.yml'
INSTALL_STEP = 'Install Ghidra 12.0.4 with a pinned digest'


def _root_discovery() -> str:
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding='utf-8'))['jobs']
    steps = jobs['linux']['steps']
    installs = [step for step in steps if step.get('name') == INSTALL_STEP]
    assert len(installs) == 1
    shell = installs[0]['run']
    assert 'unzip -q ghidra.zip -d ghidra-runtime\n' in shell
    return shell.split('unzip -q ghidra.zip -d ghidra-runtime\n', 1)[1]


def _run_discovery(tmp_path: Path) -> subprocess.CompletedProcess[str]:
    env_file = tmp_path / 'github_env.txt'
    return subprocess.run(
        ['bash', '-e', '-o', 'pipefail', '-c', _root_discovery()],
        cwd=tmp_path,
        env={**os.environ, 'GITHUB_ENV': str(env_file)},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )


@pytest.mark.skipif(sys.platform != 'linux', reason='This workflow step runs in Linux bash')
@pytest.mark.parametrize(
    ('directories', 'expected_ok'),
    [
        ([], False),
        (['ghidra_12.0.4_PUBLIC'], True),
        (['ghidra with spaces'], True),
        (['one', 'two'], False),
        (['bad\nroot'], False),
        (['bad\rroot'], False),
    ],
)
def test_ghidra_root_requires_exactly_one_safe_directory(tmp_path, directories, expected_ok):
    root = tmp_path / 'ghidra-runtime'
    root.mkdir()
    for dirname in directories:
        (root / dirname).mkdir()

    result = _run_discovery(tmp_path)
    env_file = tmp_path / 'github_env.txt'
    if expected_ok:
        assert result.returncode == 0, result.stderr
        assert env_file.read_text(encoding='utf-8') == f'GHIDRA_INSTALL_DIR={root / directories[0]}\n'
    else:
        assert result.returncode != 0
        assert not env_file.exists() or not env_file.read_bytes()


@pytest.mark.skipif(sys.platform != 'linux', reason='This workflow step runs in Linux bash')
def test_ghidra_root_rejects_directory_symlink(tmp_path):
    root = tmp_path / 'ghidra-runtime'
    root.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (root / 'symlink').symlink_to(outside, target_is_directory=True)

    result = _run_discovery(tmp_path)
    env_file = tmp_path / 'github_env.txt'
    assert result.returncode != 0
    assert not env_file.exists() or not env_file.read_bytes()
