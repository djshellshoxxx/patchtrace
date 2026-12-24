"""Facts that documents copy from the code: pinned bundle versions and the child-environment default.

Both are commands or security statements that a reader acts on, so a stale copy is a defect. Dated records (audits,
plans, research, ledgers) keep the state of their day and are not checked here.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from patchtrace.backend import BackendConfig

ROOT = Path(__file__).resolve().parents[1]
PIN = json.loads((ROOT / 'tools' / 'backend_pin.json').read_text(encoding='utf-8'))
PINNED = {
    'python': PIN['components']['python-windows']['version'],
    'ghidra': PIN['components']['ghidra']['version'],
    'jdk': PIN['components']['jdk-windows']['version'],
    'ghidriff_revision': PIN['ghidriff']['sha'],
}
FLAGS = {'python': '--python-version', 'ghidra': '--ghidra-version', 'jdk': '--jdk-version',
         'ghidriff_revision': '--ghidriff-revision'}
ENVIRONMENT_DOCS = ('SECURITY.md', 'docs/privacy.md', 'docs/guide/17-privacy-and-network.md',
                    'docs/help/14-backend-and-desktop-settings.md', 'docs/specs/network-egress-privacy.md')


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding='utf-8')


@pytest.mark.parametrize('name', FLAGS, ids=str)
def test_offline_bundle_command_uses_the_pinned_version(name):
    values = re.findall(FLAGS[name] + r'\s+"([^"]+)"', _text('docs/offline-backend.md'))
    assert values == [PINNED[name]]


@pytest.mark.parametrize('name', FLAGS, ids=str)
def test_offline_manifest_example_uses_the_pinned_version(name):
    block = re.search(r'"versions": (\{[^}]*\})', _text('docs/specs/offline-backend-installer.md'))
    assert json.loads(block[1])[name] == PINNED[name]


@pytest.mark.parametrize('name', ENVIRONMENT_DOCS, ids=str)
def test_environment_docs_state_the_real_default(name):
    assert BackendConfig('python', 'ghidra').restrict_env is True
    text = ' '.join(line for line in _text(name).splitlines() if re.search('allow-?list|restrict_env', line))
    assert 'PATCHTRACE_CHILD_ENV=inherit' in text, f'{name} does not name the opt-out'
    assert re.search(r'by default|the default', text, re.IGNORECASE)
    assert not re.search(r'off by default|default `restrict_env=False`', text)
