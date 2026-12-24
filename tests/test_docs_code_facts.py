"""Facts that documents copy from the code: the pinned versions of the offline bundle."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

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
