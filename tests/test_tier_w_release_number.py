"""Stored Tier-W catalogue release values must not crash the pairs CLI."""
from __future__ import annotations

import json

import pytest
from tier_w_builders import gz, tiny_winbindex_doc

from tools.calibration import corpus
from tools.calibration.tier_w import cli
from tools.calibration.tier_w.contracts import CatalogueBuild, KbLine
from tools.calibration.tier_w.pairs import line_number
from tools.calibration.tier_w.paths import Layout, TierWError


@pytest.mark.parametrize('release', ('bogus', '', '1.x', '1.2.3'))
def test_line_number_rejects_malformed_stored_release(release: str) -> None:
    build = CatalogueBuild(
        sha256='0' * 64, size=1, machine=34404, timestamp=1, virtual_size=1,
        download='direct', record_sha256='1' * 64,
        lines={'10.0': (KbLine(kb='KB123', date='2026-10-01', release=release, kind='monthly'),)},
    )
    with pytest.raises(TierWError, match='releaseVersion') as error:
        line_number((build,), '10.0')
    assert error.value.code == 'PT-TIERW-INPUT'


@pytest.mark.parametrize(('release', 'major'), (('10.0', 10), ('010.0001', 10), ('１２.３', 12)))
def test_line_number_accepts_importable_release_shapes(release: str, major: int) -> None:
    build = CatalogueBuild(
        sha256='0' * 64, size=1, machine=34404, timestamp=1, virtual_size=1,
        download='direct', record_sha256='1' * 64,
        lines={'10.0': (KbLine(kb='KB123', date=None, release=release, kind='monthly'),)},
    )
    assert line_number((build,), '10.0') == major


def test_pairs_cli_emits_strict_json_for_malformed_stored_release(tmp_path, capsys) -> None:
    root = tmp_path / 'ptcal'
    source = tmp_path / 'tiny.dll.json.gz'
    source.write_bytes(gz(tiny_winbindex_doc()))
    env = {corpus.ROOT_ENV: str(root)}
    assert cli.main([
        'catalogue', '--from-file', str(source), '--data-date', '2026-10-01',
        '--family', 'tiny.dll=usermode-dll', '--corpus-id', 'tier-w-release',
    ], env) == 0
    capsys.readouterr()

    path = Layout(root).catalogue('tiny.dll')
    document = json.loads(path.read_text(encoding='utf-8'))
    first = document['builds'][0]
    line = next(iter(first['lines']))
    assert first['lines'][line][0]['release'] is not None
    first['lines'][line][0]['release'] = 'bogus'
    path.write_text(json.dumps(document), encoding='utf-8')

    code = cli.main(['pairs', '--allow-incomplete', '--corpus-id', 'tier-w-release'], env)
    output = capsys.readouterr().out.strip().splitlines()
    assert len(output) == 1
    summary = json.loads(output[0])
    assert code == summary['exit'] == 2
    assert summary['status'] == 'failed'
    assert summary['code'] == 'PT-TIERW-INPUT'
