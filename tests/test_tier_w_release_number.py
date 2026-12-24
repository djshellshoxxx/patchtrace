"""An edited stored catalogue gives a typed error, not a bare ValueError, when line numbers are read (SPEC-33 s3.4)."""
from __future__ import annotations

import pytest

from tools.calibration.tier_w.contracts import CatalogueBuild, KbLine
from tools.calibration.tier_w.pairs import line_number
from tools.calibration.tier_w.paths import TierWError


def build(release: str | None) -> CatalogueBuild:
    return CatalogueBuild(
        sha256='0' * 64, size=1, machine=34404, timestamp=1, virtual_size=1, download='direct',
        record_sha256='1' * 64,
        lines={'11-23H2': (KbLine(kb='KB123', date='2026-10-01', release=release, kind='monthly'),)})


@pytest.mark.parametrize('release', ['x.1', '', '1.x', '1.2.3', '22631', '22631.1\n', '-1.2', '1234567.1'])
def test_malformed_stored_release_is_a_typed_input_error(release):
    with pytest.raises(TierWError, match='KB123.*11-23H2') as caught:
        line_number([build('22631.1'), build(release)], '11-23H2')
    assert caught.value.code == 'PT-TIERW-INPUT'


@pytest.mark.parametrize(('release', 'major'), [('22631.4317', 22631), ('010.0001', 10), (None, None)])
def test_importable_release_values_keep_their_major(release, major):
    assert line_number([build(release)], '11-23H2') == major
