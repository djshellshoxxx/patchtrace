"""C4 consumes C3's real `accept_binexport` through `cli_bindiff.c3_acceptor` (frozen seam, binexport2-support §4).

Runs the real capped worker on the synthetic fixtures; no BinDiff executable is involved and the fixtures are
not live-compatibility evidence (tests/fixtures/binexport/PROVENANCE.json).
"""
from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from patchtrace.sample import synthetic_pe
from patchtrace.secondary.bindiff_inputs import AcceptedBinExportLike, bind_pair
from patchtrace.secondary.cli_bindiff import c3_acceptor
from patchtrace.secondary.contracts import SecondaryError
from patchtrace.secondary.registry import BinDiffAdapter, EngineJob

FIXTURES = Path(__file__).parent / 'fixtures' / 'binexport'
_PROVENANCE = {item['file']: item for item in json.loads((FIXTURES / 'PROVENANCE.json').read_text())['fixtures']}
OLDER_FILE, NEWER_FILE = FIXTURES / 'synthetic-older.BinExport', FIXTURES / 'synthetic-newer.BinExport'
RVA_FILE = FIXTURES / 'synthetic-newer-rva.BinExport'  # the newer file, "Subtract Imagebase" chosen
ARTIFACTS = (synthetic_pe(0), synthetic_pe(1))
OLDER_SHA = _PROVENANCE['synthetic-older.BinExport']['source_sha256']
NEWER_SHA = _PROVENANCE['synthetic-newer.BinExport']['source_sha256']


@pytest.fixture
def acceptor(tmp_path):
    accept = c3_acceptor(tmp_path / 'private')
    assert accept is not None, 'the BinExport2 runtime must be importable in the test environment'
    return accept


def _accept(accept, path: Path, role: str, artifact: str, other: str):
    return accept(path, artifact_sha256=artifact, role=role, accept_unbound=False, cancel=threading.Event(),
                  other_sha256=other)


def test_real_acceptor_output_satisfies_the_c4_protocol_and_binds_the_pair(acceptor):
    older = _accept(acceptor, OLDER_FILE, 'older', OLDER_SHA, NEWER_SHA)
    newer = _accept(acceptor, NEWER_FILE, 'newer', NEWER_SHA, OLDER_SHA)
    assert isinstance(older, AcceptedBinExportLike) and isinstance(newer, AcceptedBinExportLike)
    assert older.snapshot_path != OLDER_FILE and older.snapshot_path.is_file()  # C4 must use the snapshot
    bound = bind_pair(older, newer, OLDER_SHA, NEWER_SHA)
    assert not bound.asserted
    assert bound.expected_file_hashes() == (OLDER_SHA, NEWER_SHA)


def _bound(tmp_path, accept, newer_file: Path = NEWER_FILE, artifacts=ARTIFACTS):
    """BinDiffAdapter.bound over real artifact files (None: no file) and the real capped worker."""
    paths = []
    for name, data in zip(('older.sys', 'newer.sys'), artifacts, strict=True):
        paths.append(tmp_path / name)
        if data is not None:
            paths[-1].write_bytes(data)
    job = EngineJob(*paths, OLDER_SHA, NEWER_SHA, {}, tmp_path, threading.Event(), 60.0)
    return BinDiffAdapter(older=OLDER_FILE, newer=newer_file, raw_dir=tmp_path / 'raw', acceptor=accept).bound(job)


def test_adapter_reads_the_address_basis_from_the_artifact_layout(acceptor, tmp_path):
    assert _bound(tmp_path, acceptor).provenance()['binexport_address_basis'] == 'older=va,newer=va'


def test_adapter_refuses_an_export_with_the_image_base_subtracted(acceptor, tmp_path):
    with pytest.raises(SecondaryError) as info:
        _bound(tmp_path, acceptor, RVA_FILE)
    assert (info.value.code, info.value.kind, info.value.reason) == (
        'PT-SECONDARY-PAIR', 'binexport-basis-mixed', 'address_basis_mixed')


@pytest.mark.parametrize('artifact', [None, b'\x7fELF not a PE image', synthetic_pe(1) + b'changed on disk'],
                         ids=['missing', 'not-pe', 'other-bytes'])
def test_undetermined_basis_is_recorded_and_never_refused(acceptor, tmp_path, artifact):
    """Only verified PE bytes give a layout; without one the basis stays `unknown`, even for an RVA export."""
    pair = _bound(tmp_path, acceptor, RVA_FILE, (ARTIFACTS[0], artifact))
    assert pair.provenance()['binexport_address_basis'] == 'older=va,newer=unknown'


def test_layout_of_real_bytes_only_and_cancel_is_a_cancel(tmp_path):
    from patchtrace.secondary.binexport_identity import PeLayout, artifact_pe_layout
    path = tmp_path / 'older.sys'
    path.write_bytes(synthetic_pe(0))
    cancel = threading.Event()
    assert artifact_pe_layout(path, OLDER_SHA, cancel) == PeLayout(0x180000000, 0x2000)
    assert artifact_pe_layout(path, NEWER_SHA, cancel) is None
    cancel.set()
    with pytest.raises(SecondaryError) as info:
        artifact_pe_layout(path, OLDER_SHA, cancel)
    assert info.value.code == 'PT-SECONDARY-CANCEL'


def test_swapped_files_are_reported_as_orientation_errors(acceptor):
    with pytest.raises(SecondaryError) as info:
        _accept(acceptor, NEWER_FILE, 'older', OLDER_SHA, NEWER_SHA)
    assert info.value.code == 'PT-SECONDARY-ORIENTATION'
    assert info.value.kind == 'binexport-orientation'


def test_export_of_a_foreign_artifact_is_a_pair_error(acceptor):
    with pytest.raises(SecondaryError) as info:
        _accept(acceptor, OLDER_FILE, 'older', '0' * 64, '1' * 64)
    assert info.value.code == 'PT-SECONDARY-PAIR'
