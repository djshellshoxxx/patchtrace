"""SPEC-51 7.1/7.4: a certificate table that is there but cannot be read completely is never 'Not signed', and the
result that says so is partial (so it is not cached). Synthetic PEs only."""
from __future__ import annotations

import struct
from dataclasses import replace

import pytest
from pe_builder import build_pe, build_pe_ex
from pe_meta_builder import base_spec, meta_pe, single_signature
from test_pe_meta_compare import metadata, opened, rows

from patchtrace.pe_overview import Limits, inspect_pe
from patchtrace.pe_overview import metadata as metadata_module
from patchtrace.pe_overview.cache import OVERVIEW_VERSION
from patchtrace.pe_overview.labels import EMBEDDED_LABELS, NOT_SIGNED, UNREADABLE, embedded_label
from patchtrace.pe_overview.metadata import inspect_metadata
from patchtrace.pe_overview.signature import verify_embedded

SIGNED, INFO = meta_pe('1.0.1.0', 'requireAdministrator')
TABLE = INFO['cert_off']


def damaged(offset: int, value: int, data: bytes = SIGNED) -> bytes:
    out = bytearray(data)
    struct.pack_into('<I', out, offset, value)
    return bytes(out)


@pytest.mark.parametrize('data', [
    SIGNED[:-40], SIGNED[:TABLE + 4], SIGNED[:TABLE], damaged(TABLE, 4), damaged(TABLE, 0x7FFFFFFF)],
    ids=['cut-in-entry', 'cut-in-header', 'cut-before-table', 'length-too-small', 'length-too-large'])
def test_a_table_without_a_readable_entry_is_present_and_unreadable(tmp_path, data):
    meta = metadata(tmp_path, data)
    (sig,) = meta.signatures
    assert (sig.structure, sig.digest_match, sig.signers) == ('malformed', None, ())
    assert sig.warnings == ('signature_table_unreadable',)
    assert embedded_label(meta.signatures) == UNREADABLE
    assert meta.status == 'partial' and 'signature_table_unreadable' in [w.code for w in meta.warnings]


def test_a_damaged_table_is_no_removed_signature_and_raises_no_lead(tmp_path):
    older = metadata(tmp_path, meta_pe('1.0.0.0', 'asInvoker')[0], 'a.bin')
    found = rows(older, metadata(tmp_path, SIGNED[:-40], 'b.bin'))
    assert found['Signature (embedded)'].newer == UNREADABLE
    assert found['Signature (embedded)'].reason != 'signature removed'
    assert 'Combined lead (not a verdict)' not in found


def test_an_unsigned_file_is_still_not_signed_and_complete(tmp_path):
    meta = metadata(tmp_path, build_pe_ex(base_spec())[0])
    assert (meta.status, meta.signatures, embedded_label(meta.signatures)) == ('ok', (), NOT_SIGNED)


def two_entries() -> tuple[bytes, dict]:
    data, info = single_signature('sha256')
    second = struct.pack('<IHH', 24, 0x0200, 2) + b'\x30\x00' + bytes(14)
    at = info['cert_off'] + info['cert_len']
    assert at == len(data)
    return data + second, {**info, 'second': at}


def grown(data: bytes, extra: int) -> bytes:
    """The PE with a Security directory that is `extra` bytes longer."""
    optional = struct.unpack_from('<I', data, 0x3C)[0] + 24
    entry = optional + (144 if struct.unpack_from('<H', data, optional)[0] == 0x20B else 128)
    return damaged(entry + 4, struct.unpack_from('<I', data, entry + 4)[0] + extra, data)


def test_parsing_that_stops_after_a_good_entry_says_so(tmp_path):
    data, info = two_entries()
    data = grown(data, len(data) - info['second'])
    assert [s.structure for s in metadata(tmp_path, data).signatures] == ['ok', 'malformed']   # both entries read
    cut = metadata(tmp_path, damaged(info['second'], 3, data))
    assert [(s.index, s.structure, s.warnings) for s in cut.signatures] == [
        (0, 'ok', ()), (1, 'malformed', ('signature_table_unreadable',))]
    assert cut.signatures[0].digest_match is True and cut.status == 'partial'
    assert embedded_label(cut.signatures) == UNREADABLE


def test_a_file_cut_inside_a_later_entry_gets_no_digest_verdict(tmp_path):
    """The table is excluded from the digest by its size, so a cut table would move the hashed range."""
    data, info = two_entries()
    data = grown(data, len(data) - info['second'])[:-10]
    meta = metadata(tmp_path, data)
    assert [(s.structure, s.digest_match) for s in meta.signatures] == [('ok', None), ('malformed', None)]
    assert embedded_label(meta.signatures) == UNREADABLE


def test_zero_padding_after_the_last_entry_is_no_damaged_entry(tmp_path):
    data, _info = single_signature('sha256')
    meta = metadata(tmp_path, grown(data + bytes(64), 64))
    assert [(s.structure, s.digest_match) for s in meta.signatures] == [('ok', True)]
    assert meta.status == 'ok'


def test_a_table_with_more_entries_than_the_cap_says_that_it_was_not_read_completely(tmp_path):
    data = build_pe_ex(replace(base_spec(), cert_payloads=[b'\x30\x00' + bytes(6)] * 3))[0]
    with opened(tmp_path, data) as (reader, _overview):
        overview = inspect_pe(reader, limits=Limits(max_certificates=2))
        signatures = verify_embedded(reader, overview)
    assert signatures[-1].index == 2 and signatures[-1].warnings == ('signature_table_unreadable',)


@pytest.mark.parametrize('where', ['overview', 'signature'])
def test_a_failing_stage_is_not_an_unsigned_file(tmp_path, monkeypatch, where):
    def fails(*args, **kwargs):
        raise RuntimeError('simulated')

    with opened(tmp_path, SIGNED) as (reader, overview):
        if where == 'overview':
            overview = replace(overview, certificates=None, status='partial')
        else:
            monkeypatch.setattr(metadata_module, 'verify_embedded', fails)
        meta = inspect_metadata(reader, overview)
    assert embedded_label(meta.signatures) == UNREADABLE and meta.status == 'partial'


def test_a_failing_signature_stage_of_an_unsigned_file_stays_not_signed(tmp_path, monkeypatch):
    def fails(*args, **kwargs):
        raise RuntimeError('simulated')

    monkeypatch.setattr(metadata_module, 'verify_embedded', fails)
    meta = metadata(tmp_path, build_pe())
    assert meta.signatures == () and meta.status == 'partial'


@pytest.mark.parametrize('cut', ['optional-header', 'directories'])
def test_a_header_that_ends_before_the_directory_entry_does_not_say_whether_there_is_a_signature(tmp_path, cut):
    optional = struct.unpack_from('<I', SIGNED, 0x3C)[0] + 24
    data = SIGNED[:optional + (40 if cut == 'optional-header' else 120)]
    meta = metadata(tmp_path, data)
    (sig,) = meta.signatures
    label = embedded_label(meta.signatures)
    assert sig.structure == 'unread' and meta.status == 'partial'
    assert label in EMBEDDED_LABELS and label not in (NOT_SIGNED, UNREADABLE) and 'unknown' in label


def test_the_cache_version_moved():
    assert OVERVIEW_VERSION == 5
