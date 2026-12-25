"""A row whose source stage failed or did not parse on either side is `unavailable`, never changed or unchanged.
Synthetic PEs only; nothing is executed or loaded."""
from __future__ import annotations

import struct
from dataclasses import replace

import pytest
from pe_builder import PeSpec, SectionSpec, build_pe
from pe_meta_builder import base_spec, flip, manifest_xml, meta_pe
from pe_rsrc_builder import (
    LANG_EN_US,
    RT_MANIFEST,
    RT_VERSION,
    rsrc_pe,
    standard_strings,
    tree,
    version_blob,
)

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.artifact_inspection import inspect_project_artifacts
from patchtrace.pe_overview import Limits, compare_overviews, inspect_pe
from patchtrace.pe_overview import inspect as inspect_module
from patchtrace.pe_overview import metadata as metadata_module
from patchtrace.pe_overview import signing_view as sv
from patchtrace.pe_overview.compare import LEAD_FIELD, compare_metadata, describe_metadata
from patchtrace.pe_overview.metadata import PeMetadata, inspect_metadata
from patchtrace.pe_overview.models import ImportsInfo, PeWarning
from patchtrace.service import ProjectService

VERSION = ('File version (fixed)', 'Product version (fixed)', 'FileVersion string', 'ProductVersion string',
           'OriginalFilename', 'InternalName', 'CompanyName', 'FileDescription', 'ProductName')
MANIFEST = ('Requested execution level', 'UI access', 'Supported OS', 'Dependent assemblies', 'Long path aware',
            'DPI awareness')
SIGNATURE = ('Signature (embedded)', 'Signer subject', 'Signer issuer', 'Signature digest algorithm',
             'Signature digest vs file', 'Claimed signing time (not verified)')
SECTION_SOURCED = ('Section count', 'Section names', 'Section sizes (virtual/raw)', 'Overlay present',
                   'Overlay size', 'Packer hints')


def parse(tmp_path, data, name='a.bin', limits=None):
    path = tmp_path / name
    path.write_bytes(data)
    with VerifiedArtifactReader.open_path(path) as reader:
        return inspect_pe(reader, limits=limits or Limits())


def meta(tmp_path, data, name='a.bin'):
    path = tmp_path / name
    path.write_bytes(data)
    with VerifiedArtifactReader.open_path(path) as reader:
        return inspect_metadata(reader, inspect_pe(reader))


def by_field(rows):
    return {r.field: r for r in rows}


def statuses(found, names):
    return {found[n].status for n in names}


def resources(manifest=None, version=None):
    return rsrc_pe(tree({RT_VERSION: {1: {LANG_EN_US: version or version_blob(strings=standard_strings())}},
                         RT_MANIFEST: {1: {LANG_EN_US: manifest or manifest_xml()}}}), spec=base_spec())


# -- metadata ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('broken', [b'<assembly', b'<!DOCTYPE a><a/>', b'\xff\xff\xff'])
def test_unparsed_manifest_is_not_a_privilege_change(tmp_path, broken):
    older = meta(tmp_path, meta_pe('1.0.0.0', 'requireAdministrator')[0])
    newer = meta(tmp_path, resources(manifest=broken)[0], 'b.bin')
    found = by_field(compare_metadata(older, newer))
    assert statuses(found, MANIFEST) == {'unavailable'}
    row = found['Requested execution level']
    assert (row.older, row.newer) == ('requireAdministrator', '') and row.reason.startswith('newer file: ')
    assert 'manifest' in row.reason
    assert found['CompanyName'].status != 'unavailable'
    assert statuses(by_field(compare_metadata(newer, newer)), MANIFEST) == {'unavailable'}


def test_no_lead_when_a_manifest_did_not_parse(tmp_path):
    older = meta(tmp_path, meta_pe('1.0.0.0')[0])
    broken = meta(tmp_path, resources(manifest=b'<assembly')[0], 'b.bin')
    admin = meta(tmp_path, meta_pe(level='requireAdministrator', signed=False)[0], 'c.bin')
    assert LEAD_FIELD in by_field(compare_metadata(older, admin))
    assert LEAD_FIELD not in by_field(compare_metadata(replace(broken, signatures=older.signatures), admin))


@pytest.mark.parametrize('stage,failed,intact', [
    ('parse_resources', VERSION + MANIFEST, SIGNATURE),
    ('parse_version_info', VERSION, MANIFEST + SIGNATURE),
    ('parse_manifests', MANIFEST, VERSION + SIGNATURE),
    ('verify_embedded', SIGNATURE, VERSION + MANIFEST),
])
def test_failed_stage_makes_only_its_rows_unavailable(tmp_path, monkeypatch, stage, failed, intact):
    older = meta(tmp_path, meta_pe()[0])

    def boom(*_args, **_kwargs):
        raise ValueError('boom')
    monkeypatch.setattr(metadata_module, stage, boom)
    newer = meta(tmp_path, meta_pe()[0], 'b.bin')
    found = by_field(compare_metadata(older, newer))
    assert statuses(found, failed) == {'unavailable'}
    assert statuses(found, intact) == {'unchanged'}
    assert LEAD_FIELD not in found
    shown = {name: value for name, value, _source in describe_metadata(newer)}
    assert not {shown[n] for n in failed} & {'(none)', '(not signed)', 'Not signed', 'not applicable'}


@pytest.mark.parametrize('blob', [version_blob(signature=0), version_blob(root_key='WRONG')])
def test_malformed_version_block_is_unavailable(tmp_path, blob):
    older = meta(tmp_path, meta_pe()[0])
    newer = meta(tmp_path, resources(version=blob)[0], 'b.bin')
    found = by_field(compare_metadata(older, newer))
    assert statuses(found, VERSION) == {'unavailable'}
    assert statuses(found, MANIFEST) == {'unchanged'}


def test_truncated_resource_tree_is_unavailable(tmp_path):
    root = tree({RT_VERSION: {1: {LANG_EN_US: version_blob()}}})
    root.ids = 5000  # declares far more entries than are read
    newer = meta(tmp_path, rsrc_pe(root, spec=base_spec())[0], 'b.bin')
    assert newer.resources.truncated
    found = by_field(compare_metadata(meta(tmp_path, meta_pe()[0]), newer))
    assert statuses(found, VERSION + MANIFEST) == {'unavailable'}


def test_unreadable_certificate_table_is_not_a_removed_signature(tmp_path):
    data, info = meta_pe()
    bad = bytearray(data)
    struct.pack_into('<I', bad, info['cert_off'], 0xFFFFFF)  # WIN_CERTIFICATE length past the table
    found = by_field(compare_metadata(meta(tmp_path, data), meta(tmp_path, bytes(bad), 'b.bin')))
    assert statuses(found, SIGNATURE) == {'unavailable'}
    assert found['Signature (embedded)'].newer == 'Signature present, structure unreadable'


def test_unreadable_signature_structure(tmp_path):
    data, info = meta_pe()
    signed = meta(tmp_path, data)
    unreadable = meta(tmp_path, flip(data, info['cert_off'] + 6), 'b.bin')  # unsupported certificate type
    unsigned = meta(tmp_path, meta_pe(signed=False)[0], 'c.bin')
    found = by_field(compare_metadata(signed, unreadable))
    assert statuses(found, SIGNATURE) == {'unavailable'}
    assert found['Signature (embedded)'].newer == 'Signature present, structure unreadable'
    against_unsigned = by_field(compare_metadata(unreadable, unsigned))['Signature (embedded)']
    assert (against_unsigned.status, against_unsigned.reason) == ('changed', 'signature removed')


def test_trust_probe_that_did_not_run_is_not_a_change(tmp_path):
    a = meta(tmp_path, meta_pe()[0])
    for other in (None, 'unavailable', 'unknown'):
        row = by_field(compare_metadata(a, a, trust=('trusted_no_revocation_check', other)))['Signature (embedded)']
        assert row.status == 'unavailable' and 'newer' in row.reason
    real = by_field(compare_metadata(a, a, trust=('trusted_no_revocation_check', 'untrusted')))
    assert real['Signature (embedded)'].status == 'changed'


@pytest.mark.parametrize('status', ['cancelled', 'not_pe'])
def test_cancelled_or_not_pe_side_compares_nothing(tmp_path, status):
    older = meta(tmp_path, meta_pe()[0])
    assert {r.status for r in compare_metadata(older, PeMetadata(status))} == {'unavailable'}


def test_stale_cached_metadata_is_not_used_when_a_source_is_unreadable(tmp_path):
    data, info = meta_pe()
    bad = bytearray(data)
    struct.pack_into('<I', bad, info['cert_off'], 0xFFFFFF)
    (tmp_path / 'older.exe').write_bytes(data)
    (tmp_path / 'newer.exe').write_bytes(bytes(bad))
    service = ProjectService.create(tmp_path / 'older.exe', tmp_path / 'newer.exe', 'case', tmp_path / 'case')
    try:
        artifacts = service.project.artifacts
        stale = {a.sha256: PeMetadata('ok') for a in artifacts if a.side == 'newer'}
        result = inspect_project_artifacts('p', artifacts, service.root, metadata_cache=stale)
        try:
            assert result.sides['newer'].metadata.warnings
        finally:
            result.close()
    finally:
        service.close()


# -- overview ----------------------------------------------------------------------------------------------------

def test_pe_type_needs_the_subsystem_unless_the_file_is_a_dll(tmp_path):
    for kind, expected in (('exe', 'unavailable'), ('dll', 'unchanged')):
        data = bytearray(build_pe(PeSpec(kind=kind)))
        good = parse(tmp_path, bytes(data))
        struct.pack_into('<H', data, 0x80 + 24, 0x999)  # optional header magic
        assert by_field(compare_overviews(good, parse(tmp_path, bytes(data), 'b.bin')))['PE type'].status == expected


def test_incomplete_section_list(tmp_path):
    data = build_pe(PeSpec(sections=[SectionSpec('.text'), SectionSpec('.data')]))
    found = by_field(compare_overviews(parse(tmp_path, data), parse(tmp_path, data, 'b.bin',
                                                                     Limits(max_sections=1))))
    assert statuses(found, SECTION_SOURCED) == {'unavailable'}


@pytest.mark.parametrize('stage,fields', [
    ('_overlay', ('Overlay present', 'Overlay size')),
    ('parse_certificate_table', ('Overlay present', 'Overlay size')),
    ('packer_hints', ('Packer hints',)),
])
def test_failed_overview_stage(tmp_path, monkeypatch, stage, fields):
    data = meta_pe()[0]
    good = parse(tmp_path, data)

    def boom(*_args, **_kwargs):
        raise ValueError('boom')
    monkeypatch.setattr(inspect_module, stage, boom)
    found = by_field(compare_overviews(good, parse(tmp_path, data, 'b.bin')))
    assert statuses(found, fields) == {'unavailable'}


def test_packer_hints_need_every_entropy_measurement(tmp_path):
    good = parse(tmp_path, build_pe())
    spent = replace(good, warnings=(PeWarning('entropy_budget_exhausted', 'x'),))
    assert by_field(compare_overviews(good, spent))['Packer hints'].status == 'unavailable'


def test_cancelled_before_overlay_and_packer(tmp_path):
    good = parse(tmp_path, build_pe(PeSpec(overlay=b'x' * 8)))
    cut = replace(good, status='cancelled', overlay=None, packer_hints=())
    found = by_field(compare_overviews(good, cut))
    assert statuses(found, ('Overlay present', 'Overlay size', 'Packer hints')) == {'unavailable'}


def test_truncated_import_table(tmp_path):
    data = build_pe(PeSpec(imports={'k.dll': ['f', 'g']}))
    found = by_field(compare_overviews(parse(tmp_path, data),
                                       parse(tmp_path, data, 'b.bin', Limits(max_functions_per_dll=1))))
    assert statuses(found, ('Imported DLLs', 'Imported function count')) == {'unavailable'}


def test_cut_pdb_path(tmp_path):
    old, new = [parse(tmp_path, build_pe(PeSpec(rsds=(bytes(16), 1, f'abcdefgh{c}.pdb'))), f'{c}.exe',
                      Limits(max_name_length=8)) for c in '12']
    found = by_field(compare_overviews(old, new))
    assert found['PDB path'].status == 'unavailable' and found['PDB GUID/age'].status == 'unchanged'


# -- an unread signature is never "Not signed" ---------------------------------------------------------------------

def tree_labels(one):
    return [node.value for node in sv.signature_tree({'older': one, 'newer': one})]


@pytest.mark.parametrize('broken', [
    PeMetadata('partial', warnings=(PeWarning('internal_error_signature', 'x'),)),
    PeMetadata('partial', warnings=(PeWarning('signature_source_unavailable', 'x'),)),
    PeMetadata('cancelled'),
])
def test_signing_view_does_not_call_an_unread_signature_unsigned(broken):
    assert tree_labels(broken) == ['unavailable', 'unavailable']


def test_signing_view_keeps_labels_that_were_read(tmp_path):
    assert tree_labels(meta(tmp_path, meta_pe(signed=False)[0])) == ['Not signed', 'Not signed']
    signed = meta(tmp_path, meta_pe()[0], 'b.bin')
    partly = replace(signed, warnings=(PeWarning('signature_source_unavailable', 'x'),))
    assert tree_labels(partly)[0].startswith('Signature present')


# -- rows that a partial side must not decide ----------------------------------------------------------------------

@pytest.mark.parametrize('code', ['signature_certs_over_cap', 'signature_nested_over_cap', 'signature_der_invalid'])
def test_partly_parsed_signature_does_not_decide_the_label(tmp_path, code):
    whole = meta(tmp_path, meta_pe()[0])
    cut = replace(whole, signatures=(replace(whole.signatures[0], signature_math='not_evaluated', warnings=(code,)),))
    for older, newer in ((whole, cut), (cut, cut)):
        assert by_field(compare_metadata(older, newer))['Signature (embedded)'].status == 'unavailable'


def test_digest_mismatch_is_reported_even_when_partly_parsed(tmp_path):
    whole = meta(tmp_path, meta_pe()[0])
    bad = replace(whole, signatures=(replace(whole.signatures[0], digest_match=False,
                                             warnings=('signature_certs_over_cap',)),))
    assert by_field(compare_metadata(whole, bad))['Signature (embedded)'].status == 'changed'


def test_digest_from_an_incomplete_section_list_is_not_compared(tmp_path):
    data = meta_pe()[0]
    path = tmp_path / 'cut.bin'
    path.write_bytes(data)
    with VerifiedArtifactReader.open_path(path) as reader:
        cut = inspect_metadata(reader, inspect_pe(reader, limits=Limits(max_sections=1)))
    found = by_field(compare_metadata(meta(tmp_path, data), cut))
    assert statuses(found, ('Signature (embedded)', 'Signature digest vs file')) == {'unavailable'}
    assert found['Signer subject'].status == 'unchanged'
    unsigned = meta(tmp_path, meta_pe(signed=False)[0], 'u.bin')
    assert by_field(compare_metadata(cut, unsigned))['Signature (embedded)'].reason == 'signature removed'


def test_missing_and_empty_import_directory_are_not_a_hidden_name_change(tmp_path):
    older = parse(tmp_path, build_pe(PeSpec()))
    assert older.imports is None
    found = by_field(compare_overviews(older, replace(older, imports=ImportsInfo(dlls=(), total_dlls=0, total_functions=0, truncated=False))))
    assert found['Imported DLLs'].status != 'changed'
