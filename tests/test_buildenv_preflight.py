"""Pre-flight warnings: severity rules, shared type sets, one-sided packing, hostile text (DIE plan s6, s7)."""
from __future__ import annotations

import hashlib
import json

import pytest
from pe_build_fixtures import BuildSpec, build_with_facts
from pe_builder import CODE, PeSpec, SectionSpec, build_pe
from test_buildenv_support import WINDOWS_DB, detects, fingerprint_of, pair_fingerprints

from patchtrace.buildenv import preflight
from patchtrace.buildenv.copy import TEACH
from patchtrace.buildenv.delta import compute_delta
from patchtrace.buildenv.fingerprint import build_fingerprint
from patchtrace.intelligence.tools import diec

CLEAN = build_with_facts(BuildSpec(rich=None))
NOISE = b''.join(hashlib.sha256(bytes([i])).digest() for i in range(64))
UPX_LAYOUT = build_pe(PeSpec(sections=[SectionSpec('UPX0', b'', CODE, virtual_size=0x4000, raw_size=0),
                                       SectionSpec('UPX1', NOISE, CODE)]))
UPX_NAME_ONLY = build_pe(PeSpec(sections=[SectionSpec('UPX0', b'\x90' * 64, CODE), SectionSpec('UPX1', b'\x90' * 64, CODE)]))


def warnings_for(tmp_path, older_pe=CLEAN, newer_pe=CLEAN, older_die=None, newer_die=None):
    older = fingerprint_of(tmp_path, older_pe, 'older', older_die)
    newer = fingerprint_of(tmp_path, newer_pe, 'newer', newer_die)
    return {(w.code, w.side): w for w in compute_delta(older, newer).preflight}


@pytest.mark.parametrize('kind,code', [('packer', 'packed'), ('compressor', 'packed'), ('.net compressor', 'packed'),
                                       ('cryptor', 'packed'), ('crypter', 'packed'), ('protector', 'protected'),
                                       ('protection', 'protected'), ('obfuscator', 'protected'),
                                       ('.net obfuscator', 'protected'), ('installer', 'installer'),
                                       ('sfx data', 'installer')],
                         ids=['packer', 'compressor', 'net-comp', 'cryptor', 'crypter', 'protector', 'protection',
                              'obfuscator', 'net-obf', 'installer', 'sfx'])
def test_signature_types_map_to_warnings(tmp_path, kind, code):
    found = warnings_for(tmp_path, newer_die=detects((kind, 'Sample Tool', '1.0')))
    warning = found[(code, 'newer')]
    assert warning.severity == ('notice' if code == 'installer' else 'caution')
    assert 'Sample Tool 1.0' in warning.summary


@pytest.mark.parametrize('kind', ['virtual machine', 'dongle protection', 'joiner', 'stub', 'loader'])
def test_neutral_types_are_listed_but_raise_nothing(tmp_path, kind):
    older = fingerprint_of(tmp_path, CLEAN, 'older', detects((kind, 'Sample', '1')))
    assert any(f.key == 'protector' for f in older.facts)
    assert not {'packed', 'protected'} & {code for code, _ in warnings_for(tmp_path, older_die=detects((kind, 'S', '1')))}


def test_shared_type_sets_are_the_adapters(tmp_path):
    assert preflight.PACKED_TYPES is diec.PACKED_TYPES and preflight.PROTECTED_TYPES is diec.PROTECTED_TYPES


def test_one_sided_packing_warns_once(tmp_path):
    packed = detects(('packer', 'UPX', '3.96'))
    one = warnings_for(tmp_path, newer_die=packed, older_die=detects(('compiler', 'GCC', '10')))
    assert ('packed-one-side', 'newer') in one and ('packed', 'newer') in one
    both = warnings_for(tmp_path, older_die=packed, newer_die=packed)
    assert not any(code == 'packed-one-side' for code, _ in both)


def test_a_packer_signature_says_nothing_about_a_file_detect_it_easy_did_not_read(tmp_path):
    packed = detects(('packer', 'UPX', '3.96'))
    found = warnings_for(tmp_path, newer_die=packed)   # the older file has no Detect It Easy result
    assert found[('packed', 'newer')].severity == 'caution' and ('packed-one-side', 'newer') not in found
    mirrored = warnings_for(tmp_path, older_die=packed)
    assert ('packed', 'older') in mirrored and ('packed-one-side', 'older') not in mirrored
    # A run that finished and found nothing did read the file.
    assert warnings_for(tmp_path, older_die=detects(), newer_die=packed)[('packed-one-side', 'newer')].basis == ('diec',)


def test_a_failed_or_cut_detect_it_easy_run_is_not_a_clean_file(tmp_path):
    newer = fingerprint_of(tmp_path, CLEAN, 'newer', detects(('packer', 'UPX', '3.96')))
    older = fingerprint_of(tmp_path, CLEAN, 'older', detects(('compiler', 'GCC', '10')))

    def one_sided(side):
        return any(w.code == 'packed-one-side' for w in compute_delta(side, newer).preflight)
    failed = build_fingerprint(older.artifact_sha256, 'older', pe=older.pe,
                               die=older.die.model_copy(update={'status': 'timeout', 'cache_key': None}))
    assert one_sided(older) and not one_sided(failed)
    assert not one_sided(older.model_copy(update={'anomalies': ('die-truncated',)}))


def test_a_layout_hint_needs_readable_headers_on_the_other_side(tmp_path):
    newer = fingerprint_of(tmp_path, UPX_LAYOUT, 'newer')
    older = fingerprint_of(tmp_path, CLEAN, 'older')
    [found] = [w for w in compute_delta(older, newer).preflight if w.code == 'packed-one-side']
    assert found.basis == ('sections',)
    unreadable = build_fingerprint(older.artifact_sha256, 'older', pe=None)
    codes = {(w.code, w.side) for w in compute_delta(unreadable, newer).preflight}
    assert ('packed', 'newer') in codes and ('packed-one-side', 'newer') not in codes


def test_only_one_file_looks_packed_is_not_said_when_the_other_has_a_weak_hint(tmp_path):
    found = warnings_for(tmp_path, older_pe=UPX_NAME_ONLY, newer_pe=UPX_LAYOUT)
    assert found[('packed', 'older')].severity == 'notice' and found[('packed', 'newer')].severity == 'caution'
    assert ('packed-one-side', 'newer') not in found


def heuristic(kind: str, name: str) -> bytes:
    doc = json.loads(detects((kind, name, '')))
    doc['detects'][0]['values'][0].update(type=f'~{kind}', string=f'(Heur){kind}: {name}')
    return json.dumps(doc).encode()


@pytest.mark.parametrize('newer', [{'newer_die': detects(('packer', 'UPX', '3.96'))}, {'newer_pe': UPX_LAYOUT}],
                         ids=['signature', 'layout'])
@pytest.mark.parametrize('hint', [
    heuristic('packer', 'Generic packer'), heuristic('cryptor', 'Generic'), heuristic('protector', 'Generic'),
    detects(('protector', 'VMProtect', '3')), detects(('.net obfuscator', 'ConfuserEx', '1')),
    detects(('joiner', 'Sample', '1')), detects(('installer', 'NSIS', '3')), detects(('sfx', 'WinRAR', '6')),
    detects(('Installer', 'Unknown', '')), detects(('Packer', 'Unknown', '')), heuristic('protector', 'Unknown'),
    detects(('Stub', 'Unknown', '')), detects(('Protector data', 'Thing', '')), detects(('JAR obfuscator', 'Thing', '')),
    detects(('Brand new type', 'Unknown', '')), detects(('Unknown', 'Thing', ''))],
    ids=['packer-heur', 'cryptor-heur', 'protector-heur', 'protector', 'obfuscator', 'neutral', 'installer', 'sfx',
         'installer-unnamed', 'packer-unnamed', 'protector-unnamed', 'neutral-unnamed', 'protector-data',
         'jar-obfuscator', 'new-type-unnamed', 'no-type'])
def test_no_file_is_called_unpacked_when_detect_it_easy_saw_a_wrapper_there(tmp_path, newer, hint):
    found = warnings_for(tmp_path, older_die=hint, **newer)
    assert ('packed', 'newer') in found and not any(code == 'packed-one-side' for code, _ in found)


@pytest.mark.parametrize('nothing', [
    detects(('Unknown', 'Unknown', '')), detects(('Compiler', 'Unknown', '')), detects(('Overlay', 'Thing', ''))],
    ids=['no-result', 'compiler-unnamed', 'other-type'])
def test_a_result_that_names_no_wrapper_is_still_a_clean_file(tmp_path, nothing):
    """`Unknown: Unknown` is what Detect It Easy prints when nothing matched."""
    found = warnings_for(tmp_path, older_die=nothing, newer_die=detects(('packer', 'UPX', '3.96')))
    assert found[('packed-one-side', 'newer')].basis == ('diec',)


def test_only_one_file_looks_packed_is_not_said_across_detect_it_easy_setups(tmp_path):
    """The report then says that the two results are not compared, so no caution may compare them."""
    newer = fingerprint_of(tmp_path, CLEAN, 'newer', detects(('packer', 'UPX', '3.96')))
    older = fingerprint_of(tmp_path, CLEAN, 'older', detects(), db=WINDOWS_DB)
    codes = {w.code for w in compute_delta(older, newer).preflight}
    assert {'stale-evidence', 'packed'} <= codes and 'packed-one-side' not in codes


def test_an_unrecognised_detection_is_not_a_clean_file(tmp_path):
    found = warnings_for(tmp_path, older_die=detects(('brand new type', 'X', '1')),
                         newer_die=detects(('packer', 'UPX', '3.96')))
    assert ('packed', 'newer') in found and ('packed-one-side', 'newer') not in found


def test_medium_layout_hint_is_a_caution_and_a_name_hint_only_a_notice(tmp_path):
    medium = warnings_for(tmp_path, newer_pe=UPX_LAYOUT)[('packed', 'newer')]
    assert medium.severity == 'caution' and 'may be packed (hint: UPX)' in medium.summary
    low = warnings_for(tmp_path, newer_pe=UPX_NAME_ONLY)[('packed', 'newer')]
    assert low.severity == 'notice' and low.summary.startswith('[i] Notice:')


def test_heuristics_never_raise_caution(tmp_path):
    older, newer = pair_fingerprints(tmp_path, 'diec-toolchain', 'toolchain', heuristics=True)
    found = compute_delta(older, newer).preflight
    weak = next(w for w in found if w.code == 'heuristic-only')
    assert weak.severity == 'notice' and weak.side == 'newer'
    assert not any(w.severity == 'caution' for w in found)


@pytest.mark.parametrize('flags,native,severity', [(1, False, 'caution'), (0, True, 'notice'), (0x10, False, 'notice')],
                         ids=['il-only', 'mixed', 'plain-managed'])
def test_managed_severity(tmp_path, flags, native, severity):
    data = build_with_facts(BuildSpec(clr_flags=flags, clr_native_header=native))
    warning = warnings_for(tmp_path, newer_pe=data)[('managed', 'newer')]
    assert warning.severity == severity and warning.teach_id == 'build.managed'


@pytest.mark.parametrize('size,expected', [(preflight.OVERLAY_LARGE - 1, False), (preflight.OVERLAY_LARGE, True)],
                         ids=['below', 'at-threshold'])
def test_large_overlay_threshold(tmp_path, size, expected):
    data = build_with_facts(BuildSpec(rich=None, overlay=b'\0' * size))
    found = warnings_for(tmp_path, newer_pe=data)
    assert (('overlay-large', 'newer') in found) is expected


def test_tool_unavailable_when_diec_did_not_run(tmp_path):
    assert ('tool-unavailable', 'both') in warnings_for(tmp_path)
    assert ('tool-unavailable', 'both') not in warnings_for(tmp_path, older_die=detects(), newer_die=detects())


def test_cautions_sort_before_notices_and_teach_ids_exist(tmp_path):
    older = fingerprint_of(tmp_path, build_with_facts(BuildSpec(overlay=b'\0' * preflight.OVERLAY_LARGE)), 'older',
                           detects(('compiler', 'GCC', '10')))
    newer = fingerprint_of(tmp_path, CLEAN, 'newer', detects(('packer', 'UPX', '3.96')))
    found = compute_delta(older, newer).preflight
    severities = [w.severity for w in found]
    assert severities == sorted(severities, key=lambda s: s != 'caution')
    assert all(w.teach_id in TEACH for w in found if w.teach_id)


def test_hostile_detection_strings_plain_text(tmp_path):
    hostile = detects(('packer', '<b>UPX</b>‮\x07 ' + 'A' * 300, '1 '))
    warning = warnings_for(tmp_path, newer_die=hostile)[('packed', 'newer')]
    assert len(warning.summary) <= 160 and '‮' not in warning.summary and '\x07' not in warning.summary
    assert '<b>' in warning.summary  # plain text: markup is shown, never interpreted
    older = fingerprint_of(tmp_path, CLEAN, 'older', hostile)
    assert all(len(f.value) <= 200 and '‮' not in f.value for f in older.facts)


def test_large_evidence_set_is_capped(tmp_path):
    items = [('compiler', f'Tool{i}', str(i)) for i in range(200)]
    fp = fingerprint_of(tmp_path, CLEAN, 'older', detects(*items))
    assert len(fp.facts) == 128 and 'facts-truncated' in fp.anomalies


def test_unknown_type_names_raise_a_vocabulary_anomaly(tmp_path):
    fp = fingerprint_of(tmp_path, CLEAN, 'older', detects(('brand new type', 'X', '1')))
    assert 'vocabulary-drift' in fp.anomalies
