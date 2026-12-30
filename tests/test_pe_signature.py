"""Embedded Authenticode structure and digest (SPEC-51 D2-3): known-answer digests computed independently with
hashlib, tamper and excluded-region tests, dual signatures, timestamps as claims, hostile PKCS#7 and caps."""
from __future__ import annotations

import json
import random
import socket
import struct
from contextlib import contextmanager
from dataclasses import asdict, replace
from types import SimpleNamespace

import pytest
from pe_builder import build_pe_ex
from pe_meta_builder import (
    COUNTERSIG,
    NESTED_SIG,
    RFC3161_ATTR,
    alg_id,
    attribute,
    authenticode_blob,
    base_spec,
    bit_string,
    certificate,
    content_info_signed,
    counter_signature,
    dual_signature,
    explicit,
    flip,
    implicit_set,
    integer,
    name,
    octets,
    oid,
    reference_digest,
    rfc3161_tst_info,
    seq,
    set_,
    set_entry_type,
    signed_data,
    signed_pe,
    signer_info,
    signing_certificate_v2,
    single_signature,
    spc_indirect,
    token_for,
    tst_token,
    utc_time,
)

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.pe_overview import Limits, inspect_pe, signature
from patchtrace.pe_overview.signature import _read_entry, verify_embedded

DEFAULT = Limits()


@contextmanager
def opened(tmp_path, data, limits=DEFAULT):
    path = tmp_path / 'sample.bin'
    path.write_bytes(data)
    with VerifiedArtifactReader.open_path(path) as reader:
        yield reader, inspect_pe(reader, limits=limits)


def verify(tmp_path, data, *, limits=DEFAULT, cancel=None):
    with opened(tmp_path, data, limits) as (reader, overview):
        return verify_embedded(reader, overview, cancel, limits)


def test_unsigned_pe_has_no_signatures(tmp_path):
    assert verify(tmp_path, build_pe_ex(base_spec())[0]) == ()


def test_not_pe_has_no_signatures(tmp_path):
    assert verify(tmp_path, b'not a pe file at all' * 10) == ()


def test_single_sha256_signature_identity_and_digest(tmp_path):
    data, info = single_signature('sha256', org='PT Org')
    (sig,) = verify(tmp_path, data)
    expected = reference_digest(data, info, 'sha256').hex()
    assert (sig.index, sig.nested_depth, sig.structure) == (0, 0, 'ok')
    assert (sig.digest_algorithm, sig.weak_digest) == ('sha256', False)
    assert sig.digest_claimed_hex == sig.digest_computed_hex == expected
    assert sig.digest_match is True
    (signer,) = sig.signers
    assert (signer.subject_cn, signer.issuer_cn, signer.serial_hex) == ('PT Test Publisher', 'PT Test Root', '1092')
    assert signer.subject_dn == 'O=PT Org, CN=PT Test Publisher'
    assert signer.issuer_dn == 'O=PT Org, CN=PT Test Root'
    assert (signer.not_before, signer.not_after) == ('2020-01-01T00:00:00Z', '2030-01-01T00:00:00Z')
    assert (signer.eku_code_signing, signer.digest_alg, signer.signer_cert_found) == (True, 'sha256', True)
    assert signer.signature_alg_oid == '1.2.840.113549.1.1.1'
    assert len(sig.certificates) == 1 and sig.certificates[0].subject_cn == 'PT Test Publisher'
    assert (sig.signature_math, sig.chain, sig.revocation) == ('not_evaluated', 'not_evaluated', 'not_checked')
    assert sig.warnings == () and sig.timestamps == ()


@pytest.mark.parametrize('alg', ['sha1', 'sha256', 'sha384', 'sha512', 'md5'])
def test_known_answer_digest_per_algorithm(tmp_path, alg):
    from pe_meta_builder import three_range_digest
    data, info = single_signature(alg)
    (sig,) = verify(tmp_path, data)
    assert sig.digest_algorithm == alg
    assert sig.digest_computed_hex == reference_digest(data, info, alg).hex()
    assert sig.digest_computed_hex == three_range_digest(data, info, alg).hex()  # two formulations agree
    assert sig.digest_match is True
    assert sig.weak_digest is (alg in ('sha1', 'md5'))


@pytest.mark.parametrize('where', ['checksum', 'cert_signature_value'])
def test_flips_in_excluded_regions_keep_the_match(tmp_path, where):
    data, info = single_signature('sha256')
    if where == 'checksum':
        data = flip(data, info['checksum_off'])
    else:
        data = flip(data, data.rindex(b'\xBB' * 16))
    (sig,) = verify(tmp_path, data)
    assert sig.digest_match is True


@pytest.mark.parametrize('where', ['header_timestamp', 'section_byte', 'second_section', 'overlay', 'overlay_padding'])
def test_flips_elsewhere_break_the_match(tmp_path, where):
    data, info = single_signature('sha256')
    offset = {
        'header_timestamp': info['e_lfanew'] + 8,
        'section_byte': info['sections'][0][3] + 5,
        'second_section': info['sections'][1][3] + 9,
        'overlay': info['overlay_off'] + 2,
        'overlay_padding': info['cert_off'] - 1,
    }[where]
    (sig,) = verify(tmp_path, flip(data, offset))
    assert sig.digest_match is False
    assert sig.digest_claimed_hex != sig.digest_computed_hex
    assert 'signature_digest_mismatch' in sig.warnings


def test_tampered_section_reports_digest_mismatch(tmp_path):
    data, info = single_signature('sha256')
    sig = verify(tmp_path, flip(data, info['sections'][0][3] + 1))[0]
    assert (sig.structure, sig.digest_match) == ('ok', False)
    assert sig.signers[0].subject_cn == 'PT Test Publisher'  # identity is still reported, never as a verdict


def test_dual_signature_is_flattened_with_nested_depth(tmp_path):
    data, info = dual_signature()
    sigs = verify(tmp_path, data)
    assert [(s.index, s.nested_depth, s.digest_algorithm) for s in sigs] == [(0, 0, 'sha1'), (0, 1, 'sha256')]
    assert [s.digest_match for s in sigs] == [True, True]
    assert sigs[0].digest_computed_hex == reference_digest(data, info, 'sha1').hex()
    assert sigs[1].digest_computed_hex == reference_digest(data, info, 'sha256').hex()
    assert sigs[0].signers[0].subject_cn == 'PT Test Publisher'
    assert sigs[1].signers[0].subject_cn == 'PT Nested Publisher'
    assert sigs[0].weak_digest and not sigs[1].weak_digest


def test_dual_signature_tamper_breaks_both(tmp_path):
    data, info = dual_signature()
    sigs = verify(tmp_path, flip(data, info['sections'][1][3]))
    assert [s.digest_match for s in sigs] == [False, False]


def test_two_win_certificate_entries(tmp_path):
    def make(digests):
        return [authenticode_blob('sha256', digests['sha256'], subject='First', serial=1),
                authenticode_blob('sha256', digests['sha256'], subject='Second', serial=2)]
    data, _info = signed_pe(make, count=2)
    sigs = verify(tmp_path, data)
    assert [(s.index, s.signers[0].subject_cn, s.digest_match) for s in sigs] == [
        (0, 'First', True), (1, 'Second', True)]


def test_nested_cap_warns_and_flattens_at_most_the_cap(tmp_path):
    def make(digests):
        nested = [attribute(NESTED_SIG, authenticode_blob('sha256', digests['sha256'], subject=f'N{i}', serial=10 + i))
                  for i in range(6)]
        return [authenticode_blob('sha256', digests['sha256'], unauth=tuple(nested))]
    data, _info = signed_pe(make)
    sigs = verify(tmp_path, data)
    assert [s.nested_depth for s in sigs] == [0, 1, 1, 1, 1]
    assert 'signature_nested_over_cap' in sigs[0].warnings


def test_unsupported_certificate_type(tmp_path):
    data, info = single_signature('sha256')
    (sig,) = verify(tmp_path, set_entry_type(data, info, 3))
    assert (sig.structure, sig.digest_match, sig.signers, sig.digest_algorithm) == (
        'unsupported_type', None, (), 'unknown')
    assert 'signature_unsupported_type' in sig.warnings


@pytest.mark.parametrize('payload', [b'\x30\x80\x00\x00', b'\xff' * 40, b'\x30\x03\x02\x01\x01', b'',
                                     b'\x30\x00', bytes([0x30, 0x06, 0x06, 0x01, 0x2a, 0x05, 0x00, 0x00])],
                         ids=['indefinite', 'noise', 'tiny', 'empty', 'empty-seq', 'wrong-oid'])
def test_malformed_pkcs7_is_a_warning_not_an_exception(tmp_path, payload):
    data = build_pe_ex(replace(base_spec(), cert_payloads=[payload]))[0]
    (sig,) = verify(tmp_path, data)
    assert sig.structure == 'malformed'
    assert sig.digest_match is None and sig.signers == ()
    assert any(w.startswith('signature_der_') for w in sig.warnings)


def test_oversized_signature_reports_the_cap(tmp_path):
    big = authenticode_blob('sha256', b'\0' * 32, extra_certs=tuple(
        certificate(f'filler {i}', 'x', i, org='y' * 300) for i in range(60)))
    data = build_pe_ex(replace(base_spec(), cert_payloads=[big]))[0]
    (sig,) = verify(tmp_path, data, limits=Limits(max_der_bytes=4096))
    assert sig.structure == 'malformed' and 'signature_der_over_cap' in sig.warnings


def test_certificate_cap(tmp_path):
    def make(digests):
        return [authenticode_blob('sha256', digests['sha256'], extra_certs=tuple(
            certificate(f'extra {i}', 'PT Test Root', 1000 + i) for i in range(70)))]
    data, _info = signed_pe(make)
    (sig,) = verify(tmp_path, data)
    assert len(sig.certificates) == 64
    assert 'signature_certs_over_cap' in sig.warnings
    assert sig.signers[0].signer_cert_found is True


def test_signer_without_certificate(tmp_path):
    data, _info = single_signature('sha256', signer_cert=False)
    (sig,) = verify(tmp_path, data)
    (signer,) = sig.signers
    assert signer.signer_cert_found is False
    assert (signer.issuer_cn, signer.subject_cn, signer.serial_hex) == ('PT Test Root', None, '1092')
    assert sig.certificates == ()


def test_hostile_names_are_cleaned(tmp_path):
    evil = 'Evil\u202e Corp\x1b[31m'
    data, _info = single_signature('sha256', subject=evil)
    (sig,) = verify(tmp_path, data)
    cn = sig.signers[0].subject_cn
    assert '\u202e' not in cn and '\x1b' not in cn and cn.startswith('Evil? Corp')


def test_unknown_digest_algorithm(tmp_path):
    def make(digests):
        blob = authenticode_blob('sha256', digests['sha256'])
        return [blob.replace(bytes.fromhex('0609608648016503040201'), bytes.fromhex('0609608648016503040299'))]
    data, _info = signed_pe(make)
    sigs = verify(tmp_path, data)
    assert sigs[0].digest_algorithm == 'unknown'
    assert sigs[0].digest_match is None and sigs[0].digest_computed_hex is None
    assert 'signature_digest_unsupported' in sigs[0].warnings


def test_large_file_skips_the_digest(tmp_path):
    data, _info = single_signature('sha256')
    (sig,) = verify(tmp_path, data, limits=Limits(checksum_max_file=len(data) - 1))
    assert sig.digest_computed_hex is None and sig.digest_match is None
    assert sig.digest_claimed_hex is not None
    assert 'digest_skipped_large' in sig.warnings


def test_digest_reads_are_chunked_and_cancel_is_polled(tmp_path):
    spec = base_spec(overlay=b'\xAB' * 5000)
    data, _info = signed_pe(lambda d: [authenticode_blob('sha256', d['sha256'])], spec)
    polls = []

    def cancel():
        polls.append(1)
        return False
    (sig,) = verify(tmp_path, data, limits=Limits(chunk=512), cancel=cancel)
    assert sig.digest_match is True
    assert len(polls) >= 10


def test_cancel_returns_without_a_verdict(tmp_path):
    data, _info = single_signature('sha256')
    sigs = verify(tmp_path, data, cancel=lambda: True)
    assert all(s.digest_match is not True for s in sigs)


def test_rfc3161_timestamp_is_a_claim(tmp_path):
    def make(digests):
        return [authenticode_blob('sha256', digests['sha256'], unauth=(
            attribute(RFC3161_ATTR, tst_token('20240301102030')),))]
    data, _info = signed_pe(make)
    (sig,) = verify(tmp_path, data)
    (stamp,) = sig.timestamps
    assert (stamp.kind, stamp.claimed_time_utc, stamp.token_structure_ok) == ('rfc3161', '2024-03-01T10:20:30Z', True)
    assert stamp.note == 'Claimed by the signature container; its signature and chain were not verified.'


@pytest.mark.parametrize('gen', [b'20260308231135Z', b'20260308231135.268Z', b'20260308231135.5Z',
                                 b'20260308231135.000000001Z'], ids=['whole', 'millis', 'tenths', 'nanos'])
def test_rfc3161_token_with_every_optional_member_gives_its_time(tmp_path, gen):
    token = token_for(rfc3161_tst_info(gen))
    data, _info = signed_pe(lambda d: [authenticode_blob('sha256', d['sha256'], unauth=(
        attribute(RFC3161_ATTR, token),))])
    (sig,) = verify(tmp_path, data)
    (stamp,) = sig.timestamps
    assert (stamp.claimed_time_utc, stamp.token_structure_ok) == ('2026-03-08T23:11:35Z', True)


@pytest.mark.parametrize('nested', [1, 4], ids=['dual-signed', 'chain-at-the-nested-cap'])
def test_nested_signatures_whose_token_signer_names_its_certificate_are_read(tmp_path, nested):
    token = token_for(rfc3161_tst_info(b'20260308231135.268Z'), auth_attrs=(signing_certificate_v2(),))

    def make(digests):
        def blob(*unauth):
            return authenticode_blob('sha256', digests['sha256'], unauth=(attribute(RFC3161_ATTR, token), *unauth))

        chain = blob()
        for _ in range(nested):
            chain = blob(attribute(NESTED_SIG, chain))
        return [chain]

    data, _info = signed_pe(make)
    found = verify(tmp_path, data)
    assert [(s.nested_depth, s.structure, s.warnings, s.digest_match) for s in found] == [
        (depth, 'ok', (), True) for depth in range(nested + 1)]
    assert [[t.claimed_time_utc for t in s.timestamps] for s in found] == [['2026-03-08T23:11:35Z']] * (nested + 1)


def test_ms_countersignature_timestamp_is_a_claim(tmp_path):
    def make(digests):
        return [authenticode_blob('sha256', digests['sha256'], unauth=(
            attribute(COUNTERSIG, counter_signature('20230615080910')),))]
    data, _info = signed_pe(make)
    (sig,) = verify(tmp_path, data)
    (stamp,) = sig.timestamps
    assert (stamp.kind, stamp.claimed_time_utc, stamp.token_structure_ok) == (
        'ms_countersignature', '2023-06-15T08:09:10Z', True)


def test_broken_timestamp_token_is_flagged_not_fatal(tmp_path):
    def make(digests):
        return [authenticode_blob('sha256', digests['sha256'], unauth=(attribute(RFC3161_ATTR, b'\x30\x00'),))]
    data, _info = signed_pe(make)
    (sig,) = verify(tmp_path, data)
    assert sig.structure == 'ok' and sig.digest_match is True
    assert [(t.kind, t.token_structure_ok, t.claimed_time_utc) for t in sig.timestamps] == [('rfc3161', False, None)]


def test_timestamp_tokens_have_a_bounded_cost(tmp_path, monkeypatch):
    """Every token is parsed on its own, so a small file could ask for the node limit many times over."""
    parsed, polls, real = [], [], signature.parse

    def counting(data, limits):
        parsed.append(limits.max_nodes)
        return real(data, limits)

    def signed(token, count):
        return signed_pe(lambda d: [authenticode_blob('sha256', d['sha256'], unauth=(
            attribute(RFC3161_ATTR, *[token] * count),))])[0]

    monkeypatch.setattr(signature, 'parse', counting)
    dense = token_for(seq(integer(1), *[b'\x05\x00'] * 5000))
    (sig,) = verify(tmp_path, signed(dense, 1))
    assert [(t.claimed_time_utc, t.token_structure_ok) for t in sig.timestamps] == [(None, False)]
    assert parsed[-1] == signature._MAX_TST_NODES

    parsed.clear()
    (sig,) = verify(tmp_path, signed(tst_token('20240301102030'), 30), cancel=lambda: bool(polls.append(1)))
    assert len(sig.timestamps) == 8 and 'signature_der_over_cap' in sig.warnings
    assert parsed.count(signature._MAX_TST_NODES) == 8 and len(polls) > 30


def _damaged_certificate():
    eku = seq(oid('2.5.29.37'), octets(b'\x30\x7f'))  # the usage list claims more bytes than it has
    tbs = seq(explicit(0, integer(2)), integer(4242), alg_id('1.2.840.113549.1.1.11'), name('PT Test Root'),
              seq(utc_time('20200101000000'), utc_time('20300101000000')), name('PT Test Publisher'),
              seq(alg_id('1.2.840.113549.1.1.1'), bit_string(b'\x00' * 8)), explicit(3, seq(eku)))
    return seq(tbs, alg_id('1.2.840.113549.1.1.11'), bit_string(b'\xaa' * 16))


_UNREADABLE_ATTRIBUTES = {
    'attribute-without-values': seq(oid(NESTED_SIG)),
    'attribute-not-a-pair': integer(1),
    'attribute-values-primitive': seq(oid(RFC3161_ATTR), integer(1)),
    'attribute-values-not-a-set': seq(oid(COUNTERSIG), seq(counter_signature('20230615080910'))),
    'attribute-type-not-an-oid': seq(integer(1), set_(integer(1))),
    'timestamp-without-a-value': attribute(RFC3161_ATTR),
    'countersignature-without-a-value': attribute(COUNTERSIG),
    'nested-signature-without-a-value': attribute(NESTED_SIG),
}


@pytest.mark.parametrize('damage', ['certificate', 'key-usage', *_UNREADABLE_ATTRIBUTES])
def test_a_part_that_cannot_be_read_is_stated(tmp_path, damage):
    unauth = (_UNREADABLE_ATTRIBUTES[damage],) if damage in _UNREADABLE_ATTRIBUTES else ()
    certs = {'certificate': (seq(seq(integer(1))),), 'key-usage': (_damaged_certificate(),)}.get(damage, ())
    data, _info = signed_pe(lambda d: [authenticode_blob(
        'sha256', d['sha256'], unauth=unauth, extra_certs=certs, signer_cert=damage != 'key-usage')])
    (sig,) = verify(tmp_path, data)
    assert (sig.structure, sig.digest_match, len(sig.signers)) == ('ok', True, 1)
    assert sig.warnings == ('signature_der_invalid',) and sig.timestamps == ()
    if damage == 'key-usage':
        assert sig.signers[0].eku_code_signing is None and sig.signers[0].signer_cert_found


def test_claimed_digest_comes_from_the_signed_content(tmp_path):
    forged, _ = signed_pe(lambda d: [authenticode_blob('sha256', b'\x11' * 32)])
    (sig,) = verify(tmp_path, forged)
    assert sig.digest_claimed_hex == '11' * 32 and sig.digest_match is False


def test_result_is_deterministic_json(tmp_path):
    data, _info = dual_signature()
    first = json.dumps([asdict(s) for s in verify(tmp_path, data)], sort_keys=True)
    second = json.dumps([asdict(s) for s in verify(tmp_path, data)], sort_keys=True)
    assert first == second and 'valid' not in first.lower().replace('invalid', '')


def test_no_network_and_no_execution(tmp_path, monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError('network used')
    monkeypatch.setattr(socket, 'socket', refuse)
    data, _info = single_signature('sha256')
    assert verify(tmp_path, data)[0].digest_match is True


def test_mutated_signature_bytes_never_raise(tmp_path):
    data, info = dual_signature()
    rng = random.Random(51)
    start, end = info['cert_off'], info['cert_off'] + info['cert_len']
    for _ in range(150):
        mutated = bytearray(data)
        for _ in range(rng.randint(1, 6)):
            mutated[rng.randrange(start, end)] = rng.randrange(256)
        for sig in verify(tmp_path, bytes(mutated)):
            assert sig.structure in ('ok', 'malformed', 'unsupported_type')
            assert sig.signature_math == 'not_evaluated'


def test_digest_survives_pe32(tmp_path):
    spec = replace(base_spec(), pe32plus=False)
    data, info = signed_pe(lambda d: [authenticode_blob('sha256', d['sha256'])], spec)
    (sig,) = verify(tmp_path, data)
    assert sig.digest_computed_hex == reference_digest(data, info, 'sha256').hex() and sig.digest_match is True


def read_blob(blob):
    data = struct.pack('<IHH', len(blob) + 8, 0x200, 2) + blob
    context = SimpleNamespace(limits=DEFAULT, check=lambda: None, read=lambda offset, size: data[offset:offset + size])
    entry = SimpleNamespace(offset=0, length=len(data), cert_type=2, revision=0x200)
    return _read_entry(context, 0, entry)


def _signer_parts():
    """(certificate, signer, unsigned attributes, signature blob) of one signature with a nested one."""
    content = spc_indirect('sha256', b'\x01' * 32)
    nested = content_info_signed(signed_data('sha256', content, (certificate('N', 'R', 6),),
                                             (signer_info('R', 6, 'sha256'),)))
    attrs = (attribute(NESTED_SIG, nested),)
    cert = certificate('P', 'R', 5)
    signer = signer_info('R', 5, 'sha256', unauth_attrs=attrs)
    return cert, signer, implicit_set(1, *attrs), content_info_signed(signed_data('sha256', content, (cert,),
                                                                                  (signer,)))


def _retag(blob, element, tag, offset=0):
    at = blob.index(element) + offset
    assert blob[at] != tag
    return blob[:at] + bytes([tag]) + blob[at + 1:]


@pytest.mark.parametrize('part,tag', [
    ('unsigned', 0x81), ('unsigned', 0xA0), ('unsigned', 0xA2), ('unsigned', 0x31),
    ('signers', 0x11), ('signers', 0x04),
    ('signer', 0x10), ('signer', 0x31 ^ 0x20),
    ('certificates', 0x80), ('certificates', 0xA1), ('certificates', 0xA2), ('certificates', 0x31),
    ('certificate', 0x04), ('certificate', 0xA0), ('certificate', 0x10),
])
def test_a_retagged_container_around_a_signer_is_stated(part, tag):
    cert, signer, unsigned, blob = _signer_parts()
    element = {'unsigned': unsigned, 'signers': set_(signer), 'signer': signer,
               'certificates': implicit_set(0, cert), 'certificate': cert}[part]
    damaged = _retag(blob, element, tag)
    top = read_blob(damaged)[0]
    assert top.structure != 'ok' or 'signature_der_invalid' in top.warnings


def test_a_signature_with_no_signer_is_stated():
    content = spc_indirect('sha256', b'\x01' * 32)
    (sig,) = read_blob(content_info_signed(signed_data('sha256', content, (certificate('P', 'R', 5),), ())))
    assert sig.signers == [] and sig.warnings == ['signature_der_invalid']


def test_timestamp_claims_over_the_cap_are_stated():
    content = spc_indirect('sha256', b'\x01' * 32)
    stamps = tuple(attribute(COUNTERSIG, counter_signature('20230615080910')) for _ in range(9))
    signer = signer_info('R', 5, 'sha256', unauth_attrs=stamps)
    (sig,) = read_blob(content_info_signed(signed_data('sha256', content, (certificate('P', 'R', 5),), (signer,))))
    assert len(sig.timestamps) == 8 and sig.warnings == ['signature_der_over_cap']
