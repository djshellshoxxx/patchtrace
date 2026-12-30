"""Generated version resources and signatures (SPEC-51 7): every valid structure is read in full, a cut one is
stated, and random damage never raises or runs unbounded. In memory: nothing is written or executed."""
from __future__ import annotations

import struct
import time
from types import SimpleNamespace

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pe_meta_builder import (
    COUNTERSIG,
    NESTED_SIG,
    RFC3161_ATTR,
    attribute,
    certificate,
    content_info_signed,
    counter_signature,
    rfc3161_tst_info,
    signed_data,
    signer_info,
    signing_certificate_v2,
    spc_indirect,
    token_for,
)
from pe_rsrc_builder import fixed_file_info, node, pad4, utf16z

from patchtrace.pe_overview import Limits
from patchtrace.pe_overview.resources import DEFAULT_RESOURCE_LIMITS
from patchtrace.pe_overview.signature import _read_entry
from patchtrace.pe_overview.version_info import _Parser

FAST = settings(deadline=None, suppress_health_check=[HealthCheck.too_slow], max_examples=80, derandomize=True)
CPU_BUDGET_S = 0.5


def padded(built: bytes, extra: int = 0) -> bytes:
    """`built` with its alignment padding and `extra` zeros counted inside its wLength."""
    out = bytearray(built + pad4(len(built)) + bytes(extra))
    struct.pack_into('<H', out, 0, len(out))
    return bytes(out)


@st.composite
def version_resources(draw):
    in_bytes, padding = draw(st.booleans()), draw(st.booleans())
    tables, expected = [], []
    for table in draw(st.lists(st.sampled_from(['040904B0', '040704b0', '000004B0', '041104E4']), min_size=1,
                               max_size=4, unique=True)):
        items = []
        for key in draw(st.lists(st.sampled_from(['CompanyName', 'FileVersion', 'A', 'Bb', 'Ccc']), unique=True)):
            text = draw(st.text(st.characters(min_codepoint=32, max_codepoint=126), max_size=9))
            raw = utf16z(text)
            item = node(key, raw, value_length=len(raw) if in_bytes else len(raw) // 2)
            items.append(padded(item) if padding else item)
            expected.append((table.upper(), key, text))
        tables.append(node(table, children=items))
    pairs = draw(st.lists(st.tuples(st.integers(0, 0xFFFF), st.integers(0, 0xFFFF)), max_size=6))
    value = b''.join(struct.pack('<HH', *pair) for pair in pairs)
    children = [node('StringFileInfo', children=tables),
                node('VarFileInfo', children=[node('Translation', value, wtype=0)])]
    if draw(st.booleans()):
        children.reverse()
    blob = node('VS_VERSION_INFO', fixed_file_info(), wtype=0, children=children)
    if draw(st.booleans()):
        blob = padded(blob, draw(st.integers(0, 20)))
    return blob, expected, ['{:04X}{:04X}'.format(*pair) for pair in pairs]


def parsed_version(blob: bytes) -> _Parser:
    parser = _Parser(blob, False, DEFAULT_RESOURCE_LIMITS)
    began = time.process_time()
    parser.run(len(blob))
    assert time.process_time() - began <= CPU_BUDGET_S
    return parser


DAMAGE = st.lists(st.tuples(st.integers(0, 2**20), st.sampled_from(
    [b'\0\0', b'\xff\xff', b'\x06\0', b'\x01', b'\x30', b'\x80', b'\x84\xff\xff\xff\xff'])), min_size=1, max_size=8)


def damaged(blob: bytes, edits) -> bytes:
    out = bytearray(blob)
    for position, patch in edits:
        start = position % len(out)
        out[start:start + len(patch)] = patch
    return bytes(out)


@FAST
@given(version_resources())
def test_a_valid_version_resource_is_read_in_full(case):
    blob, expected, translations = case
    parser = parsed_version(blob)
    assert parser.warnings == [] and parser.fixed is not None
    assert [(s.lang_codepage, s.key, s.value) for s in parser.strings] == expected
    assert parser.translations == translations and not any(s.truncated for s in parser.strings)


@FAST
@given(version_resources(), st.data(), DAMAGE)
def test_a_damaged_version_resource_is_bounded_and_a_cut_one_is_stated(case, data, edits):
    blob = case[0]
    assert parsed_version(blob[:data.draw(st.integers(0, len(blob) - 1))]).warnings
    parsed_version(damaged(blob, edits))


@st.composite
def signatures(draw, level: int = 0):
    """(SignedData blob, [(depth, signers, timestamp kinds)]) with nested signatures listed after their parent."""
    shape = []
    certs, signers, kinds, nested = [], [], [], []
    count = draw(st.integers(1, 4 if level == 0 else 2))
    for number in range(count):
        unsigned = []
        for kind in draw(st.lists(st.sampled_from(['rfc3161', 'ms_countersignature']), max_size=2)):
            fraction = draw(st.sampled_from([b'', b'.5', b'.268', b'.1234567']))
            named = (signing_certificate_v2(),) if draw(st.booleans()) else ()
            info = rfc3161_tst_info(b'20260308231135' + fraction + b'Z')
            unsigned.append(attribute(RFC3161_ATTR, token_for(info, auth_attrs=named))
                            if kind == 'rfc3161' else attribute(COUNTERSIG, counter_signature('20230615080910')))
            kinds.append(kind)
        if level < 2 and number == 0:
            inner = draw(st.lists(signatures(level=level + 1), max_size=2 - level))
            if inner:
                unsigned.append(attribute(NESTED_SIG, *(blob for blob, _ in inner)))
                nested = [entry for _, entries in inner for entry in entries]
        certs.append(certificate(f'Signer {number}', 'PT Test Root', 100 + number))
        signers.append(signer_info('PT Test Root', 100 + number, 'sha256', unauth_attrs=tuple(unsigned)))
    shape.append((level, count, kinds))
    content = spc_indirect('sha256', b'\x01' * 32)
    return content_info_signed(signed_data('sha256', content, tuple(certs), tuple(signers))), shape + nested


def parsed_signatures(blob: bytes):
    data = struct.pack('<IHH', len(blob) + 8, 0x200, 2) + blob
    context = SimpleNamespace(limits=Limits(), check=lambda: None, read=lambda offset, size: data[offset:offset + size])
    entry = SimpleNamespace(offset=0, length=len(data), cert_type=2, revision=0x200)
    began = time.process_time()
    out = _read_entry(context, 0, entry)
    assert time.process_time() - began <= CPU_BUDGET_S
    return out


@FAST
@given(signatures())
def test_a_valid_signature_is_read_in_full(case):
    blob, expected = case
    found = parsed_signatures(blob)
    over = ['signature_der_over_cap']  # claims past the eighth are left out and said so
    assert [(p.structure, p.warnings) for p in found] == [('ok', over if len(k) > 8 else []) for *_, k in expected]
    assert [(p.depth, len(p.signers), [t.kind for t in p.timestamps]) for p in found] == \
        [(depth, count, kinds[:8]) for depth, count, kinds in expected]
    assert all(t.token_structure_ok for p in found for t in p.timestamps)


@FAST
@given(signatures(), st.data(), DAMAGE)
def test_a_damaged_signature_is_bounded_and_a_cut_one_is_stated(case, data, edits):
    blob = case[0]
    (cut,) = parsed_signatures(blob[:data.draw(st.integers(0, len(blob) - 1))])
    assert cut.structure == 'malformed' and cut.warnings
    assert all(p.structure in ('ok', 'malformed') for p in parsed_signatures(damaged(blob, edits)))
