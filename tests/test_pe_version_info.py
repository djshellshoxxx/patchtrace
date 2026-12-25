"""VS_VERSIONINFO reader: blocks, ordering, contradictions, hostile structure, hostile text and parity."""
from __future__ import annotations

import json
import struct
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from pe_rsrc_builder import (
    LANG_EN_US,
    RT_ICON,
    RT_VERSION,
    Data,
    Name,
    fixed_file_info,
    mutate,
    node,
    open_pe,
    real_launchers,
    rsrc_pe,
    standard_strings,
    string_node,
    string_table,
    tree,
    utf16z,
    var_node,
    version_blob,
)

from patchtrace.intelligence.csaf.identity import read_version_info
from patchtrace.pe_overview.metadata import inspect_metadata
from patchtrace.pe_overview.resources import (
    DEFAULT_RESOURCE_LIMITS,
    ResourceLimits,
    parse_resources,
    read_leaf,
)
from patchtrace.pe_overview.version_info import (
    FixedFileInfo,
    VersionString,
    parse_version_info,
    version_text,
)

FAST = settings(deadline=None, suppress_health_check=[HealthCheck.too_slow], max_examples=150)
# Bound parser work; a loaded runner or fixture IO can pause this process without consuming CPU.
CPU_BUDGET_S = 0.25


def read(tmp_path, root, limits=DEFAULT_RESOURCE_LIMITS):
    data, _info = rsrc_pe(root)
    with open_pe(tmp_path, data) as pe:
        inventory = parse_resources(pe.ctx, pe.smap, pe.resource.rva, pe.resource.size, limits)
        return parse_version_info(pe.ctx, pe.smap, inventory, limits), pe.codes()


def one(tmp_path, blob, limits=DEFAULT_RESOURCE_LIMITS):
    info, codes = read(tmp_path, tree({RT_VERSION: {1: {LANG_EN_US: blob}}}), limits)
    (block,) = info.blocks
    return block, codes


def values(block):
    return {s.key: s.value for s in block.strings}


def locate(blob: bytes, key: str) -> int:
    """File offset of the node whose key is `key` (the 6 byte header precedes the key)."""
    return blob.index(utf16z(key)) - 6


# -- well-formed blocks -------------------------------------------------------------------------------------


def test_fixed_info_strings_and_translations_decode(tmp_path):
    blob = version_blob((10, 0, 19041, 1), (10, 0, 19041, 2), strings=standard_strings('10.0.19041.1'),
                        translations=[(0x409, 0x4B0), (0x407, 0x4B0)], mask=0x3F, flags=0x2, file_os=0x40004,
                        file_type=2, subtype=7)
    block, codes = one(tmp_path, blob)
    assert codes == set() and block.status == 'ok' and block.warnings == ()
    assert block.fixed == FixedFileInfo((10, 0, 19041, 1), (10, 0, 19041, 2), 0x3F, 0x2, 0x40004, 2, 7)
    assert block.strings[0] == VersionString('040904B0', 'CompanyName', 'Example Corp', False)
    assert [s.key for s in block.strings] == ['CompanyName', 'FileDescription', 'FileVersion', 'InternalName',
                                              'OriginalFilename', 'ProductName', 'ProductVersion']
    assert block.translations == ('040904B0', '040704B0')
    assert (block.leaf.type_id, block.leaf.name, block.leaf.lang) == (RT_VERSION, 1, LANG_EN_US)


def test_table_keys_are_normalised_and_languages_kept_apart(tmp_path):
    blob = version_blob(strings={'040904b0': {'FileVersion': '1.0.0.1'}, '040704B0': {'FileVersion': '1.0.0.1'}})
    block, _codes = one(tmp_path, blob)
    assert [(s.lang_codepage, s.key) for s in block.strings] == [('040904B0', 'FileVersion'),
                                                                 ('040704B0', 'FileVersion')]


def test_missing_fixed_info_still_reads_strings(tmp_path):
    block, codes = one(tmp_path, version_blob(fixed=False, strings=standard_strings()))
    assert block.fixed is None and values(block)['FileVersion'] == '1.0.0.1'
    assert block.status == 'ok' and codes == set()


def test_version_without_string_or_var_tables(tmp_path):
    block, _codes = one(tmp_path, version_blob(strings=None, translations=None))
    assert block.fixed.file_version == (1, 0, 0, 1) and block.strings == () and block.translations == ()


def test_duplicate_keys_are_kept_in_file_order(tmp_path):
    table = node('040904B0', children=[string_node('Comments', 'one'), string_node('Comments', 'two')])
    blob = node('VS_VERSION_INFO', fixed_file_info(), wtype=0, children=[node('StringFileInfo', children=[table])])
    block, _codes = one(tmp_path, blob)
    assert [(s.key, s.value) for s in block.strings] == [('Comments', 'one'), ('Comments', 'two')]


def test_trailing_padding_after_the_root_is_ignored(tmp_path):
    block, codes = one(tmp_path, version_blob(strings=standard_strings()) + bytes(40))
    assert block.status == 'ok' and codes == set()


@pytest.mark.parametrize('tail', [b'\0\0AA', b'\0\0AAA', b'\0\0AAAA', b'\x01', b'\0\0\0\0\x01'])
def test_non_zero_bytes_after_the_last_child_are_stated_whatever_their_number(tmp_path, tail):
    blob = bytearray(version_blob())
    blob += bytes(-len(blob) % 4) + tail
    struct.pack_into('<H', blob, 0, len(blob))
    block, codes = one(tmp_path, bytes(blob))
    assert block.warnings == ('version_block_malformed',) and block.fixed is not None


@pytest.mark.parametrize('parent', ['VS_VERSION_INFO', 'StringFileInfo', '040904B0', 'VarFileInfo'])
def test_a_zero_tail_inside_a_parent_ends_its_children(tmp_path, parent):
    def tail(key):
        return bytes(12) if key == parent else b''

    def closed(key, children, **kw):
        built = node(key, children=children, **kw)
        out = bytearray(built + tail(key))
        struct.pack_into('<H', out, 0, len(out))
        return bytes(out)

    table = closed('040904B0', [string_node('FileVersion', '1.0.0.1')])
    strings = closed('StringFileInfo', [table])
    var = closed('VarFileInfo', [node('Translation', struct.pack('<HH', 0x409, 0x4B0), wtype=0)])
    out = bytearray(node('VS_VERSION_INFO', fixed_file_info(), wtype=0, children=[strings, var])
                    + tail('VS_VERSION_INFO'))
    struct.pack_into('<H', out, 0, len(out))
    block, codes = one(tmp_path, bytes(out))
    assert (block.status, codes) == ('ok', set())
    assert values(block) == {'FileVersion': '1.0.0.1'} and block.translations == ('040904B0',)


@pytest.mark.parametrize('wtype', [0, 1])
def test_a_string_value_length_in_bytes_is_read(tmp_path, wtype):
    """Some linkers write a String's wValueLength in bytes instead of UTF-16 units."""
    items = [node(key, utf16z(value), wtype=wtype, value_length=len(utf16z(value)))
             for key, value in (('CompanyName', 'Example Corp'), ('FileVersion', '1.0.0.1'))]
    blob = node('VS_VERSION_INFO', fixed_file_info(), wtype=0,
                children=[node('StringFileInfo', children=[node('040904B0', children=items)])])
    block, codes = one(tmp_path, blob)
    assert (block.status, codes) == ('ok', set())
    assert values(block) == {'CompanyName': 'Example Corp', 'FileVersion': '1.0.0.1'}


def test_a_value_length_that_is_neither_words_nor_bytes_is_malformed(tmp_path):
    item = node('FileVersion', utf16z('1.0.0.1'), value_length=len(utf16z('1.0.0.1')) + 1)
    blob = node('VS_VERSION_INFO', fixed_file_info(), wtype=0,
                children=[node('StringFileInfo', children=[node('040904B0', children=[item])])])
    block, codes = one(tmp_path, blob)
    assert block.status == 'partial' and codes == {'version_block_malformed'}


def test_a_translation_length_that_splits_a_pair_is_malformed(tmp_path):
    value = struct.pack('<HHH', 0x409, 0x4B0, 0x407)
    blob = node('VS_VERSION_INFO', fixed_file_info(), wtype=0,
                children=[node('VarFileInfo', children=[node('Translation', value, wtype=0)])])
    block, codes = one(tmp_path, blob)
    assert block.translations == ('040904B0',)
    assert block.status == 'partial' and codes == {'version_block_malformed'}


def test_version_leaf_with_unbacked_tail_preserves_facts_and_reports_partial(tmp_path):
    blob = version_blob(strings=standard_strings(), translations=[(0x409, 0x4B0)])
    declared_size = len(blob) + 0x1000
    data, _ = rsrc_pe(tree({RT_VERSION: {1: {LANG_EN_US: Data(blob, size=declared_size)}}}))
    with open_pe(tmp_path, data) as pe:
        inventory = parse_resources(pe.ctx, pe.smap, pe.resource.rva, pe.resource.size)
        (leaf,) = inventory.leaves
        assert leaf.size == declared_size < DEFAULT_RESOURCE_LIMITS.max_version_bytes
        assert pe.smap.rva_to_file_ranges(leaf.rva, leaf.size) is None
        readable = read_leaf(pe.ctx, pe.smap, leaf, DEFAULT_RESOURCE_LIMITS.max_version_bytes)
        assert readable.startswith(blob) and len(readable) < leaf.size
        metadata = inspect_metadata(pe.reader, pe.overview)

    (block,) = metadata.version.blocks
    assert block.fixed.file_version == (1, 0, 0, 1)
    assert values(block)['FileVersion'] == '1.0.0.1'
    assert block.translations == ('040904B0',)
    assert block.status == metadata.status == 'partial'
    assert block.warnings == ('version_block_malformed',)
    serialized = json.loads(json.dumps(metadata.to_dict()))
    assert serialized['status'] == serialized['version']['blocks'][0]['status'] == 'partial'
    assert {warning['code'] for warning in serialized['warnings']} == {'version_block_malformed'}


def test_absent_version_resource_gives_an_empty_set(tmp_path):
    info, codes = read(tmp_path, tree({RT_ICON: {1: {0: b'x'}}}))
    assert (info.blocks, info.primary_index, info.contradictions) == ((), None, ()) and codes == set()


def test_version_text_formats_a_quad():
    assert version_text((10, 0, 19041, 1)) == '10.0.19041.1'


# -- several blocks ---------------------------------------------------------------------------------------------


def test_primary_block_is_the_lowest_name_then_language(tmp_path):
    def blob_for(name, lang):
        return version_blob((name, 0, 0, lang & 0xFF))
    root = tree({RT_VERSION: {2: {0x409: blob_for(2, 0x409)},
                              1: {0x409: blob_for(1, 0x409), 0x407: blob_for(1, 0x407)}}})
    info, _codes = read(tmp_path, root)
    assert [(b.leaf.name, b.leaf.lang) for b in info.blocks] == [(1, 0x407), (1, 0x409), (2, 0x409)]
    assert info.primary_index == 0 and info.blocks[0].fixed.file_version == (1, 0, 0, 7)


def test_named_version_resources_sort_after_numeric_ones(tmp_path):
    root = tree({RT_VERSION: {Name('ALPHA'): {0: version_blob((9, 0, 0, 0))}, 5: {0: version_blob((5, 0, 0, 0))}}})
    info, _codes = read(tmp_path, root)
    assert [b.leaf.name for b in info.blocks] == [5, 'ALPHA']
    assert info.blocks[info.primary_index].fixed.file_version == (5, 0, 0, 0)


def test_blocks_that_agree_have_no_contradictions(tmp_path):
    blob = version_blob(strings=standard_strings())
    info, _codes = read(tmp_path, tree({RT_VERSION: {1: {0x409: blob, 0x407: blob}}}))
    assert len(info.blocks) == 2 and info.contradictions == ()


def test_disagreeing_blocks_are_all_kept_and_the_disagreement_listed(tmp_path):
    old = version_blob((1, 0, 0, 1), (1, 0, 0, 1), strings=standard_strings('1.0.0.1'))
    new = version_blob((2, 0, 0, 1), (2, 0, 0, 1), strings=standard_strings('2.0.0.1'))
    info, _codes = read(tmp_path, tree({RT_VERSION: {1: {0x407: old, 0x409: new}}}))
    assert len(info.blocks) == 2
    assert info.contradictions == ('fixed_disagree:file_version', 'fixed_disagree:product_version',
                                   'string_disagree:FileVersion', 'string_disagree:ProductVersion')


@pytest.mark.parametrize('fixed,text,flagged', [
    ((10, 0, 19041, 1), '10.0.19041.1 (WinBuild.160101.0800)', False),
    ((1, 0, 0, 1), '1, 0, 0, 1', False),
    ((1, 0, 0, 0), '1', False),
    ((2, 5, 1, 0), '2.5.1 beta', False),
    ((2, 0, 0, 0), 'v2', False),
    ((1, 0, 0, 1), '1.0', True),
    ((1, 2, 3, 4), '1.2.3.5', True),
    ((0, 0, 0, 0), '1.0.0.0', True),
], ids=['build-lab-suffix', 'comma-separated', 'one-part', 'trailing-words', 'not-comparable', 'padded-mismatch',
        'last-part-differs', 'zero-fixed'])
def test_file_version_string_is_compared_with_the_fixed_version(tmp_path, fixed, text, flagged):
    strings = {'040904B0': {'FileVersion': text}}
    info, _codes = read(tmp_path, tree({RT_VERSION: {1: {0: version_blob(fixed, strings=strings)}}}))
    assert info.contradictions == (('fixed_vs_string:FileVersion',) if flagged else ())


# -- hostile text ---------------------------------------------------------------------------------------------


def test_values_keep_unicode_and_lose_controls_and_bidi_controls(tmp_path):
    text = 'café \U0001f600 a‮b\x07c⁦d\ud800e\n'
    block, _codes = one(tmp_path, version_blob(strings={'040904B0': {'Comments': text}}))
    assert values(block)['Comments'] == 'café \U0001f600 abcd�e'


def test_hostile_keys_are_cleaned_too(tmp_path):
    block, _codes = one(tmp_path, version_blob(strings={'040904B0': {'Com‮ments\x07': 'x'}}))
    assert [s.key for s in block.strings] == ['Comments']


def test_long_values_and_keys_are_cut_and_flagged(tmp_path):
    strings = {'040904B0': {'Comments': 'v' * 3000, 'K' * 400: 'short'}}
    block, _codes = one(tmp_path, version_blob(strings=strings))
    long_value, long_key = block.strings
    assert len(long_value.value) == 1024 and long_value.truncated is True
    assert len(long_key.key) == 256 and long_key.truncated is True and long_key.value == 'short'


def test_only_the_first_keys_of_a_table_are_read(tmp_path):
    strings = {'040904B0': {f'Key{i:03d}': str(i) for i in range(100)}}
    block, codes = one(tmp_path, version_blob(strings=strings))
    assert len(block.strings) == 64 and 'version_over_cap' in codes and block.status == 'partial'
    assert 'version_over_cap' in block.warnings


# -- hostile structure --------------------------------------------------------------------------------------------


def child_blob(extra: bytes) -> bytes:
    table = string_table('040904B0', {'FileVersion': '1.0.0.1'})
    return node('VS_VERSION_INFO', fixed_file_info(), wtype=0, children=[node('StringFileInfo', children=[table]), extra])


def patched(blob: bytes, key: str, fmt: str, value: int, delta: int = 0) -> bytes:
    out = bytearray(blob)
    struct.pack_into(fmt, out, locate(blob, key) + delta, value)
    return bytes(out)


GOOD = version_blob(strings=standard_strings())
SHORT_VALUE_LENGTH = patched(GOOD, 'VS_VERSION_INFO', '<H', 20, delta=2)

HOSTILE = {
    'root-key-wrong': (version_blob(root_key='VS_VERSION_INFX', strings=standard_strings()), 'malformed',
                       'version_key_mismatch'),
    'zero-length-child': (child_blob(bytes(8) + b'\x01\x00\x00\x00'), 'partial', 'version_block_malformed'),
    'child-below-header': (child_blob(struct.pack('<HHH', 3, 0, 1) + bytes(6)), 'partial', 'version_block_malformed'),
    'child-longer-than-parent': (patched(GOOD, 'StringFileInfo', '<H', 0xFFF0), 'partial', 'version_block_malformed'),
    'root-longer-than-data': (GOOD[:-20], 'partial', 'version_block_malformed'),
    'fixed-length-short': (SHORT_VALUE_LENGTH, 'malformed', 'version_block_malformed'),
    'fixed-signature-wrong': (version_blob(strings=standard_strings(), signature=0xDEADBEEF), 'partial',
                              'version_block_malformed'),
    'table-key-not-hex': (version_blob(strings={'ZZZZZZZZ': {'FileVersion': '1.0.0.1'}}), 'partial',
                          'version_key_mismatch'),
    'root-key-unterminated': (node('VS_VERSION_INFO'.encode('utf-16-le'), b'', wtype=0), 'malformed',
                              'version_block_malformed'),
    'fixed-beyond-root-length': (patched(GOOD, 'VS_VERSION_INFO', '<H', 50), 'malformed', 'version_block_malformed'),
    'cut-inside-fixed-info': (GOOD[:60], 'malformed', 'version_block_malformed'),
}


@pytest.mark.parametrize('name', list(HOSTILE))
def test_hostile_structure_is_reported_and_never_raises(tmp_path, name):
    blob, status, code = HOSTILE[name]
    began = time.process_time()
    block, codes = one(tmp_path, blob)
    assert time.process_time() - began <= CPU_BUDGET_S
    assert block.status == status and code in block.warnings and code in codes
    if status == 'malformed':
        assert block.fixed is None and block.strings == ()


def test_a_wrong_fixed_signature_gives_no_fixed_info_but_keeps_the_strings(tmp_path):
    block, _codes = one(tmp_path, HOSTILE['fixed-signature-wrong'][0])
    assert block.fixed is None and values(block)['FileVersion'] == '1.0.0.1'


def test_a_lying_child_length_keeps_what_was_read_before_it(tmp_path):
    block, _codes = one(tmp_path, HOSTILE['zero-length-child'][0])
    assert values(block) == {'FileVersion': '1.0.0.1'} and block.fixed is not None


PAIRS = ((LANG_EN_US, 0x4B0), (0x0407, 0x4E4))
TABLE = string_table('040904B0', standard_strings()['040904B0'])
VARS = node('VarFileInfo', children=[var_node(PAIRS)])


def unread_parts(*, value_length=52, var=None, strings_key='StringFileInfo', vars_key='VarFileInfo', extra=()):
    return node('VS_VERSION_INFO', fixed_file_info(), wtype=0, value_length=value_length, children=[
        node(strings_key, children=[TABLE]), node(vars_key, children=[var or var_node(PAIRS)]), *extra])


def test_the_undamaged_resource_of_the_next_test_is_read_without_a_warning(tmp_path):
    block, codes = one(tmp_path, unread_parts())
    assert block.status == 'ok' and codes == set() and len(block.strings) == 7 and len(block.translations) == 2


@pytest.mark.parametrize('blob, code, strings, translations', [
    (unread_parts(strings_key='TtringFileInfo'), 'version_key_mismatch', 0, 2),
    (unread_parts(vars_key='UarFileInfo'), 'version_key_mismatch', 7, 0),
    (unread_parts(var=node('Uranslation', struct.pack('<4H', *PAIRS[0], *PAIRS[1]), wtype=0, value_length=8)),
     'version_key_mismatch', 7, 0),
    (unread_parts(extra=[node('Private', utf16z('x'), value_length=2)]), 'version_key_mismatch', 7, 2),
    (unread_parts(value_length=127), 'version_block_malformed', 7, 2),
    (unread_parts(value_length=53), 'version_block_malformed', 7, 2),
    (unread_parts(var=node('Translation', struct.pack('<4H', *PAIRS[0], *PAIRS[1]), wtype=0, value_length=4)),
     'version_block_malformed', 7, 1),
    (unread_parts(var=node('Translation', struct.pack('<4H', *PAIRS[0], *PAIRS[1]), wtype=0, value_length=0)),
     'version_block_malformed', 7, 0),
], ids=['strings-key', 'vars-key', 'translation-key', 'extra-child', 'root-value-long', 'root-value-odd', 'one-pair-counted',
        'no-pair-counted'])
def test_a_part_that_is_not_read_is_stated(tmp_path, blob, code, strings, translations):
    """Without the warning the block would say that the file has no such strings or languages."""
    block, codes = one(tmp_path, blob)
    assert (block.status, codes) == ('partial', {code}) and block.fixed is not None
    assert (len(block.strings), len(block.translations)) == (strings, translations)


@pytest.mark.parametrize('filler', [bytes(1), bytes(4), b'\x01\x02\x03\x04', bytes(64)], ids=['odd', 'zeros', 'data', 'long'])
def test_children_behind_a_root_value_that_really_is_longer_are_read(tmp_path, filler):
    value = fixed_file_info() + filler
    block, codes = one(tmp_path, node('VS_VERSION_INFO', value, wtype=0, value_length=len(value), children=[
        node('StringFileInfo', children=[TABLE]), VARS]))
    assert (block.status, codes) == ('partial', {'version_block_malformed'}) and block.fixed is not None
    assert (len(block.strings), len(block.translations)) == (7, 2)


@pytest.mark.parametrize('end, strings', [('StringFileInfo', 0), ('VarFileInfo', 7)])
def test_a_root_that_ends_before_its_children_is_stated(tmp_path, end, strings):
    blob = bytearray(unread_parts())
    struct.pack_into('<H', blob, 0, blob.find(end.encode('utf-16-le')) - 6)
    block, codes = one(tmp_path, bytes(blob))
    assert (block.status, codes) == ('partial', {'version_block_malformed'}) and block.fixed is not None
    assert (len(block.strings), len(block.translations)) == (strings, 0)


def test_zeros_after_the_root_are_padding(tmp_path):
    block, codes = one(tmp_path, unread_parts() + bytes(12))
    assert block.status == 'ok' and codes == set()


def test_a_string_that_swallows_the_next_one_is_stated(tmp_path):
    blob = bytearray(unread_parts())
    first, second = (blob.find(key.encode('utf-16-le')) - 6 for key in ('CompanyName', 'FileDescription'))
    struct.pack_into('<H', blob, first, second + struct.unpack_from('<H', blob, second)[0] - first)
    block, codes = one(tmp_path, bytes(blob))
    assert (block.status, codes) == ('partial', {'version_block_malformed'}) and len(block.strings) == 6
    assert values(block)['CompanyName'] == 'Example Corp'


def test_odd_unterminated_and_surrogate_values_are_decoded_leniently(tmp_path):
    table = node('040904B0', children=[
        node('Odd', utf16z('abc') + b'\x41', value_length=5),
        node('Unterminated', 'xyz'.encode('utf-16-le'), value_length=3),
        string_node('Lone', 'a\ud800b'),
        node('Empty', b'', value_length=0)])
    blob = node('VS_VERSION_INFO', fixed_file_info(), wtype=0, children=[node('StringFileInfo', children=[table])])
    block, _codes = one(tmp_path, blob)
    assert values(block) == {'Odd': 'abc', 'Unterminated': 'xyz', 'Lone': 'a�b', 'Empty': ''}


def test_a_string_key_without_a_terminator_does_not_disturb_its_siblings(tmp_path):
    glued = node('FileVersion'.encode('utf-16-le'), utf16z('1.0'), value_length=4)
    table = node('040904B0', children=[glued, string_node('ProductName', 'P')])
    blob = node('VS_VERSION_INFO', fixed_file_info(), wtype=0, children=[node('StringFileInfo', children=[table])])
    block, _codes = one(tmp_path, blob)
    assert values(block)['ProductName'] == 'P' and block.fixed is not None


def test_leaf_data_outside_the_image_is_unreadable_not_empty(tmp_path):
    root = tree({RT_VERSION: {1: {0: Data(b'', rva=0xFFFF0000, size=200)}}})
    info, codes = read(tmp_path, root)
    (block,) = info.blocks
    assert block.status == 'unreadable' and block.fixed is None and 'version_block_malformed' in codes


def test_an_empty_leaf_is_malformed(tmp_path):
    block, _codes = one(tmp_path, b'')
    assert block.status == 'malformed' and block.fixed is None


# -- limits ---------------------------------------------------------------------------------------------------


def test_a_leaf_over_the_byte_cap_is_read_up_to_the_cap(tmp_path):
    block, codes = one(tmp_path, version_blob(strings=standard_strings()) + bytes(100_000))
    assert codes == {'version_over_cap'} and block.status == 'partial'
    assert block.fixed.file_version == (1, 0, 0, 1) and len(block.strings) == 7


def test_a_structure_cut_by_the_byte_cap_keeps_the_parsed_prefix(tmp_path):
    block, codes = one(tmp_path, GOOD, ResourceLimits(max_version_bytes=120))
    assert block.fixed is not None and 'version_over_cap' in codes and block.status == 'partial'


@pytest.mark.parametrize('cap', [0, 1, 5, 6, 20, 38, 60])
def test_cap_that_prevents_reading_a_valid_root_reports_partial_without_facts(tmp_path, cap):
    block, codes = one(tmp_path, GOOD, ResourceLimits(max_version_bytes=cap))
    assert block.status == 'partial'
    assert block.warnings == ('version_over_cap',) and codes == {'version_over_cap'}
    assert block.fixed is None and block.strings == () and block.translations == ()


def test_zero_budget_does_not_classify_a_nonempty_short_leaf(tmp_path):
    block, codes = one(tmp_path, b'\x01', ResourceLimits(max_version_bytes=0))
    assert block.status == 'partial' and codes == {'version_over_cap'}


def test_byte_cap_inside_a_valid_child_key_keeps_fixed_facts(tmp_path):
    cap = locate(GOOD, 'StringFileInfo') + 7
    block, codes = one(tmp_path, GOOD, ResourceLimits(max_version_bytes=cap))
    assert block.status == 'partial' and codes == {'version_over_cap'}
    assert block.fixed.file_version == (1, 0, 0, 1) and block.strings == ()


@pytest.mark.parametrize('cap', [2, 6])
def test_invalid_root_length_observed_before_the_cap_is_malformed(tmp_path, cap):
    blob = patched(GOOD, 'VS_VERSION_INFO', '<H', 3)
    block, codes = one(tmp_path, blob, ResourceLimits(max_version_bytes=cap))
    assert block.status == 'malformed' and codes == {'version_block_malformed', 'version_over_cap'}


def test_observed_root_length_beyond_the_leaf_is_malformed_at_two_bytes(tmp_path):
    blob = patched(GOOD, 'VS_VERSION_INFO', '<H', len(GOOD) + 1)
    block, codes = one(tmp_path, blob, ResourceLimits(max_version_bytes=2))
    assert block.status == 'malformed' and codes == {'version_block_malformed', 'version_over_cap'}


@pytest.mark.parametrize('key', ['StringFileInfo', '040904B0'])
@pytest.mark.parametrize('short_length', [False, True])
def test_observed_invalid_child_length_remains_visible_when_only_two_bytes_were_read(tmp_path, key, short_length):
    start = locate(GOOD, key)
    length = 4 if short_length else len(GOOD) - start + 1
    blob = patched(GOOD, key, '<H', length)
    block, codes = one(tmp_path, blob, ResourceLimits(max_version_bytes=start + 2))
    assert block.status == 'partial' and codes == {'version_block_malformed', 'version_over_cap'}
    assert block.fixed.file_version == (1, 0, 0, 1) and block.strings == ()


def test_two_bytes_of_trailing_padding_are_ignored_at_a_byte_cap(tmp_path):
    root = node('VS_VERSION_INFO', fixed_file_info(), wtype=0, children=[node('StringFileInfo')])
    assert len(root) % 4 == 0
    padded = struct.pack('<H', len(root) + 2) + root[2:] + bytes(2)
    block, codes = one(tmp_path, padded + bytes(40), ResourceLimits(max_version_bytes=len(padded)))
    assert block.status == 'partial' and codes == {'version_over_cap'}
    assert block.fixed.file_version == (1, 0, 0, 1)


@pytest.mark.parametrize('overstated', [False, True])
@pytest.mark.parametrize('clipped', [False, True])
def test_observed_string_extent_and_partial_text(tmp_path, overstated, clipped):
    value = utf16z('ValueMarker')
    item = node('Comments', value, value_length=len(value) // 2 + (100 if overstated else 0))
    table = node('040904B0', children=[item])
    blob = node('VS_VERSION_INFO', fixed_file_info(), wtype=0, children=[node('StringFileInfo', children=[table])])
    cap = blob.index(value) + 4 if clipped else len(blob)
    block, codes = one(tmp_path, blob, ResourceLimits(max_version_bytes=cap))
    expected = {'version_block_malformed'} if overstated else set()
    if clipped:
        expected.add('version_over_cap')
    assert codes == expected
    assert block.status == ('partial' if expected else 'ok')
    assert block.strings == (VersionString('040904B0', 'Comments', 'Va' if clipped else 'ValueMarker', clipped),)


def test_observed_string_terminator_marks_text_complete_even_when_padding_is_capped(tmp_path):
    blob = version_blob(strings={'040904B0': {'Comments': 'ValueMarker'}})
    block, codes = one(tmp_path, blob + bytes(40), ResourceLimits(max_version_bytes=len(blob)))
    assert block.status == 'partial' and codes == {'version_over_cap'}
    assert block.strings == (VersionString('040904B0', 'Comments', 'ValueMarker', False),)


@pytest.mark.parametrize('overstated', [False, True])
@pytest.mark.parametrize('clipped', [False, True])
def test_observed_translation_extent_and_complete_pairs(tmp_path, overstated, clipped):
    value = struct.pack('<HHHH', 0x409, 1200, 0x407, 1252)
    var = node('Translation', value, value_length=len(value) + (100 if overstated else 0), wtype=0)
    blob = node('VS_VERSION_INFO', fixed_file_info(), wtype=0, children=[node('VarFileInfo', children=[var])])
    cap = blob.index(value) + 5 if clipped else len(blob)
    block, codes = one(tmp_path, blob, ResourceLimits(max_version_bytes=cap))
    expected = {'version_block_malformed'} if overstated else set()
    if clipped:
        expected.add('version_over_cap')
    assert codes == expected
    assert block.status == ('partial' if expected else 'ok')
    assert block.translations == (('040904B0',) if clipped else ('040904B0', '040704E4'))


def test_byte_cap_does_not_hide_a_fully_read_unterminated_root_key(tmp_path):
    blob = HOSTILE['root-key-unterminated'][0]
    block, codes = one(tmp_path, blob + bytes(40), ResourceLimits(max_version_bytes=len(blob)))
    assert block.status == 'malformed' and codes == {'version_block_malformed', 'version_over_cap'}


def test_byte_cap_does_not_hide_a_wrong_root_key(tmp_path):
    block, codes = one(tmp_path, HOSTILE['root-key-wrong'][0], ResourceLimits(max_version_bytes=40))
    assert block.status == 'malformed' and codes == {'version_key_mismatch', 'version_over_cap'}


def test_byte_cap_does_not_hide_a_root_value_length_beyond_its_declared_end(tmp_path):
    blob = patched(GOOD, 'VS_VERSION_INFO', '<H', 0xFFFF, delta=2)
    block, codes = one(tmp_path, blob, ResourceLimits(max_version_bytes=40))
    assert block.status == 'malformed' and codes == {'version_block_malformed', 'version_over_cap'}


def test_node_boundary_is_not_a_byte_cap_when_the_leaf_has_padding(tmp_path):
    too_long = node('StringFileInfo')
    blob = child_blob(struct.pack('<H', len(too_long) + 4) + too_long[2:])
    block, codes = one(tmp_path, blob + bytes(40), ResourceLimits(max_version_bytes=len(blob)))
    assert block.status == 'partial' and codes == {'version_block_malformed', 'version_over_cap'}
    assert block.fixed.file_version == (1, 0, 0, 1)


def test_leaf_with_a_huge_declared_size_can_stop_at_the_unbacked_boundary_before_the_cap(tmp_path):
    root = tree({RT_VERSION: {1: {0: Data(GOOD, size=0xFFFFFFF0)}}})
    info, codes = read(tmp_path, root)
    (block,) = info.blocks
    assert block.fixed is not None and values(block)['FileVersion'] == '1.0.0.1'
    assert block.status == 'partial' and codes == {'version_block_malformed'}


def test_only_sixteen_blocks_are_read(tmp_path):
    root = tree({RT_VERSION: {1: {lang: GOOD for lang in range(1, 21)}}})
    info, codes = read(tmp_path, root)
    assert len(info.blocks) == 16 and 'version_over_cap' in codes
    assert [b.leaf.lang for b in info.blocks] == list(range(1, 17))


# -- parity ---------------------------------------------------------------------------------------------------------


def parity_trees():
    good = version_blob((10, 0, 19041, 1), (10, 0, 19041, 2), strings=standard_strings('10.0.19041.1'))
    other = version_blob((3, 1, 4, 1), (3, 1, 4, 1))
    return {
        'single': tree({RT_VERSION: {1: {LANG_EN_US: good}}}),
        'lowest-name-wins': tree({RT_VERSION: {7: {LANG_EN_US: other}, 3: {LANG_EN_US: good}}}),
        'lowest-language-wins': tree({RT_VERSION: {1: {0x409: other, 0x407: good}}}),
        'named-entry-ignored': tree({RT_VERSION: {Name('FIRST'): {0: other}, 2: {0: good}}}),
        'no-fixed-info': tree({RT_VERSION: {1: {0: version_blob(fixed=False, strings=standard_strings())}}}),
        'wrong-root-key': tree({RT_VERSION: {1: {0: version_blob(root_key='VS_VERSION_INFX')}}}),
        'bad-signature': tree({RT_VERSION: {1: {0: version_blob(signature=0x1234)}}}),
        'no-version': tree({RT_ICON: {1: {0: b'x'}}}),
    }


@pytest.mark.parametrize('case', list(parity_trees()))
def test_primary_block_agrees_with_the_csaf_identity_reader(tmp_path, case):
    data, _info = rsrc_pe(parity_trees()[case])
    with open_pe(tmp_path, data) as pe:
        inventory = parse_resources(pe.ctx, pe.smap, pe.resource.rva, pe.resource.size)
        info = parse_version_info(pe.ctx, pe.smap, inventory)
        csaf = read_version_info(pe.reader, pe.overview)
    fixed = info.blocks[info.primary_index].fixed if info.primary_index is not None else None
    mine = (version_text(fixed.file_version), version_text(fixed.product_version)) if fixed else (None, None)
    assert mine == (csaf.file_version, csaf.product_version)


def assert_block_matches_pefile(pefile, tmp_path, data):
    """The single version block of `data` equals pefile's reading (tables compared by upper-cased key)."""
    pe = pefile.PE(data=data)
    fixed = pe.VS_FIXEDFILEINFO[0]
    expected_tables = {table.LangID.decode().upper(): {k.decode(): v.decode() for k, v in table.entries.items()}
                       for info in pe.FileInfo[0] if info.Key == b'StringFileInfo' for table in info.StringTable}
    with open_pe(tmp_path, data) as opened:
        inventory = parse_resources(opened.ctx, opened.smap, opened.resource.rva, opened.resource.size)
        (block,) = parse_version_info(opened.ctx, opened.smap, inventory).blocks
    ours = block.fixed
    assert [fixed.FileVersionMS, fixed.FileVersionLS, fixed.ProductVersionMS, fixed.ProductVersionLS] == [
        ours.file_version[0] << 16 | ours.file_version[1], ours.file_version[2] << 16 | ours.file_version[3],
        ours.product_version[0] << 16 | ours.product_version[1], ours.product_version[2] << 16 | ours.product_version[3]]
    assert (fixed.FileFlagsMask, fixed.FileFlags, fixed.FileOS, fixed.FileType, fixed.FileSubtype) == (
        ours.flags_mask, ours.flags, ours.os, ours.type, ours.subtype)
    mine: dict[str, dict[str, str]] = {}
    for item in block.strings:
        mine.setdefault(item.lang_codepage, {})[item.key] = item.value
    assert mine == expected_tables
    return block


def test_agrees_with_pefile_on_builder_versions(tmp_path):
    pefile = pytest.importorskip('pefile')
    strings = {'040904B0': {'CompanyName': 'Example Corp', 'FileVersion': '10.0.19041.1'},
               '040704B0': {'CompanyName': 'Beispiel GmbH', 'FileVersion': '10.0.19041.1'}}
    blob = version_blob((10, 0, 19041, 1), (10, 0, 19041, 2), strings=strings, flags=0x2, file_os=0x40004)
    data, _info = rsrc_pe(tree({RT_VERSION: {1: {LANG_EN_US: blob}}}))
    block = assert_block_matches_pefile(pefile, tmp_path, data)
    assert block.fixed.file_version == (10, 0, 19041, 1) and block.fixed.product_version == (10, 0, 19041, 2)


def test_agrees_with_pefile_on_real_windows_launchers(tmp_path):
    pefile = pytest.importorskip('pefile')
    versioned = [path for path in real_launchers() if hasattr(pefile.PE(path, fast_load=False), 'VS_FIXEDFILEINFO')]
    if not versioned:
        pytest.skip('this pip carries no distlib launcher executables with a version resource')
    for launcher in versioned:
        block = assert_block_matches_pefile(pefile, tmp_path, launcher.read_bytes())
        assert block.status == 'ok' and block.strings, launcher.name


# -- never raises -------------------------------------------------------------------------------------------------


def test_mutated_version_blobs_never_raise_and_stay_bounded(tmp_path):
    blob = version_blob((10, 0, 19041, 1), strings=standard_strings())
    for seed in range(120):
        mutated = mutate(blob, seed, flips=1 + seed % 10)
        began = time.process_time()
        block, _codes = one(tmp_path, mutated)
        assert time.process_time() - began <= CPU_BUDGET_S * 4
        assert block.status in ('ok', 'partial', 'malformed')
        json.dumps(asdict(block))


@FAST
@given(st.binary(min_size=0, max_size=400))
def test_arbitrary_version_bytes_never_raise(blob):
    data, _info = rsrc_pe(tree({RT_VERSION: {1: {0: Data(blob)}}}))
    with tempfile.TemporaryDirectory() as folder, open_pe(Path(folder), data) as pe:
        inventory = parse_resources(pe.ctx, pe.smap, pe.resource.rva, pe.resource.size)
        info = parse_version_info(pe.ctx, pe.smap, inventory)
        assert len(info.blocks) == 1
