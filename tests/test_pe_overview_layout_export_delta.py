"""RD-F02: per-section RVA / raw offset / characteristics deltas and the export name delta of `compare_overviews`.
Synthetic records and PEs only; nothing is executed or loaded."""
from __future__ import annotations

import pytest
from pe_builder import PeSpec, SectionSpec, build_pe

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.pe_overview import Limits, PeOverview, SectionInfo, compare_overviews, inspect_pe
from patchtrace.pe_overview.api_delta import compute_api_delta
from patchtrace.pe_overview.models import DataDirectory, ExportsInfo, PeWarning

RX, RWX, RW = 0x60000020, 0xE0000020, 0xC0000040
RVA, RAW, CHARS = 'Section virtual addresses (RVA)', 'Section raw file offsets', 'Section characteristics'
WX, EXP = 'Writable and executable sections', 'Export names in one file only'
SECTION_ROWS = (RVA, RAW, CHARS, WX)


def sec(name, va=0x1000, roff=0x400, chars=RX):
    return SectionInfo(name, va, 0x100, roff, 0x200, chars, (), None, 0, False)


def side(sections=(), *, names=None, truncated=False, export_dir=True, warnings=()):
    exports = None if names is None else ExportsInfo('x.dll', len(names), len(names), tuple(names), truncated)
    return PeOverview(size=1, sha256='0' * 64, status='ok', sections=tuple(sections), exports=exports,
                      warnings=tuple(PeWarning(c, c) for c in warnings),
                      data_directories=(DataDirectory(0, 'Export', 1 if export_dir else 0, 40 if export_dir else 0,
                                                      export_dir),))


def rows(older, newer):
    return {r.field: r for r in compare_overviews(older, newer)}


def test_identical_layout_is_unchanged():
    got = rows(side([sec('.text')]), side([sec('.text')]))
    assert [got[n].status for n in SECTION_ROWS] == ['unchanged'] * 4
    assert got[RVA].older == '.text:0x1000' and got[RAW].older == '.text:0x400'
    assert got[CHARS].older == '.text:0x60000020 (CODE|EXECUTE|READ)'
    assert got[WX].older == got[WX].newer == '(none)'


def test_moved_sections_report_signed_deltas():
    got = rows(side([sec('.text'), sec('.data', 0x3000, 0x800, RW)]),
               side([sec('.text', 0x2000, 0x600), sec('.data', 0x2800, 0x800, RW)]))
    assert got[RVA].status == got[RAW].status == 'changed' and got[CHARS].status == 'unchanged'
    assert got[RVA].reason == '.text +0x1000 (0x1000 to 0x2000); .data -0x800 (0x3000 to 0x2800)'
    assert got[RAW].reason == '.text +0x200 (0x400 to 0x600)'
    assert got[RVA].newer == '.text:0x2000, .data:0x2800' and got[RVA].provenance == 'section table'


@pytest.mark.parametrize('before,after,reason', [
    (RX, RWX, 'became writable and executable: .text'),
    (RW, RWX, 'became writable and executable: .text'),
    (RWX, RX, 'no longer writable and executable: .text'),
])
def test_writable_and_executable_transitions(before, after, reason):
    got = rows(side([sec('.text', chars=before)]), side([sec('.text', chars=after)]))
    assert got[WX].status == 'changed' and got[WX].reason == reason
    assert got[CHARS].status == 'changed'


def test_characteristics_reason_names_gained_and_lost_flags():
    got = rows(side([sec('.text', chars=RX)]), side([sec('.text', chars=RW)]))
    assert got[CHARS].reason == ('.text 0x60000020 to 0xc0000040: gained INITIALIZED_DATA, WRITE; '
                                 'lost CODE, EXECUTE')


def test_added_removed_and_duplicate_section_names():
    got = rows(side([sec('.a'), sec('.a', 0x2000), sec('.old', chars=RWX)]),
               side([sec('.a'), sec('.a', 0x5000), sec('.new', chars=RWX)]))
    assert got[RVA].older == '.a:0x1000, .a#2:0x2000, .old:0x1000'
    assert got[RVA].reason == '.a#2 +0x3000 (0x2000 to 0x5000); only in older: .old; only in newer: .new'
    assert got[WX].reason == ('writable and executable in a section only in newer: .new; '
                              'writable and executable in a section only in older: .old')
    assert 'vulnerab' not in ' '.join(r.reason for r in got.values()).lower()


def test_reordered_sections_say_so():
    a, b = sec('.a'), sec('.b', 0x2000)
    got = rows(side([a, b]), side([b, a]))
    assert got[RVA].status == 'changed' and got[RVA].reason == 'section order differs; matched values are identical'


@pytest.mark.parametrize('code', ['section_count_over_cap', 'section_table_truncated'])
def test_incomplete_section_list_is_unavailable(code):
    got = rows(side([sec('.text')]), side([], warnings=(code,)))
    assert [got[n].status for n in SECTION_ROWS] == ['unavailable'] * 4
    assert all('newer' in got[n].reason for n in SECTION_ROWS)


def test_export_names_added_and_removed():
    row = rows(side(names=['keep', 'gone', 'Beta']), side(names=['keep', 'beta', 'alpha']))[EXP]
    assert (row.status, row.older, row.newer) == ('changed', 'Beta, gone', 'alpha, beta')
    assert row.reason == '2 added, 2 removed (older to newer)'
    assert 'ordinal-only' in row.provenance


def test_export_duplicates_count_once():
    row = rows(side(names=['a', 'a', 'b']), side(names=['a', 'b', 'b']))[EXP]
    assert (row.status, row.older, row.newer) == ('unchanged', '(none)', '(none)')


def test_absent_export_table_is_a_known_empty_set():
    row = rows(side(export_dir=False), side(names=['f']))[EXP]
    assert (row.status, row.older, row.newer) == ('changed', '(none)', 'f')


@pytest.mark.parametrize('broken,why', [
    (side(names=['a'], truncated=True), 'cut short'),
    (side(names=None), 'could not be read'),
    (PeOverview(size=1, sha256='0' * 64, status='not_pe'), 'could not be read'),
])
def test_unknown_export_table_is_unavailable(broken, why):
    row = rows(side(names=['a', 'b']), broken)[EXP]
    assert (row.status, row.older, row.newer) == ('unavailable', '', '')
    assert 'newer file' in row.reason and why in row.reason


def test_export_list_is_bounded_and_says_so():
    row = rows(side(names=[]), side(names=[f'n{i:03d}' for i in range(53)]))[EXP]
    assert row.newer.endswith('n049 (+3 more not shown)') and 'n050' not in row.newer
    assert row.reason == '53 added, 0 removed (older to newer); lists show the first 50 names per side'


def parse(tmp_path, data, name, limits=None):
    path = tmp_path / name
    path.write_bytes(data)
    with VerifiedArtifactReader.open_path(path) as reader:
        return inspect_pe(reader, limits=limits or Limits())


def test_real_parse_end_to_end(tmp_path):
    old = parse(tmp_path, build_pe(PeSpec(exports=('x.dll', ['keep', 'old']))), 'o.dll')
    new = parse(tmp_path, build_pe(PeSpec(exports=('x.dll', ['keep', 'new']),
                                          sections=[SectionSpec('.text', b'\x90' * 64, RWX)])), 'n.dll')
    got = rows(old, new)
    assert (got[EXP].older, got[EXP].newer) == ('old', 'new')
    assert got[WX].reason == 'became writable and executable: .text'


def test_truncated_export_name_marks_the_table_truncated(tmp_path):
    data = build_pe(PeSpec(exports=('x', ['abcdefgh1', 'abcdefgh2'])))
    ov = parse(tmp_path, data, 'long.dll', Limits(max_name_length=8))
    assert ov.exports.truncated
    assert rows(ov, ov)[EXP].status == 'unavailable'


# -- names that differ only in characters the display replaces -----------------------------------------------------

def pair(tmp_path, make):
    """Two parses whose names differ only in a control byte (`\\x01` against `\\x02`), both displayed as `?`."""
    return [parse(tmp_path, build_pe(make(c)), f'{i}.dll') for i, c in enumerate('\x01\x02')]


def assert_shown_clean(got):
    assert not any(c in r.older + r.newer + r.reason for r in got.values() for c in '\x01\x02')


def test_export_names_hidden_by_sanitising_are_still_compared(tmp_path):
    old, new = pair(tmp_path, lambda c: PeSpec(exports=('x', ['f' + c, '?mangled@@'])))
    got = rows(old, new)
    assert (got[EXP].status, got[EXP].older, got[EXP].newer) == ('changed', 'f?', 'f?')
    assert got[EXP].reason == ('1 added, 1 removed (older to newer); '
                               'names shown alike differ in characters that are not displayed')
    assert rows(old, old)[EXP].status == 'unchanged'
    assert_shown_clean(got)


def test_section_names_hidden_by_sanitising_are_still_compared(tmp_path):
    old, new = pair(tmp_path, lambda c: PeSpec(sections=[SectionSpec('.a' + c, characteristics=RWX)]))
    got = rows(old, new)
    for field in ('Section names', 'Section sizes (virtual/raw)', *SECTION_ROWS):
        assert got[field].status == 'changed' and got[field].older == got[field].newer, field
        assert 'not displayed' in got[field].reason, field
    assert got[RVA].reason.startswith('only in older: .a?; only in newer: .a?')
    assert all(rows(old, old)[f].status == 'unchanged' for f in ('Section names', *SECTION_ROWS))
    assert_shown_clean(got)


def test_import_dll_names_hidden_by_sanitising_are_still_compared(tmp_path):
    old, new = pair(tmp_path, lambda c: PeSpec(imports={f'K{c}.dll': ['f']}))
    row = rows(old, new)['Imported DLLs']
    assert (row.status, row.older, row.newer) == ('changed', 'k?.dll', 'k?.dll')
    assert row.reason.startswith('added: k?.dll; removed: k?.dll') and 'not displayed' in row.reason
    changes = compute_api_delta(older=old, newer=new).changes
    assert sorted((c.change, c.dll, c.name) for c in changes) == [('added', 'k?.dll', 'f'), ('removed', 'k?.dll', 'f')]


def test_imported_function_names_hidden_by_sanitising_are_still_compared(tmp_path):
    old, new = pair(tmp_path, lambda c: PeSpec(imports={'K.dll': ['f' + c]}))
    delta = compute_api_delta(older=old, newer=new)
    assert delta.status == 'changed'
    assert sorted((c.change, c.dll, c.name) for c in delta.changes) == [
        ('added', 'k.dll', 'f?'), ('removed', 'k.dll', 'f?')]
    assert compute_api_delta(older=old, newer=old).status == 'unchanged'


def test_dll_name_case_still_ignored_for_hidden_characters(tmp_path):
    old = parse(tmp_path, build_pe(PeSpec(imports={'K\x01.DLL': ['f']})), 'u.exe')
    new = parse(tmp_path, build_pe(PeSpec(imports={'k\x01.dll': ['f']})), 'l.exe')
    assert rows(old, new)['Imported DLLs'].status == 'unchanged'
    assert compute_api_delta(older=old, newer=new).status == 'unchanged'


def test_pdb_path_hidden_by_sanitising_is_still_compared(tmp_path):
    old, new = pair(tmp_path, lambda c: PeSpec(rsds=(bytes(16), 1, f'a{c}.pdb')))
    row = rows(old, new)['PDB path']
    assert (row.status, row.older, row.newer) == ('changed', 'a?.pdb', 'a?.pdb') and 'not displayed' in row.reason


def cut_pair(tmp_path, make):
    """Two parses whose names differ only past an 8-byte name limit."""
    return [parse(tmp_path, build_pe(make(c)), f'{i}.exe', Limits(max_name_length=8)) for i, c in enumerate('12')]


def test_cut_import_function_name_makes_the_api_delta_unavailable(tmp_path):
    old, new = cut_pair(tmp_path, lambda c: PeSpec(imports={'K.dll': ['abcdefgh' + c]}))
    assert old.imports.truncated and old.imports.dlls[0].truncated
    delta = compute_api_delta(older=old, newer=new)
    assert delta.status == 'unavailable' and 'cut short' in delta.reason and not delta.changes
    assert rows(old, new)['Imported DLLs'].status == 'unchanged'  # the DLL names themselves were read whole


def test_cut_import_dll_name_is_never_reported_unchanged(tmp_path):
    old, new = cut_pair(tmp_path, lambda c: PeSpec(imports={f'abcdefgh{c}.dll': ['f']}))
    assert old.imports.truncated
    assert compute_api_delta(older=old, newer=new).status == 'unavailable'
    row = rows(old, new)['Imported DLLs']
    assert (row.status, row.older, row.newer) == ('unavailable', 'abcdefgh', 'abcdefgh')
    assert row.reason == ('older and newer: an imported DLL name was cut short, so equal listed names do not show '
                          'equal DLL names')


def test_import_name_of_exactly_the_limit_is_not_truncated(tmp_path):
    old = parse(tmp_path, build_pe(PeSpec(imports={'abcd.dll': ['abcdefgh']})), 'x.exe', Limits(max_name_length=8))
    assert not old.imports.truncated
    assert rows(old, old)['Imported DLLs'].status == 'unchanged'
    assert compute_api_delta(older=old, newer=old).status == 'unchanged'
