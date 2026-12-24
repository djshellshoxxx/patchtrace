"""RD-F02: per-section RVA / raw offset / characteristics deltas and the export name delta of `compare_overviews`.
Synthetic records and PEs only; nothing is executed or loaded."""
from __future__ import annotations

import pytest
from pe_builder import PeSpec, SectionSpec, build_pe

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.pe_overview import Limits, PeOverview, SectionInfo, compare_overviews, inspect_pe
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
