"""WB1 section 6, section 8 and question 9: 'no-results' needs a complete index. Text that was cut before it
was indexed, and a part of a file that could not be read, make the coverage 'truncated' and the status
'partial'."""
from __future__ import annotations

import hashlib
import io
import struct
from dataclasses import replace
from types import SimpleNamespace

import pytest
from pe_builder import PeSpec, SectionSpec, build_pe, build_pe_ex
from search_builders import RAW_STRINGS, RAW_SYMBOLS, make_service
from test_search_sources_tools import Advisories, Port, Snapshots, pair, snapshot, spec, stored, string

from patchtrace.pe_overview.inspect import inspect_pe
from patchtrace.search import build as builds
from patchtrace.search import cli
from patchtrace.search.contracts import CoverageEntry, SearchRequest, SearchResult
from patchtrace.search.limits import KIB, SearchLimits
from patchtrace.search.query import parse_query
from patchtrace.search.segment import SegmentDoc, SegmentGap, build_segment, open_segment
from patchtrace.search.service import SearchService
from patchtrace.search.sources import pe
from patchtrace.search.sources.advisory import MAX_TEXT_BYTES, advisory_specs, plain
from patchtrace.search.view_model import panel_state

LONG = ('Request rejected by the parser: ' + 'field %s has an unexpected length; ' * 8
        + 'maxHeaderQuota exceeded')
TOKEN = 'ghp_' + 'a1B2' * 10


def raw_service(tmp_path, *strings):
    return make_service(tmp_path / 'project', raw={
        'strings': {'added': [*RAW_STRINGS['added'], *strings], 'deleted': RAW_STRINGS['deleted']},
        'symbols': RAW_SYMBOLS})


def ask(service, tmp_path, text, **kw):
    """The result of one search and its coverage entries by group."""
    result = SearchService(service, tmp_path / 'cache', **kw).search(SearchRequest(plan=parse_query(text)))
    return result, {entry.group: entry for entry in result.coverage}


def exit_code(service, tmp_path, text, extra_specs=lambda _request: ()) -> int:
    return cli.main(['P', '--query', text, '--json', '--cache-dir', str(tmp_path / 'cli')],
                    opener=lambda _path: (service, None), extra_specs=extra_specs,
                    stdout=io.StringIO(), stderr=io.StringIO())


# --- strings of the raw output ------------------------------------------------------------------------------

def test_a_long_string_is_searchable_to_its_end_and_shown_by_its_start(tmp_path):
    service = raw_service(tmp_path, LONG)
    assert len(LONG) > 256
    for text in ('rejected parser', 'maxHeaderQuota', '"unexpected length; maxHeaderQuota"',
                 'Request maxHeaderQuota'):
        result, groups = ask(service, tmp_path, text)
        assert (result.status, result.total) == ('ok', 1), text
        assert result.hits[0].evidence[0].title.startswith('Request rejected')
    assert groups['raw'].status == 'indexed'  # nothing was cut, so absence is proven
    assert ask(service, tmp_path, 'absentword')[0].status == 'no-results'
    assert exit_code(service, tmp_path, 'absentword') == 4


def test_a_string_beyond_the_field_limit_is_counted_and_proves_no_absence(tmp_path):
    service = raw_service(tmp_path, 'startword ' + 'x ' * (40 * KIB) + 'endword', LONG)
    result, groups = ask(service, tmp_path, 'endword')
    assert (result.status, result.total) == ('partial', 0)
    assert groups['raw'].status == 'truncated' and groups['raw'].reason.startswith('text cut in 1 of ')
    assert 'unchanged functions: not indexed' in groups['raw'].reason     # the older reason stays
    assert ask(service, tmp_path, 'startword')[0].total == 1
    assert exit_code(service, tmp_path, 'endword') == 3
    again = SearchService(service, tmp_path / 'cache').coverage()          # read back from the stored segment
    assert {e.group: (e.status, e.reason) for e in again}['raw'] == ('truncated', groups['raw'].reason)


@pytest.mark.parametrize('before', [10, 300, 4090, 9000, 60_000])
def test_a_secret_anywhere_in_the_indexed_text_hides_the_whole_string(tmp_path, before):
    service = raw_service(tmp_path, 'w ' * (before // 2) + TOKEN + ' tailword')
    for text in (TOKEN, 'tailword'):
        assert ask(service, tmp_path, text)[0].total == 0
    result, _groups = ask(service, tmp_path, 'redacted')
    assert any('github-token' in e.title for hit in result.hits for e in hit.evidence)


def test_a_raw_entry_without_readable_text_proves_no_absence(tmp_path):
    result, groups = ask(raw_service(tmp_path, {'address': 4096}, ''), tmp_path, 'absentword')
    assert (result.status, groups['raw'].status) == ('partial', 'truncated')
    assert 'entries of an unknown form' in groups['raw'].reason
    _result, groups = ask(raw_service(tmp_path / 'empty', '', {'string': ''}), tmp_path / 'empty', 'absentword')
    assert groups['raw'].status == 'indexed'


# --- decompiled code ----------------------------------------------------------------------------------------

def code_service(tmp_path, lines: int):
    service = make_service(tmp_path / f'project-{lines}')
    function = next(m for m in service.project.matches if m.id == 'm-mod').newer[0]
    function.code = 'void f(void) {\n' + '  a = a + 1;\n' * lines + '  ZwQuarantineSink(a);\n}\n'
    return service


def test_code_that_the_view_cut_proves_no_absence(tmp_path):
    result, groups = ask(code_service(tmp_path, 20_000), tmp_path, 'ZwQuarantineSink')
    assert (result.status, result.total) == ('partial', 0)
    assert groups['fn'].status == 'truncated' and groups['fn'].reason.startswith('text cut in 1 of ')
    result, groups = ask(code_service(tmp_path, 200), tmp_path, 'ZwQuarantineSink')
    assert (result.status, result.total) == ('ok', 1) and groups['fn'].status == 'indexed'


def test_the_cut_is_part_of_the_segment_identity(tmp_path):
    """The indexed text of 20,000 lines and of 20,001 lines is the same; only the second one was cut."""
    digests = set()
    for extra in ('', '\nq'):
        service = make_service(tmp_path / f'p{len(extra)}')
        function = next(m for m in service.project.matches if m.id == 'm-mod').newer[0]
        function.code = '\n'.join(['a'] * 20_000) + extra
        digests.add({s.group: s.digest16 for s in builds.build_request(service).specs}['fn'])
    assert len(digests) == 2


def test_cut_assembly_is_no_cut_of_the_indexed_code(tmp_path):
    service = make_service(tmp_path / 'project')
    function = next(m for m in service.project.matches if m.id == 'm-mod').newer[0]
    function.assembly = 'nop\n' * 20_001
    assert ask(service, tmp_path, 'absentword')[1]['fn'].status == 'indexed'


def test_a_long_signature_is_searchable_to_its_end(tmp_path):
    service = make_service(tmp_path / 'project')
    function = next(m for m in service.project.matches if m.id == 'm-mod').newer[0]
    function.metadata['sig'] = 'int f(' + 'struct very_long_type_name * p, ' * 20 + 'zLastParameter q)'
    result, groups = ask(service, tmp_path, 'in:signature zLastParameter')
    assert result.total == 1 and groups['fn'].status == 'indexed'


# --- the PE file --------------------------------------------------------------------------------------------

def patched_newer(tmp_path, change):
    service = make_service(tmp_path / 'project')
    artifact = next(a for a in service.project.artifacts if a.side == 'newer')
    path = service.root / artifact.relative_path
    data = bytearray(path.read_bytes())
    optional = struct.unpack_from('<I', data, 0x3C)[0] + 24
    data = change(data, optional + (112 if struct.unpack_from('<H', data, optional)[0] == 0x20B else 96))
    path.write_bytes(bytes(data))
    artifact.sha256, artifact.size = hashlib.sha256(bytes(data)).hexdigest(), len(data)
    return service


def moved(index: int):
    def change(data, directories):
        struct.pack_into('<I', data, directories + 8 * index, 0x00F00000)
        return data
    return change


@pytest.mark.parametrize(('change', 'query', 'reason'), [
    (moved(1), 'kind:import side:newer WriteFile', 'import table not read'),
    (moved(0), 'kind:export side:newer NewExport', 'export table not read'),
    (lambda data, directories: data[:directories + 4], 'kind:import side:newer WriteFile',
     'file headers not read')],
    ids=['imports', 'exports', 'headers'])
def test_an_unreadable_table_proves_no_absence(tmp_path, change, query, reason):
    service = patched_newer(tmp_path, change)
    result, groups = ask(service, tmp_path, query)
    assert (result.status, result.total) == ('partial', 0)
    assert groups['pe:newer'].status == 'truncated' and reason in groups['pe:newer'].reason
    assert ask(service, tmp_path, 'absentword')[1]['pe:older'].status == 'indexed'
    assert exit_code(service, tmp_path, query) == 3


def test_a_file_without_imports_is_complete(tmp_path):
    service = patched_newer(tmp_path, lambda data, _directories: bytearray(build_pe()))
    result, groups = ask(service, tmp_path, 'kind:import side:newer WriteFile')
    assert groups['pe:newer'].status == 'indexed' and result.status == 'no-results'


def test_a_cut_import_list_proves_no_absence(tmp_path, monkeypatch):
    real = pe.inspect_pe

    def cut(reader):
        overview = real(reader)
        return replace(overview, imports=replace(overview.imports, truncated=True))

    monkeypatch.setattr(pe, 'inspect_pe', cut)
    _result, groups = ask(make_service(tmp_path / 'project'), tmp_path, 'absentword')
    assert groups['pe:newer'].status == 'truncated' and 'import table incomplete' in groups['pe:newer'].reason


MANY = [f'ApiFunctionNumber{i:03d}' for i in range(120)]
OUTSIDE = 0x00F00000


def built(**kw):
    """A PE with two import DLLs, and the file offsets the tests below damage."""
    kw.setdefault('imports', {'EVILNET.dll': ['Beacon', 'WriteFile', 'Sleep'], 'KERNEL32.dll': MANY})
    data, info = build_pe_ex(PeSpec(**kw))
    return bytearray(data), info


def outside(field: str, delta: int, code: str = '<I'):
    data, info = built()
    struct.pack_into(code, data, info[field] + delta, OUTSIDE)
    return data


@pytest.mark.parametrize(('data', 'query'), [
    (outside('first_thunk_off', 8, '<Q'), 'WriteFile'), (outside('import_desc_off', 12), 'EVILNET'),
    (outside('import_desc_off', 20), 'ApiFunctionNumber119'), *((built()[0][:-cut], 'ApiFunctionNumber119')
                                                                for cut in (0x400, 0x800, 0xC00))],
    ids=['function-name', 'dll-name', 'thunks', 'cut-400', 'cut-800', 'cut-c00'])
def test_an_import_table_with_unreadable_parts_proves_no_absence(tmp_path, data, query):
    """The table was parsed, but a name in it was not: the entry says `<unreadable ...>`."""
    service = patched_newer(tmp_path, lambda _data, _directories: data)
    query = f'kind:import side:newer {query}'
    result, groups = ask(service, tmp_path, query)
    assert (result.status, result.total) == ('partial', 0)
    assert groups['pe:newer'].status == 'truncated'
    assert 'import table incomplete' in groups['pe:newer'].reason
    assert exit_code(service, tmp_path, query) == 3


def pe_stream(data: bytes):
    """The labels and the gaps of the `pe:newer` group for one file."""
    reader = SimpleNamespace(size=len(data), sha256='0' * 64, read=lambda start, count: data[start:start + count])
    overview = inspect_pe(reader)
    loader = SimpleNamespace(overview=lambda _side: overview if overview.status != 'not_pe' else None)
    items = list(pe._documents(loader, 'newer'))
    return ({doc.display for doc in items if isinstance(doc, SegmentDoc)},
            [item.reason for item in items if isinstance(item, SegmentGap)])


IMPORTS = {'KERNEL32.dll': ['CreateFileW', 'WriteFile'], 'ntdll.dll': ['NtClose']}
EXPORTS, SYMBOLS = ('t.dll', ['Alpha', 'Beta']), (bytes(16), 1, 'C:\\b\\symbols.pdb')


@pytest.mark.parametrize(('parts', 'names'), [
    ({'imports': IMPORTS}, {'KERNEL32.dll!WriteFile', 'ntdll.dll!NtClose'}),
    ({'imports': {}, 'exports': EXPORTS}, {'Alpha', 'Beta'}),
    ({'imports': {}, 'rsds': SYMBOLS}, {'PDB: symbols.pdb'}),
    ({'imports': {}, 'sections': [SectionSpec('.text'), SectionSpec('.payload')]}, {'Section: .payload'}),
    ({'imports': IMPORTS, 'exports': EXPORTS, 'rsds': SYMBOLS}, {'ntdll.dll!NtClose', 'Beta', 'PDB: symbols.pdb'})],
    ids=['imports', 'exports', 'symbols', 'sections', 'all'])
def test_every_cut_of_a_file_that_loses_a_name_is_a_gap(parts, names):
    """Wherever the file ends: a name the whole file has and the index lacks is never proven absent."""
    data, _info = built(**parts)
    whole, gaps = pe_stream(bytes(data))
    assert not gaps and names <= whole
    lost, silent = 0, []
    for size in range(0x100, len(data)):
        found, gaps = pe_stream(bytes(data[:size]))
        lost += not whole <= found
        if not (gaps or whole <= found):
            silent.append(hex(size))
    assert lost > 10 and not silent


def test_a_partly_read_section_table_is_a_gap():
    data, info = built(sections=[SectionSpec('.text'), SectionSpec('.payload')])
    struct.pack_into('<H', data, info['e_lfanew'] + 6, 200)           # more sections than are read
    _found, gaps = pe_stream(bytes(data))
    assert 'section table incomplete' in gaps


# --- tool output --------------------------------------------------------------------------------------------

def test_a_tool_that_kept_only_part_of_its_output_proves_no_absence(tmp_path):
    items = [string('newer', 's1', 'f-new-1', 1)]
    whole = Port(dict([pair('floss', 'newer', strings=items)]))
    part = Port(dict([pair('floss', 'newer', strings=items, truncated=True)]))
    assert (spec(whole, 'tool:floss:newer').partial, spec(part, 'tool:floss:newer').partial) == (False, True)


def test_a_stored_prefix_of_a_tool_string_is_counted_as_cut():
    base = string('newer', 's1', 'f-new-1', 1)
    whole = base.model_copy(update={'display_value': 'a' * 253, 'length': 253})
    cut = base.model_copy(update={'display_value': 'a' * 253 + '...', 'length': 300})
    dots = base.model_copy(update={'display_value': 'a' * 247 + '...', 'length': 250})
    port = Port(dict([pair('floss', 'newer', strings=[whole, cut, dots])]))
    found = {doc.text_title: doc.cut for doc in spec(port, 'tool:floss:newer').documents()}
    assert found == {whole.display_value: False, cut.display_value: True, dots.display_value: False}


# --- advisories and CVE records -----------------------------------------------------------------------------

def advisory(count: int, detail='10.0.{0}.1: update https://support.example.invalid/help/{0}'):
    """One stored advisory with `count` remediations; the link of number `i` names KB `5000000 + i`."""
    item = stored('synthetic-advisory-rev1.json')
    first, *others = item.facts.vulnerabilities
    fix = first.remediations[0]
    fixes = tuple(fix.model_copy(update={
        'details': detail.format(i), 'url': f'https://catalog.example.invalid/Search.aspx?q=KB{5000000 + i}'})
        for i in range(count))
    first = first.model_copy(update={'remediations': fixes})
    item.facts = item.facts.model_copy(update={'vulnerabilities': (first, *others)})
    return item


def stored_text(tmp_path, items=(), warnings=(), records=()):
    """`ask` and the exit code over a project with these advisories and CVE records."""
    service = make_service(tmp_path / 'project')

    def extra(_request):
        return advisory_specs(Advisories(list(items), warnings), Snapshots(list(records)))
    return lambda text: (*ask(service, tmp_path, text, extra_specs=extra),
                         exit_code(service, tmp_path, text, extra))


def test_a_cut_advisory_proves_no_absence_and_keeps_its_kb_numbers(tmp_path):
    whole, long = stored_text(tmp_path / 'whole', [advisory(100)]), stored_text(tmp_path / 'long', [advisory(900)])
    result, groups, code = whole('absentword kind:advisory')
    assert (result.status, groups['adv'].status, code) == ('no-results', 'indexed', 4)
    result, groups, code = long('KB5000899 kind:advisory')
    assert (result.status, result.total, code) == ('partial', 0, 3)
    assert groups['adv'].status == 'truncated' and groups['adv'].reason.startswith('text cut in 1 of ')
    result, _groups, code = long('KB5000899 kind:kb')              # every KB number of the whole text is indexed
    assert (result.total, code) == (1, 0) and result.hits[0].evidence[0].title == 'KB5000899'


def test_a_cut_cve_record_proves_no_absence(tmp_path):
    parts = [snapshot(text=f'{"x" * (MAX_TEXT_BYTES // 4)} part{i} {word}').descriptions[0]
             for i, word in enumerate(('', '', '', 'endword'))]
    long = snapshot().model_copy(update={'descriptions': tuple(parts)})
    result, groups, code = stored_text(tmp_path, records=[long, snapshot(cve='CVE-2099-10002')])('endword kind:cve')
    assert (result.status, result.total, code) == ('partial', 0, 3)
    assert (groups['cve'].status, groups['cve'].reason) == ('truncated', 'text cut in 1 of 2 documents')


def test_an_advisory_that_was_not_read_proves_no_absence(tmp_path):
    result, groups, code = stored_text(tmp_path, [advisory(1)], ['broken row'])('absentword kind:advisory')
    assert (result.status, result.total, code) == ('partial', 0, 3)
    assert groups['adv'].status == 'truncated' and '1 advisory file(s)' in groups['adv'].reason
    digests = {advisory_specs(Advisories([advisory(1)], warnings), None)[0].digest16
               for warnings in ((), ['a'], ['a', 'b'])}
    assert len(digests) == 3                                       # a result kept for the whole set is not reused


@pytest.mark.parametrize(('text', 'words'), [
    ('Versions < 1.5.7 and > 0.9 are affected', '"1.5.7 and"'),
    ('See <https://support.example.invalid/help/5012345> for details', '"help/5012345"'),
    ('Install <KB5012345> now', 'KB5012345'), ('Contact <security@example.invalid>', 'security'),
    ('The path C:\\Users\\<username>\\AppData is written', 'username'),
    ('Update <vendor product> to the fixed build', '"vendor product"'),
    ('Reached when if (len<size && buf>0) holds', '"size buf"'),
    ('A std::vector<AccessToken> is used after free', 'AccessToken'),
    ('Reached when if (a<b && limit>0) holds', 'limit'),
    ('A List<Object> is read through http://<address>/path and <data>', '"address path and data"'),
    ('A List<Object> is read', 'object'),
    ('The browser mishandles a crafted <iframe> element', 'iframe'),
    ('Injection through the <script> tag', 'script'), ('Injection through <IMG> or <svg/>', '"img or svg"'),
    ('A stray </title> tag ends the parser state', '"stray title tag"'),
    ('Run copy <dir> first', '"copy dir first"')])
def test_text_between_angle_brackets_that_is_no_markup_stays_searchable(tmp_path, text, words):
    search = stored_text(tmp_path, [advisory(1, detail=text)], records=[snapshot(text=text)])
    assert search(f'{words} kind:advisory')[0].total == 1
    assert search(f'{words} kind:cve')[0].total == 1


def test_markup_is_still_removed():
    text = ('a<p class="x">b</p>c<br/>d<!-- e -->f<?xml version="1.0"?>g<h1>h</h1>i<IMG SRC=x onerror=alert(1)>j'
            '<svg/onload=alert(1)>k<o:p>l</o:p>m<!DOCTYPE html>n')
    assert ''.join(plain(text).split()) == 'abcdfghijklmn'
    known = 'a<title>b</title >c<A HREF="x">d</A><label for=e>e<Table>f</table>'
    assert plain(known).split() == list('abcdef')
    quoted = 'A <script> tag in <b>bold <b> </b>text</b> and <script>code</script>'
    assert plain(quoted).split() == 'A <script> tag in bold text and code'.split()


# --- the segment and the panel ------------------------------------------------------------------------------

def test_a_gap_is_kept_with_the_segment(tmp_path):
    docs = [SegmentDoc('string', None, '', 'a', 0, text_title='a'), SegmentGap('import table not read'),
            SegmentDoc('string', None, '', 'b', 1, text_title='b' * 200)]
    info = build_segment(tmp_path, 'raw', '0' * 16, docs, ('text',), limits=SearchLimits(field_bytes=100))
    assert (info.docs, info.truncated) == (2, True)
    assert info.gaps == 'import table not read; text cut in 1 of 2 documents'
    with open_segment(info.path) as segment:
        assert segment.info == info


def test_the_panel_names_the_incomplete_group(tmp_path):
    entry = CoverageEntry(group='raw', kinds=('string',), status='truncated', docs=3,
                          reason='text cut in 1 of 3 documents')
    result = SearchResult(status='partial', coverage=(entry,))
    state = panel_state(has_project=True, query='zz', result=result)
    assert state.text == ("No results for 'zz', but the index is incomplete: raw (text cut in 1 of 3 "
                          'documents). This does not show the text is absent from the binary.')
