"""What a result shows is found again, and a word after any control or format character is a word (WB1
section 6, 7). Invented text."""
from __future__ import annotations

import pytest
from search_builders import RUN, make_service
from test_search_cut_text import ask, raw_service

from patchtrace.models import AnalystAnnotation, FunctionMatch, FunctionRecord
from patchtrace.search.contracts import SearchRequest
from patchtrace.search.query import parse_query
from patchtrace.search.service import SearchService
from patchtrace.search.view_model import row_view

RAW = ('reading\rwriting', 'Name:\tValue', 'usage:\t%s [options]', '\tInvalidHeader\r', 'a\t\tb c', 'head\t!\ttail',
       'page\x0cBreak', 'esc\x1bTitle', 'zero\u200bWidth', 'first\nSecond', r'C:\new\test',
       'Error opening file\nC:\\temp\\upd.log', 'left\tright\\nend', 'Name:\\tValue', r'at \x41bc\tdef',
       'inner\ue000wall\x1emark\\tdone')  # the characters that stand between two copies in the index


def test_each_shown_title_and_snippet_finds_its_row_again(tmp_path):
    service = raw_service(tmp_path, *RAW)
    for text in ('size\tOverflowGuard was added', 'OverflowGuard is new\nSee C:\\temp\\log.txt'):
        service.project.annotations.append(AnalystAnnotation(target_id='m-mod', kind='note', text=text))
    search = SearchService(service, tmp_path / 'cache')
    hits = [h for kind in ('kind:string', 'OverflowGuard') for h in search.search(SearchRequest(plan=parse_query(kind))).hits]
    checked = 0
    for hit in hits:
        for shown in {hit.evidence[0].title, hit.evidence[0].snippet, row_view(hit).cells[2]}:
            for query in (shown, f'"{shown}"'):
                result = search.search(SearchRequest(plan=parse_query(query)))
                assert hit.hit_id in [h.hit_id for h in result.hits], (query, result.status)
                checked += 1
    assert checked > 2 * len(RAW)


@pytest.mark.parametrize('query, title', [
    ('writing', r'reading\rwriting'), ('Break', r'page\x0cBreak'), ('Title', r'esc\x1bTitle'),
    ('Width', r'zero\u200bWidth'), ('wall', r'inner\ue000wall\x1emark\tdone'),
    ('done', r'inner\ue000wall\x1emark\tdone'),
    ('"page Break"', r'page\x0cBreak'), ('"zero Width"', r'zero\u200bWidth'),
])
def test_a_word_after_any_control_or_format_character_is_found_and_shown_escaped(tmp_path, query, title):
    result, _ = ask(raw_service(tmp_path, *RAW), tmp_path, query)
    assert result.status == 'ok', query
    [row] = [e for hit in result.hits for e in hit.evidence]
    assert (row.title, row.snippet) == (title, title) and row.spans


def test_a_word_after_a_written_control_escape_is_found(tmp_path):
    result, _ = ask(raw_service(tmp_path, r'red\x1bAlert', r'pad\u200bGap'), tmp_path, 'Alert')
    assert result.status == 'ok' and r'red\x1bAlert' in result.hits[0].evidence[0].snippet


def test_the_shown_snippet_of_a_code_result_finds_it_again(tmp_path):
    service = make_service(tmp_path / 'project')
    tabbed = "int FormatLine(int v) {\n\tif (v == '\\n') {\n\t\treturn OddWord(v);\n\t}\n}"
    spaced = 'int FormatLine(int v) {\n    if (v)\n        return PlainWord(v);\n}'
    service.project.matches[0].newer[0].code, service.project.matches[0].older[0].code = tabbed, spaced
    for word in ('OddWord', 'PlainWord'):
        result, _ = ask(service, tmp_path, word)
        [snippet] = [e.snippet for hit in result.hits for e in hit.evidence if e.kind == 'code']
        again, _ = ask(service, tmp_path, f'"{snippet}"')
        assert [h.hit_id for h in again.hits] == [h.hit_id for h in result.hits], snippet


# --- an escape in the query is the text that was typed ---------------------------------------------------

PATHS = (r'Microsoft\Windows\CurrentVersion\Run', r'%SystemRoot%\temp\upd.log', r'SOFTWARE\Windows NT\Now')
NAMES = ('IsEmpty', 'QueueEmpty', 'TimerTick', 'UnlockFrame', 'EwesTotal')


def path_service(tmp_path):
    service = raw_service(tmp_path, *PATHS, 'the ewe is here')
    for n, name in enumerate(NAMES):
        code = f'int {name}(int t) {{ return list.empty(t) + un + ew; }}'
        record = FunctionRecord(id=f'fx-{n}', artifact_id='art-newer', run_id=RUN, name=name,
                                address=f'14000{n}a00', address_space='virtual', code=code)
        service.project.matches.append(FunctionMatch(id=f'mx-{n}', run_id=RUN, category='added',
                                                     newer=[record]))
    return service


@pytest.mark.parametrize('mode', ['auto', 'words', 'prefix'])
@pytest.mark.parametrize('query, title', [(r'\temp', PATHS[1]), (r'\run', PATHS[0]), (r'\Run', PATHS[0]),
                                          (r'\nt', PATHS[2]), (r'%SystemRoot%\temp', PATHS[1])])
def test_a_path_part_that_starts_like_an_escape_is_searched_as_typed(tmp_path, query, title, mode):
    service = path_service(tmp_path)
    plan = parse_query(query, mode=mode)
    result = SearchService(service, tmp_path / 'cache').search(SearchRequest(plan=plan))
    assert [e.title for hit in result.hits for e in hit.evidence] == [title]


def test_an_excluded_path_part_removes_only_what_was_typed(tmp_path):
    result, _ = ask(path_service(tmp_path), tmp_path, r'ewe -\new')
    assert [e.title for hit in result.hits for e in hit.evidence if e.kind == 'string'] == ['the ewe is here']
    other = tmp_path / 'other'
    result, _ = ask(raw_service(other, 'Name:\tValue', 'Name: Value'), other, r'Name -Name:\tValue')
    assert [e.title for hit in result.hits for e in hit.evidence] == ['Name: Value']


def test_both_texts_that_are_shown_alike_are_found(tmp_path):
    """A real tab and a written one look the same in a result, so the text is both of them."""
    result, _ = ask(raw_service(tmp_path, 'Name:\tValue', r'Name:\tValue'), tmp_path, r'Name:\tValue')
    assert [e.title for hit in result.hits for e in hit.evidence] == [r'Name:\tValue'] * 2
