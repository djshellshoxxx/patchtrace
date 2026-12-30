"""What a result shows is found again, and a word after any control or format character is a word (WB1
section 6, 7). Invented text."""
from __future__ import annotations

import pytest
from test_search_cut_text import ask, raw_service

from patchtrace.models import AnalystAnnotation
from patchtrace.search.contracts import SearchRequest
from patchtrace.search.query import parse_query
from patchtrace.search.service import SearchService
from patchtrace.search.view_model import row_view

RAW = ('reading\rwriting', 'Name:\tValue', 'usage:\t%s [options]', '\tInvalidHeader\r', 'a\t\tb c', 'head\t!\ttail',
       'page\x0cBreak', 'esc\x1bTitle', 'zero\u200bWidth', 'first\nSecond', r'C:\new\test')


def test_each_shown_title_and_snippet_finds_its_row_again(tmp_path):
    service = raw_service(tmp_path, *RAW)
    service.project.annotations.append(AnalystAnnotation(target_id='m-mod', kind='note',
                                                         text='size\tOverflowGuard was added'))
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
    ('Width', r'zero\u200bWidth'), ('"page Break"', r'page\x0cBreak'), ('"zero Width"', r'zero\u200bWidth'),
])
def test_a_word_after_any_control_or_format_character_is_found_and_shown_escaped(tmp_path, query, title):
    result, _ = ask(raw_service(tmp_path, *RAW), tmp_path, query)
    assert result.status == 'ok', query
    [row] = [e for hit in result.hits for e in hit.evidence]
    assert (row.title, row.snippet) == (title, title) and row.spans


def test_a_word_after_a_written_control_escape_is_found(tmp_path):
    result, _ = ask(raw_service(tmp_path, r'red\x1bAlert', r'pad\u200bGap'), tmp_path, 'Alert')
    assert result.status == 'ok' and r'red\x1bAlert' in result.hits[0].evidence[0].snippet
