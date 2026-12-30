"""A word after a tab, a carriage return or an escape that stands for one is a word (WB1 section 6). Invented text."""
from __future__ import annotations

import pytest
from search_builders import make_service
from test_search_cut_text import ask, raw_service
from test_search_sources_tools import Port, pair, string

from patchtrace.models import AnalystAnnotation
from patchtrace.search.sources.tools import tool_specs

RAW = ('  -h\tShow this help', 'reading\rwriting', '\tInvalidHeader', r'C:\new\test')


def shown(result):
    return [(e.title, e.snippet, e.spans) for hit in result.hits for e in hit.evidence]


@pytest.mark.parametrize('query, title', [
    ('Show', r'  -h\tShow this help'), ('"Show this"', r'  -h\tShow this help'),
    ('writing', r'reading\rwriting'), ('InvalidHeader', r'\tInvalidHeader'),
    ('new', r'C:\new\test'), ('test', r'C:\new\test'),
])
def test_a_word_after_a_tab_or_return_in_a_string_is_found_and_shown_escaped(tmp_path, query, title):
    result, _ = ask(raw_service(tmp_path, *RAW), tmp_path, query)
    assert result.status == 'ok', query
    [(found, snippet, spans)] = [row for row in shown(result) if row[0] == title]
    assert snippet == title and spans


def test_a_word_after_a_tab_in_a_note_is_found(tmp_path):
    service = make_service(tmp_path / 'project')
    service.project.annotations.append(AnalystAnnotation(target_id='m-mod', kind='note',
                                                         text='size\tOverflowGuard was added here'))
    result, _ = ask(service, tmp_path, 'OverflowGuard')
    assert result.status == 'ok' and any(r'size\tOverflowGuard' in snippet for _, snippet, _ in shown(result))


def test_a_word_after_a_written_escape_in_code_or_a_floss_string_is_found(tmp_path):
    service = make_service(tmp_path / 'project')
    record = service.project.matches[0].newer[0]
    record.code = 'int FormatLine(int v) {\n    puts("\\nFailureText");\n\treturn v;\n}'
    port = Port(dict([pair('floss', 'newer', strings=[string('newer', r'-q\tQuietMode\r\nTrailer')])]))
    specs = lambda _request: tool_specs(port)  # noqa: E731
    for query, expected in (('FailureText', r'puts("\nFailureText")'), ('QuietMode', r'-q\tQuietMode'),
                            ('Trailer', r'\r\nTrailer'), ('nFailureText', r'\nFailureText'), ('return', 'return v')):
        result, _ = ask(service, tmp_path, query, extra_specs=specs)
        snippets = [snippet for _, snippet, _ in shown(result)]
        assert any(expected in s for s in snippets), (query, snippets)
        assert not any(c in s for s in snippets for c in '\x1c\x1d\x1e'), query


BODY = ('int FormatLine(int v) {\n    if (v == 0) {\n        puts("\\nFailureText");\n        return -1;\n'
        + '    }\n' + '    v = v + 1;\n' * 30
        + '    if (IsAdmin(v)) {\n        puts("\\tGranted");\n    }\n    return v;\n}')


@pytest.mark.parametrize('query, expected', [
    ('FailureText', r'…puts("\nFailureText");…'), ('Granted', r'…puts("\tGranted");…'),
    ('puts FailureText', r'…puts("\nFailureText");…'),
])
def test_a_snippet_shows_code_only_in_the_order_of_the_source(tmp_path, query, expected):
    service = make_service(tmp_path / 'project')
    service.project.matches[0].newer[0].code = BODY
    result, _ = ask(service, tmp_path, query)
    [snippet] = [e.snippet for hit in result.hits for e in hit.evidence if e.kind == 'code']
    assert snippet == expected


def test_a_word_after_an_escape_in_a_note_is_shown_with_the_text_around_it(tmp_path):
    service = make_service(tmp_path / 'project')
    text = ('The check was removed.\n' + 'filler words here\n' * 9
            + 'The fix is \\nReverted in build 7\nend of the note')
    service.project.annotations.append(AnalystAnnotation(target_id='m-mod', kind='note', text=text))
    result, _ = ask(service, tmp_path, 'Reverted')
    [(_, snippet, spans)] = shown(result)
    assert snippet == r'…words here\nfiller words here\nThe fix is \nReverted in build 7\nend of the note'
    assert [snippet[a:b] for a, b in spans] == ['Reverted']


@pytest.mark.parametrize('query', ['"the note The check"', '"the note Reverted"', '"here Reverted"',
                                   '"note See"'])
def test_a_phrase_that_the_text_does_not_hold_is_not_found(tmp_path, query):
    service = make_service(tmp_path / 'project')
    text = 'The check is gone\\nReverted here\nSee C:\\new\\log.txt\tfor it\nend of the note'
    service.project.annotations.append(AnalystAnnotation(target_id='m-mod', kind='note', text=text))
    result, _ = ask(service, tmp_path, query)
    assert result.status == 'no-results'
