"""A mode that did not run a query over some text cannot say the text is absent (WB1 section 9)."""
from __future__ import annotations

import io

import pytest
from search_builders import make_service
from test_search_cut_text import ask

from patchtrace.search import cli
from patchtrace.search.contracts import SearchRequest
from patchtrace.search.query import parse_query
from patchtrace.search.service import SearchService
from patchtrace.search.view_model import panel_state


def run(service, tmp_path, query, mode):
    return SearchService(service, tmp_path / 'cache').search(SearchRequest(plan=parse_query(query, mode=mode)))


def not_searched(result):
    return ' '.join(w for w in result.warnings if w.startswith('Not searched: '))


@pytest.mark.parametrize('mode, query, what', [
    ('substring', 'ontos', 'strings'), ('substring', 'Config', 'strings'), ('substring', 'Rt', 'at least 3'),
    ('substring', '"Pr"', 'at least 3'), ('substring', 'absentword', 'strings'),
    ('exact', r'Contoso\Config', 'strings'), ('exact', 'absentword', 'strings'),
    ('exact', 'Format Line', 'one word'), ('exact', 'Format*', 'one word'),
])
def test_no_results_is_not_claimed_for_text_a_mode_did_not_search(tmp_path, mode, query, what):
    service = make_service(tmp_path / 'project')
    result = run(service, tmp_path, query, mode)
    assert (result.status, result.total) == ('partial', 0)
    assert what in not_searched(result)
    shown = panel_state(has_project=True, query=query, result=result)
    assert shown.id == 'Q6' and what in shown.text and 'partial: nothing' not in shown.text
    out = io.StringIO()
    code = cli.main(['P', '--query', query, '--mode', mode, '--json', '--cache-dir', str(tmp_path / 'cli')],
                    opener=lambda _path: (service, None), stdout=out, stderr=io.StringIO())
    assert code == 3


@pytest.mark.parametrize('query', ['"FormatLine"', 'FormatLine'])
def test_exact_mode_compares_a_quoted_name_with_the_whole_name(tmp_path, query):
    result = run(make_service(tmp_path / 'project'), tmp_path, query, 'exact')
    assert result.hits and result.hits[0].tier == 0


def test_substring_mode_takes_a_phrase_as_one_fragment(tmp_path):
    result = run(make_service(tmp_path / 'project'), tmp_path, '"CopyMemory"', 'substring')
    assert [e.title for hit in result.hits for e in hit.evidence] == ['RtlCopyMemoryHelper']


@pytest.mark.parametrize('mode, query', [('substring', 'absentword kind:function'), ('exact', 'absentword in:name')])
def test_absence_stays_proven_when_only_names_were_asked_for(tmp_path, mode, query):
    result = run(make_service(tmp_path / 'project'), tmp_path, query, mode)
    assert result.status == 'no-results' and not not_searched(result)


def test_similar_mode_finds_a_name_that_is_exactly_the_query(tmp_path):
    result = run(make_service(tmp_path / 'project'), tmp_path, 'RtlCopyMemoryHelper', 'similar')
    assert result.hits and result.hits[0].tier == 0
    assert ask(make_service(tmp_path / 'other'), tmp_path, 'RtlCopyMemoryHelper')[0].hits


@pytest.mark.parametrize('mode', ['auto', 'words', 'similar', 'prefix'])
@pytest.mark.parametrize('query, title', [
    ('Format* kind:function', 'FormatLine'), ('Format* in:name', 'FormatLine'),
    ('Rtl* kind:function', 'RtlCopyMemoryHelper'), ('Copy* Memory in:name', 'RtlCopyMemoryHelper'),
    ('Copy* "memory helper" in:name', 'RtlCopyMemoryHelper'),
])
def test_a_word_mode_looks_at_names_for_a_word_with_a_star(tmp_path, mode, query, title):
    result = run(make_service(tmp_path / 'project'), tmp_path, query, mode)
    assert {e.title for hit in result.hits for e in hit.evidence} == {title}
    assert result.hits[0].rank_reasons[0] == 'tier 2: every query word is, or begins, a word of the name'


def test_a_fragment_inside_a_name_keeps_its_own_reason(tmp_path):
    result = run(make_service(tmp_path / 'project'), tmp_path, 'opyMem ormat', 'substring')
    assert result.status == 'partial'
    result = run(make_service(tmp_path / 'project'), tmp_path, 'opyMem elper', 'substring')
    assert result.hits[0].rank_reasons[0] == 'tier 2: every query word lies inside the name'
