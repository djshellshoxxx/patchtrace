"""Zero-padded addresses, the whole names exact mode compares, and a search that reads no artifact."""
from __future__ import annotations

import pytest
from search_builders import make_service
from test_search_cut_text import ask
from test_search_modes import run

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.models import FunctionMatch, FunctionRecord
from patchtrace.search.contracts import SearchRequest
from patchtrace.search.query import parse_query
from patchtrace.search.saved import SavedQuery, rerun_plan
from patchtrace.search.service import SearchService


def add(service, name, address):
    record = FunctionRecord(id='f-pad', artifact_id='art-newer', run_id='run-1', name=name, address=address,
                            address_space='virtual')
    service.project.matches.append(FunctionMatch(id='m-pad', run_id='run-1', category='added', newer=[record]))
    return service


@pytest.mark.parametrize('token', ['00401040', '00012345', '01234', '00000', '00016', '0000000000000016',
                                   '9999999999999999', '18446744073709551615', '00401a40', '0x00401040'])
def test_a_number_with_leading_zeros_is_parsed(token):
    for mode in ('auto', 'exact', 'substring', 'similar'):
        assert parse_query(token, mode=mode).terms[0].nfc == token
    assert parse_query(f'{token} {token}1 -{token}').terms


def test_a_zero_padded_address_finds_its_function_and_names_both_readings(tmp_path):
    service = add(make_service(tmp_path / 'project'), 'HandleOpen', '00401040')
    result, _ = ask(service, tmp_path, '00401040')
    assert [h.evidence[0].title for h in result.hits] == ['HandleOpen']
    assert '0x401040 (hex)' in result.interpreted_as and '(decimal)' in result.interpreted_as
    plan = rerun_plan(SavedQuery('x', 'n', '00401040', 'c'))
    assert [t.value for t in plan.identity] == ['0x401040', '0x61e90']


@pytest.mark.parametrize('query', ['CreateFileW kind:import', '"KERNEL32.dll!CreateFileW" kind:import'])
def test_exact_mode_finds_an_import_by_its_function_name(tmp_path, query):
    result = run(make_service(tmp_path / 'project'), tmp_path, query, 'exact')
    assert result.hits and result.hits[0].tier == 0


def test_exact_mode_compares_a_name_longer_than_its_label(tmp_path):
    name = 'Long' + 'a' * 204
    service = add(make_service(tmp_path / 'project'), name, '140003000')
    result = run(service, tmp_path, f'{name} kind:function', 'exact')
    assert result.hits and result.hits[0].tier == 0


def test_a_search_with_a_finished_index_opens_no_artifact(tmp_path, monkeypatch):
    service = make_service(tmp_path / 'project')
    queries = ('FormatLine', 'MainLoop', 'kind:string', 'is:modified', 'CopyMemory')
    first = SearchService(service, tmp_path / 'cache')
    before = [first.search(SearchRequest(plan=parse_query(q))) for q in queries]

    def refuse(*_args, **_kwargs):
        raise AssertionError('an artifact was opened')
    monkeypatch.setattr(VerifiedArtifactReader, 'open_artifact', refuse)
    for query, old in zip(queries, before, strict=True):
        new = SearchService(service, tmp_path / 'cache')  # as the desktop does for each search
        result = new.search(SearchRequest(plan=parse_query(query)))
        assert result.hits == old.hits, query
    assert any(c.rva is not None for h in before[0].hits for c in h.expansion.counterparts)
    similar = SearchService(service, tmp_path / 'cache').search(SearchRequest(plan=parse_query('FormatLine', mode='similar')))
    assert similar.hits
