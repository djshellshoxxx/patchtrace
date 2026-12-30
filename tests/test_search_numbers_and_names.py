"""Zero-padded addresses, the whole names exact mode compares, and a search that reads no artifact."""
from __future__ import annotations

import pytest
from search_builders import make_service
from test_search_cut_text import ask

from patchtrace.models import FunctionMatch, FunctionRecord
from patchtrace.search.query import parse_query
from patchtrace.search.saved import SavedQuery, rerun_plan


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
