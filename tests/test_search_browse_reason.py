"""A search with filters only matched no words, and says so (WB1 section 7 'Ordering key')."""
from __future__ import annotations

import pytest
from search_builders import make_service
from test_search_cut_text import ask

from patchtrace.search.view_model import detail_text, row_view

LISTED = 'listed by filter; no words searched'


@pytest.mark.parametrize('query', ['is:modified', 'is:added is:removed', 'kind:string'])
def test_a_filter_only_search_claims_no_text_match(tmp_path, query):
    result, _ = ask(make_service(tmp_path / 'project'), tmp_path, query)
    assert result.hits
    for hit in result.hits:
        assert hit.rank_reasons[0] == LISTED and row_view(hit).cells[5].startswith(LISTED)
        assert 'query words' not in detail_text(hit) and hit.tier == 3


def test_an_identity_keeps_its_own_reason_and_a_signature_is_not_called_a_string(tmp_path):
    service = make_service(tmp_path / 'project')
    result, _ = ask(service, tmp_path, 'FormatLine in:signature')
    assert result.hits[0].rank_reasons[0] == 'tier 3: query words match the signature'
