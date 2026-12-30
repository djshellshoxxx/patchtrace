"""A bare address of digits only is how PatchTrace shows one, and also a decimal number: both readings are looked
up (WB1 section 7 'Query grammar')."""
from __future__ import annotations

from search_builders import make_service
from test_search_cut_text import ask

from patchtrace.search.query import parse_query


def test_an_address_of_digits_only_finds_its_function_as_shown(tmp_path):
    service = make_service(tmp_path / 'project')
    for query in ('140001600', '0x140001600'):
        result, _ = ask(service, tmp_path, query)
        assert result.hits and result.hits[0].tier == 0, query
        assert any(e.title == 'FormatLine' for hit in result.hits for e in hit.evidence), query
    result, _ = ask(service, tmp_path, '140001600')
    assert '0x140001600' in result.interpreted_as and 'decimal' in result.interpreted_as


def test_eight_addresses_of_digits_are_one_query():
    plan = parse_query(' '.join(f'14000{n}000' for n in range(8)))
    assert len(plan.identity) == 16
