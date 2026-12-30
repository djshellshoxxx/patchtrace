"""The search group `raw` maps the recorded added/deleted lists to the project's current sides (A-28 rule), and a
swapped project never reuses a segment built for the other orientation. SYNTHETIC ONLY."""
from __future__ import annotations

import pytest
from search_builders import RAW_STRINGS, RAW_SYMBOLS, make_service
from test_search_build import status

from patchtrace.search import build
from patchtrace.search.errors import SearchError
from patchtrace.search.segment import open_segment

OTHER = {'older': 'newer', 'newer': 'older'}


def swap(service):
    """What `ProjectService.swap_orientation` does to artifacts and matches; the saved raw output never changes."""
    flipped = {'added': 'removed', 'removed': 'added'}
    for artifact in service.project.artifacts:
        artifact.side = OTHER[artifact.side]
    service.project.matches = [m.model_copy(update={'older': m.newer, 'newer': m.older,
                                                    'category': flipped.get(m.category, m.category)})
                               for m in service.project.matches]


def with_identity(root, older: str | None = None, newer: str | None = None):
    shas = {a.side: a.sha256 for a in make_service(root).project.artifacts}   # the same images in every service
    return make_service(root, raw={'strings': RAW_STRINGS, 'symbols': RAW_SYMBOLS,
                                   'old_meta': {'Executable SHA256': older or shas['older']},
                                   'new_meta': {'Executable SHA256': newer or shas['newer']}})


def raw_group(service):
    return next(s for s in build.build_request(service).specs if s.group == 'raw')


def sides(service) -> set[tuple[str, str, str]]:
    return {(d.kind, d.side, d.display) for d in raw_group(service).documents()}


def test_a_swapped_project_indexes_the_mirrored_sides(tmp_path):
    service = with_identity(tmp_path)
    before = sides(service)
    assert {('string', 'newer', 'Contoso\\Config'), ('string', 'older', 'Legacy path'),
            ('function', 'newer', 'CheckLength'), ('function', 'older', 'OldHelper')} <= before
    swap(service)
    assert sides(service) == {(kind, OTHER[side], text) for kind, side, text in before}
    swap(service)
    assert sides(service) == before


def test_a_segment_of_the_other_orientation_is_never_reused(tmp_path):
    service, cache = with_identity(tmp_path / 'project'), tmp_path / 'cache'

    def indexed():
        request = build.build_request(service)
        report = build.build_index(request, cache)
        path = build.paths.segment_path(build.segment_directory(request, cache), 'raw', raw_group(service).digest16)
        with open_segment(path) as segment:
            return report, set(segment.conn.execute('SELECT kind, side, display FROM doc'))
    first, before = indexed()
    swap(service)
    second, after = indexed()
    assert 'raw' in first.built and 'raw' in second.built
    assert after == {(kind, OTHER[side] if side in OTHER else side, text) for kind, side, text in before} != before
    swap(service)
    assert 'raw' in indexed()[0].reused                 # the first orientation's segment is still valid


def test_a_raw_without_its_own_identity_is_indexed_as_recorded(tmp_path):
    service = make_service(tmp_path)                    # this fixture document names no inputs
    recorded = sides(service)
    assert ('string', 'newer', 'Contoso\\Config') in recorded
    assert recorded == sides(with_identity(tmp_path / 'other'))


@pytest.mark.parametrize('swapped', [False, True], ids=['as-created', 'swapped'])
def test_a_raw_of_other_inputs_fails_the_group_only(tmp_path, swapped):
    service = with_identity(tmp_path / 'project', older='d' * 64)
    if swapped:
        swap(service)
    with pytest.raises(SearchError) as caught:
        list(raw_group(service).documents())
    assert caught.value.code == 'PT-SEARCH-SOURCE' and 'other input files' in caught.value.message
    report = build.build_index(build.build_request(service), tmp_path / 'cache')
    assert status(report)['raw'] == 'failed' and status(report)['fn'] == 'indexed'
