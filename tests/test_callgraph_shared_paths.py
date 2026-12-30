"""`graph paths` and `graph neighbours` over names that several functions have say what they leave out (WB2 A1, A6)."""
from __future__ import annotations

import pytest
from callgraph_cli_support import make_project, run
from test_callgraph_shared_names import V1, V2, T, pair, snap_of
from test_callgraph_shared_records import document

from patchtrace.callgraph.paths import find_paths
from patchtrace.callgraph.project_input import SHARED_RECORDS
from patchtrace.callgraph.query import SHARED_CENTRE_NOTE

UNPROVEN = 'This is not proof that no path exists.'


def two_sources() -> dict:
    """Both functions `get` changed, and both lists name `parse`. HandleA calls one `get`."""
    changed = [pair('HandleA', 0x140001000, ['get']), pair('get', V1, ['parse'], ['HandleA']), pair('get', V2, ['parse']),
               pair('parse', 0x140004000, ['log'], ['get'])]
    return document(changed, get=[['get', T]] * 2, parse=[['parse', T]])


def paths(tmp_path, raw, source, target):
    found = run('paths', str(make_project(tmp_path / 'p', raw)), '--from', source, '--to', target)
    title, *lines = found.out.splitlines()
    return found.code, title, [line.strip() for line in lines]


def test_a_shared_source_is_not_reported_as_searched(tmp_path):
    code, title, [note] = paths(tmp_path, two_sources(), 'get', 'parse')
    assert (code, title) == (4, '0 observed paths')
    assert note == f'The calls of get are not followed: {SHARED_RECORDS}. {UNPROVEN}'


def test_a_search_counts_the_functions_whose_calls_it_could_not_follow(tmp_path):
    """The path HandleA -> get -> parse is in the lists of both `get`, but one of them is not called by HandleA."""
    code, title, [note] = paths(tmp_path, two_sources(), 'HandleA', 'log')
    assert (code, title) == (4, '0 observed paths')
    assert note == ('Not found among 2 of the 4 functions with stored call lists; the calls of the other 2 are not followed, '
                    f'because their names are ambiguous. {UNPROVEN}')


def test_a_found_path_says_that_calls_of_shared_names_were_not_followed(tmp_path):
    code, title, [path, note] = paths(tmp_path, two_sources(), 'parse', 'log')
    assert (code, title, path) == (0, '1 observed path', 'parse -> log')
    assert note.startswith('The shortest observed path has 1 call; ')
    assert note.endswith(' The calls of 2 functions with stored call lists are not followed, because their names are '
                         'ambiguous.')


def test_a_shared_name_and_itself_are_not_called_one_function():
    snap = snap_of(two_sources())
    node = next(n for n in snap.newer.nodes if n.label == 'get')
    assert find_paths(snap, 'newer', node.id, node.id).note == (
        'The source and the target are the same ambiguous name.')


def test_a_default_name_with_two_pairs_is_not_said_to_be_several_functions(tmp_path):
    """`FUN_` names mean one function; here two functions of the newer build are its partners."""
    name, first, second = 'FUN_140009000', 'FUN_140009100', 'FUN_140009200'
    raw = document([pair('parse', V1, ['log'], [name])], **{name: [[first, T], [second, T]]})
    root = str(make_project(tmp_path / 'p', raw))
    texts = [run('paths', root, '--from', name, '--to', 'parse', '--side', 'older').out,
             run('neighbours', root, '--name', name, '--side', 'older').out]
    assert f'The calls of {name} are not followed: the name pairs with several functions of the other build.' in texts[0]
    assert '1 call claims were not attributed: the name of the caller is ambiguous.' in texts[1]
    assert not any('everal functions can have' in text or 'everal functions have' in text for text in texts)


def test_without_shared_names_the_notes_are_as_before(tmp_path):
    raw = document([pair('HandleA', 0x140001000, ['parse']), pair('parse', V1, ['log'], ['HandleA'])])
    _, _, [_path, note] = paths(tmp_path, raw, 'HandleA', 'log')
    assert note == 'The shortest observed path has 2 calls; calls outside the stored lists are not seen.'


@pytest.mark.parametrize(('name', 'direction', 'centre'), [('get', 'callees', True), ('parse', 'callers', False)])
def test_an_empty_view_says_which_calls_were_not_attributed(tmp_path, name, direction, centre):
    root = make_project(tmp_path / 'p', two_sources())
    shown = run('neighbours', str(root), '--name', name, '--side', 'newer', '--direction', direction)
    title, *lines = [line.strip() for line in shown.out.splitlines()]
    assert (shown.code, title) == (4, 'newer: 1 nodes, 0 edges')
    assert (SHARED_CENTRE_NOTE in lines) == centre
    assert '6 call claims were not attributed: the name of the caller is ambiguous.' in lines


def test_the_limitation_counts_every_function_with_stored_lists():
    [note] = [n for n in snap_of(two_sources()).limitations if n.startswith('Not found among')]
    assert '(4 older and 4 newer)' in note
