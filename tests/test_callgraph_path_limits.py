"""CG-3 and CG-4: a path search that a limit cut says so; it never reports "not found" or a complete list."""
from __future__ import annotations

import pytest
from callgraph_cli_support import _graph_parser, make_project, run
from test_callgraph_path_boundaries import _paths_by_permutation

from patchtrace.callgraph import algo
from patchtrace.callgraph.csr import build_csr


def _function(name: str, address: int, called=(), code: str = '') -> dict:
    return {'name': name, 'fullname': name, 'address': f'{address:x}', 'code': f'int {name}(void){{{code}}}',
            'calling': [], 'called': list(called), 'sig': f'int {name}(void)'}


def _project(root, calls: dict[str, list[str]]):
    """A project whose changed functions have exactly these call lists on both sides."""
    modified = [{'old': _function(name, 0x1000 + 0x20 * i, called, 'a'),
                 'new': _function(name, 0x1000 + 0x20 * i, called, 'b'),
                 'diff': '-a\n+b\n', 'diff_type': ['code'], 'ratio': 0.9, 'match_types': ['SymbolsHash']}
                for i, (name, called) in enumerate(calls.items())]
    return make_project(root, {
        'old_meta': {}, 'new_meta': {}, 'functions': {'added': [], 'deleted': [], 'modified': modified},
        'matches': {'name_matches': {name: [[name, ['SymbolsHash']]] for name in calls}, 'address_matches': {}}})


@pytest.fixture(scope='module')
def chain(tmp_path_factory):
    names = [f'F{i:02d}' for i in range(15)]
    return _project(tmp_path_factory.mktemp('chain') / 'case',
                    {name: names[i + 1:i + 2] for i, name in enumerate(names)})


@pytest.fixture(scope='module')
def fans(tmp_path_factory):
    """S reaches T by six middle functions, U by five, and calls V directly."""
    middle = [f'M{i}' for i in range(6)]
    calls = {'S': [*middle, 'V'], 'T': [], 'U': [], 'V': []}
    calls |= {name: ['T', 'U'] if i < 5 else ['T'] for i, name in enumerate(middle)}
    return _project(tmp_path_factory.mktemp('fans') / 'case', calls)


def _paths(project, source, target, *extra):
    text = run('paths', str(project), '--from', source, '--to', target, *extra)
    answer = run('paths', str(project), '--from', source, '--to', target, *extra, '--json')
    assert text.code == answer.code
    [found] = answer.document['result']['results']
    return text, answer.document['status'], found


# --- CG-3: the length limit ---------------------------------------------------------------------------------------

def test_a_path_of_exactly_12_calls_is_listed(chain):
    text, status, found = _paths(chain, 'F00', 'F12')
    assert (text.code, status, len(found['paths']), found['truncated']) == (0, 'complete', 1, False)
    assert len(found['paths'][0]) == 13
    assert found['note'] == 'The shortest observed path has 12 calls; calls outside the stored lists are not seen.'


@pytest.mark.parametrize('target,calls', [('F13', 13), ('F14', 14)])
def test_a_longer_path_is_named_and_never_reported_as_not_found(chain, target, calls):
    text, status, found = _paths(chain, 'F00', target)
    assert (text.code, status, found['paths'], found['truncated']) == (3, 'partial', [], True)
    assert found['note'] == (f'The shortest observed path has {calls} calls; paths longer than 12 calls are not '
                             'listed. Calls outside the stored lists are not seen.')
    assert 'Not found' not in text.out and '0 observed paths' not in text.out
    assert text.out.startswith('No path listed\n')


def test_no_path_at_all_is_still_a_complete_empty_answer(chain):
    text, status, found = _paths(chain, 'F05', 'F00')
    assert (text.code, status, found['truncated']) == (4, 'complete', False)
    assert text.out.startswith('0 observed paths\n') and found['note'].startswith('Not found among the 15 functions')


def test_the_kernel_carries_the_shortest_distance_beyond_the_length_limit():
    graph = build_csr(5, [(0, 1), (1, 2), (2, 3)])
    assert algo.simple_paths(graph, 0, 3, max_length=2) == ((), False, 3, False)
    assert algo.simple_paths(graph, 0, 3, max_length=3) == (((0, 1, 2, 3),), False, 3, False)
    assert algo.simple_paths(graph, 0, 4).shortest is None                       # no observed path
    assert algo.simple_paths(graph, 0, 3, budget=0) == ((), True, None, False)   # not known within the work limit


# --- CG-4: the count limit ----------------------------------------------------------------------------------------

def test_six_paths_give_the_first_five_and_say_that_more_exist(fans):
    text, status, found = _paths(fans, 'S', 'T')
    assert (text.code, status, len(found['paths'])) == (0, 'complete', 5)
    assert (found['more_paths'], found['truncated']) == (True, False)
    assert text.out.startswith('First 5 observed paths; more exist\n')
    assert found['note'] == 'The shortest observed path has 2 calls; calls outside the stored lists are not seen.'


def test_exactly_five_paths_are_all_of_them(fans):
    text, status, found = _paths(fans, 'S', 'U')
    assert (text.code, status, len(found['paths'])) == (0, 'complete', 5)
    assert (found['more_paths'], found['truncated']) == (False, False)
    assert text.out.startswith('5 observed paths\n') and 'more exist' not in text.out


def test_a_smaller_requested_count_says_that_more_exist(fans):
    text, _, found = _paths(fans, 'S', 'U', '--max-paths', '2')
    assert (len(found['paths']), found['more_paths']) == (2, True)
    assert text.out.startswith('First 2 observed paths; more exist\n')
    text, _, found = _paths(fans, 'S', 'V', '--max-paths', '1')
    assert (len(found['paths']), found['more_paths']) == (1, False) and 'more exist' not in text.out
    assert found['note'].startswith('The shortest observed path has 1 call;')


def test_a_function_and_itself_have_no_call_path(fans):
    _, _, found = _paths(fans, 'S', 'S')
    assert found['note'] == 'The source and the target are the same function.'


def test_the_work_limit_and_the_count_limit_are_separate():
    edges = [(0, node) for node in range(1, 7)] + [(node, 7) for node in range(1, 7)]
    graph = build_csr(8, edges)
    assert algo.simple_paths(graph, 0, 7)[1:] == (False, 2, True)
    assert algo.simple_paths(graph, 0, 7, max_paths=6)[1:] == (False, 2, False)
    five = build_csr(8, [edge for edge in edges if 6 not in edge])
    done = algo.simple_paths(five, 0, 7)
    assert (len(done.paths), *done[1:]) == (5, False, 2, False)


@pytest.mark.parametrize('limit', [1, 2, 4, 5])
def test_more_paths_and_the_shortest_length_agree_with_an_enumeration(limit):
    possible = [(u, v) for u in range(4) for v in range(4) if u != v]
    for mask in range(1 << len(possible)):
        edges = {edge for bit, edge in enumerate(possible) if mask & (1 << bit)}
        expected = _paths_by_permutation(edges)
        result = algo.simple_paths(build_csr(4, edges), 0, 3, limit)
        assert result == (expected[:limit], False, len(expected[0]) - 1 if expected else None, len(expected) > limit)


def test_help_names_both_limits(capsys):
    with pytest.raises(SystemExit):
        _graph_parser()[0].parse_args(['graph', 'paths', '--help'])
    text = ' '.join(capsys.readouterr().out.split())
    assert '1 to 5' in text and '12 calls' in text
