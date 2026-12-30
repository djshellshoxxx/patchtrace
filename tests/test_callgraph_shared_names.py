"""Two functions of one build share a name, and Ghidriff stores a record for only one of them (WB2 A1 rung 1, CG-1).

Call lists hold names without addresses, so `HandleB calls validate` was tied to the stored `validate` record as a
certain call, although HandleB calls the other function of that name. The record's own callers list decides."""
from __future__ import annotations

import pytest
from callgraph_cli_support import make_project, match_id, run
from callgraph_delta_support import Entries, by_label, classes
from callgraph_fixtures import project_for_fixtures
from callgraph_graph_support import reader_for

from patchtrace.callgraph.blast import entry_distance
from patchtrace.callgraph.cli import OK
from patchtrace.callgraph.delta import compute_deltas
from patchtrace.callgraph.evolution import build_evolution
from patchtrace.callgraph.export_json import build_export
from patchtrace.callgraph.leads import build_leads
from patchtrace.callgraph.pair_calls import PairCalls
from patchtrace.callgraph.pairing import ExtraOpinion, PairMap
from patchtrace.callgraph.panel_data import QuerySpec, load_from_input, query
from patchtrace.callgraph.project_input import SHARED_NAME, SharedNames, read_project_input
from patchtrace.callgraph.query import partner
from patchtrace.callgraph.snapshot import build_snapshot
from patchtrace.callgraph.view_model import node_detail
from patchtrace.normalization import normalize_ghidriff

T = ['SymbolsHash']
V1, V2 = 0x140002000, 0x140003000
OTHER = 'possibly another function of the same name'


def record(name, address, called=(), calling=()):
    return {'name': name, 'fullname': name, 'address': f'{address:x}', 'code': f'void f(void) {{ return; }} // {address:x}',
            'called': list(called), 'calling': list(calling), 'sym_type': 'FUNCTION', 'external': False}


def pair(name, address, called=(), calling=(), new_called=None, new_calling=None):
    return {'old': record(name, address, called, calling), 'ratio': 0.9, 'match_types': T, 'diff_type': ['code'],
            'new': record(name, address + 0x100, called if new_called is None else new_called,
                          calling if new_calling is None else new_calling)}


def document(emitted: int = 1, callers=('HandleA',), names=None) -> dict:
    """HandleA calls the function at V1 and HandleB the one at V2; both are called `validate`. `emitted` says how many
    of the two changed and so have a record; `callers` is the callers list of the V1 record."""
    changed = [pair('HandleA', 0x140001000, ['validate']), pair('HandleB', 0x140001200, ['validate'])]
    changed += [pair('validate', V1, calling=callers), pair('validate', V2, calling=['HandleB'])][:emitted]
    twice = [['validate', T], ['validate', T]]
    return {'old_meta': {}, 'new_meta': {}, 'functions': {'added': [], 'deleted': [], 'modified': changed},
            'matches': {'name_matches': names or {'HandleA': [['HandleA', T]], 'HandleB': [['HandleB', T]],
                                                  'validate': twice}, 'address_matches': {}}}


def project_input(raw):
    project, _ = project_for_fixtures()
    project.runs[0].id, project.id = 'run-1', 'project-1'
    project.matches = normalize_ghidriff(raw, project, 'run-1')
    return project, read_project_input(project, None, reader_for(raw))


def snap_of(raw):
    return build_snapshot(project_input(raw)[1])


def callee(snap, side, caller, name='validate'):
    """(kind, tier, record id, candidates) of the node that `caller` is shown to call."""
    graph = snap.side(side)
    start = graph.by_label[caller][0]
    [node] = [graph.nodes[p] for p in graph.graph.successors(start) if graph.nodes[p].label == name]
    return node


@pytest.mark.parametrize('side', ['older', 'newer'])
def test_one_of_two_same_named_functions_has_a_record(side):
    snap = snap_of(document(1))
    entry = next(e for e in snap.data.side_entries(side) if e.label == 'validate')
    tied = callee(snap, side, 'HandleA')
    assert (tied.kind, tied.function_id, tied.via) == ('function', entry.function_id, 'emitted-record')
    other = callee(snap, side, 'HandleB')
    assert (other.kind, other.function_id, other.address) == ('ambiguous', None, None)
    assert other.candidates == (entry.function_id, OTHER) and other.reason == SHARED_NAME
    blast = snap.side(side).graph.predecessors(snap.side(side).index[tied.id])
    assert [snap.side(side).nodes[p].label for p in blast] == ['HandleA']


@pytest.mark.parametrize(('emitted', 'kind'), [(0, 'ambiguous'), (2, 'ambiguous')])
def test_none_or_both_of_the_same_named_functions_have_a_record(emitted, kind):
    snap = snap_of(document(emitted))
    assert callee(snap, 'newer', 'HandleA').kind == callee(snap, 'newer', 'HandleB').kind == kind


@pytest.mark.parametrize('callers', [(), ('HandleX',)], ids=['no-list', 'other-caller'])
def test_without_a_usable_callers_list_no_call_is_tied(callers):
    snap = snap_of(document(1, callers=callers))
    assert callee(snap, 'newer', 'HandleA').kind == callee(snap, 'newer', 'HandleB').kind == 'ambiguous'


def test_one_function_that_matches_several_keeps_its_callers():
    """1:N: the older `parse` was split. Its name has two partners, but it is one function and lists its caller."""
    raw = document(0, names={'HandleA': [['HandleA', T]], 'parse': [['parse', T], ['parse_tail', T]]})
    raw['functions']['modified'] = [pair('HandleA', 0x140001000, ['parse']), pair('parse', V1, calling=['HandleA'])]
    snap = snap_of(raw)
    assert callee(snap, 'older', 'HandleA', 'parse').kind == 'function'
    delta = by_label(compute_deltas(snap), 'HandleA')
    assert [c.cls for c in delta.changes] == ['same-link']


def test_a_caller_name_with_two_functions_is_tied_by_the_callee_list():
    """`leaf` is called by the unchanged `validate`, not by the one with a record."""
    raw = document(1)
    raw['functions']['modified'].append(pair('leaf', 0x140004000, calling=['validate']))
    snap = snap_of(raw)
    graph = snap.side('newer')
    assert not graph.graph.predecessors(graph.by_label['leaf'][0])
    assert any('were not attributed' in note for note in snap.limitations)
    raw['functions']['modified'][2] = pair('validate', V1, called=['leaf'], calling=['HandleA'])
    snap = snap_of(raw)
    graph = snap.side('newer')
    [caller] = graph.graph.predecessors(graph.by_label['leaf'][0])
    assert graph.nodes[caller].kind == 'function' and graph.nodes[caller].label == 'validate'


def test_the_call_change_of_an_untied_callee_cannot_be_determined():
    deltas = compute_deltas(snap_of(document(1)))
    assert [(c.cls, c.newer_label) for c in by_label(deltas, 'HandleA').changes] == [('same-link', 'validate')]
    [change] = by_label(deltas, 'HandleB').changes
    assert change.cls == 'cannot-determine' and change.older_label == 'validate' and 'several' in change.reason


def test_a_caller_that_moves_to_the_other_function_is_no_same_link():
    """The older HandleA calls the function with the record, the newer one the other function of the same name."""
    raw = document(1)
    raw['functions']['modified'][2]['new']['calling'] = []
    [change] = by_label(compute_deltas(snap_of(raw)), 'HandleA').changes
    assert change.cls == 'cannot-determine' and 'several' in change.reason


def test_a_dropped_call_of_the_tied_function_is_still_reported():
    raw = document(1)
    raw['functions']['modified'][0] = pair('HandleA', 0x140001000, ['validate'], new_called=[])
    raw['functions']['modified'][2]['new']['calling'] = []
    snap = snap_of(raw)
    delta = by_label(compute_deltas(snap), 'HandleA')
    assert classes(delta) == [('removed-call', 'validate')]
    node = snap.older.nodes[snap.older.index[delta.changes[0].older_node]]
    assert node.kind == 'function'


def test_the_record_itself_keeps_its_node_pairing_lead_and_export():
    raw = document(1)
    raw['functions']['modified'][2] = pair('validate', V1, calling=['HandleA'], new_called=['log'])
    raw['functions']['added'] = [record('log', 0x140005000, calling=['validate'])]
    project, data = project_input(raw)
    loaded = load_from_input(data, project, lambda: False)
    snap, match = loaded.snapshot, next(m.id for m in project.matches if m.older and m.older[0].name == 'validate')
    for side in ('older', 'newer'):
        found = query(loaded, QuerySpec(match, side, 'both', 1, True), lambda: False)
        focus = next(n for n in found.view.nodes if n.id == found.focus_id)
        assert focus.kind == 'function' and focus.match_id == match
        assert [r.name for r in found.rows if r.relation == 'Caller'] == ['HandleA']
        assert partner(snap, side, focus.id).partners == ('validate',)
    [lead] = [x for x in build_leads(snap, loaded.deltas) if x.match_id == match]
    assert lead.blast.direct_callers == 1
    export = build_export(snap, match)
    kinds = {n.id: (n.label, n.kind) for n in (*export.older.nodes, *export.newer.nodes)}
    assert (('validate', 'function'), ('validate', 'function')) in {(kinds[a], kinds[b]) for a, b in export.correspondence}


def test_the_series_view_does_not_follow_a_shared_name():
    """The evolution follows a name across builds without its caller, so a shared name leads nowhere certain."""
    calls = PairCalls(project_input(document(1))[1])
    assert calls.step('forward', 'validate').status == 'unknown' and calls.callees('newer', 'validate') is None
    assert calls.step('forward', 'HandleA') == ('HandleA', 'mapped') and calls.callees('newer', 'HandleA') == {'validate'}
    evolution = build_evolution('s', 'c', ['1', '2', '3'], ['HandleB'] * 3, [calls, calls])
    assert all(set(line.cells[1:]) <= {'present', 'unknown'} for line in evolution.lineages)


def test_the_command_line_shows_the_tied_and_the_untied_calls(tmp_path):
    root = make_project(tmp_path / 'p', document(1))
    shown = run('neighbours', str(root), '--name', 'validate', '--direction', 'callers', '--side', 'newer')
    assert shown.code == OK
    assert 'HandleA -> validate' in shown.out.splitlines()[1] and 'ambiguous' not in shown.out.splitlines()[1]
    assert shown.out.splitlines()[2].strip() == 'newer: HandleB -> validate (ambiguous name)'
    found = run('paths', str(root), '--from', 'HandleB', '--to', 'validate')
    assert found.code == OK and 'HandleB -> validate (ambiguous name)' in found.out
    tied = run('paths', str(root), '--from', 'HandleA', '--to', 'validate')
    assert '  HandleA -> validate\n' in tied.out + '\n' and 'HandleA -> validate (ambiguous name)' not in tied.out


def test_a_view_that_starts_at_a_match_is_centred_on_its_record(tmp_path):
    root = make_project(tmp_path / 'p', document(1))
    shown = run('neighbours', str(root), '--match', match_id(root, 'validate'), '--side', 'newer', '--json')
    assert shown.code == OK
    [view] = shown.document['result']['views']
    assert [n['kind'] for n in view['nodes'] if n['label'] == 'validate'] == ['function']


def test_a_new_function_with_the_name_of_an_unchanged_one_is_not_a_new_call():
    """HandleB still calls the unchanged `validate`. The newer build adds a second function of that name, whose record is
    the only one; its list says that HandleA calls it. HandleA called the old one before."""
    raw = document(0)
    raw['matches']['name_matches']['validate'] = [['validate', T]]
    raw['functions']['added'] = [record('validate', V2, calling=['HandleA'])]
    snap = snap_of(raw)
    assert callee(snap, 'newer', 'HandleA').kind == 'function' and callee(snap, 'newer', 'HandleB').kind == 'ambiguous'
    assert callee(snap, 'older', 'HandleB').kind == 'paired-unchanged'
    deltas = compute_deltas(snap)
    assert [c.cls for c in by_label(deltas, 'HandleB').changes] == ['cannot-determine']
    assert [c.cls for c in by_label(deltas, 'HandleA').changes] == ['cannot-determine']
    assert not build_leads(snap, deltas)
    raw['functions']['modified'][0]['old']['called'] = []
    assert classes(by_label(compute_deltas(snap_of(raw)), 'HandleA')) == [('call-to-new-function', 'validate')]


def test_a_pair_with_another_name_is_not_mixed_up_with_the_record():
    """Older `check_old` became newer `validate` (record); older `check` is the unchanged function that the newer build
    also calls `validate`. A caller that went from `check` to the record has another callee now."""
    changed = pair('validate', V1, calling=['HandleA'])
    changed['old'] = record('check_old', V1, calling=['HandleA'])
    first = pair('HandleA', 0x140001000, ['check'], new_called=['validate'])
    raw = document(0, names={'HandleA': [['HandleA', T]], 'check_old': [['validate', T]], 'check': [['validate', T]]})
    raw['functions']['modified'] = [first, changed]
    snap = snap_of(raw)
    [change] = by_label(compute_deltas(snap), 'HandleA').changes
    assert (change.cls, change.older_label, change.newer_label) == ('cannot-determine', 'check', 'validate')
    first['old']['called'] = ['check_old']
    [change] = by_label(compute_deltas(snap_of(raw)), 'HandleA').changes
    assert (change.cls, change.older_label, change.newer_label) == ('same-link', 'check_old', 'validate')


def test_only_a_raw_pair_that_is_not_the_record_pair_makes_a_name_shared():
    assert SharedNames(project_input(document(1))[1]).has('older', 'validate')
    single = document(1, names={'validate': [['validate', T]]})
    names = SharedNames(project_input(single)[1])
    assert not names.has('older', 'validate') and not names.has('newer', 'validate')
    assert names.ties_callee('newer', 'validate', 'HandleB') and names.ties_caller('newer', 'validate', 'anything')


def test_the_opinion_of_another_engine_does_not_decide_a_shared_name():
    """An engine names functions as well; its single partner is one of the same-named functions."""
    data = project_input(document(1))[1]
    pairs = PairMap(data, extra=[ExtraOpinion('older', 'validate', 'secondary:x', ('validate',))])
    assert pairs.callee('older', 'HandleA', 'validate').kind == 'one'
    untied = pairs.callee('older', 'HandleB', 'validate')
    assert untied.kind == 'many' and [o.via for o in untied.engines] == ['ghidriff', 'secondary:x']


def test_an_entry_name_that_several_functions_can_have_starts_no_path():
    snap = snap_of(document(1, callers=['HandleA']))
    graph = snap.newer
    target = graph.nodes[graph.by_label['validate'][0]].id
    assert entry_distance(snap, 'newer', target, Entries('validate')).state == 'unknown'
    assert entry_distance(snap, 'newer', target, Entries('HandleA')).state == 'reached'


def test_the_delta_text_does_not_count_an_undetermined_call_as_a_change(tmp_path):
    shown = run('delta', str(make_project(tmp_path / 'p', document(1))))
    assert '  HandleA: compared, 0 changed callees' in shown.out.splitlines()
    assert '  HandleB: compared, 0 changed callees, 1 not comparable' in shown.out.splitlines()


def test_the_detail_of_an_untied_callee_does_not_call_it_resolved():
    raw = document(1)
    project, data = project_input(raw)
    loaded = load_from_input(data, project, lambda: False)
    caller = next(m.id for m in project.matches if m.newer and m.newer[0].name == 'HandleB')
    found = query(loaded, QuerySpec(caller, 'newer', 'both', 1, True), lambda: False)
    [node] = [n for n in found.view.nodes if n.label == 'validate']
    lines = node_detail(node, None, found.view)['Call evidence']
    assert lines == [f'Not resolved: {SHARED_NAME}']
    [row] = [r for r in found.rows if r.name == 'validate']
    assert row.pairing == 'No pairing data' and row.change == '? Not comparable'
