"""A name that several functions have is no hub, also when none of them changed (WB2 A3 and GL-11, CG-1).

Two functions `get` are unchanged, so only Ghidriff's raw pairs know them. HandleA moves from one to the other. The
callers of both met in one node, whose fan-in made the pair `hub-only`: Hide noise removed the row."""
from __future__ import annotations

import pytest
from callgraph_cli_support import make_project, run
from callgraph_delta_support import Entries, by_label
from callgraph_fixtures import project_for_fixtures
from test_callgraph_shared_names import T, callee, pair, project_input, record, snap_of
from test_callgraph_shared_records import World, document

from patchtrace.callgraph import noise
from patchtrace.callgraph.blast import entry_distance
from patchtrace.callgraph.delta import DeltaContext, compute_deltas
from patchtrace.callgraph.leads import build_leads
from patchtrace.callgraph.panel_data import load_from_input
from patchtrace.callgraph.project_input import SHARED_NAME, SHARED_RECORDS, read_project_input
from patchtrace.callgraph.raw_matches import RawMatchesResult
from patchtrace.callgraph.snapshot import build_snapshot
from patchtrace.callgraph.view_model import change_text, changes_view
from patchtrace.normalization import normalize_ghidriff

LIMIT = noise.HUB_FAN_IN


def called_by(name: str, count: int) -> list[dict]:
    """`count` changed functions that call `name` in both builds."""
    return [pair(f'c{i:03d}', 0x140100000 + 0x1000 * i, [name]) for i in range(count)]


def build(name='get', twice=True, callers=LIMIT + 16, newer=None, **raw_names) -> dict:
    """HandleA lists `name` in the older build and `newer` (the same name by default) in the newer one."""
    first = pair('HandleA', 0x140001000, [name], new_called=[name] if newer is None else newer)
    names = {name: [[name, T]] * (2 if twice else 1), **raw_names}
    return document([first, *called_by(name, callers)], **names)


def without_raw(raw):
    project, _ = project_for_fixtures()
    project.runs[0].id = 'run-1'
    project.matches = normalize_ghidriff(raw, project, 'run-1')
    return project, read_project_input(project)


def handle(project, data):
    loaded = load_from_input(data, project, lambda: False)
    delta = by_label(loaded.deltas, 'HandleA')
    leads = [s.meaning for lead in loaded.leads if lead.match_id == delta.match_id for s in lead.signals]
    shown = {row.name for row in changes_view(loaded.deltas, loaded.leads, hide_noise=True).rows}
    return delta, leads, 'HandleA' in shown


def test_two_unchanged_functions_of_one_name_are_no_hub():
    delta, leads, shown = handle(*project_input(build()))
    [change] = delta.changes
    assert (change.cls, change.flags, change.reason) == ('cannot-determine', (), SHARED_NAME)
    assert change_text(change) == '? Not comparable'
    assert delta.downgrade == 'none' and any('another one of them' in note for note in delta.limitations)
    assert leads == [] and shown


def test_the_command_line_does_not_call_the_pair_hub_only(tmp_path):
    root = str(make_project(tmp_path / 'p', build()))
    lines = run('delta', root, '--limit', '500').out.splitlines()
    assert '  HandleA: compared, 0 changed callees, 1 not comparable' in lines
    assert 'hub calls' not in run('leads', root, '--limit', '500').out


def test_a_shared_name_of_the_hub_registry_is_not_hub_only_either():
    """The name says trace helper, so the callee keeps the flag; the list can still hide a call."""
    delta, leads, shown = handle(*project_input(build('TraceLoggingWrite', callers=1)))
    assert delta.changes[0].flags == ('hub', 'trace-helper') and delta.downgrade == 'none' and leads == [] and shown


def test_a_name_that_no_stored_data_describe_is_no_hub():
    """Ghidriff leaves some unmatched functions out of all its lists: how many `get` there are is not known."""
    raw = build()
    del raw['matches']['name_matches']['get']
    delta, leads, shown = handle(*project_input(raw))
    assert [c.flags for c in delta.changes] == [(), ()] and delta.downgrade == 'none' and leads == [] and shown


@pytest.mark.parametrize('newer', [[], ['get']], ids=['dropped', 'kept'])
def test_without_the_raw_pairs_a_name_can_always_be_shared(newer):
    raw = build(newer=newer)
    raw['functions']['modified'][0]['diff_type'] = ['code', 'called']
    delta, leads, shown = handle(*without_raw(raw))
    assert delta.downgrade == 'none' and any('another one of them' in note for note in delta.limitations)
    assert not any('hub' in c.flags for c in delta.changes) and not any('hub calls' in text for text in leads) and shown


# ---- what stays a hub ------------------------------------------------------------------------------


@pytest.mark.parametrize('changed', [False, True], ids=['unchanged', 'with-record'])
def test_one_function_with_many_callers_stays_a_hub(changed):
    raw = build(twice=False, newer=[])
    if changed:
        callers = [f'c{i:03d}' for i in range(LIMIT + 16)]
        raw['functions']['modified'].append(pair('get', 0x140002000, calling=callers))
    delta, leads, shown = handle(*project_input(raw))
    assert [(c.cls, c.flags) for c in delta.changes] == [('removed-call', ('hub',))]
    assert delta.downgrade == 'hub-only' and leads == ['Only hub calls changed: get'] and not shown
    assert not any('another one of them' in note for note in delta.limitations)


@pytest.mark.parametrize(('name', 'load'), [('KERNEL32.DLL::Sleep', project_input), ('FUN_140007000', project_input),
                                            ('FUN_140007000', without_raw)], ids=['import', 'default', 'default-no-raw'])
def test_an_import_and_a_default_name_mean_one_function(name, load):
    """An import and its thunk have one name, and both are that import. A default name holds the address."""
    delta, leads, shown = handle(*load(build(name)))
    assert {c.cls for c in delta.changes} == {'cannot-determine'} and all('hub' in c.flags for c in delta.changes)
    assert delta.downgrade == 'hub-only' and not shown
    assert leads == [f'Only hub calls changed or cannot be compared: {name}']


def test_a_default_name_with_a_record_and_two_pairs_is_still_one_function():
    """The older FUN_140007000 matches two newer functions, one of them in its record."""
    name = 'FUN_140007000'
    raw = build(name, twice=False)
    raw['matches']['name_matches'][name] = [[name, T], ['FUN_140008000', T]]
    raw['functions']['modified'][0]['diff_type'] = ['code', 'called']
    raw['functions']['modified'].append(pair(name, 0x140007000))
    delta, _leads, shown = handle(*project_input(raw))
    assert [c.cls for c in delta.changes] == ['same-link'] and delta.downgrade == 'renumber-only' and not shown


def test_an_entry_name_of_two_unchanged_functions_starts_no_path():
    snap = snap_of(build())
    target = snap.newer.nodes[snap.newer.by_label['HandleA'][0]].id
    assert entry_distance(snap, 'newer', target, Entries('get')).state == 'unknown'


def test_one_name_for_an_added_and_an_unchanged_function_is_no_hub():
    raw = build(twice=False)
    raw['functions']['added'] = [record('get', 0x140009000, calling=['HandleA'])]
    delta, leads, shown = handle(*project_input(raw))
    assert [c.flags for c in delta.changes] == [()] and delta.downgrade == 'none' and leads == [] and shown


# ---- random builds ----------------------------------------------------------------------------------


@pytest.mark.parametrize('start', range(0, 1200, 300))
def test_a_hub_and_a_noise_mark_are_true_in_random_builds(start, monkeypatch):
    """With a small limit: a hub is one function with that many callers, and only calls of hubs changed."""
    monkeypatch.setattr(noise, 'HUB_FAN_IN', 3)
    seen = set()
    for seed in range(start, start + 300):
        world = World(seed)
        data = world.project()
        ctx = DeltaContext(diff_types={str(f): ('called',) for f in world.changed})
        blind = data.__class__(**{**data.__dict__, 'raw': RawMatchesResult(None, 'absent', ())})
        assert {d.downgrade for d in compute_deltas(build_snapshot(blind), ctx) if d.changes} <= {'none'}, seed
        snap = build_snapshot(data)
        deltas = compute_deltas(snap, ctx)
        for delta in deltas:
            old, new = (world.callees(side, int(delta.match_id)) for side in ('older', 'newer'))
            for change in delta.changes:
                if 'hub' not in change.flags:
                    continue
                side, label = ('newer', change.newer_label) if change.newer_label else ('older', change.older_label)
                known = [f for f, name in world.names[side].items() if name == label]
                seen.add('hub')
                assert any(len(world.callers(side, f)) >= 3 for f in known), (seed, change)
            seen.add(delta.downgrade)
            if delta.downgrade == 'hub-only':
                assert all(len(world.callers('older' if f in old else 'newer', f)) >= 3 for f in old ^ new), seed
            if delta.downgrade == 'renumber-only':
                assert old == new, seed
        build_leads(snap, deltas)
    assert seen == {'hub', 'none', 'hub-only', 'renumber-only'}


# ---- what a view says about such a name ------------------------------------------------------------


@pytest.mark.parametrize(('records', 'reason'), [(0, SHARED_NAME), (1, SHARED_NAME), (2, SHARED_RECORDS)])
def test_the_node_of_a_shared_name_says_why_it_is_not_resolved(records, reason):
    raw = build(callers=1)
    raw['functions']['modified'] += [pair('get', 0x140002000 + 0x1000 * i) for i in range(records)]
    for side in ('older', 'newer'):
        assert callee(snap_of(raw), side, 'HandleA', 'get').reason == reason


def test_a_default_name_with_two_pairs_is_not_said_to_name_several_functions():
    node = callee(snap_of(build('FUN_140007000', callers=1)), 'older', 'HandleA', 'FUN_140007000')
    assert node.kind == 'ambiguous' and node.reason == 'the name pairs with several functions of the other build'
