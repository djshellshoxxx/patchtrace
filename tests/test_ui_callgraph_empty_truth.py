"""The status line of an empty Neighbours table is true in every option combination (panels/graph-inspection.md s4).

One synthetic project holds a changed function for every mix of stored caller and callee names, as a normal function
and as an import. The expected statement is derived from those stored lists here, never from the panel's own query.
"""
from __future__ import annotations

from itertools import product

import pytest
from callgraph_graph_support import project_and_raw
from test_ui_graph_panel import FakeProject, select_change, settle, start, status

from patchtrace.callgraph import panel_data as pd
from patchtrace.callgraph import panel_qt, snapshot

NOTHING = 'No caller or callee names are stored for this function'
NO_CALLERS = 'No caller names are stored for this function'
NO_CALLEES = 'No callee names are stored for this function'
HIDDEN = 'All direct neighbours in this view are unresolved or imported names'
UNTIED = 'no entry for the chosen Direction could be tied to another function'
UNREAD = 'Call-list entries that name this function for the chosen Direction were not read'
CAPPED = 'The view is capped; some nodes or edges may be omitted.'
ADVICE = 'Narrow the depth or choose another focus.'  # helps only against the limits of one query
PROJECT_CAP = 'and this project has more.'
STATEMENTS = (NOTHING, NO_CALLERS, NO_CALLEES, HIDDEN, UNTIED, UNREAD)

# What the stored lists name: resolved functions, names without a record, imports, or more names than one query shows
# (they sort before the resolved ones, so the filter then hides everything the view holds).
KINDS = {'none': (), 'resolved': ('aGone1', 'Known1'), 'unresolved': ('aGone1', 'aGone2'),
         'import': ('KERNEL32.DLL::Beep',), 'capped': tuple(f'aGone{k:02d}' for k in range(70)) + ('Known1',)}
SHAPES = [(f'{"Imp" if external else "Fn"}_{callers}_{callees}', external, callers, callees)
          for external, callers, callees in product((False, True), KINDS, KINDS)]


def entry(name, address, called=(), calling=()):
    return {'name': name, 'fullname': name, 'address': address, 'called': list(called), 'calling': list(calling)}


def project_of(modified, added=()):
    """`modified` holds (older entry, newer entry) pairs; nothing else is stored."""
    def mutate(raw):
        raw['functions'] = {'added': list(added), 'deleted': [], 'modified': [
            {'old': old, 'new': new, 'diff': '', 'diff_type': ['code'], 'ratio': 0.5, 'match_types': ['SymbolsHash']}
            for old, new in modified]}
        raw['matches'] = {'name_matches': {}, 'address_matches': {}}
    project = FakeProject()
    project.model, project.raw = project_and_raw('no_matches', mutate)
    return project


def show(qtbot, controller, name, *, direction='both', unresolved=True, side='newer', depth=1):
    panel = controller.panel
    panel.direction.setCurrentIndex(panel.direction.findData(direction))
    panel.side.setCurrentIndex(panel.side.findData(side))
    panel.flags['show_unresolved'].setChecked(unresolved)
    panel.depth.setValue(depth)
    settle(qtbot, controller)
    select_change(qtbot, controller, name)
    return status(controller)


def stored_entries(project, side):
    """The (caller, callee) names of one side's stored lists, in stored order."""
    return [names for match in project.model.matches for record in getattr(match, side)
            for names in [*((record.name, callee) for callee in record.callees),
                          *((caller, record.name) for caller in record.callers)]]


@pytest.fixture(scope='module')
def every_shape():
    pairs = []
    for number, (name, external, callers, callees) in enumerate(SHAPES, 1):
        address = f'EXTERNAL:{number:08x}' if external else f'{0x10000 + 0x100 * number:x}'
        record = entry(name, address, KINDS[callees], KINDS[callers])
        pairs.append((record, record))
    known = entry('Known1', '1000', [n for n, _, callers, _ in SHAPES if 'Known1' in KINDS[callers]],
                  [n for n, _, _, callees in SHAPES if 'Known1' in KINDS[callees]])
    return project_of(pairs, [known])


@pytest.mark.parametrize('read_share', [1, 0.6, 0.3], ids=['all-read', 'imports-cut', 'most-cut'])
@pytest.mark.parametrize('unresolved', [True, False], ids=['unresolved-on', 'unresolved-off'])
@pytest.mark.parametrize('direction', ['both', 'in', 'out'])
def test_every_option_combination_says_only_what_the_stored_lists_support(qtbot, every_shape, monkeypatch, direction,
                                                                          unresolved, read_share):
    """`read_share` lowers the project-wide cap of the call graph (GL-01): it reads the older side first, so the cap
    then falls among the newer entries, and what lies past it is stored but in no graph."""
    entries, before = stored_entries(every_shape, 'newer'), len(stored_entries(every_shape, 'older'))
    limit = int(len(entries) * read_share)
    if limit < len(entries):
        monkeypatch.setattr(snapshot, 'MAX_CLAIMS', before + limit)
    controller, *_ = start(qtbot, project=every_shape)
    assert controller.data.snapshot.truncated == (limit < len(entries))

    def named(name, entries):
        callers = {caller for caller, callee in entries if callee == name}
        callees = {callee for caller, callee in entries if caller == name}
        return callers, callees, {'in': callers, 'out': callees, 'both': callers | callees}[direction]
    seen = set()
    for name, _external, callers, callees in SHAPES:
        line = show(qtbot, controller, name, direction=direction, unresolved=unresolved)
        assert named(name, entries)[:2] == (set(KINDS[callers]), set(KINDS[callees]))
        wanted, cut = named(name, entries[:limit])[2], named(name, entries[limit:])[2]
        in_view = sorted(wanted)[:64]  # one query lists at most 64 direct neighbours, by name
        visible = [n for n in in_view if unresolved or n == 'Known1']
        if visible:
            expected = None
        elif in_view:
            expected = HIDDEN
        elif cut:
            expected = UNREAD
        elif not KINDS[callers] and not KINDS[callees]:
            expected = NOTHING
        else:
            expected = NO_CALLERS if direction == 'in' else NO_CALLEES
        where = f'{name}, {direction}, Unresolved {unresolved}: {line}'
        found = controller.found
        assert sorted(row.name for row in (found.rows if found else ())) == visible, where
        assert [s for s in STATEMENTS if s in line] == ([expected] if expected else []), where
        assert 'could not be read' not in line, where
        assert (CAPPED in line) == (found is not None and (len(wanted) > 64 or limit < len(entries))), where
        assert (ADVICE in line) == (found is not None and len(wanted) > 64), where
        project_cap = limit < len(entries) and (found is not None or expected == UNREAD)
        assert line.count(PROJECT_CAP) == project_cap, where
        if found is None:  # an import has a node only where an entry that was read names it
            assert _external and not any(named(name, entries[:limit])[:2]), where
        else:
            assert found.focus_id in {n.id for n in found.view.nodes}, where
            assert 'layout seed' not in controller.panel.diagram_note.full_text(), where
        seen.add(expected)
    assert seen == {None, NOTHING, *([] if unresolved else [HIDDEN]), *([UNREAD] if limit < len(entries) else []),
                    *{'both': [], 'in': [NO_CALLERS], 'out': [NO_CALLEES]}[direction]}


def test_an_import_keeps_its_resolved_callers_and_its_place_in_the_diagram_while_unresolved_is_off(qtbot):
    imported = entry('ImpFn', 'EXTERNAL:00000005', (), ('Caller',))
    controller, *_ = start(qtbot, project=project_of([(imported, imported)], [entry('Caller', '1000', ('ImpFn',))]))
    line = show(qtbot, controller, 'ImpFn', unresolved=False)
    assert [(row.name, row.relation) for row in controller.found.rows] == [('Caller', 'Caller')]
    assert HIDDEN not in line and controller.panel.canvas.node_count == 2
    assert controller.panel.tree.topLevelItem(0).text(0) == 'ImpFn'


@pytest.mark.parametrize('direction', ['both', 'in', 'out'])
@pytest.mark.parametrize('unresolved', [True, False], ids=['unresolved-on', 'unresolved-off'])
def test_stored_names_that_lead_to_no_other_function_are_not_called_absent(qtbot, direction, unresolved):
    """A function that only calls itself, one whose only caller shares its name with another function, and a function
    that shares its own name: the lists hold names, the graph has no neighbour."""
    twin = entry('Twin', '4000', ('Leaf',))
    alone, leaf = entry('Again', '1000', ('Again',), ('Again',)), entry('Leaf', '2000', (), ('Dup', 'Twin'))
    controller, *_ = start(qtbot, project=project_of([(alone, alone), (leaf, leaf), (twin, twin)], [
        entry('Dup', '5000', ('Leaf',)), entry('Dup', '6000', ('Leaf',)), entry('Twin', '7000', ('Leaf',))]))
    expected = {'Again': UNTIED, 'Leaf': NO_CALLEES if direction == 'out' else UNTIED,
                'Twin': NO_CALLERS if direction == 'in' else UNTIED}
    for name, statement in expected.items():
        line = show(qtbot, controller, name, direction=direction, unresolved=unresolved)
        assert controller.found.rows == () and [s for s in STATEMENTS if s in line] == [statement], (name, line)


@pytest.mark.parametrize('side', ['older', 'newer'])
def test_entries_past_the_project_cap_are_not_blamed_on_the_function(qtbot, monkeypatch, side):
    """Three functions that call each other, and an import they call: with the cap at the entries of F0, the lists of
    F1 are stored and name ordinary functions, but no graph holds them."""
    ring = [entry(f'F{k}', f'{0x1000 * (k + 1):x}', (f'F{(k + 1) % 3}', 'K.DLL::Imp'), (f'F{(k - 1) % 3}',))
            for k in range(3)]
    imported = entry('K.DLL::Imp', 'EXTERNAL:00000009', (), ('F1',))
    project = project_of([(f, f) for f in (*ring[1:], imported)])
    monkeypatch.setattr(snapshot, 'MAX_CLAIMS', 0 if side == 'older' else len(stored_entries(project, 'older')))
    controller, *_ = start(qtbot, project=project)
    for name, direction in product(('F1', 'K.DLL::Imp'), ('both', 'in', 'out')):
        line = show(qtbot, controller, name, direction=direction, side=side)
        expected = NO_CALLEES if (name, direction) == ('K.DLL::Imp', 'out') else UNREAD
        assert [s for s in STATEMENTS if s in line] == [expected] and 'PT-GRAPH' not in line, (name, direction, line)
    assert '250,000' in show(qtbot, controller, 'F1', side=side)


def test_a_name_shared_with_another_function_is_not_stated_as_its_own(qtbot):
    """Overloads share a full name: the callees stored under it are those of the other `ns::put`."""
    put = entry('ns::put', '1000')
    for other, direction, absent, present in (
            (entry('ns::put', '7000', ('Leaf',)), 'in', NO_CALLERS, 'Callee names are stored under this name'),
            (entry('ns::put', '7000', (), ('Leaf',)), 'out', NO_CALLEES, 'Caller names are stored under this name')):
        controller, *_ = start(qtbot, project=project_of([(put, put)], [other]))
        line = show(qtbot, controller, 'ns::put', direction=direction)
        assert absent in line and present in line and 'names are stored, but' not in line, line


def test_the_statement_is_about_the_selected_side(qtbot):
    older, newer = entry('F', '1000', ('aGone1',)), entry('F', '1000')
    controller, *_ = start(qtbot, project=project_of([(older, newer)]))
    assert NOTHING + ' on the selected side.' in show(qtbot, controller, 'F', side='newer')
    line = show(qtbot, controller, 'F', side='older')
    assert [row.name for row in controller.found.rows] == ['aGone1'] and NOTHING not in line


def test_a_function_reached_only_through_a_hidden_name_is_in_no_view(qtbot):
    """F and G both call an unresolved name: with Unresolved off nothing shown connects them."""
    f = entry('F', '1000', ('aGone1', 'H'))
    controller, *_ = start(qtbot, project=project_of([(f, f)], [
        entry('G', '2000', ('aGone1',)), entry('H', '3000', (), ('F',))]))
    show(qtbot, controller, 'F', depth=2)
    assert {row.name for row in controller.found.rows} == {'aGone1', 'G', 'H'}
    show(qtbot, controller, 'F', depth=2, unresolved=False)
    assert {row.name for row in controller.found.rows} == {'H'}
    assert controller.panel.canvas.node_count == 2 and controller.panel.diagram_note.full_text() == ''
    assert 'label="G"' not in pd.dot_text(controller.data, controller.found)


def test_an_earlier_read_error_does_not_outlive_the_next_answer(qtbot):
    controller, *_ = start(qtbot, project=project_of([(entry('F', '1000'),) * 2]))
    for answer, text in ((None, 'This function is not in the stored change set'), ('no-lists', NOTHING)):
        controller._queried(pd.Failure('PT-GRAPH-INPUT', 'boom'), controller.epoch)
        assert 'boom' in status(controller)
        controller.flags.discard('not-in-set')
        controller._queried(answer, controller.epoch)
        assert text in status(controller) and 'boom' not in status(controller)


def test_a_capped_changes_table_is_not_described_as_a_neighbour_count(qtbot, monkeypatch):
    original = panel_qt.changes_view
    monkeypatch.setattr(panel_qt, 'changes_view', lambda *args, **kwargs: original(*args, **kwargs, cap=1))
    pairs = [(entry(n, a, ('aGone1',)),) * 2 for n, a in (('F', '1000'), ('G', '2000'), ('H', '3000'))]
    controller, *_ = start(qtbot, project=project_of(pairs))
    for _step in ('no function selected', 'one selected'):
        line = status(controller)
        assert 'Showing 1 of 3 changed functions' in line and 'neighbours' not in line
        select_change(qtbot, controller, 'F')


@pytest.mark.parametrize('limit', ['NEIGHBOUR_NODES', 'NEIGHBOUR_EDGES', None])
def test_narrowing_is_advised_only_when_a_limit_of_the_query_was_reached(qtbot, monkeypatch, limit):
    """A chain of functions at depth 2 in a project over its cap: with room for every node and edge that was
    read, only the project cap is left, and no depth or focus changes that."""
    names = [f'F{k}' for k in range(5)]
    chain = [entry(name, f'{0x1000 * (k + 1):x}', names[k + 1:k + 2], names[k - 1:k] if k else ())
             for k, name in enumerate(names)]
    project = project_of([(f, f) for f in chain])
    monkeypatch.setattr(snapshot, 'MAX_CLAIMS', len(stored_entries(project, 'older')) + 7)
    if limit:
        monkeypatch.setattr(pd, limit, 2)
    controller, *_ = start(qtbot, project=project)
    line = show(qtbot, controller, 'F0', depth=2)
    assert controller.data.snapshot.truncated and controller.found.view.truncated and controller.found.rows
    assert CAPPED in line and PROJECT_CAP in line and (ADVICE in line) is bool(limit)
    assert 'some nodes or edges may be omitted' in pd.dot_text(controller.data, controller.found)
