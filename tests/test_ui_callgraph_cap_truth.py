"""Offscreen integration of actual capped cycle-hub data with the Calls controller."""
from __future__ import annotations

from callgraph_graph_support import project_and_raw
from test_ui_graph_panel import FakeProject, select_change, settle, start, status

from patchtrace.callgraph import panel_data as pd
from patchtrace.callgraph import view_model as vm


def test_query_cap_is_visible_survives_rows_delivery_and_clears_after_narrowing(qtbot):
    controller, *_ = start(qtbot, fixture='cycle_hub')
    select_change(qtbot, controller, 'TraceMessageHub')
    assert controller.found.view.truncated
    assert 'capped' in status(controller)
    assert '64 of 64' not in status(controller)
    assert 'capped' in pd.dot_text(controller.data, controller.found)
    controller._refresh_rows()  # an independent real Changes task may finish after the neighbourhood
    settle(qtbot, controller)
    assert 'capped' in controller.flags and 'capped' in status(controller)
    select_change(qtbot, controller, 'Caller000')
    assert not controller.found.view.truncated
    assert 'capped' not in controller.flags and 'capped' not in status(controller)
    assert 'capped' not in pd.dot_text(controller.data, controller.found)


def _hub_project(unresolved, resolved=()):
    """A modified Hub that calls names with no record, then `resolved` functions that are in the change set."""
    def mutate(raw):
        def entry(name, address, called=()):
            return {'name': name, 'fullname': name, 'address': f'{address:x}', 'called': list(called), 'calling': []}
        called = [f'aUnres{k:02d}' for k in range(unresolved)] + list(resolved)
        raw['functions'] = {'added': [entry(name, 0x2000 + 0x100 * k) for k, name in enumerate(resolved)],
                            'deleted': [], 'modified': [
            {'old': entry('Hub', 0x1000, called), 'new': entry('Hub', 0x1000, called), 'diff': '', 'diff_type': ['code'],
             'ratio': 0.5, 'match_types': ['SymbolsHash']}]}
        raw['matches'] = {'name_matches': {}, 'address_matches': {}}
    project = FakeProject()
    project.model, project.raw = project_and_raw('no_matches', mutate)
    return project


def _without_unresolved(qtbot, project, name='Hub'):
    controller, *_ = start(qtbot, project=project)
    controller.panel.flags['show_unresolved'].setChecked(False)
    settle(qtbot, controller)
    select_change(qtbot, controller, name)
    return controller


def test_cap_warning_survives_when_the_unresolved_filter_empties_the_table(qtbot):
    controller = _without_unresolved(qtbot, _hub_project(64, ('zReal1', 'zReal2')))
    assert controller.found.view.truncated and controller.found.rows == ()
    line = status(controller)
    assert 'The view is capped; some nodes or edges may be omitted.' in line
    assert vm.STATE_TEXT['E5'] not in line  # 66 callee names are stored for this function
    assert vm.STATE_TEXT['E14'] in line


def test_filtered_out_neighbours_are_not_reported_as_absent_names(qtbot):
    controller = _without_unresolved(qtbot, _hub_project(3))
    assert not controller.found.view.truncated and controller.found.rows == ()
    line = status(controller)
    assert vm.STATE_TEXT['E14'] in line and vm.STATE_TEXT['E5'] not in line and 'capped' not in line
    controller.panel.flags['show_unresolved'].setChecked(True)
    settle(qtbot, controller)
    assert len(controller.found.rows) == 3 and vm.STATE_TEXT['E14'] not in status(controller)


def test_a_function_without_stored_names_still_says_so_with_the_filter_on(qtbot):
    controller = _without_unresolved(qtbot, _hub_project(0))
    line = status(controller)
    assert controller.found.rows == () and vm.STATE_TEXT['E5'] in line and vm.STATE_TEXT['E14'] not in line
