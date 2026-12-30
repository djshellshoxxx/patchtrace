"""Focus here and Open on a name that several functions have (panels/graph-inspection.md s4, CG-1 and CG-2).

Such a neighbour has no record of its own, so the panel said that the function is not in the stored change set,
also when one or both functions of that name changed."""
from __future__ import annotations

import pytest
from callgraph_cli_support import make_project  # noqa: F401  (the fixtures of the panel tests need its module path)
from callgraph_graph_support import project_and_raw
from test_ui_callgraph_empty_truth import entry
from test_ui_graph_panel import FakeProject, names, select_change, settle, start, status

from patchtrace.callgraph.project_input import SHARED_NAME, SHARED_RECORDS
from patchtrace.callgraph.view_model import STATE_TEXT

T = ['SymbolsHash']


def project_with(records: int, callees=('memcpy', 'validate')) -> FakeProject:
    """HandleA calls `validate`. Two functions have that name, and `records` of them changed."""
    def mutate(raw):
        functions = [entry('HandleA', '1000', list(callees)), entry('HandleB', '1100', ['validate']),
                     entry('validate', '2000', ['memcpy'], calling=['HandleB']),
                     entry('validate', '3000', ['strlen'], calling=['HandleA'])][:2 + records]
        raw['functions'] = {'added': [], 'deleted': [], 'modified': [
            {'old': f, 'new': f, 'diff': '', 'diff_type': ['code'], 'ratio': 0.5, 'match_types': T} for f in functions]}
        raw['matches'] = {'name_matches': {'HandleA': [['HandleA', T]], 'HandleB': [['HandleB', T]],
                                           'validate': [['validate', T]] * 2}, 'address_matches': {}}
    project = FakeProject()
    project.model, project.raw = project_and_raw('no_matches', mutate)
    return project


def at_neighbour(qtbot, project, name='validate'):
    controller, _project, nav, shell = start(qtbot, project=project)
    controller.key = project.key()
    select_change(qtbot, controller, 'HandleA')
    controller.panel.tabs.setCurrentIndex(1)
    choose(controller, name)
    return controller, nav, shell


def choose(controller, name) -> None:
    controller.panel.neighbours.selectRow(names(controller.panel.neighbours).index(name))


@pytest.mark.parametrize(('records', 'callees', 'name'), [
    (1, ('memcpy', 'validate'), 'validate'), (2, ('memcpy', 'validate'), 'validate'),
    (2, ('memcpy', 'validate-2'), 'validate-2')], ids=['one-record', 'two-records', 'call-count'])
def test_focus_here_on_a_shared_name_does_not_call_it_unchanged(qtbot, records, callees, name):
    controller, *_ = at_neighbour(qtbot, project_with(records, callees), name)
    seed, shown = controller.seed, names(controller.panel.neighbours)
    controller.focus_here()
    settle(qtbot, controller)
    assert STATE_TEXT['E22'] in status(controller) and STATE_TEXT['E4'] not in status(controller)
    assert controller.seed == seed and names(controller.panel.neighbours) == shown


@pytest.mark.parametrize('name', ['validate', 'memcpy'])
def test_a_name_without_any_record_is_not_in_the_change_set(qtbot, name):
    controller, *_ = at_neighbour(qtbot, project_with(0), name)
    controller.focus_here()
    assert STATE_TEXT['E4'] in status(controller) and STATE_TEXT['E22'] not in status(controller)


@pytest.mark.parametrize(('refused', 'key'), [('validate', 'E22'), ('memcpy', 'E4')])
def test_the_answer_goes_with_the_neighbour_it_was_about(qtbot, refused, key):
    controller, *_ = at_neighbour(qtbot, project_with(2), refused)
    controller.focus_here()
    assert STATE_TEXT[key] in status(controller)
    choose(controller, 'memcpy' if refused == 'validate' else 'validate')
    assert STATE_TEXT[key] not in status(controller)


def test_focus_here_without_a_selected_neighbour_says_nothing_about_a_function(qtbot):
    controller, *_ = at_neighbour(qtbot, project_with(2))
    controller.panel.neighbours.selectionModel().clear()
    before = status(controller)
    controller.focus_here()
    assert status(controller) == before


@pytest.mark.parametrize(('records', 'reason'), [(0, SHARED_NAME), (1, SHARED_NAME), (2, SHARED_RECORDS)])
def test_open_says_why_a_shared_name_leads_nowhere(qtbot, records, reason):
    controller, nav, shell = at_neighbour(qtbot, project_with(records))
    controller.open()
    assert nav.anchors == [] and shell.statuses[-1] == reason


def test_the_centre_of_the_diagram_does_not_inherit_the_answer(qtbot):
    controller, *_ = at_neighbour(qtbot, project_with(2))
    controller.focus_here()
    controller.panel.tabs.setCurrentIndex(3)
    controller.panel.canvas.node_focused.emit(controller.found.focus_id)
    assert STATE_TEXT['E22'] not in status(controller)
