"""The Calls panel for a function that only one build holds (panels/graph-inspection.md s4, CG-2).

An added or a removed function has stored call lists, but no call change: it has no row in the Changes table. The panel
said that it is not in the stored change set, whichever Side was chosen."""
from __future__ import annotations

import pytest
from callgraph_cli_support import make_project  # noqa: F401  (the fixtures of the panel tests need its module path)
from callgraph_graph_support import project_and_raw
from test_ui_callgraph_empty_truth import entry
from test_ui_graph_panel import FakeProject, names, select_change, settle, start, status

from patchtrace.callgraph import panel_data as pd
from patchtrace.callgraph.view_model import STATE_TEXT
from patchtrace.gui.anchors import AnchorRef

NOT_STORED = 'not in the stored change set'
ONLY = {'newer': 'NewCheck', 'older': 'OldCheck'}


def one_sided_project(calls=('Helper', 'memcpy')):
    def mutate(raw):
        parse, helper = entry('Parse', '1000', ['Helper']), entry('Helper', '1100', calling=['Parse'])
        raw['functions'] = {
            'added': [entry('NewCheck', '5000', calls)], 'deleted': [entry('OldCheck', '6000', calls)],
            'modified': [{'old': f, 'new': f, 'diff': '', 'diff_type': ['code'], 'ratio': 0.5,
                          'match_types': ['SymbolsHash']} for f in (parse, helper)]}
        raw['matches'] = {'name_matches': {}, 'address_matches': {}}
    project = FakeProject()
    project.model, project.raw = project_and_raw('no_matches', mutate)
    return project


def match_of(project, name):
    return next(m.id for m in project.model.matches for f in (*m.older, *m.newer) if f.name == name)


def choose(qtbot, controller, side):
    controller.panel.side.setCurrentIndex(controller.panel.side.findData(side))
    settle(qtbot, controller)


@pytest.mark.parametrize('side', ['newer', 'older'])
def test_the_calls_of_a_one_sided_function_are_shown_on_its_side(qtbot, side):
    project = one_sided_project()
    controller, *_ = start(qtbot, project=project)
    choose(qtbot, controller, side)
    controller.selection_changed(match_of(project, ONLY[side]))
    settle(qtbot, controller)
    assert NOT_STORED not in status(controller)
    assert names(controller.panel.neighbours) == ['Helper', 'memcpy', 'Parse'][:2]
    detail = controller.panel.detail.toPlainText()
    assert f'Name: {ONLY[side]}' in detail and 'Parse' not in detail.split('Limits')[0]


@pytest.mark.parametrize('side', ['newer', 'older'])
def test_the_other_side_says_which_side_has_the_function(qtbot, side):
    project = one_sided_project()
    controller, *_ = start(qtbot, project=project)
    other, key = ('older', 'E20') if side == 'newer' else ('newer', 'E21')
    choose(qtbot, controller, other)
    controller.selection_changed(match_of(project, ONLY[side]))
    settle(qtbot, controller)
    shown = status(controller)
    assert STATE_TEXT[key] in shown and f'Set Side to {side.title()}' in shown and NOT_STORED not in shown
    assert names(controller.panel.neighbours) == [] and controller.panel.detail.toPlainText() == ''
    choose(qtbot, controller, side)  # the advice works
    assert names(controller.panel.neighbours) == ['Helper', 'memcpy'] and STATE_TEXT[key] not in status(controller)


@pytest.mark.parametrize('side', ['newer', 'older'])
def test_a_link_to_a_one_sided_function_opens_it(qtbot, side):
    project = one_sided_project()
    controller, *_ = start(qtbot, project=project)
    choose(qtbot, controller, side)
    found = controller.show_anchor(AnchorRef('match', match_of(project, ONLY[side])))
    settle(qtbot, controller)
    assert found.status == 'shown' and controller.seed == match_of(project, ONLY[side])
    assert controller.show_anchor(AnchorRef('match', 'no-such-match')).status == 'not-found'


def test_focus_here_follows_a_call_into_an_added_function(qtbot):
    project = one_sided_project()
    controller, *_ = start(qtbot, project=project)
    select_change(qtbot, controller, 'Helper')
    controller.panel.tabs.setCurrentIndex(1)
    controller.panel.neighbours.selectRow(names(controller.panel.neighbours).index('NewCheck'))
    controller.focus_here()
    settle(qtbot, controller)
    assert controller.seed == match_of(project, 'NewCheck') and NOT_STORED not in status(controller)
    assert controller.found.view.nodes and names(controller.panel.neighbours) == ['Helper', 'memcpy']


def test_open_does_not_go_to_the_change_that_was_selected_before(qtbot):
    """The Changes table has no row for the function; an earlier selection there is not this function."""
    project = one_sided_project()
    controller, _project, nav, _shell = start(qtbot, project=project)
    controller.key = project.key()
    select_change(qtbot, controller, 'Parse')
    controller.selection_changed(match_of(project, 'NewCheck'))
    settle(qtbot, controller)
    assert controller.current_change() is None
    controller.open()
    assert [a.label for a in nav.anchors] == ['NewCheck']


@pytest.mark.parametrize('side', ['newer', 'older'])
def test_without_lists_the_status_says_that_none_are_stored(qtbot, side):
    project = one_sided_project(calls=())
    controller, *_ = start(qtbot, project=project)
    choose(qtbot, controller, side)
    controller.selection_changed(match_of(project, ONLY[side]))
    settle(qtbot, controller)
    assert STATE_TEXT['E5'] in status(controller)


def test_a_match_without_any_entry_keeps_the_old_statement():
    project = one_sided_project()
    data = pd.load_from_input(pd.read_project_input(project.model, None, None), project.model, lambda: False)
    assert pd.query(data, pd.QuerySpec('no-such-match', 'newer', 'both', 1, True), lambda: False) == 'not-in-set'
