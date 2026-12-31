"""What the panels do after a match review (docs/specs/ui.md, "Panels after an edit").

A real MainWindow over an authored project, offscreen. A review changes which pairs the Calls panel may use and the
status that a Search lead names; nothing else is told about it."""
from __future__ import annotations

import dataclasses
import threading

import pytest
from PySide6.QtWidgets import QApplication
from qt_support import join_gui_threads, settings  # noqa: F401
from test_ui_edit_refresh import answered  # noqa: F401
from test_ui_panels_after_edit import (  # noqa: F401
    fresh,
    graph,
    opened,
    select,
    settle,
    shown,
    window,
)

from patchtrace.callgraph import panel_data as pd
from patchtrace.callgraph import panel_qt
from patchtrace.callgraph.panel_qt import NO_EDGE_TEXT, TREE_ROLE
from patchtrace.callgraph.view_model import STATE_TEXT
from patchtrace.nway import series

SEED, OTHER = 'FUN_140001800', 'FUN_140001c00'   # the two pairs of the fixture that have a lead


def pair(window, name):  # noqa: F811
    return next(m for m in window.project.matches if name in [f.name for f in m.older])


def review(qtbot, window, status: str) -> None:  # noqa: F811
    window.match_review.setCurrentText(status)
    assert window.current_match().review == status
    settle(qtbot, window)


def lead_ids(controller) -> set[str]:
    return {lead.match_id for lead in controller.data.leads}


def look_at(qtbot, controller, match_id: str) -> None:
    """The analyst chooses a function and then a neighbour in the panel itself."""
    controller._set_seed(match_id, remember=True)
    settle(qtbot, controller.ctx.project.window)
    controller.panel.tabs.setCurrentWidget(controller.panel.neighbours)
    controller.panel.neighbours.selectRow(controller.panel.neighbours.table_model.rowCount() - 1)
    controller.panel.neighbours.setFocus()
    QApplication.processEvents()


def apart_from_detail(found: tuple) -> tuple:
    """The detail of a function chosen in the panel also names the limits of the view before it, after any choice."""
    return (*found[:3], *found[4:])


def view(controller) -> tuple:
    panel = controller.panel
    return (controller.seed, controller.history, panel.tabs.currentIndex(), panel.neighbours.current_key(),
            panel.neighbours.selected_keys(), QApplication.focusWidget())


@pytest.mark.parametrize('status', ['rejected', 'accepted'])
def test_the_calls_panel_follows_a_review_and_keeps_what_the_analyst_looks_at(
        qtbot, monkeypatch, window, graph, status):  # noqa: F811
    window.activateWindow()
    chosen = select(qtbot, window, SEED)
    look_at(qtbot, graph, pair(window, OTHER).id)
    assert lead_ids(graph) >= {chosen.id}
    before = view(graph)
    assert before[3] and before[-1] is graph.panel.neighbours
    loads, parsed = [], []
    load, parse = graph._load, series.strict_json
    monkeypatch.setattr(graph, 'loader', lambda *args: loads.append(1) or load(*args))
    monkeypatch.setattr(series, 'strict_json', lambda text: parsed.append(1) or parse(text))
    review(qtbot, window, status)
    assert (chosen.id in lead_ids(graph)) is (status != 'rejected')
    assert len(loads) == (1 if status == 'rejected' else 0), 'read again only when a pair enters or leaves'
    assert parsed == [], 'the raw output is not parsed again'
    assert view(graph) == before
    assert not graph.stale_reason and graph.found is not None
    # the panel goes on working: another function is read for the project as it is now
    graph.back()
    settle(qtbot, window)
    assert not graph.stale_reason and graph.found is not None and graph.seed != before[0]
    assert apart_from_detail(shown(graph)) == apart_from_detail(fresh(qtbot, window))


def test_a_rejection_that_is_taken_back_restores_the_lead(qtbot, window, graph):  # noqa: F811
    chosen = select(qtbot, window, SEED)
    sentence = 'Calls a function that exists only in the newer build'
    assert sentence in graph.panel.detail.toPlainText()
    review(qtbot, window, 'rejected')
    assert graph.seed == chosen.id and chosen.id not in lead_ids(graph)
    assert sentence not in graph.panel.detail.toPlainText() and shown(graph) == fresh(qtbot, window)
    review(qtbot, window, 'unreviewed')
    assert chosen.id in lead_ids(graph) and sentence in graph.panel.detail.toPlainText()
    assert shown(graph) == fresh(qtbot, window)


def test_a_hidden_calls_panel_catches_up_when_it_is_shown(qtbot, window, graph):  # noqa: F811
    chosen = select(qtbot, window, SEED)
    dock = window.panels.panels['graph'].dock
    dock.hide()
    settle(qtbot, window)
    loads = []
    load = graph._load
    graph.loader = lambda *args: loads.append(1) or load(*args)
    review(qtbot, window, 'rejected')
    assert loads == [] and window.panels.panels['graph'].dirty
    dock.show()
    settle(qtbot, window)
    assert loads == [1] and graph.seed == chosen.id and chosen.id not in lead_ids(graph)


def test_a_search_lead_names_the_review_of_now(qtbot, window):  # noqa: F811
    search = opened(qtbot, window, 'search')
    search.build()
    settle(qtbot, window)
    chosen = select(qtbot, window, SEED)
    search.panel.query.setText(SEED)
    search.submit()
    settle(qtbot, window)
    table = search.panel.table
    table.selectRow(0)
    table.setFocus()
    key, rows = table.current_key(), table.table_model.rowCount()
    assert 'review unreviewed' in search.panel.detail.toPlainText()
    review(qtbot, window, 'rejected')
    assert 'review rejected' in search.panel.detail.toPlainText()
    assert (table.current_key(), table.table_model.rowCount()) == (key, rows)
    search.submit()
    settle(qtbot, window)
    assert search.failure is None and search.panel.table.table_model.rowCount() == rows
    table.selectRow(0)
    dock = window.panels.panels['search'].dock
    dock.hide()
    settle(qtbot, window)
    review(qtbot, window, 'accepted')
    dock.show()
    settle(qtbot, window)
    assert table.table_model.rowCount() == rows and 'review accepted' in search.panel.detail.toPlainText()
    assert chosen.id == window.current_match().id


def test_a_review_while_the_calls_panel_still_reads_is_in_what_it_shows(qtbot, window):  # noqa: F811
    chosen = select(qtbot, window, SEED)
    window.panels.move_panel('graph', 'bottom')
    qtbot.waitUntil(lambda: window.panels.controller('graph') is not None and window.panels.controller('graph').loading)
    window.match_review.setCurrentText('rejected')
    settle(qtbot, window)
    graph = window.panels.controller('graph')  # noqa: F811
    assert chosen.id not in lead_ids(graph)


def unfold(graph) -> list:  # noqa: F811
    """The tree of the panel with its last callee selected and open: what is open and what is current."""
    tree = graph.panel.tree
    graph.panel.tabs.setCurrentIndex(2)
    root = tree.topLevelItem(0)
    child = root.child(root.childCount() - 1)
    tree.expandItem(child)
    tree.setCurrentItem(child)
    tree.setFocus()
    QApplication.processEvents()
    return tree_state(graph)


def tree_state(graph) -> list:  # noqa: F811
    tree, found = graph.panel.tree, []

    def walk(item):
        data = item.data(0, TREE_ROLE)
        found.append((data and data[1], item.isExpanded(), item is tree.currentItem()))
        for i in range(item.childCount()):
            walk(item.child(i))

    for i in range(tree.topLevelItemCount()):
        walk(tree.topLevelItem(i))
    return found


@pytest.mark.parametrize('status', ['rejected', 'needs-review'])
def test_a_review_keeps_the_tree_and_the_zoom_of_the_shown_pair(qtbot, window, graph, status):  # noqa: F811
    window.activateWindow()
    select(qtbot, window, SEED)
    before = unfold(graph)
    canvas = graph.panel.canvas
    canvas.set_zoom(canvas.zoom * 1.7)
    zoom = canvas.zoom
    review(qtbot, window, status)
    assert tree_state(graph) == before and QApplication.focusWidget() is graph.panel.tree
    assert canvas.zoom == zoom
    assert graph.panel.buttons['focus'].isEnabled()


def test_a_review_keeps_the_selected_call_and_its_call_sites(qtbot, window, graph):  # noqa: F811
    window.activateWindow()
    select(qtbot, window, SEED)
    panel = graph.panel
    panel.tabs.setCurrentIndex(4)
    panel.edges.selectRow(0)
    graph.show_call_site()
    settle(qtbot, window)
    panel.edges.setFocus()

    def calls():
        return (panel.edges.current_key(), panel.site_note.full_text(), panel.sites.table_model.rowCount(),
                QApplication.focusWidget())

    before = calls()
    assert before[0] and before[1] != NO_EDGE_TEXT
    review(qtbot, window, 'rejected')
    assert calls() == before


def test_a_view_that_a_review_changes_keeps_the_open_branches_and_the_zoom(qtbot, window, graph):  # noqa: F811
    """The same function and options with another graph: the tree and the diagram are filled again, in place."""
    select(qtbot, window, SEED)
    unfold(graph)
    graph.panel.tree.topLevelItem(0).setExpanded(False)   # not as a new tree is filled
    before = tree_state(graph)
    canvas = graph.panel.canvas
    canvas.set_zoom(canvas.zoom * 1.7)
    zoom, found = canvas.zoom, graph.found
    renamed = found.view.model_copy(update={'nodes': (
        found.view.nodes[0].model_copy(update={'reason': 'authored difference'}), *found.view.nodes[1:])})
    graph.found = dataclasses.replace(found, view=renamed)   # what is on screen differs from the next answer
    graph._query()
    settle(qtbot, window)
    assert graph.found == found and tree_state(graph) == before and canvas.zoom == zoom


def held(graph):  # noqa: F811
    gate, load = threading.Event(), graph._load

    def wait(*args):
        gate.wait(10)
        return load(*args)

    graph.loader = wait
    return gate


@pytest.mark.parametrize('how', ['cancelled', 'failed'])
def test_leads_of_an_earlier_review_say_so_until_a_read_succeeds(qtbot, window, graph, how):  # noqa: F811
    chosen = select(qtbot, window, SEED)
    if how == 'cancelled':
        gate = held(graph)
        window.match_review.setCurrentText('rejected')
        qtbot.waitUntil(lambda: graph.loading)
        graph.cancel()
        gate.set()
    else:
        def boom(*_args):
            raise MemoryError()
        graph.loader = boom
        window.match_review.setCurrentText('rejected')
    settle(qtbot, window)
    graph.loader = None
    select(qtbot, window, OTHER)
    assert chosen.id in lead_ids(graph) and 'match review' in status(graph)
    graph.reload()
    settle(qtbot, window)
    assert chosen.id not in lead_ids(graph) and 'match review' not in status(graph)


@pytest.mark.parametrize('next_status', ['unreviewed', 'accepted'])
def test_a_review_after_a_cancelled_read_is_compared_with_what_was_read(qtbot, window, graph, next_status):  # noqa: F811
    """Taken back: what is shown is right again, without a read. Another status: the pair is read for it."""
    chosen = select(qtbot, window, SEED)
    gate = held(graph)
    window.match_review.setCurrentText('rejected')
    qtbot.waitUntil(lambda: graph.loading)
    graph.cancel()
    gate.set()
    settle(qtbot, window)
    graph.loader = None
    review(qtbot, window, next_status)
    assert chosen.id in lead_ids(graph)
    assert apart_from_detail(shown(graph)) == apart_from_detail(fresh(qtbot, window))


def status(graph) -> str:  # noqa: F811
    return graph.panel.state.status_label().full_text()


def test_another_function_chosen_while_a_review_is_read_still_shows_the_read(qtbot, window, graph):  # noqa: F811
    chosen = select(qtbot, window, SEED)
    gate = held(graph)
    window.match_review.setCurrentText('rejected')
    qtbot.waitUntil(lambda: graph.loading)
    other = pair(window, OTHER).id
    graph._set_seed(other, remember=True)
    qtbot.waitUntil(lambda: graph.found is not None and graph.found.spec.match_id == other)
    assert graph.loading and graph.panel.escape_cancels() and status(graph) == STATE_TEXT['E2']
    assert chosen.id in lead_ids(graph)
    gate.set()
    settle(qtbot, window)
    assert not graph.loading and chosen.id not in lead_ids(graph)


def test_escape_after_the_data_arrived_leaves_no_rows_of_the_earlier_review(  # noqa: F811
        qtbot, monkeypatch, window, graph):  # noqa: F811
    chosen = select(qtbot, window, SEED)
    gate, seen, view, query = threading.Event(), [], panel_qt.changes_view, pd.query

    def hold(name, real):
        def call(*args, **kwargs):
            seen.append(name)
            gate.wait(10)
            return real(*args, **kwargs)
        return call

    monkeypatch.setattr(panel_qt, 'changes_view', hold('rows', view))
    monkeypatch.setattr(panel_qt.pd, 'query', hold('query', query))
    window.match_review.setCurrentText('rejected')
    qtbot.waitUntil(lambda: set(seen) == {'rows', 'query'})
    assert graph.panel.escape_cancels()
    graph.cancel()
    gate.set()
    settle(qtbot, window)
    # the shown function is still the one of the earlier review, and the panel says so
    assert 'match review changed after the call lists of the shown function were read' in status(graph)
    assert graph.panel.state.action_button('refresh').isVisible()
    select(qtbot, window, OTHER)
    assert chosen.id not in lead_ids(graph) and 'match review' not in status(graph)
    assert apart_from_detail(shown(graph)) == apart_from_detail(fresh(qtbot, window))


def stopped_before_the_query(qtbot, monkeypatch, window, graph, new_status: str) -> None:  # noqa: F811
    """A review whose data have arrived, with the query of the shown function stopped by Escape."""
    gate, seen, query = threading.Event(), [], pd.query
    with monkeypatch.context() as patch:
        patch.setattr(panel_qt.pd, 'query', lambda *args: (seen.append(1), gate.wait(10), query(*args))[2])
        window.match_review.setCurrentText(new_status)
        qtbot.waitUntil(lambda: bool(seen))
        graph.cancel()
        gate.set()
        settle(qtbot, window)


@pytest.mark.parametrize('then', ['refresh', 'another status', 'taken back'])
def test_the_shown_function_follows_after_escape_stopped_its_query(  # noqa: F811
        qtbot, monkeypatch, window, graph, then):  # noqa: F811
    select(qtbot, window, SEED)
    before = shown(graph)
    stopped_before_the_query(qtbot, monkeypatch, window, graph, 'rejected')
    assert shown(graph)[5] == before[5], 'an Escape changes nothing that is shown'
    if then == 'refresh':
        graph.reload()
        settle(qtbot, window)
    else:
        review(qtbot, window, 'accepted' if then == 'another status' else 'unreviewed')
    assert not graph.behind and 'match review' not in status(graph)
    assert apart_from_detail(shown(graph)) == apart_from_detail(fresh(qtbot, window))


def test_a_second_review_taken_back_does_not_bring_back_the_view_before_the_first(  # noqa: F811
        qtbot, monkeypatch, window, graph):  # noqa: F811
    """The data are of the first review, the shown function is older, and the read of the second was stopped."""
    select(qtbot, window, SEED)
    stopped_before_the_query(qtbot, monkeypatch, window, graph, 'rejected')
    other, gate = pair(window, OTHER), held(graph)
    for new_status in ('rejected', 'unreviewed'):
        window.service.review_match(other.id, new_status)
        graph.match_reviewed()
        if new_status == 'rejected':
            assert graph.reading
            graph.cancel()
            gate.set()
        settle(qtbot, window)
    graph.loader = None
    assert not graph.behind
    assert apart_from_detail(shown(graph)) == apart_from_detail(fresh(qtbot, window))


def test_escape_without_a_review_names_none(qtbot, monkeypatch, window, graph):  # noqa: F811
    select(qtbot, window, SEED)
    gate, seen, query = threading.Event(), [], pd.query
    monkeypatch.setattr(panel_qt.pd, 'query', lambda *args: (seen.append(1), gate.wait(10), query(*args))[2])
    graph.reload()
    qtbot.waitUntil(lambda: bool(seen))
    graph.cancel()
    gate.set()
    settle(qtbot, window)
    assert status(graph) == STATE_TEXT['E8'] and not graph.behind


def test_a_review_taken_back_shows_the_function_that_was_chosen_last(qtbot, monkeypatch, window, graph):  # noqa: F811
    """The review drops the query of a newly chosen function; with the read stopped too, nothing else asks for it."""
    select(qtbot, window, SEED)
    real, gate, other = pd.query, threading.Event(), pair(window, OTHER).id
    monkeypatch.setattr(panel_qt.pd, 'query', lambda *args: (gate.wait(10), real(*args))[1])
    reading = held(graph)
    graph._set_seed(other, remember=True)
    window.match_review.setCurrentText('rejected')
    qtbot.waitUntil(lambda: graph.reading)
    graph.cancel()
    gate.set()
    reading.set()
    settle(qtbot, window)
    graph.loader = None
    assert graph.found.spec.match_id != graph.seed == other
    review(qtbot, window, 'unreviewed')
    assert graph.found.spec.match_id == graph.seed == other and not graph.behind


@pytest.mark.parametrize('dropped', ['depth', 'rows'])
def test_a_review_taken_back_applies_an_option_whose_work_the_review_dropped(  # noqa: F811
        qtbot, monkeypatch, window, graph, dropped):  # noqa: F811
    select(qtbot, window, SEED)
    gate, reading = threading.Event(), held(graph)
    name, module = ('query', panel_qt.pd) if dropped == 'depth' else ('changes_view', panel_qt)
    real = getattr(module, name)
    monkeypatch.setattr(module, name, lambda *args, **kwargs: (gate.wait(10), real(*args, **kwargs))[1])
    if dropped == 'depth':
        graph.panel.depth.setValue(graph.panel.depth.value() + 1)
    else:
        graph.panel.flags['changed_only'].toggle()
    window.match_review.setCurrentText('rejected')
    qtbot.waitUntil(lambda: graph.reading)
    graph.cancel()
    gate.set()
    reading.set()
    settle(qtbot, window)
    graph.loader = None
    review(qtbot, window, 'unreviewed')
    assert not graph.behind and graph.found.spec == graph._spec(graph.seed)
    found = shown(graph)
    graph._options_changed()   # as a new choice of the same options
    settle(qtbot, window)
    assert apart_from_detail(found) == apart_from_detail(shown(graph))


def test_the_error_of_a_failed_read_goes_when_the_review_is_taken_back(qtbot, window, graph):  # noqa: F811
    select(qtbot, window, SEED)
    before = status(graph)

    def boom(*_args):
        raise MemoryError()

    graph.loader = boom
    review(qtbot, window, 'rejected')
    assert 'could not be read' in status(graph)
    review(qtbot, window, 'unreviewed')
    assert status(graph) == before and not graph.behind
