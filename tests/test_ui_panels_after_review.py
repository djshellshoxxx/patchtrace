"""What the panels do after a match review (docs/specs/ui.md, "Panels after an edit").

A real MainWindow over an authored project, offscreen. A review changes which pairs the Calls panel may use and the
status that a Search lead names; nothing else is told about it."""
from __future__ import annotations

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
