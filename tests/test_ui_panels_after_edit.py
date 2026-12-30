"""What the evidence, unified, search and graph panels do after an edit (docs/specs/ui.md, "Panels after an edit").

A real MainWindow over an authored project, offscreen. A panel does what the edit needs, and shows what a panel that
reads the edited project for the first time shows."""
from __future__ import annotations

import threading

import pytest
from callgraph_cli_support import make_project
from callgraph_fixtures import build_fixture
from PySide6.QtCore import Qt
from qt_support import held, join_gui_threads, settings  # noqa: F401
from test_ui_edit_refresh import answered  # noqa: F401
from unified_s0_fixtures import bd, bindiff_set, rz, rzdiff_set
from unified_s0_fixtures import make_project as make_unified_project

from patchtrace import ui
from patchtrace.enrichment.storage import EnrichmentStore, Guard
from patchtrace.nway import series
from patchtrace.secondary import evidence_panel_service
from patchtrace.secondary.contracts import SecondaryMatchSet
from patchtrace.secondary.store import publish_engine_set
from patchtrace.service import ProjectService
from patchtrace.unified import pipeline, store
from patchtrace.unified.limits import UnifiedError


@pytest.fixture
def window(qtbot, answered, settings, tmp_path):  # noqa: F811
    service = ProjectService.open(make_project(tmp_path / 'project', build_fixture('svc_pair')))
    window = ui.MainWindow(service, settings, tmp_path / 'profile')
    qtbot.addWidget(window)
    window.show()
    yield window
    window.close()


@pytest.fixture
def graph(qtbot, window):
    return opened(qtbot, window, 'graph')


def opened(qtbot, window, panel_id):
    window.panels.move_panel(panel_id, 'bottom')
    settle(qtbot, window)
    return window.panels.controller(panel_id)


def settle(qtbot, window) -> None:
    host = window.panels
    quiet = 0

    def done():
        nonlocal quiet
        quiet = 0 if host.tasks.busy() or host._debounce.isActive() or window.worker is not None else quiet + 1
        return quiet > 3
    qtbot.waitUntil(done, timeout=20_000)


def choose(window, match) -> None:
    rows = [window.navigator.item(i).data(Qt.ItemDataRole.UserRole) for i in range(window.navigator.count())]
    window.navigator.setCurrentRow(rows.index(match.id))


def select(qtbot, window, name: str):
    match = next(m for m in window.project.matches if name in [f.name for f in (*m.older, *m.newer)])
    choose(window, match)
    settle(qtbot, window)
    return match


def correct(qtbot, window) -> None:
    revision = window.project.revision
    window.correct_match()
    assert window.project.revision == revision + 1
    settle(qtbot, window)


def undo(qtbot, window) -> None:
    revision = window.project.revision
    window.undo_match_correction()
    assert window.project.revision == revision + 1
    settle(qtbot, window)


def shown(controller) -> tuple:
    """Everything the graph panel says about its function."""
    panel, found = controller.panel, controller.found
    neighbours, changes = panel.neighbours.table_model, panel.changes.table_model
    return (controller.seed, None if found is None else (found.spec, found.view, found.rows, found.diagram, found.empty),
            panel.state.status_label().full_text(), panel.detail.toPlainText(), sorted(controller.flags),
            [neighbours.texts_at(i) for i in range(neighbours.rowCount())],
            [changes.texts_at(i) for i in range(changes.rowCount())],
            row.match_id if (row := controller.current_change()) else None, panel.canvas.node_count)


def fresh(qtbot, window) -> tuple:
    """What a graph panel shows that reads the project as it is now for the first time."""
    from PySide6.QtWidgets import QWidget  # noqa: F401 - the widget toolkit must be loaded before the panel module

    from patchtrace.callgraph.panel_qt import CallsController
    from patchtrace.gui.registry import PanelContext
    live = window.panels.panels['graph']
    controller = CallsController(PanelContext(live.spec, live.port, live.port, live.port, live.port))
    qtbot.addWidget(controller.panel)
    for channel in ('side', 'direction', 'depth'):
        ours, theirs = getattr(controller.panel, channel), getattr(live.controller.panel, channel)
        ours.setValue(theirs.value()) if channel == 'depth' else ours.setCurrentIndex(theirs.currentIndex())
    controller.project_changed(live.port.key())
    settle(qtbot, window)
    controller.selection_changed(live.controller.seed)
    settle(qtbot, window)
    found = shown(controller)
    controller.shutdown()
    return found


# ---- the graph panel keeps its function ------------------------------------------------------------------------------

def test_the_graph_shows_the_corrected_match_and_after_the_undo_the_restored_one(qtbot, window, graph):
    match = select(qtbot, window, 'DriverEntry')
    assert graph.seed == match.id and graph.found is not None
    correct(qtbot, window)
    assert window.current_match().manual and graph.seed == window.current_match().id and graph.found is not None
    assert shown(graph) == fresh(qtbot, window)
    undo(qtbot, window)
    assert not window.current_match().manual and graph.seed == window.current_match().id
    assert shown(graph) == fresh(qtbot, window)


def test_a_function_opened_in_the_graph_itself_stays_open(qtbot, window, graph):
    """The window's own match did not change, so nothing asks the panel to leave the function it shows."""
    match = select(qtbot, window, 'DriverEntry')
    other = next(d.match_id for d in graph.data.deltas if d.match_id != match.id)
    graph._set_seed(other, remember=True)
    settle(qtbot, window)
    correct(qtbot, window)
    assert (graph.seed, graph.history) == (other, [match.id]) and graph.found is not None
    graph.back()
    settle(qtbot, window)
    assert graph.seed == match.id


def test_a_graph_function_that_the_edit_removed_gives_way_to_the_selected_match(qtbot, window, graph, monkeypatch):
    from test_ui_edit_refresh import Answer
    matches = [m for m in window.project.matches if m.older and m.newer]
    first, second = select(qtbot, window, matches[0].newer[0].name), matches[1]
    graph._set_seed(second.id, remember=True)
    settle(qtbot, window)
    monkeypatch.setattr(Answer, 'pair', (second, second))  # its functions move to the match that is being corrected
    correct(qtbot, window)
    assert second.id not in {m.id for m in window.project.matches}
    assert graph.seed == first.id and graph.history == []
    assert shown(graph) == fresh(qtbot, window)


def test_a_graph_that_does_not_follow_the_selection_keeps_its_own_function(qtbot, window, graph):
    match = select(qtbot, window, 'DriverEntry')
    graph.panel.flags['follow'].setChecked(False)
    other = next(m for m in window.project.matches if m.id != match.id)
    choose(window, other)
    settle(qtbot, window)
    correct(qtbot, window)
    assert window.current_match().id == other.id and graph.seed == match.id and graph.found is not None


def test_a_graph_opened_for_a_selected_match_shows_it(qtbot, window):
    """The selection reaches the panel while it still reads the project."""
    match = select(qtbot, window, 'DriverEntry')
    graph = opened(qtbot, window, 'graph')
    assert graph.seed == match.id and graph.found is not None


def test_another_project_starts_without_the_earlier_function(qtbot, window, graph, tmp_path):
    select(qtbot, window, 'DriverEntry')
    window.set_service(ProjectService.open(make_project(tmp_path / 'other', build_fixture('cycle_hub'), seed=4)))
    settle(qtbot, window)
    assert graph.history == [] and graph.seed in {None, *(m.id for m in window.project.matches)}
    assert graph.seed == (window.current_match().id if window.current_match() else None)


# ---- the graph panel reads what the edit changed ---------------------------------------------------------------------

def test_the_raw_output_of_a_run_is_parsed_once(qtbot, window, monkeypatch):
    parsed = []
    real = series.strict_json
    monkeypatch.setattr(series, 'strict_json', lambda text: parsed.append(len(text)) or real(text))
    graph = opened(qtbot, window, 'graph')
    select(qtbot, window, 'DriverEntry')
    assert len(parsed) == 1
    correct(qtbot, window)
    undo(qtbot, window)
    assert len(parsed) == 1 and not graph.data.raw_missing
    assert shown(graph) == fresh(qtbot, window)


@pytest.mark.parametrize('failure', [PermissionError(13, 'another program uses the file'), MemoryError()],
                         ids=['held', 'memory'])
def test_a_raw_output_that_could_not_be_read_is_read_again(qtbot, window, monkeypatch, failure):
    """The file is as it was recorded, so nothing but the next read can tell that it is readable again."""
    calls, real = [], series.strict_json

    def once(text):
        calls.append(text)
        if len(calls) == 1:
            raise failure
        return real(text)
    monkeypatch.setattr(series, 'strict_json', once)
    graph = opened(qtbot, window, 'graph')
    select(qtbot, window, 'DriverEntry')
    assert graph.data.raw_missing and len(calls) == 1
    correct(qtbot, window)
    assert not graph.data.raw_missing and 'raw-missing' not in graph.flags and len(calls) == 2
    assert shown(graph) == fresh(qtbot, window)
    undo(qtbot, window)
    assert not graph.data.raw_missing and len(calls) == 3  # the second panel read it once, the edits did not


def test_a_raw_output_that_changed_on_disk_is_not_answered_from_memory(qtbot, window, graph):
    select(qtbot, window, 'DriverEntry')
    assert not graph.data.raw_missing
    run = window.project.runs[-1]
    path = window.service.root / run.raw_path
    data = path.read_bytes()
    path.chmod(0o600)
    path.write_bytes(data.replace(b'name_matches', b'name_matchez', 1))
    graph.reload()
    settle(qtbot, window)
    assert graph.data.raw_missing and shown(graph) == fresh(qtbot, window)


def test_a_swapped_project_gets_the_raw_pairs_of_its_new_sides(qtbot, window, graph):
    select(qtbot, window, 'DriverEntry')
    before = graph.data.snapshot.data.raw.matches
    window.service.swap_orientation()
    window.refresh()
    settle(qtbot, window)
    after = graph.data.snapshot.data.raw.matches
    assert before.names and after.names == before.reverse_names and shown(graph) == fresh(qtbot, window)


def test_the_window_thread_copies_no_record_for_the_graph(qtbot, window, graph):
    """0.8 s at 10,000 pairs. An edit puts a new record in the place of an old one, so the lists alone are copied."""
    project, copy = window.project, graph.project_copy
    assert copy is not project and copy.matches is not project.matches and copy.annotations is not project.annotations
    assert all(a is b for a, b in zip(copy.matches, project.matches, strict=True))


# ---- the unified panel -----------------------------------------------------------------------------------------------

@pytest.fixture
def unified_window(qtbot, answered, settings, tmp_path):  # noqa: F811
    service = make_unified_project(tmp_path / 'unified')
    project, run = service.project, service.project.runs[-1]
    sides = {f'{a.side}': a.sha256 for a in project.artifacts}
    for engine_set in (bindiff_set([bd(0x1000, 0x1080), bd(0x1200, 0x1280)], **sides), rzdiff_set([rz(0x1600, 0x1700)], **sides)):
        guard = Guard(project.id, run.id, run.raw_sha256, engine_set.file_sha256)
        publish_engine_set(EnrichmentStore(service.store), guard, guard, project.revision, engine_set)
    pipeline.run_unified(service, pipeline.UnifiedOptions(isolate=False))
    window = ui.MainWindow(service, settings, tmp_path / 'profile')
    qtbot.addWidget(window)
    window.show()
    yield window
    window.close()


@pytest.fixture
def unified(qtbot, unified_window):
    return opened(qtbot, unified_window, 'unified')


def unified_text(controller) -> tuple:
    panel, model = controller.panel, controller.panel.model
    return (panel.header.full_text(), panel.status.full_text(), panel.banner.toPlainText(), panel.summary.full_text(),
            panel.table.isVisibleTo(panel), controller.vm.state, controller.vm.stale_reason, controller.vm.revision,
            controller.vm.rows, controller.vm.counts, controller.vm.sources, controller.vm.edit_groups,
            [model.data(model.index(i, c)) for i in range(model.rowCount()) for c in range(model.columnCount())],
            getattr(panel.current_row(), 'row_id', None), panel.detail.toPlainText())


def fresh_unified(qtbot, window) -> tuple:
    from PySide6.QtWidgets import QWidget  # noqa: F401

    from patchtrace.gui.registry import PanelContext
    from patchtrace.ui_unified import UnifiedController
    live = window.panels.panels['unified']
    port = live.port
    controller = UnifiedController(PanelContext(live.spec, port, port, port, port))
    qtbot.addWidget(controller.panel)
    controller.project_changed(port.key())
    settle(qtbot, window)
    if (row := live.controller.panel.current_row()) is not None:
        controller.panel.select_match(row.ghidriff_match_id)
    settle(qtbot, window)
    found = unified_text(controller)
    controller.shutdown()
    return found


def test_the_unified_panel_shows_after_an_edit_what_a_fresh_one_shows(qtbot, unified_window, unified):
    window = unified_window
    select(qtbot, window, 'read_item')
    assert unified.vm.stale_reason is None and unified.vm.rows
    correct(qtbot, window)
    assert unified.vm.state == 'U6' and 'a manual correction changed the inputs' in unified.vm.stale_reason
    assert unified_text(unified) == fresh_unified(qtbot, window)
    undo(qtbot, window)
    assert unified_text(unified) == fresh_unified(qtbot, window)


def test_the_unified_panel_keeps_its_row_and_filters_after_an_edit(qtbot, unified_window, unified):
    """The stored result is the same, so its rows are. The detail names the reason that the result is stale."""
    window, panel = unified_window, unified.panel
    panel.show_hidden.setChecked(True)  # a new filter drops the row
    select(qtbot, window, 'get_version')
    match = select(qtbot, window, 'read_item')
    assert panel.current_row().ghidriff_match_id == match.id
    other = next(i for i in range(panel.model.rowCount()) if panel.model.row_at(i).ghidriff_match_id != match.id)
    panel.table.selectRow(other)
    settle(qtbot, window)
    row, rows, detail = panel.current_row(), unified.vm.rows, panel.detail.toPlainText()
    assert detail and unified.vm.stale_reason is None
    correct(qtbot, window)
    assert unified.vm.rows is rows and panel.current_row() is row and panel.show_hidden.isChecked()
    assert unified.vm.stale_reason in panel.detail.toPlainText() and unified.vm.stale_reason not in detail


def test_the_unified_panel_opened_for_a_selected_match_shows_its_row(qtbot, unified_window):
    match = select(qtbot, unified_window, 'read_item')
    unified = opened(qtbot, unified_window, 'unified')
    assert unified.panel.current_row().ghidriff_match_id == match.id and unified.panel.detail.toPlainText()


def test_an_edit_parses_neither_the_raw_output_nor_the_stored_rows_again(qtbot, unified_window, monkeypatch):
    raw, rows, facts = [], [], []
    for module, name, calls in ((pipeline, 'load_raw', raw), (store, 'read_rows', rows), (store, 'read_facts', facts)):
        real = getattr(module, name)
        monkeypatch.setattr(module, name, lambda *a, real=real, calls=calls, **kw: calls.append(1) or real(*a, **kw))
    unified = opened(qtbot, unified_window, 'unified')
    select(qtbot, unified_window, 'read_item')
    assert unified.vm.stale_reason is None and (len(raw), len(rows), len(facts)) == (1, 1, 1)
    correct(qtbot, unified_window)
    undo(qtbot, unified_window)
    assert (len(raw), len(rows), len(facts)) == (1, 1, 1)


def test_the_stored_result_is_checked_on_every_load_and_never_on_the_window_thread(qtbot, unified_window, unified,
                                                                                  monkeypatch):
    """The check reads and hashes every part of the result: 0.4 s of an edit at 10,000 pairs."""
    threads, real = [], store._verify
    monkeypatch.setattr(store, '_verify', lambda *a, **kw: threads.append(threading.current_thread()) or real(*a, **kw))
    select(qtbot, unified_window, 'read_item')
    correct(qtbot, unified_window)
    assert threads and threading.main_thread() not in threads


def test_a_stored_result_that_was_damaged_is_not_answered_from_memory(qtbot, unified_window, unified):
    select(qtbot, unified_window, 'read_item')
    assert unified.vm.rows
    part = next(p for p in unified.vm.result_dir.iterdir() if p.name == store.ROWS)
    part.chmod(0o600)
    part.write_bytes(part.read_bytes()[:-9])
    correct(qtbot, unified_window)
    assert unified.vm.state == 'U5' and not unified.vm.rows and unified.panel.model.rowCount() == 0


def test_a_stored_result_that_could_not_be_read_is_read_again(qtbot, unified_window, monkeypatch):
    calls, real = [], store.read_rows

    def once(*args, **kw):
        calls.append(1)
        if len(calls) == 1:
            raise UnifiedError('PT-UNIFIED-STORE', 'authored', reason='part-unreadable')
        return real(*args, **kw)
    monkeypatch.setattr(store, 'read_rows', once)
    unified = opened(qtbot, unified_window, 'unified')
    select(qtbot, unified_window, 'read_item')
    assert unified.vm.state == 'U5'
    correct(qtbot, unified_window)
    assert unified.vm.state == 'U6' and unified_text(unified) == fresh_unified(qtbot, unified_window)


# ---- the evidence panel ----------------------------------------------------------------------------------------------

@pytest.fixture
def evidence(qtbot, unified_window):
    return opened(qtbot, unified_window, 'evidence')


def evidence_text(controller) -> tuple:
    import dataclasses
    panel, model = controller.panel, controller.panel.model
    row = panel.current_row()
    return (dataclasses.replace(panel.vm, generation=0), [model.texts_at(i) for i in range(model.rowCount())],
            row and row.match_id, panel.detail.toPlainText())


def fresh_evidence(qtbot, window) -> tuple:
    from PySide6.QtWidgets import QWidget  # noqa: F401

    from patchtrace.gui.registry import PanelContext
    from patchtrace.ui_evidence import EvidenceController
    live = window.panels.panels['evidence']
    port = live.port
    controller = EvidenceController(PanelContext(live.spec, port, port, port, port))
    qtbot.addWidget(controller.panel)
    controller.project_changed(port.key())
    settle(qtbot, window)
    if (row := live.controller.panel.current_row()) is not None:
        controller.panel.select_match(row.match_id)
    found = evidence_text(controller)
    controller.shutdown()
    return found


def test_the_evidence_panel_shows_after_an_edit_what_a_fresh_one_shows(qtbot, unified_window, evidence):
    window = unified_window
    select(qtbot, window, 'read_item')
    assert evidence.panel.current_row() is not None and evidence.panel.vm.rows
    correct(qtbot, window)
    assert evidence.panel.current_row().match_id == window.current_match().id and window.current_match().manual
    assert evidence_text(evidence) == fresh_evidence(qtbot, window)
    undo(qtbot, window)
    assert evidence.panel.current_row().match_id == window.current_match().id and not window.current_match().manual
    assert evidence_text(evidence) == fresh_evidence(qtbot, window)


def test_the_evidence_panel_keeps_a_row_of_its_own_after_an_edit(qtbot, unified_window, evidence):
    match = select(qtbot, unified_window, 'read_item')
    other = next(m for m in unified_window.project.matches if m.older and m.newer and m.id != match.id)
    evidence.panel.select_match(other.id)
    correct(qtbot, unified_window)
    assert evidence.panel.current_row().match_id == other.id


def test_the_panels_choose_one_row_while_the_analyst_holds_a_key(qtbot, unified_window, evidence, unified):
    """Ctrl+Z, or Ctrl+click in the navigator: the panels follow before the analyst lets go of Ctrl."""
    window = unified_window
    unified.panel.show_hidden.setChecked(True)
    other = select(qtbot, window, 'get_version')
    with held(window, Qt.KeyboardModifier.ControlModifier):
        match = select(qtbot, window, 'read_item')
        assert [row.match_id for row in evidence.panel.selected_rows()] == [match.id]
        assert [row.ghidriff_match_id for row in unified.panel.selected_rows()] == [match.id]
        evidence.panel.select_match(other.id)
        correct(qtbot, window)
        assert [row.match_id for row in evidence.panel.selected_rows()] == [other.id]
        undo(qtbot, window)
        assert [row.match_id for row in evidence.panel.selected_rows()] == [other.id]


def test_an_evidence_row_whose_match_the_edit_removed_gives_way_to_the_selected_match(
        qtbot, unified_window, evidence, monkeypatch):
    """The corrected match keeps its id. A match that loses functions to it does not: what is left of that one
    comes back under new ids, and the undo takes those away again."""
    from test_ui_edit_refresh import Answer
    window = unified_window
    first = select(qtbot, window, 'read_item')
    second = next(m for m in window.project.matches if m.older and m.newer and m.id != first.id)
    evidence.panel.select_match(second.id)
    monkeypatch.setattr(Answer, 'pair', (first, second))  # the newer function of the second match
    before = {m.id for m in window.project.matches}
    correct(qtbot, window)
    after = {m.id for m in window.project.matches}
    assert window.current_match().id == first.id and window.current_match().manual
    assert before - after == {second.id}
    assert evidence.panel.current_row().match_id == first.id
    assert evidence_text(evidence) == fresh_evidence(qtbot, window)
    rest = next(m for m in window.project.matches if m.id not in before and m.older[:1] == second.older[:1])
    evidence.panel.select_match(rest.id)
    assert evidence.panel.current_row().match_id == rest.id
    undo(qtbot, window)
    assert {m.id for m in window.project.matches} == before
    assert evidence.panel.current_row().match_id == first.id
    assert evidence_text(evidence) == fresh_evidence(qtbot, window)


def test_an_edit_reads_the_stored_engine_sets_once(qtbot, unified_window, monkeypatch):
    """Both panels need them, each edit, and validating 13,000 records takes 0.1 s of the window thread."""
    parsed, real = [], SecondaryMatchSet.model_validate_json
    monkeypatch.setattr(SecondaryMatchSet, 'model_validate_json', lambda text: parsed.append(text) or real(text))
    unified_window.service.store.kept.clear()  # the run of the fixture read them
    evidence = opened(qtbot, unified_window, 'evidence')
    opened(qtbot, unified_window, 'unified')
    select(qtbot, unified_window, 'read_item')
    correct(qtbot, unified_window)
    undo(qtbot, unified_window)
    assert len(parsed) == len(set(parsed)) == 2 and len(evidence.panel.vm.engines) == 3


def test_an_engine_set_that_is_stored_again_replaces_the_one_that_was_read(unified_window):
    service = unified_window.service
    older, newer = ({a.side: a.sha256 for a in service.project.artifacts}[side] for side in ('older', 'newer'))
    before = evidence_panel_service.build_request(service).sets
    assert all(a[1] is b[1] for a, b in zip(before, evidence_panel_service.build_request(service).sets, strict=True))
    entry = next(entry for entry, engine_set in before if engine_set.engine == 'bindiff')
    publish_engine_set(EnrichmentStore(service.store), entry.guard, entry.guard, service.project.revision,
                       bindiff_set([bd(0x1600, 0x1700)], older=older, newer=newer))
    after = evidence_panel_service.build_request(service).sets
    assert [len(s.matches) for _, s in after if s.engine == 'bindiff'] == [1]
