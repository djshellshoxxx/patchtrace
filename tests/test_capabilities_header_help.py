# ruff: noqa: F811
"""Capabilities header help on real controllers and the application host.

Authored stored observations exercise local Qt presentation; no native capa run
or screen-reader acceptance is implied.
"""
from __future__ import annotations

import dataclasses
import subprocess
import sys
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from qt_support import main_window, settings  # noqa: F401 - shared fixtures
from test_ui_capabilities_panel import FakeProject, change, delta_of, select, settle, start, stored_of

from patchtrace import tooltips
from patchtrace.intelligence.tools import capa_data

HEADERS = (
    (0, 'Capability', 'capabilities.col.capability'),
    (1, 'Older', 'capabilities.col.older'),
    (2, 'Newer', 'capabilities.col.newer'),
    (3, 'Change', 'capabilities.col.change'),
    (4, 'Function pair (older to newer)', 'capabilities.col.pair'),
    (5, 'Group', 'capabilities.col.group'),
)
HORIZONTAL = Qt.Orientation.Horizontal
DISPLAY = Qt.ItemDataRole.DisplayRole
ACCESSIBLE = Qt.ItemDataRole.AccessibleTextRole
TOOLTIP = Qt.ItemDataRole.ToolTipRole


@pytest.fixture
def controller(qtbot, tmp_path, request):
    state = getattr(request, 'param', 'ready')
    controller = start(
        qtbot, tmp_path, delta_of(change('write file')),
        project=FakeProject(tmp_path, open=state != 'no-project'),
        stored=stored_of(older=state != 'no-results', newer=state != 'no-results'))
    assert controller.panel.changes.table.table_model.rowCount() == (1 if state == 'ready' else 0)
    yield controller
    controller.shutdown()
    controller.shell.tasks.shutdown()


def assert_header_help(model, column, title, tip_id):
    shown = model.headerData(column, HORIZONTAL, TOOLTIP)
    assert shown and shown != title, f'{title} still has only the title fallback'
    assert tip_id in tooltips.REGISTRY
    assert shown == tooltips.tooltip(tip_id)
    assert all(label in shown for label in ('What:', 'Why:', 'Effect:', 'Source:', 'Availability:'))
    assert model.headerData(column, HORIZONTAL, DISPLAY) == title
    assert model.headerData(column, HORIZONTAL, ACCESSIBLE) == title


@pytest.mark.parametrize('controller', ['no-project', 'no-results', 'ready'], indirect=True)
@pytest.mark.parametrize('column,title,tip_id', HEADERS)
def test_each_header_has_registered_help_in_empty_and_ready_states(controller, column, title, tip_id):
    table = controller.panel.changes.table
    before = (controller.epoch, controller.built, tuple(controller.shell.copied), tuple(controller.nav.anchors))
    assert table.horizontalHeader().count() == 6
    assert_header_help(table.table_model, column, title, tip_id)
    assert (controller.epoch, controller.built, tuple(controller.shell.copied), tuple(controller.nav.anchors)) == before
    assert not controller.tasks.busy(), 'reading header help must not start work'


def test_actual_host_exposes_every_registered_capabilities_header(main_window, qtbot):
    assert main_window.panels.show_panel('capabilities') is not None
    controller = main_window.panels.controller('capabilities')
    settle(qtbot, controller)
    table = controller.panel.changes.table
    assert table.horizontalHeader().count() == 6
    for header in HEADERS:
        assert_header_help(table.table_model, *header)


def test_header_help_keeps_cell_roles_provenance_and_navigation(controller, monkeypatch):
    table = controller.panel.changes.table
    model = table.table_model
    cells = tuple(tuple(model.index(0, column).data(role) for role in (DISPLAY, ACCESSIBLE, TOOLTIP))
                  for column in range(len(HEADERS)))
    row_key = model.key_at(0)
    select(controller)
    controller.copy_provenance()
    copied = tuple(controller.shell.copied)
    assert len(copied) == 1
    monkeypatch.setitem(tooltips.REGISTRY, 'capabilities.col.capability', tooltips.TooltipEntry(
        'A <rule> & observation.', 'Explain the displayed rule.', 'Read only.', 'Stored capa output.'))
    header = model.headerData(0, HORIZONTAL, TOOLTIP)
    assert '&lt;rule&gt; &amp; observation' in header and '<rule>' not in header
    assert model.headerData(0, HORIZONTAL, DISPLAY) == 'Capability'
    assert model.headerData(0, HORIZONTAL, ACCESSIBLE) == 'Capability'
    assert tuple(tuple(model.index(0, column).data(role) for role in (DISPLAY, ACCESSIBLE, TOOLTIP))
                 for column in range(len(HEADERS))) == cells
    assert model.key_at(0) == row_key
    controller.copy_provenance()
    assert tuple(controller.shell.copied) == copied * 2
    assert not controller.nav.anchors and not controller.tasks.busy()
    controller.go()
    assert len(controller.nav.anchors) == 1 and controller.nav.anchors[0].key == 'm1'


def test_missing_mapping_is_detected_from_the_actual_model(controller, monkeypatch):
    assert_header_help(controller.panel.changes.table.table_model, *HEADERS[4])
    columns = tuple(dataclasses.replace(column, tip_id='') if index == 4 else column
                    for index, column in enumerate(capa_data.COLUMNS))
    monkeypatch.setattr(capa_data, 'COLUMNS', columns)
    controller._show_rows(None)
    with pytest.raises(AssertionError, match='still has only the title fallback'):
        assert_header_help(controller.panel.changes.table.table_model, *HEADERS[4])


def test_header_declarations_remain_qt_free_in_the_current_checkout():
    source = Path(__file__).resolve().parents[1] / 'src'
    code = (
        'import pathlib, sys; sys.path.insert(0, sys.argv[1]); '
        'import patchtrace.intelligence.tools.capa_data as data; '
        'import patchtrace.intelligence.tools.tooltip_entries; '
        'assert pathlib.Path(data.__file__).resolve().is_relative_to(pathlib.Path(sys.argv[1]).resolve()); '
        'assert not any(name.startswith(("PySide6", "patchtrace.gui.qt", "patchtrace.ui")) '
        'for name in sys.modules)'
    )
    assert subprocess.run([sys.executable, '-I', '-c', code, str(source)], check=False).returncode == 0
