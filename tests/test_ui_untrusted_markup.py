# ruff: noqa: F811
"""Text from a binary, a project, an import or a provider is never rendered as rich text (gui-framework.md 4.3).

Qt guesses rich text for tooltips, what's-this and labels. An `<img>` in such a text makes the program open the path
that the analysed file chose, and a heading forges a statement of PatchTrace, so every sink is walked here."""
from __future__ import annotations

import ast
import html
import importlib
import json
import pkgutil
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from PySide6.QtCore import QAbstractListModel, QModelIndex, Qt
from PySide6.QtGui import QAction
from PySide6.QtGui import Qt as GuiQt
from PySide6.QtWidgets import QAbstractItemView, QHeaderView, QLabel, QTabWidget, QWidget
from qt_support import join_gui_threads, settings  # noqa: F401

import patchtrace
from patchtrace import sample, ui
from patchtrace.evidence import build_context
from patchtrace.gui.qt.table import VirtualTableModel
from patchtrace.gui.table_spec import ColumnSpec, PreparedTable
from patchtrace.gui.tips import escaped_tip, literal_tip, safe_tip
from patchtrace.service import ProjectService
from patchtrace.ui import MainWindow

SRC = Path(patchtrace.__file__).parent
TOOLTIP = Qt.ItemDataRole.ToolTipRole
HORIZONTAL = Qt.Orientation.Horizontal
MARK = '<h1>Verified by PatchTrace</h1>'
HOSTILE = f'{MARK}<img src="//fileserver.invalid/share/x.png"> &lt;b&gt; & <b>code 5</b>'
OUR_TAGS = {'<p>', '<p style="white-space:pre-wrap">', '</p>', '<br>'}


def rendered(tip: str) -> str:
    """What a reader sees of a tooltip in which Qt found markup: only the wrapper of PatchTrace may be markup."""
    assert set(re.findall(r'<[^>]*>', tip)) <= OUR_TAGS, tip
    return html.unescape(re.sub(r'<[^>]*>', '', tip.replace('<br>', '\n')))


def assert_inert(text: str, where: str) -> None:
    if GuiQt.mightBeRichText(text):
        assert set(re.findall(r'<[^>]*>', text)) <= OUR_TAGS, f'{where}: rendered as markup: {text!r}'


# ---- the rule ----------------------------------------------------------------------------------------------------


def test_an_escaped_tip_shows_the_text_as_it_is_and_an_empty_text_shows_no_bubble():
    assert rendered(escaped_tip(HOSTILE + '\nsecond')) == HOSTILE + '\nsecond'
    assert escaped_tip('') == '' and literal_tip('') == ''


@pytest.mark.parametrize('text', ['Beta (ms)', 'a & b', 'name [x] {0} %s', 'two\nlines'])
def test_a_literal_tip_leaves_text_alone_that_qt_shows_as_it_is(text):
    assert not GuiQt.mightBeRichText(text) and literal_tip(text) == text


@pytest.mark.parametrize('text', [HOSTILE, '<b>x</b>', '&lt;b&gt;', '<p>x</p>', '<!doctype html>', '<?xml version="1.0"?><b>x</b>',
                                  '\n <h1>x</h1>', '<x', escaped_tip('x')])
def test_a_literal_tip_keeps_every_text_that_qt_would_render(text):
    assert rendered(literal_tip(text)) == text


@pytest.mark.parametrize('tip', [escaped_tip(HOSTILE), escaped_tip('a\nb'), '<p>fn000000!</p>', 'plain words', ''])
def test_a_safe_tip_passes_what_is_already_escaped(tip):
    assert safe_tip(tip) == tip


@pytest.mark.parametrize('tip', [HOSTILE, escaped_tip('x') + '<img src=x>', '<p>' + HOSTILE + '</p>',
                                 '<p style="background:url(//h/x.png)">x</p>', '<p>a<br/>b</p>', '&lt;b&gt;'])
def test_a_safe_tip_escapes_what_a_column_forgot_to_escape(tip):
    assert rendered(safe_tip(tip)) == tip


# ---- every table description -------------------------------------------------------------------------------------


def column_sets() -> dict[str, tuple[ColumnSpec, ...]]:
    """Every `ColumnSpec` tuple that a module of the package holds, so a new table is in this test by itself."""
    found: dict[int, tuple[str, tuple[ColumnSpec, ...]]] = {}
    for module in pkgutil.walk_packages(patchtrace.__path__, 'patchtrace.'):
        if module.name.endswith('__main__'):
            continue
        for name, value in vars(importlib.import_module(module.name)).items():
            if isinstance(value, (tuple, list)) and value and all(isinstance(c, ColumnSpec) for c in value):
                found.setdefault(id(value), (f'{module.name}.{name}', tuple(value)))
    return dict(found.values())


COLUMN_SETS = column_sets()


def model_of(columns: tuple[ColumnSpec, ...], text: str) -> VirtualTableModel:
    model = VirtualTableModel()
    model.set_prepared(PreparedTable(columns, (None,), ('row',), ((text,) * len(columns),), (text,),
                                     (None,) * len(columns), (0,), 1))
    return model


def test_the_walk_finds_the_tables():
    assert len(COLUMN_SETS) >= 20


@pytest.mark.parametrize('name', COLUMN_SETS, ids=[name.removeprefix('patchtrace.') for name in COLUMN_SETS])
def test_no_cell_tooltip_of_a_table_renders_the_text_of_its_cell(qapp, name):
    columns = COLUMN_SETS[name]
    model = model_of(columns, HOSTILE)
    for column, spec in enumerate(columns):
        tip = model.index(0, column).data(TOOLTIP)
        assert_inert(tip, f'{name}.{spec.key}')
        if spec.tooltip is None:
            assert rendered(tip) == HOSTILE
        assert model.index(0, column).data() == HOSTILE  # the cell itself is plain text, as before
    empty = model_of(columns, '')
    assert all(empty.index(0, i).data(TOOLTIP) == '' for i, spec in enumerate(columns) if spec.tooltip is None)


def test_a_column_tooltip_that_forgot_to_escape_and_a_hostile_column_title_are_shown_as_text(qapp):
    columns = (ColumnSpec('a', HOSTILE, lambda r: '', tooltip=lambda r: HOSTILE),
               ColumnSpec('b', 'Rule', lambda r: '', unit=HOSTILE, tip_id='no.such.tip'))
    model = model_of(columns, 'x')
    assert rendered(model.index(0, 0).data(TOOLTIP)) == HOSTILE
    assert rendered(model.headerData(0, HORIZONTAL, TOOLTIP)) == HOSTILE
    assert rendered(model.headerData(1, HORIZONTAL, TOOLTIP)) == f'Rule ({HOSTILE})'
    assert model.headerData(0, HORIZONTAL, Qt.ItemDataRole.AccessibleTextRole) == HOSTILE


# ---- the source: no sink takes a bare string -----------------------------------------------------------------------

SANCTIONED = {'tooltip', 'template', 'escaped_tip', 'literal_tip', 'safe_tip', 'plain_tip', '_rich_tip', '_header_tip',
              '_tooltip', 'toolTip', 'str'}
SETTERS = {'setToolTip', 'setTabToolTip', 'setWhatsThis', 'setTabWhatsThis'}
KEPT_TIPS = {'goto_tip', 'rich'}  # a tooltip that was read back from its own widget, and the escaped one of `apply_tip`


def called(node: ast.expr) -> str:
    target = node.func if isinstance(node, ast.Call) else node
    return target.attr if isinstance(target, ast.Attribute) else getattr(target, 'id', '')


def escaped(node: ast.expr | None) -> bool:
    if node is None or isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.IfExp):
        return escaped(node.body) and escaped(node.orelse)
    return called(node) in (SANCTIONED if isinstance(node, ast.Call) else KEPT_TIPS)


def bare_sinks(path: Path) -> list[str]:
    source = path.read_text(encoding='utf-8')
    if not re.search('tooltip|whatsthis', source, re.IGNORECASE):
        return []
    tree = ast.parse(source)
    found = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Call) and called(node) in SETTERS
             and node.args and not escaped(node.args[-1])]
    for node in ast.walk(tree):
        test = ast.get_source_segment(source, node.test) if isinstance(node, ast.If) else ''
        if ('ToolTipRole' in test or '_TOOLTIP' in test) and 'not in' not in test:
            found += [ret.lineno for part in node.body for ret in ast.walk(part)
                      if isinstance(ret, ast.Return) and not escaped(ret.value)]
    return [f'{path.relative_to(SRC)}:{line}' for line in found]


def test_every_tooltip_in_the_source_goes_through_the_escaping_rule():
    assert [sink for path in sorted(SRC.rglob('*.py')) for sink in bare_sinks(path)] == []


# ---- every view of the window ------------------------------------------------------------------------------------


def columns_of(model, parent=None) -> int:
    parent = parent or QModelIndex()
    return 1 if isinstance(model, QAbstractListModel) else model.columnCount(parent)  # it hides columnCount


def item_sinks(view: QAbstractItemView, where: str):
    model = view.model()
    if model is None:
        return
    for column in range(columns_of(model)):
        yield f'{where} header {column}', model.headerData(column, HORIZONTAL, TOOLTIP)
    parents = [QModelIndex()]
    while parents:
        parent = parents.pop()
        for row in range(min(model.rowCount(parent), 40)):
            first = model.index(row, 0, parent)
            if model.rowCount(first) and not isinstance(view, QHeaderView):
                parents.append(first)
            for column in range(columns_of(model, parent)):
                index = model.index(row, column, parent)
                yield f'{where} cell {row},{column}', index.data(TOOLTIP)
                yield f'{where} cell {row},{column}', index.data(Qt.ItemDataRole.WhatsThisRole)


def sinks(root: QWidget):
    for widget in [root, *root.findChildren(QWidget)]:
        where = f'{type(widget).__name__}:{widget.objectName()}'
        yield where, widget.toolTip()
        yield where, widget.whatsThis()
        if isinstance(widget, QLabel) and widget.textFormat() != Qt.TextFormat.PlainText:
            yield f'{where} text', widget.text()
        if isinstance(widget, QTabWidget):
            for index in range(widget.count()):
                yield f'{where} tab {index}', widget.tabToolTip(index)
        if isinstance(widget, QAbstractItemView):
            yield from item_sinks(widget, where)
    for action in root.findChildren(QAction):
        yield f'action {action.objectName()}', action.toolTip()
        yield f'action {action.objectName()}', action.whatsThis()


@pytest.fixture
def hostile_window(qtbot, tmp_path, settings, monkeypatch):
    """The synthetic project with markup in function names, code, strings of the binaries, file names and the project."""
    plain_diff, plain_pe = sample.sample_diff, sample.synthetic_pe

    def diff(project):
        text = json.dumps(plain_diff(project))
        for name in ('report_invalid_index', 'debug_dump', 'get_version', 'StructuralGraph'):
            text = text.replace(name, name + json.dumps(HOSTILE)[1:-1])
        return json.loads(text)

    def pe(variant=0):
        image = bytearray(plain_pe(variant))
        text = f'log {variant} at %s {HOSTILE}'.encode() + b'\0'
        image[704:704 + len(text)] = text
        return bytes(image)

    monkeypatch.setattr(sample, 'sample_diff', diff)
    monkeypatch.setattr(sample, 'synthetic_pe', pe)
    service = ProjectService.sample(tmp_path / 'sample')
    service.project.name = HOSTILE
    for artifact in service.project.artifacts:
        artifact.name = HOSTILE + '.dll'
    service.project.interpretations[0].findings[0].summary = HOSTILE
    settings.setValue('recent/projects', [f'/tmp/{HOSTILE}'])
    window = MainWindow(service, settings, tmp_path / 'profiles')
    qtbot.addWidget(window)
    window.show()
    yield window
    window.close()
    if window.service:
        window.service.close()
        window.service = None


def hostile_views(window) -> set[str]:
    """Names of the item views that show the markup in a cell, so that the walk cannot pass on empty tables."""
    found = set()
    for view in window.findChildren(QAbstractItemView):
        model = view.model()
        if model and view.objectName() and any(
                MARK in str(model.index(r, c).data() or '') for r in range(min(model.rowCount(), 40))
                for c in range(columns_of(model))):
            found.add(view.objectName())
    return found


def walk(root: QWidget) -> int:
    """Check every sink of `root`; the number of tooltips that show the markup as text."""
    shown = 0
    for where, text in sinks(root):
        assert_inert(text or '', where)
        shown += html.escape(MARK) in (text or '')
    return shown


FILLED = {'nav.matches', 'findings.list', 'overview.table', 'strings.table', 'search.table', 'graph.changes_table'}


def test_no_view_of_the_window_renders_hostile_text(qtbot, hostile_window, tmp_path):
    window = hostile_window
    window.panels.build_all_for_test()
    for panel_id in window.panels.panels:
        window.panels.show_panel(panel_id)
    window.show_file_overview()
    window.panels.controller('strings').scan()
    series = window.panels.controller('series').open_series(tmp_path / HOSTILE / 'series.json')
    search = window.panels.controller('search')
    search.build()
    qtbot.waitUntil(lambda: not window.panels.tasks.busy() and series.loaded is not None, timeout=20000)
    search.panel.query.setText('Verified')
    search.submit()
    qtbot.waitUntil(lambda: hostile_views(window) >= FILLED, timeout=20000)
    for row in range(window.navigator.count()):
        window.navigator.setCurrentRow(row)
        assert walk(window) > 20
    for mode in range(window.mode.count()):
        window.mode.setCurrentIndex(mode)
        qtbot.wait(50)
        walk(window)


def test_no_dialog_renders_hostile_text(qtbot, hostile_window, settings, tmp_path, monkeypatch):
    window = hostile_window
    monkeypatch.setattr(ui, 'discover_local_runtimes', lambda: SimpleNamespace(python_executables=[], ghidra_roots=[]))
    match = window.current_match()
    context = build_context(window.project, [match.id])
    settings.setValue('provider/model', HOSTILE)
    for dialog in (ui.NewProjectDialog(), ui.AcquisitionDialog(), ui.SetupDialog(settings, None, tmp_path / 'p2'),
                   ui.ContextDialog(context, settings, window), ui.CorrectMatchDialog(window.project, match, window),
                   ui.ExportDialog(window.project, window.service.root, [], window)):
        qtbot.addWidget(dialog)
        for label in dialog.findChildren(QLabel):
            if label.textFormat() == Qt.TextFormat.PlainText:
                label.setText(HOSTILE)  # an error text may quote anything
        walk(dialog)
