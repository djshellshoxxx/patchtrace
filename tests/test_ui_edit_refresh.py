"""After an edit the window touches the rows that changed and shows what a full refresh shows
(docs/specs/ui.md, "Rows after an edit"). Synthetic matches in the real MainWindow, offscreen."""
from __future__ import annotations

import html
import itertools
import random
from uuid import UUID

import pytest
from PySide6.QtCore import QPoint, QSettings, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QAbstractButton,
    QApplication,
    QComboBox,
    QDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPlainTextEdit,
    QTableView,
)
from qt_support import (  # noqa: F401
    HOSTILE,
    join_gui_threads,
    legacy_threads,
    main_window,
    settings,
    task_threads,
)

from patchtrace import models, ui
from patchtrace.enrichment import pipeline
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.evidence import build_context
from patchtrace.gui.qt import list_rows
from patchtrace.gui.qt.list_rows import MAX_MOVES, ListRows, row_edits
from patchtrace.gui.registry import SELECTION_DEBOUNCE_MS
from patchtrace.models import Finding, FunctionMatch, FunctionRecord, Hypothesis, InterpretationRun
from patchtrace.service import ProjectService

ID = Qt.ItemDataRole.UserRole
SHIFT, CONTROL = Qt.KeyboardModifier.ShiftModifier, Qt.KeyboardModifier.ControlModifier
REVIEWS = ['unreviewed', 'accepted', 'rejected', 'needs-review']
NAMES = [*HOSTILE, 'two\nlines', 'f', 'a' * 120, 'FUN_180001000', 'caf\u00e9', '']


class Answer:
    """Stands in for the Correct Match dialog."""
    pair: tuple = ()
    reason = type('Line', (), {'text': staticmethod(lambda: 'authored')})

    def __init__(self, project, match, parent):
        self.match = match
        paired = self.selected('older') and self.selected('newer')
        category = 'modified' if paired else 'unmatched'
        self.category = type('Box', (), {'currentText': staticmethod(lambda: category)})

    def exec(self):
        return QDialog.DialogCode.Accepted

    def selected(self, side):
        source = self.pair[side == 'newer'] if self.pair else self.match
        return [function.id for function in getattr(source, side)]


@pytest.fixture
def answered(monkeypatch):
    """No dialog waits for an answer, and no edit fails."""
    monkeypatch.setattr(ui, 'CorrectMatchDialog', Answer)
    monkeypatch.setattr(Answer, 'pair', ())
    monkeypatch.setattr(QMessageBox, 'question', lambda *_args, **_kw: QMessageBox.StandardButton.Yes)
    monkeypatch.setattr(ui, 'text_dialog', lambda *_args: None)
    failures = []
    monkeypatch.setattr(ui.MainWindow, 'show_error', lambda _self, message: failures.append(message))
    yield
    assert not failures


def show(window):
    window.navigator.setMinimumHeight(400)
    window.show()
    QApplication.processEvents()
    return window


@pytest.fixture
def window(answered, main_window):  # noqa: F811
    return show(main_window)


def interpretable(project) -> list[FunctionMatch]:
    return [m for m in project.matches if m.older and m.newer and m.older[0].code and m.newer[0].code]


def interpretation(project, matches: list[FunctionMatch]) -> InterpretationRun:
    """One finding for each of `matches`, with evidence in its older function."""
    context = build_context(project, [m.id for m in matches])
    findings = [Finding(context_id=context.id, match_ids=[m.id], summary=f'Finding {n}',
                        fix_purpose='none', category='unknown',
                        hypothesis=Hypothesis(explanation='none', supporting=[
                            e.id for e in context.evidence if e.function_id == m.older[0].id][:1]))
                for n, m in enumerate(matches)]
    return InterpretationRun(context=context, provider='authored', model='none', status='completed',
                             findings=findings)


def fill(window, pairs: int, seed: int = 0) -> None:
    rnd, project, number = random.Random(seed), window.project, itertools.count()
    run = project.runs[0]
    sides = {a.side: a.id for a in project.artifacts}

    def functions(side, count):
        return [FunctionRecord(artifact_id=sides[side], run_id=run.id,
                               name=f'{rnd.choice(NAMES)}{next(number)}',
                               code=rnd.choice([None, 'x = 1;\ny = 2;',
                                                'x = 1;\nif (n > 4) return;\nmemcpy(a, b, n);']),
                               address=rnd.choice([None, f'{rnd.randrange(2**40):x}'])) for _ in range(count)]
    matches = []
    for _ in range(pairs):
        category, old, new = rnd.choice([('modified', 1, 1)] * 4 + [
            ('added', 0, 1), ('removed', 1, 0), ('split', 1, 2), ('merged', 2, 1), ('unchanged', 1, 1)])
        matches.append(FunctionMatch(run_id=run.id, category=category, quality='q',
                                     older=functions('older', old), newer=functions('newer', new),
                                     review=rnd.choice(REVIEWS)))
    filled = project.model_copy(update={'matches': matches, 'interpretations': [], 'annotations': []})
    if coded := interpretable(filled)[:3]:
        filled = filled.model_copy(update={'interpretations': [interpretation(filled, coded)]})
    window.service._commit(filled)
    window.refresh()


def touches(window) -> dict[str, int]:
    """How often the list told its view that rows came, went or were all replaced."""
    model, counts = window.navigator.model(), {'reset': 0, 'came': 0, 'went': 0}

    def count(name):
        return lambda *_: counts.__setitem__(name, counts[name] + 1)
    model.modelReset.connect(count('reset'))
    model.rowsInserted.connect(count('came'))
    model.rowsRemoved.connect(count('went'))
    return counts


def rows(window) -> list[tuple]:
    items = window.navigator
    return [(item.data(ID), item.text(), item.toolTip(), item.isSelected(), items.sizeHintForRow(index))
            for index in range(items.count()) for item in [items.item(index)]]


def expected_rows(window) -> list[tuple]:
    """The rows as the window built them when it built every row after each edit; here as the reference."""
    project, ranking, query = window.project, window._ranking, window.search.text().lower().strip()
    found = {mid for run in project.interpretations for finding in run.findings for mid in finding.match_ids}
    matches = list(project.matches)
    if window.order.currentIndex() == 1 and ranking:
        matches.sort(key=lambda m: ranking[m.id].rank if m.id in ranking else 10**9)
    out = []
    for match in matches:
        if window.manual_filter.isChecked() and not match.manual:
            continue
        if window.finding_match_filter.isChecked() and match.id not in found:
            continue
        if window.category_filter.currentIndex() and match.category != window.category_filter.currentText():
            continue
        if window.review_filter.currentIndex() and match.review != window.review_filter.currentText():
            continue
        functions = match.older + match.newer
        if query and not any(query in (f.name + ' ' + (f.address or '')).lower() for f in functions):
            continue
        old = ', '.join(f.name for f in match.older) or '—'
        new = ', '.join(f.name for f in match.newer) or '—'
        entry = ranking.get(match.id)
        score = f'[{entry.score:>3}] ' if entry and entry.evidence != 'unavailable' else (
            '[ — ] ' if entry else '')
        tip = f'Run {match.run_id}\nMatch quality: {match.quality} (not vulnerability confidence)'
        if entry:
            tip += (f'\nAttention {entry.score}/100 (raw {entry.raw}/80, rank {entry.rank}, '
                    f'{len(entry.groups)} edit group(s), evidence {entry.evidence})')
        out.append((match.id, f'{score}{old} → {new}\n{match.category} · {match.review}',
                    '<p style="white-space:pre-wrap">' + html.escape(tip).replace('\n', '<br>') + '</p>'))
    return out


def shown(window) -> dict:
    """What the analyst sees of the main window and its open panels."""
    items = window.navigator
    QApplication.processEvents()  # a scheduled layout, if there is one
    state = {'rows': rows(window), 'current': items.currentRow(),
             'width': items.horizontalScrollBar().maximum(),
             'height': items.verticalScrollBar().maximum(), 'hunks': list(window._hunks),
             'finding': window._finding.id if window._finding else None, 'title': window.windowTitle(),
             'ranking': {key: value.model_dump() for key, value in window._ranking.items()},
             'signals': sorted(window._signal_sets), 'ranking note': window._ranking_note}
    if items.currentItem():
        assert items.viewport().rect().intersects(items.visualItemRect(items.currentItem()))
    for number, widget in enumerate(window.findChildren(QLabel)):
        state['label', number] = widget.text(), widget.isHidden(), widget.toolTip()
    for number, widget in enumerate(window.findChildren(QAbstractButton)):
        state['button', number] = widget.text(), widget.isEnabled(), widget.isChecked()
    for number, widget in enumerate(window.findChildren(QComboBox)):
        state['box', number] = ([widget.itemText(n) for n in range(widget.count())], widget.currentIndex(),
                                widget.isEnabled())
    for number, widget in enumerate(window.findChildren(QLineEdit)):
        state['line', number] = widget.text(), widget.isEnabled()
    for number, widget in enumerate(window.findChildren(QPlainTextEdit)):
        if widget is not window.logs:
            state['text', number] = widget.toPlainText(), widget.isEnabled(), widget.textCursor().position()
    for number, widget in enumerate(window.findChildren(QListWidget)):
        if widget is not items:
            state['list', number] = [(item.text(), item.toolTip(), item.isSelected()) for item in
                                     map(widget.item, range(widget.count()))], widget.currentRow()
    for number, widget in enumerate(window.findChildren(QTableView)):
        model = widget.model()
        state['table', number] = [[model.index(row, column).data() for column in range(model.columnCount())]
                                  for row in range(min(model.rowCount(), 100))] if model else None
    menus = [action.menu() for action in window.menuBar().actions() if action.menu()]
    listed = [action for menu in menus for action in menu.actions()]
    for number, action in enumerate(window.actions() + listed):
        state['action', number] = action.text(), action.isEnabled()
    return state


def full_refresh(window) -> None:
    """Refresh with nothing remembered from before."""
    window.navigator_rows._scope = object()
    window.service.store.kept.clear()
    window.service._derived = None
    window.refresh()


# ---- one edit touches the rows that changed ----

def test_a_review_changes_one_row_and_leaves_the_list_where_it_is(window):
    fill(window, 300)
    items = window.navigator
    items.setCurrentRow(150)
    items.verticalScrollBar().setValue(149)  # a new list would show the row at the lower edge
    place, counts, other = items.verticalScrollBar().value(), touches(window), items.item(7)
    assert place == 149 and items.visualItemRect(items.item(150)).bottom() < items.viewport().height()
    status = next(value for value in REVIEWS if value != window.current_match().review)
    window.match_review.setCurrentText(status)
    assert window.project.matches[150].review == status and items.item(150).text().endswith(f'· {status}')
    assert counts == {'reset': 0, 'came': 0, 'went': 0} and items.item(7) is other
    assert items.currentRow() == 150 and items.verticalScrollBar().value() == place
    items.verticalScrollBar().setValue(3)  # the reviewed row is out of view: a new list would show it
    window.match_review.setCurrentText(next(value for value in REVIEWS if value != status))
    assert 0 <= items.visualItemRect(items.item(150)).top() < items.viewport().height()


def test_a_correction_and_its_undo_touch_the_matches_they_change(window, monkeypatch):
    fill(window, 300)
    pair = [m for m in window.project.matches if m.category == 'modified'][3:5]
    monkeypatch.setattr(Answer, 'pair', tuple(pair))
    items, counts = window.navigator, touches(window)
    items.setCurrentRow(next(n for n, m in enumerate(window.project.matches) if m.id == pair[0].id))
    window.correct_match()
    # The corrected match moves to the end; the other one leaves two unmatched remainders, one function each.
    assert items.count() == 301 and counts == {'reset': 0, 'came': 3, 'went': 2}
    assert window.current_match().manual and items.currentRow() == 300 and items.currentItem().isSelected()
    counts.update(reset=0, came=0, went=0)
    window.undo_match_correction()
    assert items.count() == 300 and counts['reset'] == 0 and counts['came'] + counts['went'] <= 6
    assert window.current_match().id == pair[0].id


def test_a_row_that_a_filter_hides_after_its_review_leaves_the_list(window):
    fill(window, 300)
    window.review_filter.setCurrentText('unreviewed')
    items = window.navigator
    items.setCurrentRow(20)
    reviewed, counts, before = window.current_match().id, touches(window), items.count()
    window.match_review.setCurrentText('accepted')
    assert items.count() == before - 1 and counts == {'reset': 0, 'came': 0, 'went': 1}
    assert reviewed not in {row[0] for row in rows(window)}
    first = next(n for n, row in enumerate(rows(window)) if row[1].rpartition('\n')[2].startswith('modified'))
    assert items.currentRow() == first
    assert [row[0] for row in rows(window) if row[3]] == [rows(window)[first][0]]


def test_no_annotations_of_a_match_that_left_an_empty_list(window):
    fill(window, 3)
    window.review_filter.setCurrentText('needs-review')
    while window.navigator.count():
        window.match_review.setCurrentText('accepted')
    window.review_filter.setCurrentIndex(0)
    window.navigator.setCurrentRow(1)
    window.match_review.setCurrentText('needs-review')
    window.review_filter.setCurrentText('needs-review')
    assert window.navigator.count() == 1 and 'Review: needs-review' in window.finding_detail.toPlainText()
    window.match_review.setCurrentText('rejected')
    assert window.navigator.count() == 0 and window.match_label.text().startswith('Select a function match')
    assert window.finding_detail.toPlainText().startswith('Select a finding or function match')


# ---- where the analyst goes after an edit ----

def click(items, row: int, modifier=Qt.KeyboardModifier.NoModifier) -> None:
    items.scrollToItem(items.item(row))
    QApplication.processEvents()
    QTest.mouseClick(items.viewport(), Qt.MouseButton.LeftButton, modifier,
                     QPoint(5, items.visualItemRect(items.item(row)).center().y()))


def asked(window, monkeypatch) -> list[str]:
    """The matches whose code 'Interpret selected matches' would put into the context."""
    found = []
    with monkeypatch.context() as patch:
        patch.setattr(ui, 'build_context', lambda _project, ids, **_kw: found.extend(ids))
        window.preview_interpretation()
    return sorted(found)


@pytest.mark.parametrize('edit', ['correct', 'undo', 'review'])
def test_the_match_that_the_analyst_goes_to_after_an_edit_is_the_only_selected_one(window, monkeypatch, edit):
    """A list built again held its selection as one, which the next match replaces."""
    fill(window, 40)
    items = window.navigator
    first, second = [n for n, m in enumerate(window.project.matches) if m.category == 'modified'][:2]
    monkeypatch.setattr(Answer, 'pair', (window.project.matches[first], window.project.matches[second]))
    if edit == 'undo':
        click(items, first)
        window.correct_match()
        click(items, 15)
        window.undo_match_correction()
        assert len(items.selectedItems()) == 1
    else:
        click(items, 15)
        click(items, first, CONTROL)
        if edit == 'correct':
            window.correct_match()
        else:
            window.match_review.setCurrentText(next(r for r in REVIEWS if r != window.current_match().review))
        assert len(items.selectedItems()) == 2

    def alone():
        current = window.current_match().id
        assert [item.data(ID) for item in items.selectedItems()] == [current]
        assert asked(window, monkeypatch) == [current]
    if edit == 'correct':  # that match is the last one now
        assert window.panels.port.select_match(items.item(20).data(ID))
        assert items.currentRow() == 20
        alone()
    for _ in range(3):
        start = items.currentRow()
        while items.currentRow() == start:  # a function can have more than one difference
            window.navigate_hunk(1)
        alone()


# ---- the same result as a full refresh ----

def rank(window) -> None:
    pipeline.publish(EnrichmentStore(window.service.store), window.project, pipeline.run(window.project))
    window.refresh()


EDITS = [*['review'] * 5, *['correct'] * 4, *['undo'] * 4, 'note', 'finding', 'swap', 'rank',
         *['select'] * 3, *['filter'] * 3]
GOING = [*['next'] * 5, *['go'] * 3, *['evidence'] * 2, *['click'] * 5, *['ctrl click'] * 3]


def act(window, rnd: random.Random, kinds: list[str]) -> str:
    kind = rnd.choice(kinds)
    items, count = window.navigator, window.navigator.count()
    if kind == 'select' and count:
        items.setCurrentRow(rnd.randrange(count))
        for row in rnd.sample(range(count), rnd.randrange(min(count, 5))):
            items.item(row).setSelected(rnd.random() < .8)
    elif kind == 'filter':
        choice = rnd.randrange(8)
        if choice == 0:
            window.review_filter.setCurrentIndex(rnd.randrange(5))
        elif choice == 1:
            window.category_filter.setCurrentIndex(rnd.choice([0, 0, 1, 7]))
        elif choice == 2:
            window.search.setText(rnd.choice(['', '', 'f', '1', 'none of them']))
        elif choice == 3:
            window.manual_filter.setChecked(rnd.random() < .4)
        elif choice == 4:
            window.finding_match_filter.setChecked(rnd.random() < .3)
        elif choice == 5:
            window.order.setCurrentIndex(rnd.randrange(2))
        elif window.findings_list.count():
            window.findings_list.setCurrentRow(rnd.randrange(window.findings_list.count()))
    elif kind == 'review' and window.current_match():
        window.match_review.setCurrentText(rnd.choice(REVIEWS))
    elif kind == 'correct' and window.current_match():
        first = window.current_match()
        second = rnd.choice(window.project.matches)
        Answer.pair = (first, second) if first.older and second.newer and rnd.random() < .7 else ()
        window.correct_match()
    elif kind == 'undo':
        window.undo_match_correction()
    elif kind == 'swap':
        window.swap_orientation()
    elif kind == 'rank':
        rank(window)
    elif kind == 'note' and window.current_match():
        window.note_target.setCurrentIndex(0)
        window.notes.setPlainText(f'note {rnd.random()}')
        window.save_note()
    elif kind == 'finding' and window._finding:
        window.finding_review.setCurrentText(rnd.choice(REVIEWS))
        window.conclusion.setPlainText(f'conclusion {rnd.random()}')
        window.review_finding()
    elif kind == 'next':
        window.navigate_hunk(rnd.choice([1, 1, -1]))
    elif kind == 'go':
        window.panels.port.select_match(rnd.choice(window.project.matches).id, rnd.random() < .5)
    elif kind == 'evidence' and interpretable(window.project):  # of an interpretation that has just come in
        match = rnd.choice(interpretable(window.project))
        window.service.add_interpretation(interpretation(window.project, [match]))
        window.refresh()
        window.findings_list.setCurrentRow(window.findings_list.count() - 1)
        window.jump_evidence(window.evidence_list.item(0))
        assert window.current_match().id == match.id
    elif kind.endswith('click') and count:
        click(items, rnd.randrange(count), CONTROL if kind == 'ctrl click' else Qt.KeyboardModifier.NoModifier)
    return kind


@pytest.mark.parametrize('seed', range(8))
def test_random_edits_show_what_a_full_refresh_shows(window, seed):
    rnd = random.Random(seed)
    fill(window, rnd.choice([3, 25, 90]), seed)
    counts, edits = touches(window), 0
    for step in range(30):
        counts.update(reset=0)
        kind = act(window, rnd, EDITS)
        edits += kind in {'review', 'correct', 'undo'} and not counts['reset']
        got = shown(window)
        assert [row[:3] for row in got['rows']] == expected_rows(window), (step, kind)
        assert got['label', window.findChildren(QLabel).index(window.match_count)][0] == \
            f'{len(got["rows"])} / {len(window.project.matches)} matches'
        full_refresh(window)
        wanted = shown(window)
        assert got == wanted, (step, kind, [key for key in wanted if got.get(key) != wanted[key]])
    assert edits > 5  # the edits that this is about did not simply build the list again


def played(qtbot, monkeypatch, root, seed: int) -> list[tuple]:
    """What the list shows after each of 40 steps of an analyst in a new window. Nothing is refreshed in
    between, so each step meets what the steps before it left behind."""
    ids, rnd = random.Random(seed), random.Random(seed)
    monkeypatch.setattr(models, 'uuid4', lambda: UUID(int=ids.getrandbits(128), version=4))
    service = ProjectService.sample(root / 'case')
    window = ui.MainWindow(service, QSettings(str(root / 'ui.ini'), QSettings.Format.IniFormat), root / 'profiles')
    qtbot.addWidget(window)
    seen = []
    try:
        fill(show(window), 25, seed)
        for _ in range(40):
            kind = act(window, rnd, EDITS + GOING)
            seen.append((kind, [row[:4] for row in rows(window)], window.navigator.currentRow(),
                         asked(window, monkeypatch), window.match_label.text(), window._hunks,
                         window._hunk_index, window._finding.id if window._finding else None))
    finally:
        window.close()
        service.close()
    return seen


@pytest.mark.parametrize('seed', range(8))
def test_steps_after_an_edit_lead_where_they_lead_in_a_list_built_again(answered, qtbot, tmp_path, monkeypatch,
                                                                        seed):
    changed = played(qtbot, monkeypatch, tmp_path / 'changed', seed)
    monkeypatch.setattr(list_rows, 'row_edits', lambda _old, _new: None)
    built = played(qtbot, monkeypatch, tmp_path / 'built', seed)
    for step, (got, wanted) in enumerate(zip(changed, built, strict=True)):
        assert got == wanted, (step, [each[0] for each in built[:step + 1]])


def settle(window, qtbot) -> None:
    """Until the panels know the selected match and none of them reads any more. A panel may forget the match
    when the project changes, and the window tells it only of a new selection: say it again."""
    window.panels.selection_changed(window.current_match())
    for _ in range(2):  # the end of one read can start another
        qtbot.wait(SELECTION_DEBOUNCE_MS + 50)
        qtbot.waitUntil(lambda: not task_threads() and not legacy_threads(), timeout=30_000)


def test_open_panels_show_after_an_edit_what_they_show_after_a_full_refresh(window, qtbot):
    fill(window, 25, 3)
    # Not the graph: the limits it names depend on which of its own reads ended first.
    panels = [panel for name, panel in window.panels.panels.items() if panel.dock and name != 'graph']
    for panel in panels:
        panel.dock.setFloating(True)  # of panels in one place only the front one is open
        panel.dock.show()
    settle(window, qtbot)
    assert len(panels) > 9 and all(panel.active and panel.controller for panel in panels)
    for step, edit in enumerate([lambda: window.match_review.setCurrentText('accepted'), window.correct_match,
                                 lambda: window.match_review.setCurrentText('needs-review'),
                                 window.undo_match_correction]):
        window.navigator.setCurrentRow(5 + step)
        settle(window, qtbot)
        before = window.project
        edit()
        assert window.project is not before
        settle(window, qtbot)
        got = shown(window)
        full_refresh(window)
        settle(window, qtbot)
        wanted = shown(window)
        assert got == wanted, (step, [key for key in wanted if got.get(key) != wanted[key]])


def fresh_list(qtbot, rows, chosen=(), current=0) -> tuple[QListWidget, ListRows]:
    items = QListWidget()
    items.setSelectionMode(QListWidget.SelectionMode.ExtendedSelection)
    qtbot.addWidget(items)
    items.resize(90, 200)
    items.show()
    held = ListRows(items, str.upper, lambda _rows: 0)
    held.show(rows, 'all')
    items.setCurrentRow(current)
    for row in chosen:
        items.item(row).setSelected(True)
    QApplication.processEvents()
    return items, held


def look(items) -> tuple:
    QApplication.processEvents()
    x, y = items.horizontalOffset(), items.verticalOffset()
    listed = [(item.data(ID), item.text(), item.toolTip(), item.isSelected(),
               items.visualItemRect(item).translated(x, y)) for item in map(items.item, range(items.count()))]
    return (listed, items.currentRow(), items.horizontalScrollBar().maximum(),
            items.verticalScrollBar().maximum())


@pytest.mark.parametrize('change', [
    lambda rows: [*rows[:4], ('r4', 'much wider than every other row of it', 'tip'), *rows[5:]],
    lambda rows: [*rows[:4], ('r4', 'one\ntwo\nthree\nfour', 'tip'), *rows[5:]],
    lambda rows: [*rows[:4], ('r4', 'row 5', 'only the tip'), *rows[5:]],
    lambda rows: [(key, f'{text} longer', tip) for key, text, tip in rows],
    lambda rows: [*rows[:2], *rows[3:], rows[2]],
    lambda rows: [('new', 'wide enough to be the widest', ''), *rows[:7], *rows[9:]],
    lambda rows: rows[9:],
    lambda rows: [],
], ids=['wider', 'taller', 'tip', 'all', 'move', 'swap', 'few', 'none'])
@pytest.mark.parametrize('current', [2, 8])
def test_a_list_changed_in_place_looks_like_a_new_one(qtbot, change, current):
    rows = [(f'r{n}', f'row {n}', 'tip') for n in range(30)]
    new = change(rows)
    (changed, held), (built, other) = (fresh_list(qtbot, rows, [2, 3, 8], current) for _ in range(2))
    resets = []
    changed.model().modelReset.connect(lambda: resets.append(1))
    held.show(new, 'all')
    other.show(new, 'another scope')
    assert look(changed) == look(built) and not resets


def press(items, key, modifier=Qt.KeyboardModifier.NoModifier) -> None:
    QTest.keyClick(items, key, modifier)


@pytest.mark.parametrize('then', [
    lambda items: items.setCurrentRow(5),
    lambda items: (items.setCurrentRow(5), items.setCurrentRow(6)),
    lambda items: items.setCurrentItem(items.item(1)),
    lambda items: click(items, 5),
    lambda items: click(items, 5, CONTROL),
    lambda items: (click(items, 5, CONTROL), items.setCurrentRow(6)),
    lambda items: click(items, 5, SHIFT),
    lambda items: press(items, Qt.Key.Key_Down),
    lambda items: press(items, Qt.Key.Key_Down, SHIFT),
    lambda items: (press(items, Qt.Key.Key_Down, CONTROL), press(items, Qt.Key.Key_Space, CONTROL)),
], ids=['row', 'two rows', 'item', 'click', 'ctrl', 'ctrl, row', 'shift', 'down', 'shift down', 'ctrl space'])
@pytest.mark.parametrize('name', ['other text', 'no change', 'move', 'come', 'go', 'current goes'])
def test_the_next_selection_in_a_list_changed_in_place_is_that_of_a_new_one(qtbot, name, then):
    rows = [(f'r{n}', f'row {n}', 'tip') for n in range(12)]
    new = {'other text': [*rows[:4], ('r4', 'text', 'tip'), *rows[5:]], 'no change': list(rows),
           'move': [*rows[:2], *rows[3:], rows[2]], 'come': [('new', 'row', ''), *rows],
           'go': [*rows[:7], *rows[8:]], 'current goes': [*rows[:8], *rows[9:]]}[name]
    for chosen in ([], [2, 3], [2, 6]):
        (changed, held), (built, other) = (fresh_list(qtbot, rows, chosen, 8) for _ in range(2))
        held.show(new, 'all')
        other.show(new, 'another scope')
        assert look(changed) == look(built)
        then(changed)
        then(built)
        assert look(changed) == look(built), chosen


def test_a_shift_selection_grows_after_an_edit_as_it_does_without_one(qtbot):
    rows = [(f'r{n}', f'row {n}', 'tip') for n in range(12)]
    items, held = fresh_list(qtbot, rows)
    for new in [rows, [*rows[:9], ('r9', 'text', 'tip'), *rows[10:]], [*rows[:9], *rows[10:]]]:
        held.show(rows, 'all')
        click(items, 3)
        click(items, 5, SHIFT)
        held.show(new, 'all')
        click(items, 7, SHIFT)
        assert [item.data(ID) for item in items.selectedItems()] == ['r3', 'r4', 'r5', 'r6', 'r7']


# ---- the plan ----

def test_row_edits_turn_one_list_into_the_other():
    rnd = random.Random(5)
    planned = 0
    for _ in range(400):
        old = [(f'r{n}', rnd.choice('ab'), '') for n in rnd.sample(range(60), rnd.randrange(40))]
        new = [row if rnd.random() < .8 else (row[0], 'c', '') for row in old if rnd.random() < .95]
        for _ in range(rnd.randrange(4)):
            new.insert(rnd.randrange(len(new) + 1), (f'n{rnd.random()}', 'new', ''))
        for _ in range(rnd.choice([0, 0, 1, 2, 40])):
            if new:
                new.insert(rnd.randrange(len(new)), new.pop(rnd.randrange(len(new))))
        edits = row_edits(old, new)
        if edits is None:
            continue
        planned += 1
        made = [row for index, row in enumerate(old) if index not in edits.removed]
        for index in edits.inserted:
            made.insert(index, new[index])
        assert [row[0] for row in made] == [row[0] for row in new]
        assert [n for n in range(len(new)) if made[n] != new[n]] == edits.changed
    assert planned > 300


def test_row_edits_move_as_few_rows_as_possible_and_refuse_a_new_order():
    old = [(str(n), '', '') for n in range(1000)]
    assert row_edits(old, old) == ([], [], [])
    assert row_edits(old, [*old[:20], *old[21:], old[20]]) == ([20], [999], [])
    assert row_edits(old, [old[700], *old[:700], *old[701:]]) == ([700], [0], [])
    assert row_edits(old, old[::-1]) is None
    assert row_edits(old, old[:1000 - MAX_MOVES]) is not None
    assert row_edits(old, old[:999 - MAX_MOVES]) is None
    assert row_edits(old, [*old, old[0]]) is None
