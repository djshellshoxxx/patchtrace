"""After an edit the window touches the rows that changed and shows what a full refresh shows
(docs/specs/ui.md, "Rows after an edit"). Synthetic matches in the real MainWindow, offscreen."""
from __future__ import annotations

import html
import itertools
import random

import pytest
from PySide6.QtCore import Qt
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

from patchtrace import ui
from patchtrace.enrichment import pipeline
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.evidence import build_context
from patchtrace.gui.qt.list_rows import MAX_MOVES, ListRows, row_edits
from patchtrace.gui.registry import SELECTION_DEBOUNCE_MS
from patchtrace.models import Finding, FunctionMatch, FunctionRecord, Hypothesis, InterpretationRun

ID = Qt.ItemDataRole.UserRole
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
def window(main_window, monkeypatch):  # noqa: F811
    monkeypatch.setattr(ui, 'CorrectMatchDialog', Answer)
    monkeypatch.setattr(Answer, 'pair', ())
    monkeypatch.setattr(QMessageBox, 'question', lambda *_args, **_kw: QMessageBox.StandardButton.Yes)
    failures = []
    monkeypatch.setattr(ui.MainWindow, 'show_error', lambda _self, message: failures.append(message))
    main_window.navigator.setMinimumHeight(400)
    main_window.show()
    QApplication.processEvents()
    yield main_window
    assert not failures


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
    coded = [m for m in matches if m.older and m.newer and m.older[0].code and m.newer[0].code][:3]
    if coded:
        context = build_context(filled, [m.id for m in coded])
        findings = [Finding(context_id=context.id, match_ids=[m.id], summary=f'Finding {n}',
                            fix_purpose='none', category='unknown',
                            hypothesis=Hypothesis(explanation='none', supporting=[
                                e.id for e in context.evidence if e.function_id == m.older[0].id][:1]))
                    for n, m in enumerate(coded)]
        filled = filled.model_copy(update={'interpretations': [InterpretationRun(
            context=context, provider='authored', model='none', status='completed', findings=findings)]})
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


# ---- the same result as a full refresh ----

def rank(window) -> None:
    pipeline.publish(EnrichmentStore(window.service.store), window.project, pipeline.run(window.project))
    window.refresh()


def act(window, rnd: random.Random) -> str:
    kind = rnd.choice(['review'] * 5 + ['correct'] * 4 + ['undo'] * 4 + ['note', 'finding', 'swap', 'rank'] +
                      ['select'] * 3 + ['filter'] * 3)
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
    return kind


@pytest.mark.parametrize('seed', range(8))
def test_random_edits_show_what_a_full_refresh_shows(window, seed):
    rnd = random.Random(seed)
    fill(window, rnd.choice([3, 25, 90]), seed)
    counts, edits = touches(window), 0
    for step in range(30):
        counts.update(reset=0)
        kind = act(window, rnd)
        edits += kind in {'review', 'correct', 'undo'} and not counts['reset']
        got = shown(window)
        assert [row[:3] for row in got['rows']] == expected_rows(window), (step, kind)
        assert got['label', window.findChildren(QLabel).index(window.match_count)][0] == \
            f'{len(got["rows"])} / {len(window.project.matches)} matches'
        full_refresh(window)
        wanted = shown(window)
        assert got == wanted, (step, kind, [key for key in wanted if got.get(key) != wanted[key]])
    assert edits > 5  # the edits that this is about did not simply build the list again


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
