"""Rebuilding the match and finding lists restores the selection in a bounded number of selection changes."""
from __future__ import annotations

import pytest
from PySide6.QtCore import QItemSelectionModel, Qt
from qt_support import join_gui_threads, main_window, settings  # noqa: F401

from patchtrace.evidence import build_context
from patchtrace.models import Finding, Hypothesis, InterpretationRun

ROWS = 400
MAX_CHANGES = 5  # one selection change per row, the quadratic version, needs ROWS of them


@pytest.fixture
def window(main_window):  # noqa: F811
    """Synthetic matches m0..; every fourth one is accepted. Findings f0.. likewise."""
    base = main_window.project.matches[0]
    matches = [base.model_copy(update={'id': f'm{n}', 'review': 'unreviewed' if n % 4 else 'accepted'})
               for n in range(ROWS)]
    context = build_context(main_window.project, [base.id])
    findings = [Finding(id=f'f{n}', context_id=context.id, match_ids=[], summary=f'Finding {n}', fix_purpose='none',
                        category='unknown', review='unreviewed' if n % 4 else 'accepted',
                        hypothesis=Hypothesis(explanation='none')) for n in range(ROWS)]
    run = InterpretationRun(context=context, provider='test', model='test', status='completed', findings=findings)
    main_window.service.project = main_window.project.model_copy(
        update={'matches': matches, 'interpretations': [run]})
    main_window.refresh()
    assert main_window.navigator.count() == main_window.findings_list.count() == ROWS
    return main_window


LISTS = {'navigator': ('filter_matches', 'review_filter'), 'findings_list': ('refresh_findings', 'finding_review_filter')}


@pytest.fixture(params=LISTS)
def view(request, window):
    items = getattr(window, request.param)
    rebuild, review_filter = LISTS[request.param]
    return items, getattr(window, rebuild), getattr(window, review_filter)


def selected_ids(items):
    return {item.data(Qt.ItemDataRole.UserRole) for item in items.selectedItems()}


def count_changes(items):
    changes = []
    items.selectionModel().selectionChanged.connect(lambda *_: changes.append(1))
    return changes


@pytest.mark.parametrize('step', [1, 2, 7], ids=['all', 'every-second', 'sparse'])
def test_rebuild_keeps_the_selection_without_one_change_per_row(view, step):
    items, rebuild, _review_filter = view
    items.setCurrentRow(3 * step)
    items.clearSelection()
    for row in range(0, ROWS, step):
        items.item(row).setSelected(True)
    before, current = selected_ids(items), items.currentRow()
    assert len(before) == len(range(0, ROWS, step))
    changes = count_changes(items)
    rebuild()
    assert selected_ids(items) == before and items.currentRow() == current
    assert len(changes) <= MAX_CHANGES


def test_filter_keeps_the_selected_rows_that_remain_visible(view):
    items, _rebuild, review_filter = view
    items.setCurrentRow(8)
    items.selectAll()
    changes = count_changes(items)
    review_filter.setCurrentText('accepted')
    assert items.count() == ROWS // 4 == len(items.selectedItems())
    assert items.currentRow() == 2 and len(changes) <= MAX_CHANGES


def test_a_current_row_that_was_deselected_stays_deselected(view):
    items, rebuild, _review_filter = view
    items.setCurrentRow(5)
    items.selectionModel().select(items.currentIndex(), QItemSelectionModel.SelectionFlag.Deselect)
    items.item(9).setSelected(True)
    before = selected_ids(items)
    rebuild()
    assert items.currentRow() == 5 and not items.item(5).isSelected()
    assert selected_ids(items) == before and items.item(9).isSelected()


def test_rebuild_without_a_selection_selects_nothing_new(window):
    window.navigator.setCurrentRow(5)
    window.navigator.clearSelection()
    window.filter_matches()
    assert window.navigator.currentRow() == 5 and not window.navigator.selectedItems()
