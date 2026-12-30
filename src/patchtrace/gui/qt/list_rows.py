"""Rows of a QListWidget, found again by the ID in UserRole when the list is built again."""
from __future__ import annotations

from bisect import bisect_left
from collections.abc import Callable, Sequence
from typing import NamedTuple

from PySide6.QtCore import QItemSelection, QItemSelectionModel, Qt
from PySide6.QtWidgets import QListWidget, QListWidgetItem

ID = Qt.ItemDataRole.UserRole
MAX_MOVES = 64  # rows put in or taken out one by one; above it the list is built again
MAX_SIZED = 16  # changed rows whose size is compared; above it the whole list is laid out again


class RowEdits(NamedTuple):
    """What turns one list of rows into another; indexes are ascending. A row that changes places is in both
    of the first two."""
    removed: list[int]  # of the old list
    inserted: list[int]  # of the new list
    changed: list[int]  # of the new list: a row that stays, with another text or tip


def _moved(places: list[int]) -> set[int]:
    """The members of `places`, all different, that are not in one longest ascending subsequence of it."""
    tails: list[int] = []  # tails[n]: index of the least end of an ascending run of n + 1 members
    ends: list[int] = []
    previous = [-1] * len(places)
    for index, place in enumerate(places):
        length = bisect_left(ends, place)
        previous[index] = tails[length - 1] if length else -1
        tails[length:length + 1], ends[length:length + 1] = [index], [place]
    kept, index = set(), tails[-1] if tails else -1
    while index >= 0:
        kept.add(places[index])
        index = previous[index]
    return set(places) - kept


def row_edits(old: Sequence, new: Sequence) -> RowEdits | None:
    """None when it takes more than `MAX_MOVES` rows out and in. A row is a tuple that starts with its ID."""
    before, after = {row[0]: index for index, row in enumerate(old)}, {row[0] for row in new}
    if len(before) != len(old) or len(after) != len(new) or abs(len(old) - len(new)) > MAX_MOVES:
        return None
    places = [before[row[0]] for row in new if row[0] in before]
    moved = set() if places == sorted(places) else _moved(places)
    removed = sorted(moved | {index for index, row in enumerate(old) if row[0] not in after})
    inserted = [index for index, row in enumerate(new) if row[0] not in before or before[row[0]] in moved]
    if len(removed) + len(inserted) > MAX_MOVES:
        return None
    fresh = set(inserted)
    return RowEdits(removed, inserted, [index for index, row in enumerate(new)
                                        if index not in fresh and old[before[row[0]]] != row])


class ListRows:
    """Shows rows `(id, text, tip)` in a list that nobody else writes to. An edit of the project touches a few
    rows, so only those are touched here: building 10,000 of them again, and laying them out, takes about as
    long as the save. Rows, current row and selection are those of a list built anew."""

    def __init__(self, items: QListWidget, rich_tip: Callable[[str], str],
                 first_choice: Callable[[Sequence], int]):
        self.items, self._rich_tip, self._first_choice = items, rich_tip, first_choice
        self._scope: object = None
        self._shown: list = []

    def show(self, rows: list, scope: object) -> None:
        """Without a signal of the list. `scope`: what was asked for, such as the project and the filters;
        another scope builds the whole list. The current row is found again by ID, else `first_choice` is
        selected."""
        items, shown, same = self.items, self._shown, self._scope == scope
        self._shown = []  # until the list holds the new rows
        edits = row_edits(shown, rows) if same and items.count() == len(shown) else None
        current = items.currentItem().data(ID) if items.currentItem() else None
        items.blockSignals(True)
        if edits is None:
            self._build(rows, current)
        else:
            self._apply(rows, edits, current)
        if rows and items.currentRow() < 0:
            items.clearSelection()  # setCurrentRow alone adds to what is left of an earlier selection
            items.setCurrentRow(self._first_choice(rows))
        if edits is not None and rows:
            items.scrollToItem(items.currentItem())  # as after a build; does nothing while the row is in view
        items.blockSignals(False)
        self._scope, self._shown = scope, rows

    def _item(self, row) -> QListWidgetItem:
        item = QListWidgetItem(row[1])
        item.setData(ID, row[0])
        item.setToolTip(self._rich_tip(row[2]))
        return item

    def _build(self, rows: list, current: str | None) -> None:
        selected = {item.data(ID) for item in self.items.selectedItems()}
        self.items.clearSelection()  # clear() alone deselects row by row
        self.items.clear()
        for row in rows:
            self.items.addItem(self._item(row))
        restore_rows(self.items, current, selected)

    def _apply(self, rows: list, edits: RowEdits, current: str | None) -> None:
        items, model, chooser = self.items, self.items.model(), self.items.selectionModel()
        flags = QItemSelectionModel.SelectionFlag
        if items.currentRow() in edits.removed:
            chooser.clearCurrentIndex()  # else each removal chooses a neighbour and scrolls to it
        selected = {items.item(index).data(ID) for index in edits.removed if items.item(index).isSelected()}
        for index in reversed(edits.removed):
            items.takeItem(index)
        for index in edits.inserted:
            items.insertItem(index, self._item(rows[index]))
        self._change(rows, edits.changed, relayout=bool(edits.removed or edits.inserted))
        # Last, because the view answers both with the layout that is due by now.
        selection = chooser.selection()
        for index in edits.inserted:  # those that only changed places
            place = model.index(index, 0)
            if rows[index][0] in selected:
                selection.select(place, place)
            if rows[index][0] == current:
                chooser.setCurrentIndex(place, flags.NoUpdate)
        # As one selection, like that of a list built again: the next current row replaces it. Without this it
        # would replace only what was selected last, or nothing, because each row that comes or goes makes Qt
        # close the selection.
        chooser.select(selection, flags.ClearAndSelect)

    def _change(self, rows: list, changed: list[int], relayout: bool) -> None:
        """The view answers each changed row with a new layout of all rows, 0.16 s for 10,000 of them. It is
        needed only when a row takes another size, so the rows change silently and the view is told once."""
        items, model = self.items, self.items.model()
        places = [model.index(index, 0) for index in changed]
        relayout = relayout or len(changed) > MAX_SIZED
        sizes = [] if relayout else [items.sizeHintForIndex(place) for place in places]
        model.blockSignals(True)
        for index in changed:
            items.item(index).setText(rows[index][1])
            items.item(index).setToolTip(self._rich_tip(rows[index][2]))
        model.blockSignals(False)
        if relayout or sizes != [items.sizeHintForIndex(place) for place in places]:
            items.scheduleDelayedItemsLayout()
        else:
            for place in places:
                items.update(place)


def restore_rows(items, current_id, selected_ids):
    """Restore the current row and the selection of a rebuilt list by ID, in one selection change. Selecting row by
    row takes quadratic time, because the view recomputes the whole selection after every call."""
    model, chooser, flags = items.model(), items.selectionModel(), QItemSelectionModel.SelectionFlag
    selection, first = QItemSelection(), None
    ids = [items.item(row).data(ID) for row in range(items.count())]
    if current_id in ids:
        chooser.setCurrentIndex(model.index(ids.index(current_id), 0), flags.NoUpdate)
    for row, item_id in enumerate([*ids, None]):  # the end closes the last block of adjacent rows
        if item_id in selected_ids:
            first = row if first is None else first
        elif first is not None:
            selection.select(model.index(first, 0), model.index(row - 1, 0))
            first = None
    chooser.select(selection, flags.Select)
