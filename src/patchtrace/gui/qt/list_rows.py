"""Rows of a rebuilt QListWidget, found again by the ID in UserRole."""
from __future__ import annotations

from PySide6.QtCore import QItemSelection, QItemSelectionModel, Qt


def restore_rows(items, current_id, selected_ids):
    """Restore the current row and the selection of a rebuilt list by ID, in one selection change. Selecting row by
    row takes quadratic time, because the view recomputes the whole selection after every call."""
    model, chooser, flags = items.model(), items.selectionModel(), QItemSelectionModel.SelectionFlag
    selection, first = QItemSelection(), None
    ids = [items.item(row).data(Qt.ItemDataRole.UserRole) for row in range(items.count())]
    if current_id in ids:
        chooser.setCurrentIndex(model.index(ids.index(current_id), 0), flags.NoUpdate)
    for row, item_id in enumerate([*ids, None]):  # the end closes the last block of adjacent rows
        if item_id in selected_ids:
            first = row if first is None else first
        elif first is not None:
            selection.select(model.index(first, 0), model.index(row - 1, 0))
            first = None
    chooser.select(selection, flags.Select)
