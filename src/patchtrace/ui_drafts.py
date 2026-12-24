"""Unsaved analyst text: one draft per project and target, in memory only (docs/specs/ui.md, "Unsaved drafts").

Every edit is recorded under the finding or match that the editor was showing, so refreshes and selection changes
may reload the editors at any time. A draft leaves memory when it is saved, or when the editor matches the saved
value again; it is never written to the project, the settings or another target.
"""
from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QMessageBox

from .tooltips import apply_tooltip

Key = tuple[str, str, str]  # project directory (a backup copy keeps the project id), project id, finding or match id
UNREVIEWED = ('unreviewed', '')
KEPT = 'Unsaved text is kept in memory. Select its function match or finding again to continue.'
REPLACED = 'An unsaved note lost its function match. Its text is in the analysis log.'
SHOWN_CONCLUSION = 600  # characters of the saved conclusion quoted in the question below


@dataclass(frozen=True, slots=True)
class ReviewDraft:
    review: str
    conclusion: str
    base: tuple[str, str]  # the saved review and conclusion when the draft was started


class DraftEditors:
    """Owns what the finding review, conclusion and note editors of ``window`` show."""

    def __init__(self, window) -> None:
        self._window = window
        self._reviews: dict[Key, ReviewDraft] = {}
        self._notes: dict[Key, str] = {}
        self._reported: dict[Key, str] = {}
        self._review_key: Key | None = None
        self._note_key: Key | None = None
        self._saved = self._baseline = UNREVIEWED  # the shown finding's stored values, and how the editors show them
        self._loading = False
        window.finding_review.currentTextChanged.connect(self._review_edited)
        window.conclusion.textChanged.connect(self._review_edited)
        window.notes.textChanged.connect(self._note_edited)

    def _key(self, target) -> Key | None:
        service = self._window.service
        return (str(service.root), service.project.id, target.id) if service and target is not None else None

    def _shown_review(self) -> tuple[str, str]:
        return self._window.finding_review.currentText(), self._window.conclusion.toPlainText()

    def _fill(self, review: str, conclusion: str) -> None:
        self._window.finding_review.setCurrentText(review)
        self._window.conclusion.setPlainText(conclusion)  # resets undo: it cannot recall another finding's text

    # --- edits ---

    def _review_edited(self, *_) -> None:
        if self._loading or self._review_key is None:
            return
        typed = self._shown_review()
        if typed == self._baseline:
            self._reviews.pop(self._review_key, None)
            return
        draft = self._reviews.get(self._review_key)
        self._reviews[self._review_key] = ReviewDraft(*typed, draft.base if draft else self._saved)

    def _note_edited(self) -> None:
        if self._loading or self._note_key is None:
            return
        text = self._window.notes.toPlainText()
        if text:
            self._notes[self._note_key] = text
        else:
            self._notes.pop(self._note_key, None)

    # --- display ---

    def show_review(self, finding) -> None:
        """Show ``finding``'s draft, else its saved review. Text being typed is left alone."""
        key = self._key(finding)
        saved = (finding.review, finding.analyst_conclusion) if finding is not None else UNREVIEWED
        if key == self._review_key and saved == self._saved:
            return
        if key != self._review_key and self._review_key in self._reviews:
            self._window.statusBar().showMessage(KEPT)
        self._loading = True
        try:
            self._fill(*saved)
            self._review_key, self._saved, self._baseline = key, saved, self._shown_review()
            draft = self._reviews.get(key) if key else None
            if draft is not None and (draft.review, draft.conclusion) == self._baseline:
                del self._reviews[key]
            elif draft is not None:
                self._fill(draft.review, draft.conclusion)
        finally:
            self._loading = False

    def show_note(self, target) -> None:
        """Show the note draft of ``target`` (a match or a finding), or an empty editor."""
        key = self._key(target)
        if key == self._note_key:
            return
        if self._note_key in self._notes:
            self._window.statusBar().showMessage(KEPT)
        self._loading = True
        try:
            self._window.notes.setPlainText(self._notes.get(key, '') if key else '')
            self._note_key = key
        finally:
            self._loading = False

    # --- saving ---

    def may_save_review(self, finding) -> bool:
        """Ask before a draft replaces a review that was saved after the draft was started."""
        draft = self._reviews.get(self._key(finding))
        if draft is None or draft.base == (finding.review, finding.analyst_conclusion):
            return True
        saved = finding.analyst_conclusion
        if len(saved) > SHOWN_CONCLUSION:
            saved = saved[:SHOWN_CONCLUSION] + '…'
        choices = QMessageBox.StandardButton
        box = QMessageBox(QMessageBox.Icon.Question, 'Replace saved finding review',
                          'The saved review of this finding changed after this draft was started.\n\n'
                          f'Saved status: {finding.review}\nSaved conclusion: {saved or "(empty)"}\n\n'
                          'Yes replaces it with the draft; No keeps both the saved review and the draft.',
                          choices.Yes | choices.No, self._window)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setDefaultButton(choices.No)
        apply_tooltip(box.button(choices.Yes), 'confirm.yes')
        apply_tooltip(box.button(choices.No), 'confirm.no')
        return box.exec() == choices.Yes

    def review_saved(self) -> None:
        self._reviews.pop(self._review_key, None)

    def report_replaced(self) -> None:
        """A new result or a correction can replace a match that has a note draft. Put that text in the analysis log:
        it is neither lost nor moved to another match, and it returns if the match does."""
        if not self._window.service:
            return
        root, project = str(self._window.service.root), self._window.project
        live = {match.id for match in project.matches}
        live.update(finding.id for run in project.interpretations for finding in run.findings)
        for key, text in self._notes.items():
            if key[:2] != (root, project.id) or key[2] in live:
                continue
            title = f'Unsaved note: function match {key[2]} was replaced, so this note was not saved:'
            if self._reported.get(key) == text and title in self._window.logs.toPlainText():
                continue  # still there; later output may have pushed an earlier entry out
            self._reported[key] = text
            # Soft line breaks make this one entry. The log drops its oldest entries whole, so it never cuts the note.
            self._window.logs.appendPlainText(f'{title}\n{text}'.replace('\n', '\u2028'))
            self._window.statusBar().showMessage(REPLACED)
