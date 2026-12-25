"""Saved notes and bookmarks in the desktop: on the match that holds the functions they were written about, or in one list
of those that have none (docs/specs/ui.md, "Notes whose function match was replaced"). `ProjectService.note_places`
decides; nothing here compares functions. GUI thread only.
"""
from __future__ import annotations

from PySide6.QtWidgets import QPushButton

from .hostile_text import escape_text
from .note_functions import (
    NOT_RECORDED,
    NOTE_KINDS,
    NotePlace,
    changed_text,
    describe_in,
    lost_text,
    recorded_text,
)
from .tooltips import apply_tooltip

STALE = 'STALE: retained context no longer describes the current project.'
BUTTON = 'Unattached notes'
TITLE = 'Notes without a current function'
INTRO = (
    'These notes and bookmarks are saved in the project, but no current match shows them: no single match of '
    'the current result was found to hold exactly the function pair they were written about, or that pair is '
    'not recorded. A function with the same name at another address does not count.')
AFTER = (
    '{total} analyst note(s) or bookmark(s) were on the replaced function matches: {attached} are shown on the same '
    'function pair of the new result, {detached} have no current function.')
LISTED = f' "{BUTTON}…" in the findings panel lists them.'
RETURNED = '{returned} analyst note(s) or bookmark(s) have their function again.'
UNKNOWN = ' {total} analyst note(s) or bookmark(s) stay in the project either way.'


def show_text(window, title: str, text: str) -> None:
    from .ui import text_dialog  # only here: ui imports this module
    text_dialog(window, title, text)


def build_button(window, layout) -> None:
    window.detached_notes_button = QPushButton(f'{BUTTON}…')
    window.detached_notes_button.clicked.connect(lambda: show_text(window, TITLE, detached_text(window.service)))
    apply_tooltip(window.detached_notes_button, 'findings.unattached_notes')
    layout.addWidget(window.detached_notes_button)


def update_button(window) -> None:
    count = len(window.service.note_places().detached) if window.service else 0
    window.detached_notes_button.setText(f'{BUTTON} ({count})…' if count else f'{BUTTON}…')
    window.detached_notes_button.setEnabled(bool(count))


def _function(place: NotePlace) -> str:
    return f'about {place.side} function {escape_text(place.function.name)}' if place.function is not None else ''


def _remark(place: NotePlace, project) -> str:
    """What a reader of the note has to know when its match is not simply the one it was written on."""
    origin = ''
    if place.status == 'carried':
        origin = f'carried from an earlier result, run {escape_text(place.pair.run_id[:8])}'
    elif place.status == 'changed':
        origin = changed_text(place)
    parts = [part for part in (_function(place), origin, recorded_text(place, project)) if part]
    return f' ({"; ".join(parts)})' if parts else ''


def match_annotations(service, match) -> str:
    """The annotations a match shows, notes of an earlier result on exactly the same function pair included."""
    places = {place.note.id: place for place in service.note_places().on(match.id)}
    lines = []
    for item in service.project.annotations:
        if item.id in places or (item.kind not in NOTE_KINDS and item.target_id == match.id):
            remark = _remark(places[item.id], service.project) if item.id in places else ''
            lines.append(f'{item.kind}{" [stale]" if item.stale else ""}{remark}: {item.text}')
    return '\n\n'.join(lines) or 'No annotations yet.'


def stale_finding(service, finding) -> str:
    """What the detail of a stale finding starts with: its own matches may be gone from the project."""
    pairs = service.finding_pairs(finding.id)
    if not pairs:
        return f'{STALE}\n\nWritten about: {NOT_RECORDED}.\n\n'
    now = {True: 'this pair is in the current result',
           False: 'no single current match was found for this pair'}
    lines = [f'{describe_in(pair, service.project, 3)} ({now[current is not None]})'
             for pair, current in pairs]
    return '\n'.join([f'{STALE}\n\nWritten about:', *lines]) + '\n\n'


def _entry(place: NotePlace, project) -> str:
    lines = [f'{place.note.kind} · written {escape_text(place.note.created)}']
    if place.pair is None:
        lines.append(f'{NOT_RECORDED[0].upper()}{NOT_RECORDED[1:]}.')
    else:
        lines += [describe_in(place.pair, project),
                  *([_function(place)] if place.function is not None else []),
                  f'result: run {escape_text(place.pair.run_id)}',
                  f'older file SHA-256 {escape_text(place.pair.older.sha256)}',
                  f'newer file SHA-256 {escape_text(place.pair.newer.sha256)}']
    return '\n'.join([*lines, '', place.note.text])


def detached_text(service) -> str:
    return f'\n\n{"-" * 40}\n\n'.join(
        [INTRO, *(_entry(place, service.project) for place in service.note_places().detached)])


def report_replaced(window, before) -> None:
    """After a new result: how many notes were on the old matches, and where they are now."""
    moved = window.service.note_outcome(before)
    if moved.total:
        window.logs.appendPlainText(AFTER.format(total=moved.total, attached=moved.attached, detached=moved.detached)
                                    + (LISTED if moved.detached else ''))
    if moved.returned:
        window.logs.appendPlainText(RETURNED.format(returned=moved.returned))


def change_matches(window, change) -> None:
    """A correction or its undo touches only some matches: say it only when a note lost or regained its function."""
    before = window.service.note_places()
    window._guard(change)
    moved = window.service.note_outcome(before)
    if moved.detached:
        window.logs.appendPlainText(lost_text(moved.detached) + '.')
    if moved.returned:
        window.logs.appendPlainText(RETURNED.format(returned=moved.returned))
