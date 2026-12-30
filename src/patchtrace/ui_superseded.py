"""Before a new result replaces manual corrections and match reviews: ask. After it did: say where they were saved
(docs/specs/ui.md, "Replacing corrected results"). `ProjectService` counts, saves and refuses; the only state here is
what the main window shows. GUI thread only.
"""
from __future__ import annotations

from dataclasses import replace

from . import ui_notes
from .backend import quarantine_failed_run
from .models import AnalysisRun
from .service import SUPERSEDED_CORRECTIONS
from .ui_persistence import confirm_replacing

QUESTION = (
    'A new result replaces every function match of this project, including your work on them:\n\n'
    'Manual corrections: {corrections}\nReviewed function matches: {reviewed}\n'
    '(A match that is both corrected and reviewed counts twice.)\n\n'
    'They are saved to a file in the project first, and the analysis log names it. They are NOT applied to the new '
    'result.\n\n{notes}Yes continues; No changes nothing.')
NOTES = (
    'Saved notes and bookmarks on function matches: {notes}\nThey stay in the project. Each is shown again only when the '
    'new result holds exactly the same function pair; the others are listed without a current function.\n\n')
SAVED = (
    '{corrections} manual correction(s) and {reviewed} reviewed function match(es) were replaced and NOT applied to '
    'the new result. They are saved in the project directory: {path}{advice}')
CLOSE_FIRST = 'Close the project before you run "patchtrace corrections import".'
UNKNOWN = 'It is not known whether the new result was applied. Reopen the project to see its state.'
UNKNOWN_SAVED = (
    ' {corrections} manual correction(s) and {reviewed} reviewed function match(es) from before are saved in the project '
    'directory: {path}')
KEPT = 'The refused result is kept in the project directory: {path}. Import JSON can apply it once the cause is fixed.'


def may_replace(window) -> bool:
    """Ask only when the current matches carry analyst state that a new result would take off them. Notes alone are no
    reason to ask, because they are kept; the question and the log state their number."""
    at_risk, notes = window.service.superseded_by_import(), len(window.service.note_places().attached)
    return at_risk is None or confirm_replacing(window, 'Replace corrected and reviewed matches', QUESTION.format(
        corrections=at_risk.corrections, reviewed=at_risk.reviewed_matches,
        notes=NOTES.format(notes=notes) if notes else ''))


def _report(window, saved) -> None:
    """Name the saved file, and say how to use it as `patchtrace project import-json` does. The size check
    behind that costs less than the `apply_import` that has just run on this thread, and about as much as the
    project copy a worker would need (ui.md has the measurement)."""
    if saved is None:
        return
    from .project_cli import import_advice  # only here: the module loads the command line
    advice, importable = import_advice(saved, window.service.project)
    window.logs.appendPlainText(SAVED.format(corrections=saved.corrections, reviewed=saved.reviewed_matches,
                                             path=saved.path, advice=advice))
    if importable:
        window.logs.appendPlainText(CLOSE_FIRST)


def _report_failed_save(window, run_id: str, at_risk, uncertain_before: bool, noted) -> None:
    """After an exception from the service. When the result was committed all the same, show it and name the
    saved file; when that is unknown, say so and name the file, if any. A result refused before the commit needs neither."""
    service = window.service
    path = f'runs/{run_id}/{SUPERSEDED_CORRECTIONS}'
    saved = replace(at_risk, path=path) if at_risk is not None and (service.root / path).is_file() else None
    if any(run.id == run_id for run in service.project.runs):
        _report(window, saved)
        ui_notes.report_replaced(window, noted)
        window._guard(window.refresh)  # its own error must not hide the one the caller raises
    elif service._commit_uncertain and not uncertain_before:  # else this result was refused before any write
        window.logs.appendPlainText(UNKNOWN + (UNKNOWN_SAVED.format(
            corrections=saved.corrections, reviewed=saved.reviewed_matches, path=path) if saved is not None else '')
            + (ui_notes.UNKNOWN.format(total=len(noted.attached)) if noted.attached else ''))


def apply_imported(window, prepared) -> None:
    """Apply a prepared JSON import. A refused one leaves no staged copy behind; the analyst still has the file."""
    at_risk, uncertain = window.service.superseded_by_import(), window.service._commit_uncertain
    noted = window.service.note_places()
    try:
        saved = window.service.apply_import(prepared)
    except Exception:
        window.service.discard_import(prepared)
        _report_failed_save(window, prepared.run.id, at_risk, uncertain, noted)
        raise
    _report(window, saved)
    ui_notes.report_replaced(window, noted)


def apply_completed(window, raw_path, run: AnalysisRun, prepared) -> AnalysisRun:
    """Apply a completed comparison and return its run. A result refused before the commit comes back as a failed run
    with its output in quarantine (where it was when it cannot be moved), as `patchtrace compare` records it."""
    service = window.service
    at_risk, uncertain, noted = service.superseded_by_import(), service._commit_uncertain, service.note_places()
    try:
        saved = service.apply_import(prepared) if prepared is not None else service.apply_analysis(raw_path, run)
    except Exception as refusal:
        from .compare_cli import _must_preserve_output  # only here: the module loads the whole command line
        if _must_preserve_output(service, run):
            _report_failed_save(window, run.id, at_risk, uncertain, noted)
            raise
        try:
            failed = quarantine_failed_run(service.root, run, refusal)
        except (ValueError, OSError):
            raise refusal from None  # why the result was refused matters more than where its output stayed
        finally:
            if prepared is not None:
                service.discard_import(prepared)
        window.logs.appendPlainText(KEPT.format(path=failed.raw_path))
        return failed
    _report(window, saved)
    if run.status != 'identical':  # two identical inputs replace no match
        ui_notes.report_replaced(window, noted)
    return run
