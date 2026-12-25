"""The v2 branch of `reports.export_project` (SPEC-50 7.6): snapshot -> validated report -> rendered text."""
from __future__ import annotations

from dataclasses import replace
from itertools import count

from pydantic import ValidationError

from ..models import ComparisonProject
from . import scope, text
from .assemble import build_report
from .inputs import RedactionProfile, SectionInputs
from .render_html import render_html
from .render_json import finalize, render_json
from .render_md import render_md
from .sections import refuse
from .sections.symbols import build_symbols

SYMBOL_SETTINGS = frozenset({'symbol_mode', 'allow_symbol_downloads', 'symbol_input_digest', 'launcher_version',
                             'staged_symbols'})
RENDERERS = {'json': render_json, 'md': render_md, 'html': render_html}


class _LatestRun:
    """Run settings come from the persisted snapshot itself, so no producer track is needed (GHR)."""

    def __init__(self, project: ComparisonProject):
        done = [r for r in project.runs if r.status == 'completed']
        self._settings = max(done, key=lambda r: r.created).settings if done else None

    def latest_settings(self) -> dict | None:
        return self._settings


def _without_symbols(snapshot: dict) -> dict:
    """The v1 key `analysis_runs[].settings` repeats the symbol mode and the PDB names of the section."""
    runs = [{**run, 'settings': {k: v for k, v in run['settings'].items() if k not in SYMBOL_SETTINGS}}
            for run in snapshot['analysis_runs']]
    return {**snapshot, 'analysis_runs': runs}


def render(project: ComparisonProject, format: str, snapshot: dict, *, include_code: bool, include_notes: bool,
           sections: SectionInputs | None, profile: RedactionProfile, calibration_profile: str | None = None,
           generated_at: str | None = None, max_bytes: int | None = None) -> tuple[str, dict]:
    """(rendered text, finalized report dict). `snapshot` was built with the profile's effective flags.

    With `max_bytes` the match list is shortened until the JSON form fits, so every format of one project holds the same
    rows; Markdown and HTML then drop their JSON appendix when it does not fit beside the text. A report with code is
    not shortened: the analyst asked for the code, and the caller refuses instead."""
    sections = sections or SectionInputs()
    if 'symbols' in dict(sections.excluded):
        snapshot = _without_symbols(snapshot)
    elif sections.symbols is None:
        built = build_symbols(_LatestRun(project))
        sections = replace(sections, symbols=None if built is None else built.value)
    from .calibration_block import build_calibration_block
    note = scope.selection_note(project, snapshot, sections)
    if note:
        sections = replace(sections, unknowns=(note, *sections.unknowns))
    order = scope.match_order(project, snapshot, sections)
    room = min(len(order), text.MAX_MATCHES)
    calibration = build_calibration_block(profile=calibration_profile)
    for attempt in count():
        rows, cut = scope.cut(snapshot, sections, order[:room])
        try:
            report = build_report(rows, include_code=include_code, include_notes=include_notes, sections=cut,
                                  profile=profile, generated_at=generated_at, calibration=calibration)
        except ValidationError as exc:
            raise refuse('report', exc) from None
        data = finalize(report)
        appendix = RENDERERS['json'](data)
        size = 0 if max_bytes is None else len(text.encode_report(appendix))
        if max_bytes is None or size <= max_bytes or include_code or not room:
            break
        room = scope.fewer(data, size, max_bytes, order, sections, attempt)
    return appendix if format == 'json' else RENDERERS[format](data, appendix=appendix, max_bytes=max_bytes), data
