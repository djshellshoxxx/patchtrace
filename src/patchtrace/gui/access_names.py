"""Accessible names for registry-backed controls that their builder leaves unnamed (SPEC-45 R-N1, R-N7; GUI plan
8.7 R1). Pure: no Qt.

`gui.tips.apply_tip` names a control from `NAMES` only while the control has no name of its own, so an explicit
`setAccessibleName` always wins, and never names a label (R-N4). The controls listed share stable tooltip identifiers, so their names live here
without changing the builders or overriding names already supplied by panels. A name is a noun phrase of at most
`NAME_LIMIT` characters, without a role word (UI Automation already reports the role) and without a final period.
"""
from __future__ import annotations

from .registry import NAME_LIMIT

NAMES: dict[str, str] = {
    'job.log': 'Analysis log',
    'findings.search': 'Finding search text',
    'findings.review_filter': 'Finding review status filter',
    'findings.stale_filter': 'Current or stale findings filter',
    'findings.list': 'AI-assisted findings',
    'findings.detail': 'Selected finding detail',
    'findings.evidence': 'Evidence cited by the selected finding',
    'findings.review_status': 'Selected finding review status',
    'findings.conclusion': 'Analyst conclusion on the selected finding',
    'findings.note_target': 'Analyst note target',
    'findings.notes': 'Analyst note text',
    'viewer.mode': 'Code representation',
    'viewer.raw_scope': 'Raw byte scope',
    'viewer.raw_page': 'Raw byte page',
    'viewer.raw_goto': 'File offset to go to',
    # Dialog inputs that share a form row with a button, or have no form row, so no label is their buddy.
    'new_project.older': 'Older artifact file',
    'new_project.newer': 'Newer artifact file',
    'new_project.root': 'New project directory',
    'acquire.name': 'Windows file name to search for',
    'acquire.table': 'Candidate builds',
    'acquire.root': 'Project directory for the downloaded pair',
    'acquire.log': 'Search and download log',
    'setup.python': 'External Python executable',
    'setup.ghidra_dir': 'Ghidra installation directory',
    'setup.java_home': 'Private Java installation directory',
    'setup.diagnostics': 'Dependency diagnostics',
    'context.exact_context': 'Exact context',
    'context.system_prompt': 'Exact system prompt',
    'context.omitted': 'Omitted and unavailable records',
    'correct.older_list': 'Older functions of the corrected match',
    'correct.newer_list': 'Newer functions of the corrected match',
    'export.destination': 'Report destination file',
    'export.preview': 'Exact report preview',
    # Every one of these buttons reads "Browse…"; the name says what it chooses (R-N2).
    'new_project.older_browse': 'Browse for the older artifact file',
    'new_project.newer_browse': 'Browse for the newer artifact file',
    'new_project.root_browse': 'Browse for the new project directory',
    'acquire.browse': 'Browse for the project directory of the downloaded pair',
    'setup.python_browse': 'Browse for the external Python executable',
    'setup.ghidra_browse': 'Browse for the Ghidra installation directory',
    'setup.java_browse': 'Browse for the private Java installation directory',
    'export.browse': 'Browse for the report destination file',
}

_POPUP_SUFFIX = ' options'


def popup_name(name: str) -> str:
    """The name of a combo box's drop-down list, which UI Automation shows as its own list."""
    return name[:NAME_LIMIT - len(_POPUP_SUFFIX)].rstrip() + _POPUP_SUFFIX
