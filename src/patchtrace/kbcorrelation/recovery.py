"""Restart recovery for interrupted attaches (KB-integration-plan 7.3 and 7.5; slice K2).

A restart marks unfinished operations interrupted and may finish them from the journal; it never fetches, never runs
an engine, never deletes a project or a user file. Everything here is idempotent: running ``repair`` twice changes
nothing the second time. ``preview`` reads the same journal and names, without writing anything, what ``repair`` with
the same arguments is set to create, add, keep or replace (``kb attach`` without ``--repair``).
"""
from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .contracts import Attempt, InvestigationRevision, ProjectLink
from .errors import KbcIssue, OperationResult
from .ports import ProjectPort
from .store import KbcStoreError, ProjectAttachment, ProjectUnavailable, WorkspaceStore, _file_sha
from .workflow import Event, reduce

ContextFor = Callable[[str, dict], tuple[tuple[str, bytes], ...]]


@dataclass(frozen=True)
class Change:
    """One effect of ``repair`` on the project. ``target`` is ``project``, ``row`` (``<kind>:<key>``) or ``sidecar``
    (a path inside the project); ``action`` is ``create``, ``add``, ``keep``, ``replace`` or ``conflict`` (repair
    stops there and replaces nothing). There is no delete action."""
    target: str
    action: str
    name: str | None = None


@dataclass(frozen=True)
class PlannedRepair:
    operation: str
    state: str
    project_id: str | None
    changes: tuple[Change, ...]
    blocked: str | None = None  # "PT-KBC-...: why" when the reads already show that the repair would stop

    def replaces_rows(self) -> bool:
        return any(c.target == 'row' and c.action == 'replace' for c in self.changes)


def open_operations(workspace: WorkspaceStore) -> tuple[str, ...]:
    """Attach operations that did not reach ``done``."""
    return tuple(op for op, state, _ in workspace.journal_ops() if state != 'done')


def pending_context(workspace: WorkspaceStore) -> tuple[str, ...]:
    """Finished attaches whose project has no documentary context yet (``CONTEXT_PENDING``)."""
    return tuple(op for op, state, body in workspace.journal_ops()
                 if state == 'done' and body.get('link_state') == 'context-pending')


def mark_interrupted(workspace: WorkspaceStore) -> tuple[str, ...]:
    """Record one cancelled ``interrupted:<stage>`` attempt per unfinished operation; returns the operation ids."""
    marked = []
    for op, state, body in workspace.journal_ops():
        if state == 'done' or body.get('interrupted'):
            continue
        ProjectAttachment._acquisition(body, op_id=op)  # no interruption write for foreign/invalid evidence
        inv = body['revision']['investigation_id']
        workspace.append_attempt(inv, Attempt(op='attach', plan_sha=body.get('plan_sha'),
                                              stage=f'interrupted:{state}', result='cancelled',
                                              created_at=workspace.clock.now_utc()))
        workspace.journal_put(op, state, {**body, 'interrupted': True})
        marked.append(op)
    return tuple(marked)


def repair(workspace: WorkspaceStore, project: ProjectPort, *, context_for: ContextFor | None = None,
           only: Callable[[dict], bool] | None = None) -> OperationResult[tuple[ProjectLink, ...]]:
    """Finish every unfinished attach and, when ``context_for`` can rebuild a context, every pending one.

    ``context_for(op_id, journal_body)`` returns ``(key, body)`` rows for ``kb-context``; without it a repaired
    attach stays ``context-pending`` (honest, and still a valid project). ``only(journal_body)`` limits the repair
    to the operations the caller names (the CLI passes one project and investigation)."""
    attachment = ProjectAttachment(workspace, project)
    mark_interrupted(workspace)
    links: list[ProjectLink] = []
    issues: list[KbcIssue] = []
    warnings: list[str] = []
    for op in (*open_operations(workspace), *pending_context(workspace)):
        body = workspace.journal_get(op)[1]  # type: ignore[index]
        if only is not None and not only(body):
            continue
        context = context_for(op, body) if context_for else ()
        result = attachment.resume(op, context)
        if result.value is not None:
            links.append(result.value)
        issues.extend(result.issues)
        warnings.extend(result.warnings)
    if not issues and all(link.state == 'attached' for link in links):
        return OperationResult(status='ok', value=tuple(links))
    return OperationResult(status='partial' if links else 'error', value=tuple(links) or None,
                           issues=tuple(issues), warnings=tuple(dict.fromkeys(warnings)))



def preview(workspace: WorkspaceStore, project: ProjectPort, *, context_for: ContextFor | None = None,
            only: Callable[[dict], bool] | None = None) -> tuple[PlannedRepair, ...]:
    """What ``repair`` with the same arguments would change in the project, per operation. It reads the journal, the
    project rows, the sidecar files and the two input files, and writes nothing. ``context_for`` must return the bytes
    the repair will write (callers build them once). A step that a ``KbcStoreError`` already stops is ``blocked``; an
    ``OSError`` or ``ProjectUnavailable`` propagates, because nothing is then known about what the repair would
    replace."""
    attachment = ProjectAttachment(workspace, project)
    planned = []
    for op in (*open_operations(workspace), *pending_context(workspace)):
        state, body = workspace.journal_get(op)  # type: ignore[misc]
        if only is not None and not only(body):
            continue
        try:
            context = context_for(op, body) if context_for else ()
            # A finished attach without a rebuildable context stays context-pending: nothing is written.
            changes = () if state == 'done' and not context else _changes(attachment, project, op, state, body,
                                                                          context)
            planned.append(PlannedRepair(op, state, body['project_id'], changes))
        except ProjectUnavailable:
            raise
        except KbcStoreError as exc:
            planned.append(PlannedRepair(op, state, body['project_id'], (), f'{exc.issue().code}: '
                                         f'{exc.issue().message}'))
    return tuple(planned)


def _same_json(stored: bytes, data: bytes) -> bool:
    try:
        return json.loads(stored) == json.loads(data)
    except ValueError:  # an unreadable stored row differs
        return False


def _changes(attachment: ProjectAttachment, project: ProjectPort, op: str, state: str, body: dict,
             context: tuple[tuple[str, bytes], ...]) -> tuple[Change, ...]:
    evidence = attachment._acquisition(body, op_id=op)
    changes = []
    if state == 'intent':
        for path, sha in ((body['older_path'], body['older_sha']), (body['newer_path'], body['newer_sha'])):
            if _file_sha(path) != sha:
                raise KbcStoreError('PT-KBC-VERIFY', 'an input file changed since it was verified')
        # A create that stopped before the journal recorded it left a project behind, which is reused.
        left = (Path(body['directory']) / 'project.sqlite3').is_file()
        if left and project.read_sides(body['directory']) != (body['older_sha'], body['newer_sha']):
            raise KbcStoreError('PT-KBC-VERIFY', 'the project already in that folder holds other files than the '
                                'verified pair')
        changes.append(Change('project', 'keep' if left else 'create'))
    revision = InvestigationRevision.model_validate_json(json.dumps(body['revision']))
    if state != 'done' and not body['cas_created']:  # rows and sidecars are named after the next revision
        current = attachment.ws.current_revision(revision.investigation_id)
        if current is None:
            raise KbcStoreError('PT-KBC-STALE', 'the current investigation revision is missing')
        revision = reduce(current, Event('project_created', current.revision, both_sides=True))
        if isinstance(revision, KbcIssue):
            raise KbcStoreError(revision.code, revision.message)
    changes += [Change('sidecar', action, name) for name, action in attachment.sidecar_plan(body, context, revision)]
    rows = [('kb-investigation', f'{revision.investigation_id}:{revision.revision}',
             revision.model_dump_json().encode()),
            *((('kb-acquisition', evidence.evidence_id, evidence.as_bytes()),) if evidence is not None else ()),
            *(('kb-context', key, data) for key, data in context)]
    for kind, key, data in rows:
        stored = None if body['project_id'] is None else project.get_row(body['project_id'], kind, key)
        differing = 'conflict' if kind == 'kb-acquisition' else 'replace'  # acquisition evidence is immutable
        action = 'add' if stored is None else 'keep' if _same_json(stored, data) else differing
        changes.append(Change('row', action, f'{kind}:{key}'))
    return tuple(changes)
