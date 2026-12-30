"""An edit copies what it changes, not the whole project, and nobody who holds the project before it sees a change.

docs/internals/21-data-model-and-storage.md, "Service". Authored sample project; no target binary is executed.
"""
from __future__ import annotations

import sqlite3

import pytest
from pydantic import BaseModel, ValidationError

from patchtrace import persistence, verified_backup
from patchtrace.evidence import build_context
from patchtrace.models import AnalysisRun, ComparisonProject, InterpretationRun, Record
from patchtrace.service import ProjectService


@pytest.fixture
def service(tmp_path):
    verified_backup.forget_all()
    with ProjectService.sample(tmp_path / 'case') as svc:
        # What a full project has: a bookmark on evidence, a correction that can be undone and an older revision.
        evidence = svc.project.interpretations[0].context.evidence[0]
        svc.annotate(evidence.id, 'bookmark', kind='bookmark', context_id=svc.project.interpretations[0].context.id)
        svc.late = InterpretationRun(context=build_context(svc.project, [_match(svc, 'read_item').id]),
                                     provider='authored', model='none', status='completed')
        _correct(svc, 'get_version')
        yield svc
    verified_backup.forget_all()


def _match(service, name):
    return next(m for m in service.project.matches if any(f.name == name for f in m.older + m.newer))


def _correct(service, name):
    match = _match(service, name)
    service.correct_match(match.id, [f.id for f in match.older], [f.id for f in match.newer], 'modified', 'authored')


def _finding(service):
    return service.project.interpretations[0].findings[0].id


def _late(service):
    service.add_interpretation(service.late)


def _current(service):
    service.add_interpretation(InterpretationRun(
        context=build_context(service.project, [_match(service, 'read_item').id]), provider='authored', model='none',
        status='completed'))


def _restore(service):
    service.restore_match_override(next(a.id for a in service.project.annotations
                                        if a.kind == 'match-override' and not a.stale))


def _import(service):
    service.apply_analysis(service.root / service.project.runs[0].raw_path,
                           AnalysisRun(status='completed', backend='synthetic-sample'))


EDITS = {
    'review match': lambda s: s.review_match(_match(s, 'read_item').id, 'accepted'),
    'review finding': lambda s: s.review_finding(_finding(s), 'rejected', 'authored conclusion'),
    'note on a match': lambda s: s.annotate(_match(s, 'read_item').id, 'authored note'),
    'note on a finding': lambda s: s.annotate(_finding(s), 'authored note'),
    'bookmark': lambda s: s.annotate(s.project.interpretations[0].context.evidence[0].id, 'again', kind='bookmark'),
    'correct match': lambda s: _correct(s, 'read_item'),
    'undo correction': _restore,
    'interpretation': _current,
    'late interpretation': _late,
    'terminal run': lambda s: s.record_terminal_run(AnalysisRun(status='failed', error='authored')),
    'swap': lambda s: s.swap_orientation(),
    'import': _import,
}
CLICKS = [name for name in EDITS if name != 'import']  # an import also copies its own, new matches


def _records(value):
    """Every record object in `value`, by identity."""
    if isinstance(value, Record):
        yield value
        for name in type(value).model_fields:
            yield from _records(getattr(value, name))
    elif isinstance(value, list):
        for item in value:
            yield from _records(item)


def _full(project: ComparisonProject) -> str:
    return project.model_dump_json()


@pytest.mark.parametrize('name', CLICKS)
def test_an_edit_does_not_copy_the_records_it_leaves_alone(service, monkeypatch, name):
    owned = {id(record) for record in _records(service.project)}
    copied = []
    original = BaseModel.__deepcopy__

    def spy(self, memo=None):
        if id(self) in owned:
            copied.append(type(self).__name__)
        return original(self, memo)

    monkeypatch.setattr(BaseModel, '__deepcopy__', spy)
    EDITS[name](service)
    assert copied == []


@pytest.mark.parametrize('name', EDITS)
def test_the_project_before_an_edit_never_changes(service, name):
    before = service.project
    stored = _full(before)
    lists = {field: list(getattr(before, field)) for field in ('artifacts', 'runs', 'matches', 'interpretations',
                                                               'annotations')}
    EDITS[name](service)
    assert service.project is not before and _full(service.project) != stored
    assert _full(before) == stored
    assert all([a is b for a, b in zip(getattr(before, field), kept, strict=True)] and
               len(getattr(before, field)) == len(kept) for field, kept in lists.items())
    # The open project is a tree of its own, so nothing done to it later can reach the earlier one either.
    assert not {id(r) for r in _records(before)} & {id(r) for r in _records(service.project)}
    assert service.project == service.store.load(recover_interrupted=False)


def _before_the_transaction(monkeypatch, service):
    def refused(_payload, *_args, **_kwargs):
        raise ValueError('authored refusal')
    monkeypatch.setattr(service.store, '_verify_files', refused)


def _inside_the_transaction(monkeypatch, service):
    def failed(*_args, **_kwargs):
        raise sqlite3.OperationalError('authored transaction failure')
    monkeypatch.setattr(service.store, '_prune_history', failed)


@pytest.mark.parametrize('failure', [_before_the_transaction, _inside_the_transaction])
@pytest.mark.parametrize('name', EDITS)
def test_a_failed_edit_leaves_memory_equal_to_the_database(service, monkeypatch, name, failure):
    before = service.project
    stored, history = _full(before), service.store.history()
    with monkeypatch.context() as patch:
        failure(patch, service)
        if failure is _before_the_transaction:
            # The reload that reconciles the outcome verifies the files too; only the save may be refused.
            original = service.store.load

            def load(**options):
                patch.undo()
                return original(**options)
            patch.setattr(service.store, 'load', load)
        with pytest.raises(ValueError, match='authored refusal|prior snapshot retained'):
            EDITS[name](service)
    assert _full(before) == stored
    assert _full(service.project) == stored
    assert service.project == service.store.load(recover_interrupted=False)
    assert service.store.history() == history
    EDITS[name](service)  # and the same edit can be made again
    assert service.project == service.store.load(recover_interrupted=False)


@pytest.mark.parametrize('name', EDITS)
def test_a_failure_after_the_commit_keeps_the_edit_and_the_old_project(service, monkeypatch, name):
    before = service.project
    stored = _full(before)
    monkeypatch.setattr(persistence, 'HISTORY_KEEP', 1)
    interruption = KeyboardInterrupt('authored post-commit interruption')

    def interrupted(*_args, **_kwargs):
        raise interruption

    with monkeypatch.context() as patch:
        patch.setattr(verified_backup, 'ensure_verified_backup', interrupted)
        with pytest.raises(KeyboardInterrupt) as caught:
            EDITS[name](service)
    assert caught.value is interruption
    assert _full(before) == stored
    assert _full(service.project) != stored
    assert service.project == service.store.load(recover_interrupted=False)


def test_an_invalid_review_changes_nothing(service):
    before, stored, history = service.project, _full(service.project), service.store.history()
    with pytest.raises(ValidationError):
        service.review_match(_match(service, 'read_item').id, 'authored status')
    with pytest.raises(ValidationError):
        service.review_finding(_finding(service), 'authored status', 'conclusion')
    with pytest.raises(ValidationError):
        service.review_finding(_finding(service), 'accepted', None)
    assert service.project is before and _full(before) == stored
    assert service.store.history() == history
