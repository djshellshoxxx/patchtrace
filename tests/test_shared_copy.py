"""`models.shared_copy`: a worker reads the records of the open project, and no edit reaches them."""
from __future__ import annotations

import pytest

from patchtrace.evidence import build_context
from patchtrace.models import Finding, Hypothesis, InterpretationRun, shared_copy
from patchtrace.service import ProjectService


def interpretation(project, matches) -> InterpretationRun:
    context = build_context(project, [m.id for m in matches])
    finding = Finding(context_id=context.id, match_ids=[matches[0].id], summary='authored', fix_purpose='none',
                      category='unknown', hypothesis=Hypothesis(explanation='none'))
    return InterpretationRun(context=context, provider='authored', model='none', status='completed', findings=[finding])


def pairs(service) -> list:
    return [m for m in service.project.matches if m.older and m.newer]


def _corrected(service):
    first = pairs(service)[0]
    service.correct_match(first.id, [f.id for f in first.older], [f.id for f in first.newer], 'modified', 'authored')


def _undone(service):
    _corrected(service)
    note = next(a for a in service.project.annotations if a.kind == 'match-override' and not a.stale)
    service.restore_match_override(note.id)


EDITS = {
    'review a match': lambda s: s.review_match(s.project.matches[0].id, 'rejected'),
    'review a finding': lambda s: s.review_finding(s.project.interpretations[0].findings[0].id, 'accepted', 'authored'),
    'note': lambda s: s.annotate(s.project.matches[0].id, 'authored'),
    'correct': _corrected,
    'undo': _undone,
    'swap': lambda s: s.swap_orientation(),
    'late interpretation': lambda s: s.add_interpretation(interpretation(s.project, pairs(s)[1:2])),
}


@pytest.mark.parametrize('edit', EDITS)
def test_an_edit_does_not_reach_a_copy_that_a_worker_holds(tmp_path, edit):
    with ProjectService.sample(tmp_path / 'case') as service:
        service.add_interpretation(interpretation(service.project, pairs(service)[:1]))
        service.annotate(service.project.matches[0].id, 'before')
        project = service.project
        copy, before = shared_copy(project), project.model_dump_json()
        assert copy == project and copy.matches is not project.matches and copy.matches[0] is project.matches[0]
        EDITS[edit](service)
        assert service.project.model_dump_json() != before and copy.model_dump_json() == before
