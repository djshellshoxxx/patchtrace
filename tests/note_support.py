"""Builders shared by the tests of notes whose function match was replaced (manual-corrections-exchange.md s.10)."""
from __future__ import annotations

import copy
import json

from patchtrace.evidence import build_context
from patchtrace.models import InterpretationRun
from patchtrace.sample import sample_diff

NOTE = 'KEY OBSERVATION: get_version returns the fixed build id'
OLDER = ('get_version', '180001600')
NEWER = ('get_version', '180001700')


def match_of(project, name, side='older'):
    return next(m for m in project.matches if any(f.name == name for f in getattr(m, side)))


def result_file(service, tmp_path, change=lambda raw: None, name='result.json'):
    """The sample's own result, after `change`, as a file that Import JSON and `project import-json` accept."""
    raw = copy.deepcopy(sample_diff(service.project))
    change(raw)
    path = tmp_path / name
    path.write_text(json.dumps(raw), encoding='utf-8')
    return path


def move_newer_get_version(raw):
    """The same two names, but the newer function at another address: a different pair."""
    raw['functions']['modified'][1]['new']['address'] = '180001780'


def drop_get_version(raw):
    del raw['functions']['modified'][1]
    raw['stats']['modified_funcs_len'] = 1


def exchange_sides(raw):
    """The same comparison with the two files the other way round: every function stays in its own file."""
    raw['old_meta'], raw['new_meta'] = raw['new_meta'], raw['old_meta']
    functions, stats = raw['functions'], raw['stats']
    functions['added'], functions['deleted'] = functions['deleted'], functions['added']
    stats |= {'added_funcs_len': stats['deleted_funcs_len'], 'deleted_funcs_len': stats['added_funcs_len']}
    for pair in functions['modified']:
        pair['old'], pair['new'] = pair['new'], pair['old']


def interpret_again(service, name, findings=False):
    """What `Interpret` commits for the match of `name` now; evidence has the same IDs whenever its
    functions, sides and text are the same."""
    context = build_context(service.project, [match_of(service.project, name).id])
    made = []
    if findings:
        finding = service.project.interpretations[0].findings[0].model_copy(deep=True, update={
            'id': f'again-{len(service.project.interpretations)}', 'context_id': context.id,
            'match_ids': context.match_ids, 'stale': False, 'alternatives': []})
        finding.hypothesis = finding.hypothesis.model_copy(update={
            'id': finding.id + '-h', 'supporting': [e.id for e in context.evidence], 'contradicting': []})
        made = [finding]
    service.add_interpretation(InterpretationRun(
        context=context, provider='test', model='test', status='completed', findings=made))
    return context


def old_release_invalidate(candidate):
    """`ProjectService._invalidate` of the releases that recorded no function with a note."""
    candidate.revision += 1
    for interpretation in candidate.interpretations:
        interpretation.context.stale = True
        for finding in interpretation.findings:
            finding.stale = True
    for annotation in candidate.annotations:
        annotation.stale = True
