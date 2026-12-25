"""Builders shared by the tests of notes whose function match was replaced (manual-corrections-exchange.md s.10)."""
from __future__ import annotations

import copy
import json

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


def old_release_invalidate(candidate):
    """`ProjectService._invalidate` of the releases that recorded no function with a note."""
    candidate.revision += 1
    for interpretation in candidate.interpretations:
        interpretation.context.stale = True
        for finding in interpretation.findings:
            finding.stale = True
    for annotation in candidate.annotations:
        annotation.stale = True
