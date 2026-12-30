"""The check that a snapshot will load again, against the full parse it stands in for.

docs/internals/21-data-model-and-storage.md, "SQLite snapshots". For every field of every model of a project and every
kind of bad value, `save` must accept and refuse exactly what parsing and validating the stored text does.
"""
from __future__ import annotations

import enum
import math
from collections.abc import Iterator
from typing import get_args

import pytest
from pydantic import BaseModel, ValidationError

from patchtrace import persistence
from patchtrace.models import (
    AnalysisContext,
    AnalysisRun,
    AnalystAnnotation,
    Artifact,
    ComparisonProject,
    EvidenceReference,
    Finding,
    FunctionMatch,
    FunctionRecord,
    Hypothesis,
    InterpretationRun,
)
from patchtrace.persistence import MAX_JSON_DEPTH, ProjectStore, strict_json, validate_project
from patchtrace.reload_check import reloads
from patchtrace.service import ProjectService

# Values of the wrong type are put in on purpose.
pytestmark = pytest.mark.filterwarnings('ignore:Pydantic serializer warnings')
MODELS = {ComparisonProject, Artifact, AnalysisRun, FunctionMatch, FunctionRecord, InterpretationRun, AnalysisContext,
          EvidenceReference, Finding, Hypothesis, AnalystAnnotation}


def _in_itself():
    value = {}
    value['k'] = value
    return value


def _nested(depth: int):
    """That many objects and arrays in each other, an object outside."""
    inner = 1
    for level in range(depth, 0, -1):
        inner = {'k': inner} if level % 2 else [inner]
    return inner


class _Name(str):
    pass


class _Number(enum.IntEnum):
    ONE = 1


HUGE = 10 ** 5000
NFC, NFD = 'caf\u00e9', 'cafe\u0301'
VALUES = {
    'nan': math.nan, 'inf': math.inf, '-inf': -math.inf, 'largest float': 1.7976931348623157e308, 'tiny': 5e-324,
    '-0.0': -0.0, 'huge int': HUGE, 'negative huge int': -HUGE, '4300 digits': 10 ** 4299, '4301 digits': 10 ** 4300,
    '64 bits': 2 ** 63, 'zero': 0, 'minus one': -1, 'true': True, 'none': None, 'empty text': '', 'text': 'authored',
    'surrogate': 'a\ud800b', 'NUL and separators': '\x00\x1f\x7f\u2028\ufeff', 'long text': 'x' * 200, 'list': [],
    'object': {}, 'text list': ['a', 'b'], 'str subclass': _Name('authored'), 'int enum': _Number.ONE, 'bytes': b'x',
    'tuple': (1, 2), 'set': {1}, 'foreign object': object(),
    'nan inside': {'a': [math.nan, {'b': math.inf}]}, 'huge int inside': {'a': [1, {'b': HUGE}]},
    'negative huge int in a list': [-HUGE], 'surrogate inside': {'a': ['\ud800']}, 'surrogate key': {'\ud800': 1},
    'two spellings of a key': {NFC: 1, NFD: 2}, 'two spellings inside': {'a': [{NFC: 1, NFD: 2}]},
    'one spelling': {NFC: 1, 'caf': 2}, 'number keys': {2: 'a', 1.5: 'b', None: 'c', True: 'd'},
    'colliding keys': {1: 'a', '1': 'b'}, 'every plain kind': {'a': [None, True, False, 1, -1, 1.5, 'x', {}, []]},
    'foreign object inside': {'a': object()}, 'set inside': {'a': {1, 2}}, 'enum inside': {'a': _Number.ONE},
    'str subclass inside': {'a': _Name('x'), _Name('b'): 1},
    # The bound counts from the document, so every one of these depths is the last allowed one somewhere.
    **{f'nesting {depth}': _nested(depth) for depth in (2, 100, *range(MAX_JSON_DEPTH - 12, MAX_JSON_DEPTH + 3), 200)},
}


@pytest.fixture(scope='module')
def project(tmp_path_factory) -> ComparisonProject:
    with ProjectService.sample(tmp_path_factory.mktemp('reload') / 'case') as service:
        stored = service.project
    return validate_project(stored)


def _function(project) -> FunctionRecord:
    return next(match.older[0] for match in project.matches if match.older)


def _models(value, path=()) -> Iterator[tuple[type[BaseModel], tuple]]:
    if isinstance(value, BaseModel):
        yield type(value), path
        for name in type(value).model_fields:
            yield from _models(getattr(value, name), (*path, name))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _models(item, (*path, index))


def _at(value, path):
    for step in path:
        value = value[step] if isinstance(step, int) else getattr(value, step)
    return value


def _paths(project) -> dict[type[BaseModel], tuple]:
    paths = {}
    for model, path in _models(project):
        paths.setdefault(model, path)
    return paths


def _with(project, path, name, value) -> ComparisonProject:
    changed = project.model_copy(deep=True)
    _at(changed, path).__dict__[name] = value  # past every validator, as a faulty producer would leave it
    return changed


def _full_parse(payload: str) -> None:
    """What the check replaces, word for word."""
    try:
        ComparisonProject.model_validate(strict_json(payload))
    except ValidationError as exc:
        raise ValueError(f'PT-SCHEMA: project snapshot would not reload (at {persistence._error_location(exc)}); '
                         'prior snapshot retained') from None
    except ValueError as exc:
        raise ValueError(f'{exc}; prior snapshot retained') from None


def _outcome(function, *args) -> tuple[str, str]:
    try:
        function(*args)
    except Exception as exc:
        return type(exc).__name__, str(exc)
    return 'accepted', ''


def _fields() -> list[tuple[type[BaseModel], str]]:
    return [(model, name) for model in sorted(MODELS, key=lambda m: m.__name__) for name in model.model_fields]


def test_the_generator_reaches_every_model_and_field(project):
    assert set(_paths(project)) == MODELS

    def named(annotation):
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            yield annotation
        for part in get_args(annotation):
            yield from named(part)
    # A model that a project can hold but this file does not know would go untested.
    assert {found for model in MODELS for field in model.model_fields.values()
            for found in named(field.annotation)} | {ComparisonProject} == MODELS


def test_no_model_changes_a_value_between_the_object_and_the_text():
    """The check looks at the object. That is only the text's content while no field is renamed, left out or rewritten."""
    for model in MODELS:
        decorators = model.__pydantic_decorators__
        assert not (decorators.field_serializers or decorators.model_serializers or decorators.computed_fields)
        assert not any(field.exclude or field.alias or field.serialization_alias or field.validation_alias
                       for field in model.model_fields.values())
        assert 'ser_json_inf_nan' not in model.model_config


@pytest.mark.parametrize(('model', 'name'), _fields(), ids=lambda part: getattr(part, '__name__', part))
def test_a_bad_value_in_any_field_is_judged_as_by_the_full_parse(project, model, name):
    path, original = _paths(project)[model], strict_json
    for label, value in VALUES.items():
        try:
            validated = validate_project(_with(project, path, name, value))
            payload = validated.model_dump_json()
        except Exception:
            continue  # refused before the check, by code that it does not change
        expected = _outcome(_full_parse, payload)
        assert _outcome(ProjectStore._assert_reloadable, payload, validated) == expected, (label, path, name)
        if reloads(validated, MAX_JSON_DEPTH):
            assert expected == ('accepted', ''), (label, path, name)
            again = ComparisonProject.model_validate(original(payload))
            assert again == validated and again.model_dump_json() == payload, (label, path, name)


@pytest.mark.parametrize(('model', 'name'), [(model, name) for model, name in _fields()
                                             if model.model_fields[name].annotation in (int, float, dict)],
                         ids=lambda part: getattr(part, '__name__', part))
def test_the_check_does_not_lean_on_the_dump_that_validation_makes(project, model, name):
    """`validate_project` validates a JSON-like dump, which already turns a free-form NaN or tuple into plain JSON.
    Here the same values reach the check as strict validation alone lets them through."""
    path = _paths(project)[model]
    judged = set()
    for label, value in VALUES.items():
        try:
            validated = ComparisonProject.model_validate(_with(project, path, name, value).model_dump())
            payload = validated.model_dump_json()
        except Exception:
            continue
        expected = _outcome(_full_parse, payload)
        judged.add(expected[0])
        assert _outcome(ProjectStore._assert_reloadable, payload, validated) == expected, (label, path, name)
    # Fields without an upper bound of their own let a value through that cannot be read back.
    unbounded = {'settings', 'metadata', 'duration_seconds', 'token_estimate', 'end_line'}
    assert judged == ({'accepted', 'ValueError'} if name in unbounded or not path else {'accepted'})


@pytest.mark.parametrize(('field', 'value', 'message'), [
    ('duration_seconds', math.inf, 'would not reload'), ('raw', HUGE, 'digit limit'),
    ('raw', {NFC: 1, NFD: 2}, 'duplicate JSON key'), ('raw', _nested(MAX_JSON_DEPTH), 'nesting exceeds'),
    # Deeper than pydantic writes: 255 levels, on Windows 99, so there the case above ends here too.
    ('raw', _nested(300), 'nesting exceeds'), ('raw', _in_itself(), 'nesting exceeds')],
    ids=['infinite', 'huge', 'two spellings', 'nested', 'too deep to write', 'in itself'])
def test_a_project_that_would_not_open_is_refused_and_the_stored_one_stays(tmp_path, field, value, message):
    with ProjectService.sample(tmp_path / 'case') as service:
        stored, history = service.store.load(), service.store.history()
        candidate = service.project.model_copy(deep=True)
        if field == 'raw':
            _function(candidate).metadata = {'authored': value}
        else:
            candidate.interpretations[0].__dict__[field] = value
        with pytest.raises(ValueError, match=f'{message}.*prior snapshot retained'):
            service.store.save(candidate)
        assert service.store.load() == stored and service.store.history() == history


def test_a_stored_project_that_nests_too_deep_for_this_system_is_named_so(tmp_path, monkeypatch):
    """A project of 110 levels is written on Linux; pydantic on Windows ends at 99 and says these words."""
    ProjectService.sample(tmp_path / 'case').close()

    def model_dump(self, **options):
        raise ValueError('Circular reference detected (depth exceeded)')
    monkeypatch.setattr(ComparisonProject, 'model_dump', model_dump)
    with pytest.raises(ValueError, match='^PT-SCHEMA: stored project snapshot nests deeper than this system can check$'):
        ProjectService.open(tmp_path / 'case')


def test_an_ordinary_save_does_not_parse_the_snapshot_again(tmp_path, monkeypatch):
    with ProjectService.sample(tmp_path / 'case') as service:
        candidate = service.project.model_copy(deep=True)
        _function(candidate).metadata = {'authored': [1, 2.5, None, True, {'caf\u00e9': 'text'}]}
        parsed = []
        original = persistence.strict_json
        monkeypatch.setattr(persistence, 'strict_json', lambda text: parsed.append(len(text)) or original(text))
        service.store.save(candidate)
        assert parsed == []
        saved = service.store.load()
        assert len(parsed) == 1 and saved == candidate
        assert _function(saved).metadata == {'authored': [1, 2.5, None, True, {'caf\u00e9': 'text'}]}
