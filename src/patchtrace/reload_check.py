"""Whether a validated project will load again from the text it is saved as, decided without parsing that text.

`ProjectStore.save` writes `validated.model_dump_json()` of a project that strict validation has just built. Loading
parses that text with `strict_json` and validates the result. Both steps depend on the values alone, and text, booleans,
finite floats and integers of ordinary size come back from JSON as they were. So only these can make a saved project
unopenable: a float that is not finite, an integer with more digits than `int()` reads, and, in the free-form objects
(`metadata`, `settings`), two spellings of one key, nesting beyond the limit or a value that JSON does not have.

`reloads` looks for exactly those. True means proven. False only means not proven: the caller then parses the text in
full, which decides and words the error. What this module does not know, a new kind of field for example, is not proven.
"""
from __future__ import annotations

import math
import unicodedata
from collections.abc import Callable
from functools import cache
from types import NoneType, UnionType
from typing import Any, Literal, Union, get_args, get_origin

from pydantic import BaseModel

_Check = Callable[[Any, int, int], bool]  # value, its depth in the document (the project is 1), deepest allowed
_ORDINARY = 2 ** 63  # 19 digits; Python never sets the digit limit of `int()` below 640


def reloads(project: BaseModel, max_depth: int) -> bool:
    """`project` as strict validation returned it, after `model_dump_json` produced its text."""
    check = _check(type(project))
    return check is None or check(project, 1, max_depth)


def _integer(value: int, _depth: int, _limit: int) -> bool:
    return -_ORDINARY < value < _ORDINARY


def _float(value: float, _depth: int, _limit: int) -> bool:
    return math.isfinite(value)


def _unknown(_value: object, _depth: int, _limit: int) -> bool:
    return False


def _free_form(value: object, depth: int, limit: int) -> bool:
    """Iterative like `persistence._within_depth`, which counts the same way."""
    stack = [(value, depth)]
    while stack:
        item, depth = stack.pop()
        if depth > limit:
            return False
        children = item
        if type(item) is dict:
            children = item.values()
            if not all(type(key) is str for key in item):
                return False
            if not all(map(str.isascii, item)) and len({unicodedata.normalize('NFC', key) for key in item}) < len(item):
                return False
        elif type(item) is not list:
            return False
        for child in children:
            kind = type(child)
            if kind is str or kind is bool or child is None:
                continue
            if kind is dict or kind is list:
                stack.append((child, depth + 1))
            elif not (kind is int and -_ORDINARY < child < _ORDINARY or kind is float and math.isfinite(child)):
                return False
    return True


def _record(model: type[BaseModel]) -> _Check | None:
    checks = [(name, check) for name, field in model.model_fields.items()
              if (check := _check(field.annotation)) is not None]
    if not checks:
        return None

    def record(value: BaseModel, depth: int, limit: int) -> bool:
        fields = value.__dict__
        return all(check(fields[name], depth + 1, limit) for name, check in checks)
    return record


@cache
def _check(annotation: Any) -> _Check | None:
    """The check for a field of this type; None when every validated value of it comes back as it was."""
    if annotation in (str, bool, NoneType) or get_origin(annotation) is Literal:
        return None
    if annotation is int:
        return _integer
    if annotation is float:
        return _float
    if annotation is dict:
        return _free_form
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return _record(annotation)
    parts = get_args(annotation)
    if get_origin(annotation) is list:
        item = _check(parts[0])
        return item and (lambda value, depth, limit: all(item(entry, depth + 1, limit) for entry in value))
    if get_origin(annotation) in (Union, UnionType) and len(parts) == 2 and NoneType in parts:
        known = _check(parts[0] if parts[1] is NoneType else parts[1])
        return known and (lambda value, depth, limit: value is None or known(value, depth, limit))
    return _unknown
