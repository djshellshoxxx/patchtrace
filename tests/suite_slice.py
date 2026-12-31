"""Which test files a pytest session leaves out (importable; tests/conftest.py is not). `--listed-files-only` does not look
at files that are no argument: pytest reads the whole folder again for every argument, about 0.2 s each with 1,000 files,
and tools/suite_gate.py and tools/qt_gate.py pass hundreds. A file that the rule does not know is always collected."""
from __future__ import annotations

import os
from pathlib import Path

TESTS = Path(__file__).parent


def is_test_file(name: str) -> bool:
    """pytest's default `python_files`."""
    return name.endswith('.py') and (name.startswith('test_') or name.endswith('_test.py'))


def test_files() -> list[str]:
    return sorted(path.relative_to(TESTS).as_posix() for path in TESTS.rglob('*.py') if is_test_file(path.name))


test_files.__test__ = False


def not_listed(arguments: list[str], files: list[str], folder: Path) -> frozenset[str]:
    """The files that none of the arguments names; empty when an argument is no file, because then pytest searches."""
    named = [folder / argument.split('::')[0] for argument in arguments]
    if not named or not all(path.is_file() for path in named):
        return frozenset()
    listed = {os.path.normcase(os.path.abspath(path)) for path in named}
    return frozenset(name for name in files if os.path.normcase(os.path.abspath(TESTS / name)) not in listed)


def left_out(config) -> frozenset[Path]:
    if not config.getoption('--listed-files-only'):
        return frozenset()
    names = not_listed(config.args, test_files(), config.invocation_params.dir)
    return frozenset(TESTS / name for name in names)
