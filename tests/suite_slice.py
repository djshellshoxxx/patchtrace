"""Which test files a pytest session leaves out (importable; tests/conftest.py is not). `--suite-slice K/N` deals all test
files over N sessions: the Windows suite takes longer than one CI job may. `--listed-files-only` does not look at files
that are no argument: pytest reads the whole folder again for every argument, about 0.2 s each with 1,000 files, and
tools/qt_gate.py passes hundreds. A file neither rule knows is always collected."""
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


def other_slices(spec: str, files: list[str]) -> frozenset[str]:
    """The sorted files that slice `K/N` (1-based) leaves to the other slices; dealt round-robin, so that each slice gets
    heavy and light files."""
    try:
        index, count = (int(part) for part in spec.split('/'))
    except ValueError:
        raise ValueError(f'--suite-slice must look like K/N, got {spec!r}') from None
    if not 1 <= index <= count:
        raise ValueError(f'--suite-slice K/N needs 1 <= K <= N, got {spec!r}')
    return frozenset(files) - frozenset(files[index - 1::count])


def not_listed(arguments: list[str], files: list[str], folder: Path) -> frozenset[str]:
    """The files that none of the arguments names; empty when an argument is no file, because then pytest searches."""
    named = [folder / argument.split('::')[0] for argument in arguments]
    if not named or not all(path.is_file() for path in named):
        return frozenset()
    listed = {os.path.normcase(os.path.abspath(path)) for path in named}
    return frozenset(name for name in files if os.path.normcase(os.path.abspath(TESTS / name)) not in listed)


def left_out(config) -> frozenset[Path]:
    names: frozenset[str] = frozenset()
    if (spec := config.getoption('--suite-slice')) is not None:  # an empty value is a mistake, not "all files"
        names |= other_slices(spec, test_files())
    if config.getoption('--listed-files-only'):
        names |= not_listed(config.args, test_files(), config.invocation_params.dir)
    return frozenset(TESTS / name for name in names)
