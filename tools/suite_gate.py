"""Run one slice of the test suite in several pytest processes at once: a CI runner has four cores and pytest uses one.

    python tools/suite_gate.py --slice 2/3 --processes 3 --junitxml qa-results.xml   # the 2nd of 3 CI jobs
    python tools/suite_gate.py --slice 1/1 --processes 3                             # the whole suite
    python tools/suite_gate.py --record qa-results.xml                               # renew tools/test_seconds.json

The test files are dealt so that each process gets the same work, by the seconds of ``tools/test_seconds.json``. A stale
number there makes a job longer, it never leaves a file out. Exit status: 0 only when every process ended with 0."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECONDS = ROOT / 'tools' / 'test_seconds.json'
SHORT_SECONDS = 8                           # files under this are not listed ...
OTHER_SECONDS = 3                           # ... and count as this


def test_files(root: Path = ROOT) -> list[str]:
    """What pytest collects by itself: its default `python_files` below tests/."""
    return sorted(path.relative_to(root).as_posix() for path in (root / 'tests').rglob('*.py')
                  if path.name.startswith('test_') or path.name.endswith('_test.py'))


def seconds_of() -> Mapping[str, int]:
    return json.loads(SECONDS.read_text(encoding='utf-8'))


def part(spec: str, option: str) -> tuple[int, int]:
    """`K/N` with 1 <= K <= N."""
    try:
        index, count = (int(number) for number in spec.split('/'))
    except ValueError:
        raise ValueError(f'{option} must look like K/N, got {spec!r}') from None
    if count < 1 or not 1 <= index <= count:
        raise ValueError(f'{option} K/N needs 1 <= K <= N, got {spec!r}')
    return index, count


def deal(files: Sequence[str], count: int, seconds: Mapping[str, int]) -> list[list[str]]:
    """The files in `count` sorted lists: each file, slowest first, goes to the list with the least work so far."""
    lists: list[list[str]] = [[] for _ in range(count)]
    work = [0] * count
    for file in sorted(files, key=lambda file: (-seconds.get(file, OTHER_SECONDS), file)):
        least = work.index(min(work))
        lists[least].append(file)
        work[least] += seconds.get(file, OTHER_SECONDS)
    return [sorted(each) for each in lists]


def share(files: Sequence[str], spec: str, option: str, processes: int) -> dict[str, list[str]]:
    """Files per process of job `K/N`, by the label that the process has among those of all jobs."""
    index, count = part(spec, option)
    if processes < 1:
        raise ValueError('--processes must be at least 1')
    lists, first = deal(files, count * processes, seconds_of()), (index - 1) * processes
    if not all(lists):
        raise ValueError(f'{len(files)} test files are too few for {len(lists)} processes')
    return {f'{number + 1}/{len(lists)}': lists[number] for number in range(first, first + processes)}


def run_together(commands: Mapping[str, Sequence[str]], env: Mapping[str, str] | None = None) -> dict[str, int]:
    """Exit status of each command. Their output is shown line by line, with the label in front."""
    children: dict[str, subprocess.Popen] = {}
    lock = threading.Lock()

    def follow(label: str, stream) -> None:
        for line in stream:                 # bytes: a child writes in an encoding of its own
            with lock:
                sys.stdout.buffer.write(f'[{label}] '.encode() + line.rstrip(b'\r\n') + b'\n')
                sys.stdout.buffer.flush()
    sys.stdout.flush()
    try:
        for label, command in commands.items():
            children[label] = subprocess.Popen(command, cwd=ROOT, env=None if env is None else dict(env),
                                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                               stderr=subprocess.STDOUT)
        readers = [threading.Thread(target=follow, args=(label, child.stdout), daemon=True)
                   for label, child in children.items()]
        for reader in readers:
            reader.start()
        statuses = {label: child.wait() for label, child in children.items()}
        for reader in readers:              # a program that a test left behind may hold the stream open
            reader.join(timeout=30)
        return statuses
    finally:
        for child in children.values():
            if child.poll() is None:
                child.kill()


def verdict(statuses: Mapping[str, int], name: str) -> int:
    """One line for each process that did not end with 0, and the exit status of the whole."""
    for label, code in statuses.items():
        if code < 0 or code >= 128:
            print(f'{name}: [{label}] ABORT, pytest died with status {code} (see the faulthandler dump above)',
                  file=sys.stderr)
        elif code:
            print(f'{name}: [{label}] pytest ended with status {code}', file=sys.stderr)
    failed = [code for code in statuses.values() if code]
    return 0 if not failed else failed[0] if 0 < failed[0] < 128 else 1


def join_results(parts: Sequence[Path], target: Path) -> None:
    """One result file with the suites of all processes. A process that died wrote none."""
    root = ET.Element('testsuites')
    for path in parts:                      # pytest's own files, not untrusted
        if path.is_file():
            found = ET.parse(path).getroot()
            root.extend([found] if found.tag == 'testsuite' else found)
    ET.ElementTree(root).write(target, encoding='utf-8', xml_declaration=True)


def recorded(results: Sequence[Path], files: Sequence[str]) -> dict[str, int]:
    """Seconds of each file that is not short, from result files of a whole run."""
    known, total = {file.removesuffix('.py').replace('/', '.'): file for file in files}, Counter()
    for path in results:
        for case in ET.parse(path).getroot().iter('testcase'):
            module = case.get('classname', '')
            while module and module not in known:          # a test class stands behind the module
                module = module.rpartition('.')[0]
            total[known.get(module, '')] += float(case.get('time', 0))
    return {file: round(spent) for file, spent in sorted(total.items()) if file and spent >= SHORT_SECONDS}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--slice', default='1/1', metavar='K/N', help='run job K of N (default 1/1: the whole suite)')
    parser.add_argument('--processes', type=int, default=3, help='pytest processes at once (default 3)')
    parser.add_argument('--junitxml', type=Path, help='write one result file for all processes')
    parser.add_argument('--print-files', action='store_true', help='print the files of each process and exit')
    parser.add_argument('--record', nargs='+', type=Path, metavar='FILE',
                        help='renew tools/test_seconds.json from the result files of a whole run and exit')
    args = parser.parse_args(argv)
    if args.record:
        SECONDS.write_text(json.dumps(recorded(args.record, test_files()), indent=1) + '\n', encoding='utf-8')
        return 0
    try:
        shares = share(test_files(), args.slice, '--slice', args.processes)
    except ValueError as exc:
        parser.error(str(exc))
    if args.print_files:
        for label, files in shares.items():
            print(f'[{label}]', *files)
        return 0
    with tempfile.TemporaryDirectory(prefix='patchtrace-suite-') as folder:
        parts = {label: Path(folder) / f'{number}.xml' for number, label in enumerate(shares)}
        commands = {label: [sys.executable, '-m', 'pytest', '-q', '-p', 'no:cacheprovider', '--listed-files-only',
                            '--durations=15', f'--junitxml={parts[label]}', *files] for label, files in shares.items()}
        statuses = run_together(commands, {'PYTHONFAULTHANDLER': '1', **os.environ})
        if args.junitxml:
            join_results(list(parts.values()), args.junitxml)
    return verdict(statuses, 'suite_gate')


if __name__ == '__main__':
    raise SystemExit(main())
