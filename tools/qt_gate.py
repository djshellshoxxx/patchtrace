"""Repeat the GUI test files in ONE pytest session to expose teardown aborts and thread leaks (GUI plan 8.8).

    python tools/qt_gate.py --repeat 20                    # Linux PR job and nightly (Windows PR job: 5)
    python tools/qt_gate.py --repeat 5 tests/test_gui_tasks.py
    python tools/qt_gate.py --repeat 20 --shard 2/6        # the 2nd of 6 slices of equal work (CI matrix)

The files are listed ``--repeat`` times with ``--keep-duplicates`` (the method behind the ``docs/qa.md`` Qt abort
rows) and ``PYTHONFAULTHANDLER=1``, so a SIGABRT from a destroyed running QThread prints every thread's stack.
Exit status: pytest's; 134 style signal deaths are reported as ABORT and exit 1."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PATTERNS = ('test_gui_*.py', 'test_ui_*.py', 'test_evidence_ui.py', 'test_tooltips.py')
# Seconds of one pass of the slow files (measured 2026-12-30), only to deal them evenly; every other file counts as
# OTHER_SECONDS. A stale number makes a CI leg longer, it never leaves a file out.
SLOW_SECONDS = {
    'test_ui_edit_refresh': 46, 'test_ui_callgraph_empty_truth': 44, 'test_ui_panels_after_edit': 24,
    'test_ui_unified': 18, 'test_evidence_ui': 16, 'test_ui_raw_alignment': 16,
    'test_ui_export_accessibility': 15, 'test_gui_project_adoption': 14, 'test_ui_superseded': 14,
    'test_ui_codetext': 13, 'test_ui_drafts': 12, 'test_ui_engine_setup': 11, 'test_tooltips': 10,
    'test_ui_bundle_setup': 10, 'test_ui_dialog_access_names': 10, 'test_ui_export_v2': 10,
    'test_ui_notes': 9, 'test_gui_table': 8, 'test_ui_backend_progress': 8,
    'test_ui_engine_setup_service': 8, 'test_ui_leads': 8, 'test_ui_m3_docks': 8,
    'test_ui_navigator_typing': 8, 'test_ui_hunk_navigation': 7, 'test_ui_related_panel': 7,
    'test_ui_unified_pipeline': 7, 'test_gui_tasks': 6, 'test_ui_project_creation_cancellation': 6,
    'test_ui_timeout': 6, 'test_ui_graph_panel': 5, 'test_ui_navigator_selection': 5, 'test_ui_profiles': 5,
    'test_ui_series': 5, 'test_ui_setup_dialog': 5, 'test_gui_host': 4, 'test_gui_host_seam': 4,
    'test_gui_state_view': 4, 'test_ui_hunk_theme': 4, 'test_ui_kb_investigation': 4,
    'test_ui_kev_panel': 4, 'test_ui_leads_display_ownership': 4, 'test_ui_raw_paging': 4,
    'test_ui_rules_panel': 4, 'test_ui_search_saved': 4}
OTHER_SECONDS = 1


def default_files(root: Path = ROOT) -> list[str]:
    found = {path for pattern in DEFAULT_PATTERNS for path in (root / 'tests').glob(pattern)}
    return sorted(path.relative_to(root).as_posix() for path in found)


def pass_seconds(file: str) -> int:
    return SLOW_SECONDS.get(Path(file).stem, OTHER_SECONDS)


def shard_files(files: list[str], shard: str) -> list[str]:
    """Slice ``K/N`` (1-based) of the files, sorted. Each file, slowest first, goes to the slice with the least work so
    far; files of equal cost are dealt round-robin."""
    try:
        index, count = (int(part) for part in shard.split('/'))
    except ValueError:
        raise ValueError(f'--shard must look like K/N, got {shard!r}') from None
    if count < 1 or not 1 <= index <= count:
        raise ValueError(f'--shard K/N needs 1 <= K <= N, got {shard!r}')
    slices: list[list[str]] = [[] for _ in range(count)]
    seconds = [0] * count
    for file in sorted(files, key=lambda file: (-pass_seconds(file), file)):
        least = seconds.index(min(seconds))
        slices[least].append(file)
        seconds[least] += pass_seconds(file)
    return sorted(slices[index - 1])


def build_command(files: list[str], repeat: int, python: str = sys.executable) -> list[str]:
    if repeat < 1:
        raise ValueError('--repeat must be at least 1')
    if not files:
        raise ValueError('no GUI test files to repeat')
    return [python, '-m', 'pytest', '-q', '-p', 'no:cacheprovider', '--keep-duplicates', '--listed-files-only',
            *(files * repeat)]


def environment(base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ if base is None else base)
    env.setdefault('QT_QPA_PLATFORM', 'offscreen')
    env['PYTHONFAULTHANDLER'] = '1'
    return env


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('--repeat', type=int, default=20, help='times to list each file (default 20)')
    parser.add_argument('--shard', default='1/1', help='run slice K of N of the files, e.g. 2/4 (default 1/1: all)')
    parser.add_argument('--print-command', action='store_true', help='print the pytest command and exit')
    parser.add_argument('files', nargs='*', help='test files (default: every GUI test file)')
    args = parser.parse_args(argv)
    try:
        command = build_command(shard_files(args.files or default_files(), args.shard), args.repeat)
    except ValueError as exc:
        parser.error(str(exc))
    if args.print_command:
        print(' '.join(command))
        return 0
    code = subprocess.run(command, cwd=ROOT, env=environment(), check=False).returncode
    if code < 0 or code >= 128:
        print(f'qt_gate: ABORT, pytest died with status {code} (see the faulthandler dump above)', file=sys.stderr)
        return 1
    return code


if __name__ == '__main__':
    raise SystemExit(main())
