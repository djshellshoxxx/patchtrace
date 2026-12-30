"""Run the whole unified pipeline on corpus pairs with a REAL Ghidra and write `unified-outcomes/1` (dev only; live workflow).

usage: python -m tools.unified.live_pairs --labels DIR --store DIR --ghidra-dir DIR --out FILE [--run NAME]
           [--pairs all|ID,ID] [--roles P0,P1,mutation] [--prefix TEXT] [--limit N] [--swap]

Per label document (SPEC-32 `known-answer-labels/1` under `<calib root>/known-answer/labels/`): a project over the two
engine images (`<store>/images/<sha256>/<file>`, never executed), a real Ghidriff run that retains both programs, the
extractor in `gzf` mode on each, the sidecars placed below the run, then `unified run` with decompilation, and the stored
rows reduced to `unified-outcomes/1`. `--swap` also runs the older/newer swapped orientation of each pair (G-U4).
A pair that cannot run is listed on stderr and left out of the document, so the gate reports `insufficient-data`
for it instead of a pass. Bounded failure summaries are retained next to the output as `<stem>.failures.txt`.
Exit codes: 0 ok, 1 a pair failed, 2 usage or contract error.
"""
from __future__ import annotations

import argparse
import platform
import shutil
import sys
import tempfile
import threading
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from patchtrace import backend as backend_module
from patchtrace.backend import BackendConfig
from patchtrace.service import ProjectService
from patchtrace.unified import pipeline, store
from patchtrace.unified.addressing import AddressMap, parse_va_text
from patchtrace.unified.ir.place import place_ir
from tools.calibration.tier_r import contracts as C
from tools.live_unified_check import EXTRACT_TIMEOUT_S, Side, file_sha256
from tools.unified import outcomes
from tools.unified.corpus import manifest as corpus_manifest

OK, PAIR_FAILED, USAGE = 0, 1, 2


def image_path(store_dir: Path, side: C.ImageSide) -> Path:
    path = Path(store_dir) / 'images' / side.sha256 / side.file_name
    if not path.is_file():
        raise FileNotFoundError(f'image {side.sha256[:12]} {side.file_name} is not in the store')
    return path


def load_labels(directory: Path) -> list[C.KnownAnswerLabels]:
    return [C.load_labels(p.read_bytes()) for p in sorted(Path(directory).glob('*.json'))]


def select(docs: Sequence[C.KnownAnswerLabels], pairs: str, roles: str, prefix: str = '') -> list[C.KnownAnswerLabels]:
    wanted = None if pairs == 'all' else set(pairs.split(','))
    kinds = None if roles == 'all' else set(roles.split(','))
    chosen = []
    for doc in docs:
        role, _ = corpus_manifest.role_of(doc)
        if role is not None and (wanted is None or doc.pair_id in wanted) and (kinds is None or role in kinds) \
                and doc.pair_id.startswith(prefix):
            chosen.append(doc)
    return chosen


def modified_pairs(matches, plan) -> frozenset[tuple[int, int]] | None:
    """The (older, newer) RVA pairs of Ghidriff's own `modified` 1:1 matches, whatever the unified engine paired; None
    when its addresses cannot be compared with the images."""
    addr = AddressMap(plan.older_layout, plan.newer_layout)
    found = []
    for m in matches:
        if m.category == 'modified' and not m.manual and len(m.older) == 1 == len(m.newer):
            older, newer = parse_va_text(m.older[0].address), parse_va_text(m.newer[0].address)
            if older is not None and newer is not None:
                found.append((older, newer))
    basis = addr.set_basis((o for o, _ in found), (n for _, n in found))
    if basis == 'not-comparable':
        return None
    return frozenset((addr.to_rva('older', o, basis), addr.to_rva('newer', n, basis)) for o, n in found)


def outcome_of(service: ProjectService, doc: C.KnownAnswerLabels, orientation: outcomes.Orientation) -> outcomes.PairOutcome:
    """The rows of the current stored unified result of the project, reduced; nothing is recomputed."""
    plan = pipeline.make_plan(service)
    loaded = pipeline.load_current(service, plan)
    facts = {f.row_id: f for f in store.read_facts(loaded.directory, loaded.manifest)}
    modified = frozenset(m.id for m in service.project.matches if m.category == 'modified')
    pairs = modified_pairs(service.project.matches, plan) if orientation == 'forward' else None
    return outcomes.collect(store.read_rows(loaded.directory, loaded.manifest), doc, orientation=orientation,
                            facts=facts, flagged={'ghidriff': modified},
                            flagged_pairs=None if pairs is None else {'ghidriff': pairs})


def analyse_pair(doc: C.KnownAnswerLabels, store_dir: Path, backend: BackendConfig, work: Path,
                 orientation: outcomes.Orientation) -> outcomes.PairOutcome:
    old, new = image_path(store_dir, doc.older), image_path(store_dir, doc.newer)
    if orientation == 'swapped':
        old, new = new, old
    identical = doc.older.sha256 == doc.newer.sha256
    # Never substitute the default identical shortcut or cached JSON for a
    # native unchanged control. Normal comparison policy remains untouched.
    retaining = (replace(backend, retain_gzf=True, force_identical_diff=True,
                         no_cache=True, refresh=False) if identical
                 else replace(backend, retain_gzf=True))
    service = ProjectService.create(old, new, doc.pair_id, work / f'{doc.pair_id}-{orientation}')
    sides: dict[str, Side] = {}
    try:
        raw_path, run = backend_module.run_comparison(retaining, service.project, service.root,
                                                     threading.Event(), lambda _e: None)
        if run.status == 'identical':
            raise RuntimeError('Ghidriff was not executed: the backend skipped identical image hashes; '
                               'A/A acceptance requires independent analysis of both inputs')
        if run.status != 'completed':
            reason = f'Ghidriff run {run.status}: {run.error}'
            if run.status == 'failed':
                # A failed backend returns a quarantined directory, not a JSON path.
                # The analysis log there has already been redacted by run_comparison.
                log = Path(raw_path) / 'analysis.log'
                try:
                    if (not log.is_symlink() and log.is_file()
                            and log.stat().st_size <= 2 * 1024 * 1024):
                        # Redact before truncating to avoid leaking a cut credential.
                        tail = backend_module.redact_log(
                            log.read_text(encoding='utf-8', errors='replace'), 2048)
                        if tail:
                            reason += f' [analysis.log tail: {tail}]'
                except OSError:
                    pass  # Missing/unreadable diagnostics must not mask native failure.
            raise RuntimeError(reason)
        service.apply_analysis(raw_path, run)
        gzf = service.root / 'runs' / run.id / 'unified' / 'gzf'
        extraction_work = service.root / 'extraction-work'
        extraction_work.mkdir()
        for label, dll, other in (('older', old, new), ('newer', new, old)):
            sides[label] = Side(label, dll, file_sha256(other), backend, extraction_work)
            program = gzf / f'{label}.gzf'
            built = sides[label].run('gzf', program, file_sha256(program))
            place_ir(service.root, run.id, built['directory'])
        pipeline.run_unified(service, pipeline.UnifiedOptions(backend=backend, timeout_s=EXTRACT_TIMEOUT_S))
        return outcome_of(service, doc, orientation)
    finally:
        for side in sides.values():
            side.close()
        service.close()


def run_all(docs: Sequence[C.KnownAnswerLabels], store_dir: Path, backend: BackendConfig, *, swap: bool,
            work: Path) -> tuple[list[outcomes.PairOutcome], list[str]]:
    done, failed = [], []
    for doc in docs:
        for orientation in ('forward', 'swapped') if swap else ('forward',):
            try:
                done.append(analyse_pair(doc, store_dir, backend, work, orientation))
            except Exception as exc:        # a pair that cannot run is reported, never skipped silently
                failed.append(f'{doc.pair_id} ({orientation}): {type(exc).__name__}: {exc}')
    return done, failed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='python -m tools.unified.live_pairs', description=__doc__.split('\n\n')[0])
    parser.add_argument('--labels', required=True, type=Path)
    parser.add_argument('--store', required=True, type=Path)
    parser.add_argument('--ghidra-dir', required=True, type=Path)
    parser.add_argument('--python', default=sys.executable)
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--run', default='live')
    parser.add_argument('--pairs', default='all')
    parser.add_argument('--roles', default='all')
    parser.add_argument('--prefix', default='', help='keep pair ids that start with this text (a mutant class: mut-<class>-)')
    parser.add_argument('--limit', type=int, default=0, help='at most N pairs per role (0 = all)')
    parser.add_argument('--swap', action='store_true')
    args = parser.parse_args(argv)
    try:
        docs = select(load_labels(args.labels), args.pairs, args.roles, args.prefix)
        if args.limit:
            seen: dict[str, int] = {}
            kept = []
            for doc in docs:
                role = corpus_manifest.role_of(doc)[0]
                seen[role] = seen.get(role, 0) + 1
                if seen[role] <= args.limit:
                    kept.append(doc)
            docs = kept
        if not docs:
            raise C.ContractError('no label document selected')
    except (C.ContractError, OSError) as exc:
        print(f'error: {exc}', file=sys.stderr)
        return USAGE
    backend = BackendConfig(args.python, str(args.ghidra_dir.resolve()), 1800)
    work = Path(tempfile.mkdtemp(prefix='ptpairs-')).resolve()
    try:
        done, failed = run_all(docs, args.store, backend, swap=args.swap, work=work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(outcomes.dump(outcomes.build(args.run, f'{platform.system()}-{platform.release()}', done)))
    print(f'{len(done)} outcomes written to {args.out}')
    empty = [f'{o.pair_id} ({o.orientation})' for o in done if not o.rows]
    if empty:       # an engine that saw no function is a different finding from one that saw no change
        print(f'warning: {len(empty)} outcomes have no unified row: {", ".join(empty[:10])}', file=sys.stderr)
    # Temporary projects and their native logs were deleted above; retain the bounded failure explanation.
    # Write an empty sidecar after success so an earlier failure file cannot describe this output.
    diagnostics = backend_module.redact_log('\n'.join(failed)).encode('utf-8', errors='replace')
    if len(diagnostics) > 65_536:
        diagnostics = diagnostics[:65_500].decode('utf-8', errors='ignore').encode('utf-8') + b'\n[diagnostics truncated]\n'
    args.out.with_suffix('.failures.txt').write_bytes(diagnostics)
    if failed:
        print(diagnostics.decode('utf-8'), file=sys.stderr)
    return PAIR_FAILED if failed else OK


if __name__ == '__main__':
    raise SystemExit(main())
