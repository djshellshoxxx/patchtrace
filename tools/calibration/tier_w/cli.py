"""SPEC-33 s11 CLI: `PYTHONPATH=src python -m tools.calibration.tier_w <stage> --corpus-id tier-w-<name>`.

Wired: `catalogue --from-file`, `pairs`, `fetch-plan`, `symbols` (stdlib MSF producer), `status`, `guard`. All
of them are offline and read and write only under PATCHTRACE_CALIB_ROOT, which is refused inside the work tree
(decision O1). A network stage refuses without consent and is otherwise BLOCKED, like every other stage that
is not wired: nothing here opens a connection, starts an engine or runs a target image. Each command prints
one strict-JSON summary line. Exit codes: 0 ok, 1 partial, 2 configuration/consent/input, 3 BLOCKED,
5 cancelled (the CANCEL file or Ctrl-C). Dev-only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import traceback
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path

from patchtrace.acquisition import winbindex
from patchtrace.acquisition.contracts import AcquisitionError
from patchtrace.artifact_bytes import ArtifactBytesError

from .. import corpus
from ..contracts import Binary, ContractError, CorpusManifest, load_manifest
from . import catalogue as CAT
from . import fetch as FE
from . import pairs as PA
from .contracts import (
    CATALOGUE_LIMIT,
    DOC_LIMIT,
    SYMBOL_MAP_LIMIT,
    PairsDoc,
    load_catalogue,
    load_pairs,
    load_symbol_map,
)
from .paths import (
    BLOCKED,
    CANCELLED,
    CONFIG,
    ERROR_EXIT,
    OK,
    PARTIAL,
    REPO_ROOT,
    Layout,
    TierWError,
    atomic_write,
    calib_root,
    check_corpus_id,
    check_root,
    dumps,
    read_bytes,
    write_json,
)
from .run_local import ALLOWED_HOSTS
from .symbols import export_msf
from .transport import pdb_cap_bytes

STATUS = {OK: 'ok', PARTIAL: 'partial', CONFIG: 'failed', BLOCKED: 'blocked', CANCELLED: 'cancelled'}
NETWORK = {  # stage -> (host it contacts, what to do meanwhile)
    'catalogue': ('winbindex.m417z.com', 'save <name>.json.gz yourself and import it with --from-file'),
    'resolve': ('msdl.microsoft.com', 'builds without a SizeOfImage stay ineligible'),
    'fetch': ('msdl.microsoft.com', 'fetch-plan lists each URL and the place its file belongs')}
UNWIRED = {
    'labels': 'symbol-derived labels exist as a library only (tier_w/labels.py)',
    'audit': 'the audit sampler exists as a library only (tier_w/audit.py)',
    'review': 'the review front-end is not built',
    'audit-report': 'the audit report exists as a library only (tier_w/audit.py)',
    'run': 'the engine runner is not built; no engine was started',
    'evaluate': 'evaluation exists as a library only (tier_w/evaluate.py) and needs the matches of run'}
PRODUCERS = ('msf', 'ghidra', 'llvm-pdbutil')
OUTCOMES = ('exported', 'missing_binaries', 'mismatched', 'missing_pdbs', 'rejected_pdbs', 'failed')
GZIP_MAGIC = b'\x1f\x8b'
MAX_PROBLEMS = 200
MESSAGE_MAX = 600
Result = tuple[int, dict]


def _manifest(layout: Layout, corpus_id: str) -> CorpusManifest:
    try:
        return load_manifest(read_bytes(layout.manifest(corpus_id), DOC_LIMIT))
    except ContractError as exc:
        raise TierWError('PT-TIERW-INPUT', f'corpus manifest invalid, run pairs again: {exc}') from None


def _generation(layout: Layout, corpus_id: str) -> tuple[CorpusManifest, PairsDoc]:
    """The manifest and its sidecar. Two writes are not one: refuse what an interrupted `pairs` left."""
    if not layout.manifest(corpus_id).is_file() or not layout.pairs(corpus_id).is_file():
        raise TierWError('PT-TIERW-INPUT', 'this corpus id lacks its manifest or pairs document; run pairs')
    manifest = _manifest(layout, corpus_id)
    sidecar = load_pairs(read_bytes(layout.pairs(corpus_id), DOC_LIMIT))
    views = [(doc.corpus_id, doc.created, sorted((b.id, b.sha256, b.file_name) for b in doc.binaries),
              sorted((p.id, p.older, p.newer) for p in doc.pairs)) for doc in (manifest, sidecar)]
    if views[0] != views[1] or manifest.corpus_id != corpus_id:
        raise TierWError('PT-TIERW-INPUT', 'the manifest and the pairs document do not belong together; '
                                           'run pairs again')
    return manifest, sidecar


def _owner(manifest: bytes) -> str | None:
    """The corpus a stored manifest belongs to; None when damaged, which `pairs` repairs by replacing it."""
    try:
        return load_manifest(manifest).corpus_id
    except ContractError:
        return None


# ---- catalogue --from-file and pairs (s3) ----------------------------------------------------------------

def _network(args, layout: Layout) -> Result:
    host, meanwhile = NETWORK[args.command]
    hosts = {h.strip() for h in args.consent_hosts.split(',') if h.strip()}
    if host not in hosts or hosts - ALLOWED_HOSTS:
        raise TierWError('PT-TIERW-CONFIG', f'{args.command} contacts {host}: --consent-hosts must name it '
                                            f'and nothing outside {", ".join(sorted(ALLOWED_HOSTS))}')
    raise TierWError('PT-TIERW-BLOCKED', f'{args.command}: network access is not wired in this CLI yet, '
                                         f'nothing was contacted; {meanwhile}')


def _families(values: Sequence[str]) -> dict[str, str]:
    families = dict(value.partition('=')[::2] for value in values)
    if set(families.values()) - set(CAT.CLASSES):
        raise TierWError('PT-TIERW-INPUT', '--family takes name=' + '|'.join(CAT.CLASSES))
    return families


def _catalogue(args, layout: Layout) -> Result:
    if not args.from_file:
        return _network(args, layout)
    if not args.data_date:
        raise TierWError('PT-TIERW-INPUT', '--from-file needs --data-date YYYY-MM-DD, the Winbindex data '
                                           'date of the copy: it is recorded and the file does not carry it')
    names = args.names or [path.name.removesuffix('.gz').removesuffix('.json') for path in args.from_file]
    if len(names) != len(args.from_file) or len(set(names)) != len(names):
        raise TierWError('PT-TIERW-INPUT', 'give one NAME per --from-file, or none when the files are called '
                                           '<name>.json[.gz]; every name must be different')
    families = _families(args.family)
    built = []
    for name, path in zip(names, args.from_file, strict=True):
        family = CAT.family_of(name, families)
        data = read_bytes(path, winbindex.MAX_DECOMPRESSED)
        built.append(CAT.build_catalogue(data, name, args.data_date, compressed=data.startswith(GZIP_MAGIC),
                                         family=family))
    for cat in built:
        write_json(layout.catalogue(cat.file_name), cat.model_dump(mode='json'))
    return OK, {'catalogues': len(built), 'builds': sum(len(c.builds) for c in built),
                'eligible': sum(1 for c in built for b in c.builds if b.size_of_image),
                'skipped': sum(c.skipped for c in built), 'non_x64': sum(c.non_x64 for c in built),
                'dropped_kbs': sum(c.dropped_kbs for c in built)}


def _pairs(args, layout: Layout) -> Result:
    stored = sorted((layout.base / 'catalogue').glob('*.json'))
    if not stored:
        raise TierWError('PT-TIERW-INPUT', 'no catalogue under the corpus root; run catalogue first')
    lines = tuple(line.strip() for line in args.lines.split(',') if line.strip()) or None
    params = PA.PairParams(lines=lines, recent_lines=args.recent_lines, max_adjacent=args.max_adjacent,
                           since=args.since, security_only=args.security_only)
    catalogues = [load_catalogue(read_bytes(path, CATALOGUE_LIMIT)) for path in stored]
    manifest, sidecar = PA.build_corpus(
        catalogues, params, corpus_id=args.corpus_id,
        created=dt.datetime.now(dt.UTC).strftime('%Y-%m-%dT%H:%M:%SZ'),
        allow_incomplete=args.allow_incomplete)
    target = layout.manifest(args.corpus_id)
    previous = read_bytes(target, DOC_LIMIT) if target.is_file() else None
    if previous is not None and (owner := _owner(previous)) not in (None, args.corpus_id):
        raise TierWError('PT-TIERW-INPUT', f'{target.name} belongs to corpus {owner}; choose another id '
                                           '(on Windows, ids that differ only in case share their files)')
    atomic_write(target, dumps(manifest))
    try:
        write_json(layout.pairs(args.corpus_id), sidecar.model_dump(mode='json'))
    except BaseException:  # both documents or neither
        if previous is None:
            target.unlink()
        else:
            atomic_write(target, previous)
        raise
    coverage = sidecar.coverage
    without_pairs = sorted({c.file_name for c in catalogues} - set(coverage.files_with_pairs))
    return OK, {'catalogues': len(stored), 'without_pairs': without_pairs,
                'without_pairs_count': len(without_pairs),     # run_local lets numbers through, never the names
                'pairs': len(sidecar.pairs), 'binaries': len(sidecar.binaries),
                'classes': len(coverage.classes), 'complete': coverage.complete,
                'missing': list(coverage.missing), 'excluded_builds': sum(sidecar.exclusions.values())}


# ---- fetch-plan (s4.1) and symbols (s5) ------------------------------------------------------------------

def _pdb(layout: Layout, pe: Path) -> tuple[Path, str, str, int]:
    """(where its PDB is stored, PDB name, GUID, age) for one stored binary."""
    name, guid, age = FE.pdb_request(pe)
    return layout.pdb(name, FE.guid_age(guid, age)), name, guid, age


def _pdb_problem(pdb: Path, guid: str, age: int) -> tuple[str, str] | None:
    """(outcome, detail) unless `pdb` is the one its image names: fetch-plan lists what symbols cannot use."""
    if not pdb.is_file():
        return 'missing_pdbs', 'not stored'
    reason = FE._identity_mismatch(pdb, guid, age)
    return ('rejected_pdbs', reason) if reason else None


def _fetch_plan(args, layout: Layout) -> Result:
    manifest, sidecar = _generation(layout, args.corpus_id)
    planned = FE.plan_binaries(sidecar, manifest.model_dump(mode='json'))
    held = set(corpus.verify(manifest, layout.root)['ok'])
    pdbs: Counter = Counter()
    missing, downloads, problems = [], [], []
    for binary, item in zip(manifest.binaries, planned, strict=True):
        pe = corpus.binary_path(layout.root, binary)
        if binary.id not in held:
            missing.append(item.size)
            downloads.append((item.url, pe))
            continue
        try:
            target, name, guid, age = _pdb(layout, pe)
        except (TierWError, ArtifactBytesError) as exc:
            problems.append(f'{binary.id}: {exc}'[:MESSAGE_MAX])
            continue
        if problem := _pdb_problem(target, guid, age):
            pdbs[problem[0]] += 1
            downloads.append((FE.pdb_url(name, guid, age), target))
    return OK, {'planned': len(planned), 'missing': len(missing), 'missing_bytes': sum(missing),
                'missing_pdbs': pdbs['missing_pdbs'], 'rejected_pdbs': pdbs['rejected_pdbs'],
                'disk_needed': FE.disk_needed(missing, pdb_cap_bytes()), 'problems': problems[:MAX_PROBLEMS],
                'downloads': [{'url': url, 'path': path.relative_to(layout.root).as_posix()}
                              for url, path in downloads]}


def _export(layout: Layout, binary: Binary) -> tuple[str, str]:
    """(outcome, detail) for one binary: a map is written only for the manifest's bytes and their own PDB."""
    pe = corpus.binary_path(layout.root, binary)
    if not pe.is_file():
        return 'missing_binaries', 'not stored'
    if FE.sha256_file(pe) != binary.sha256:
        return 'mismatched', 'the stored file does not hash to the manifest'
    try:
        pdb, _name, guid, age = _pdb(layout, pe)
        if problem := _pdb_problem(pdb, guid, age):
            return problem
        export_msf(pe, pdb, layout)
    except (TierWError, ArtifactBytesError, ValueError) as exc:  # MSF, PE and pydantic errors are ValueErrors
        return 'failed', str(exc)
    return 'exported', ''


def _symbols(args, layout: Layout) -> Result:
    if args.producer != 'msf':
        raise TierWError('PT-TIERW-BLOCKED', f'symbols --producer {args.producer} is not wired in this CLI '
                                             'yet; use --producer msf')
    manifest, _sidecar = _generation(layout, args.corpus_id)
    outcomes: Counter = Counter()
    problems = []
    for binary in manifest.binaries:
        if FE.cancelled(layout):
            raise TierWError('PT-TIERW-CANCEL', f'the CANCEL file stopped symbols after {outcomes.total()} '
                                                f'of {len(manifest.binaries)} binaries; delete it to resume')
        outcome, detail = _export(layout, binary)
        outcomes[outcome] += 1
        if detail:
            problems.append(f'{binary.id}: {outcome}: {detail}'[:MESSAGE_MAX])
    code = OK if 0 < outcomes['exported'] == len(manifest.binaries) else PARTIAL
    return code, {**{outcome: outcomes[outcome] for outcome in OUTCOMES}, 'problems': problems[:MAX_PROBLEMS]}


# ---- status and guard (s12) ------------------------------------------------------------------------------

def _mapped(layout: Layout, sha256: str) -> bool:
    """Whether a stored map loads and describes this image; a damaged map is no map."""
    for path in (layout.symbols(sha256, producer) for producer in PRODUCERS):
        try:
            if path.is_file() and load_symbol_map(read_bytes(path, SYMBOL_MAP_LIMIT)).image.sha256 == sha256:
                return True
        except TierWError:
            continue
    return False


def _status(args, layout: Layout) -> Result:
    out = {'catalogues': len(list((layout.base / 'catalogue').glob('*.json'))),
           'cancel': FE.cancelled(layout), 'pairs': 0, 'maps': 0,
           'binaries': {'planned': 0, 'verified': 0, 'missing': 0, 'mismatched': 0}}
    if layout.manifest(args.corpus_id).exists() or layout.pairs(args.corpus_id).exists():
        manifest, _sidecar = _generation(layout, args.corpus_id)
        held = corpus.verify(manifest, layout.root)
        out.update(pairs=len(manifest.pairs), maps=sum(_mapped(layout, b.sha256) for b in manifest.binaries),
                   binaries={'planned': len(manifest.binaries), 'verified': len(held['ok']),
                             'missing': len(held['missing']), 'mismatched': len(held['mismatch'])})
    return OK, out


def _guard(args, layout: Layout) -> Result:
    manifest = _manifest(layout, args.corpus_id) if layout.manifest(args.corpus_id).exists() else None
    findings = corpus.guard(REPO_ROOT, manifest)
    notes = [] if manifest else ['this corpus id has no manifest: the repository was not compared with the '
                                 'hashes of its binaries']
    problems = [text[:MESSAGE_MAX] for text in (*notes, *findings)]
    return (PARTIAL if problems else OK), {'manifest_checked': manifest is not None,
                                           'findings': len(findings), 'problems': problems[:MAX_PROBLEMS]}


HANDLERS: dict[str, Callable[[argparse.Namespace, Layout], Result]] = {
    'catalogue': _catalogue, 'resolve': _network, 'pairs': _pairs, 'fetch-plan': _fetch_plan,
    'fetch': _network, 'symbols': _symbols, 'status': _status, 'guard': _guard}


class _Parser(argparse.ArgumentParser):
    """Usage errors become a TierWError, so they too end in one JSON line. Options are never abbreviated:
    consent is spelled out."""

    def __init__(self, **kwargs):
        super().__init__(allow_abbrev=False, **kwargs)

    def error(self, message: str):
        raise TierWError('PT-TIERW-INPUT', f'{self.prog}: {message}')


def iso_date(value: str) -> str:
    if dt.date.fromisoformat(value).isoformat() != value:  # fromisoformat also takes 20261001 and 2026-W40-1
        raise ValueError(value)
    return value


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(prog='tier_w', description='Tier W local-only calibration corpus (SPEC-33 s11).')
    sub = ap.add_subparsers(dest='command', required=True)
    commands = {}
    for name in (*HANDLERS, *UNWIRED):
        commands[name] = sub.add_parser(name, help='BLOCKED: not wired yet' if name in UNWIRED else None)
        commands[name].add_argument('--corpus-id', required=True, help='tier-w-<letters, digits, . _ ->')
        if name in NETWORK:
            commands[name].add_argument('--consent-hosts', default='', help='comma list of host names')
    cat = commands['catalogue']
    cat.add_argument('names', nargs='*', help='one per --from-file (default: taken from <name>.json[.gz])')
    cat.add_argument('--from-file', action='append', type=Path, default=[], help='local Winbindex copy')
    cat.add_argument('--data-date', type=iso_date, help='Winbindex data date of the copies, YYYY-MM-DD')
    cat.add_argument('--family', action='append', default=[], help='name=' + '|'.join(CAT.CLASSES))
    pairs = commands['pairs']
    pairs.add_argument('--allow-incomplete', action='store_true', help='only record a coverage shortfall')
    pairs.add_argument('--lines', default='', help='comma list of Winbindex line keys')
    pairs.add_argument('--recent-lines', type=int, default=2)
    pairs.add_argument('--max-adjacent', type=int, default=4)
    pairs.add_argument('--since', type=iso_date)
    pairs.add_argument('--security-only', action='store_true')
    commands['symbols'].add_argument('--producer', choices=PRODUCERS, default='msf')
    return ap


def _error(code: str, message: str) -> dict:
    return {'code': code, 'message': message[:MESSAGE_MAX]}


def main(argv: Sequence[str] | None = None) -> int:
    command = None
    try:
        args, unknown = build_parser().parse_known_args(argv)
        command = args.command
        check_corpus_id(args.corpus_id)
        layout = Layout(check_root(calib_root()))
        if command in UNWIRED:  # whatever its options: they are defined when the stage is wired
            raise TierWError('PT-TIERW-BLOCKED', f'{command} is not wired yet: {UNWIRED[command]}')
        if unknown:
            raise TierWError('PT-TIERW-INPUT', f'{command}: unrecognized arguments: {" ".join(unknown)}')
        code, body = HANDLERS[command](args, layout)
    except TierWError as exc:
        code, body = ERROR_EXIT.get(exc.code, CONFIG), _error(exc.code, exc.message)
    except AcquisitionError as exc:
        code, body = CONFIG, _error(exc.code, exc.message)
    except KeyboardInterrupt:
        code, body = CANCELLED, _error('PT-TIERW-CANCEL', 'interrupted')
    except OSError as exc:
        code, body = CONFIG, _error('PT-TIERW-CONFIG', f'file system error: {exc}')
    except Exception as exc:  # noqa: BLE001 - Python's crash exit is 1, which run_local reads as `partial`
        traceback.print_exc()
        code, body = CONFIG, _error('PT-TIERW-INTERNAL', f'{type(exc).__name__}: {exc}')
    summary = {**body, 'tier_w': command, 'status': STATUS[code], 'exit': code}
    print(json.dumps(summary, sort_keys=True, allow_nan=False))
    return code
