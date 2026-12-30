"""series.json persistence, pair-project discovery/validation and stale detection (SPEC-09).

Pair projects are ordinary two-artifact projects opened through ProjectService, which holds
the single-writer lock; each is opened only long enough to copy its snapshot. Discovery
identifies projects by their ordered artifact hashes, never by directory name, so the
result does not depend on how directories happen to be named or listed.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
import tempfile
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from ..enrichment.identity import parse_address
from ..models import ComparisonProject
from ..normalization import raw_orientation
from ..persistence import strict_json
from .contracts import MAX_BUILDS, RAW_READER, BuildRef, Chain, NwayError, PairRef, Series
from .graph import (
    entry_rule_differs,
    external_limitations,
    extract_chains,
    series_id,
    validate_builds,
    validate_pair,
)

SERIES_FILE = 'series.json'
MAX_SERIES_BYTES = 256 * 1024 * 1024
PROJECT_FILE = 'project.sqlite3'


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with Path(path).open('rb') as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b''):
                digest.update(chunk)
    except OSError as exc:
        raise NwayError('PT-NWAY-INPUT', f'cannot read build {Path(path).name}: {exc.strerror or exc}') from None
    return digest.hexdigest()


def read_project(path: Path) -> ComparisonProject:
    from ..service import ProjectService
    try:
        service = ProjectService.open(path, maintenance=False)
    except ValueError as exc:
        raise NwayError('PT-NWAY-PAIR', f'cannot open pair project {Path(path).name}: {exc}') from None
    except (sqlite3.Error, OSError):
        raise NwayError('PT-NWAY-PAIR',
                        f'cannot open pair project {Path(path).name}: database cannot be read') from None
    try:
        return service.project.model_copy(deep=True)
    finally:
        service.close()


def current_run_id(project: ComparisonProject) -> str | None:
    completed = [run.id for run in project.runs if run.status in {'completed', 'identical'}]
    return completed[-1] if completed else None


def read_raw_matches(path: Path, project: ComparisonProject) -> tuple[dict | None, tuple[str, ...]]:
    """The upstream `matches` object of the current completed run's preserved raw JSON, older to newer as the project
    is oriented now (SPEC-09 s3): inverted when the project was swapped after the run, None when the raw is of other inputs.

    The preserved file is verified against the run's recorded SHA-256 before it is trusted;
    a missing `matches` key only means no unchanged-pair edges, which is noted, not fatal.
    Entries at `EXTERNAL:<hex>` import locations are skipped by the chain reader and counted in the notes.
    """
    matches, orientation, notes = _recorded_matches(path, project)
    if matches is None:
        return None, notes
    if orientation == 'mismatch':
        return None, ('raw output names other input files than this project; its matches are not used and unchanged '
                      'functions have no edges',)
    notes = external_limitations(matches)
    if orientation == 'crosswise':
        return _inverted(matches), (*notes, 'project was swapped after the run; the raw matches are read from the '
                                    'side that is now older')
    if orientation == 'unverified':
        notes = (*notes, 'raw output does not name its two inputs; its matches are read in the recorded order')
    return matches, notes


def raw_matches_key(path: Path, project: ComparisonProject) -> tuple[str, str, str] | None:
    """What the answer of `read_raw_matches` depends on: the hash of the preserved file, checked now, and the hashes of
    the two sides. The same key gives the same answer. None when the file is not the recorded one or there is none."""
    from ..ingestion import safe_path
    from ..service import MAX_RAW_BYTES
    run = next((r for r in reversed(project.runs) if r.status in {'completed', 'identical'}), None)
    if run is None or run.status == 'identical' or not run.raw_path or not run.raw_sha256:
        return None
    try:
        file = safe_path(Path(path).resolve(), run.raw_path)
        if not file.is_file() or file.stat().st_size > MAX_RAW_BYTES or sha256_file(file) != run.raw_sha256:
            return None
    except (OSError, ValueError, NwayError):
        return None
    sides = {a.side: a.sha256 for a in project.artifacts}
    return run.raw_sha256, sides['older'], sides['newer']


def _recorded_matches(path: Path, project: ComparisonProject) -> tuple[dict | None, str, tuple[str, ...]]:
    """(the verified upstream `matches` object as the run recorded it, how it lies against the project's current
    sides, notes); without such an object (None, '', why)."""
    from ..ingestion import safe_path
    from ..service import MAX_RAW_BYTES
    run = next((r for r in reversed(project.runs) if r.status in {'completed', 'identical'}), None)
    if run is None or run.status == 'identical':
        return None, '', ()
    if not run.raw_path or not run.raw_sha256:
        return None, '', ('current run has no preserved raw output; unchanged functions have no edges',)
    try:
        file = safe_path(Path(path).resolve(), run.raw_path)
        if not file.is_file() or file.stat().st_size > MAX_RAW_BYTES:
            raise NwayError('PT-NWAY-PAIR', f'{Path(path).name}: preserved raw output is missing or exceeds 100 MiB')
        data = file.read_bytes()
    except (OSError, ValueError) as exc:
        if isinstance(exc, NwayError):
            raise
        raise NwayError('PT-NWAY-PAIR', f'{Path(path).name}: cannot read preserved raw output: {exc}') from None
    if len(data) > MAX_RAW_BYTES:
        raise NwayError('PT-NWAY-PAIR', f'{Path(path).name}: preserved raw output exceeds 100 MiB')
    if hashlib.sha256(data).hexdigest() != run.raw_sha256:
        raise NwayError('PT-NWAY-PAIR', f'{Path(path).name}: preserved raw output does not match its recorded '
                        'SHA-256 (tampered or corrupted); restore it or re-run the pair')
    try:
        raw = strict_json(data.decode('utf-8'))
    except (UnicodeError, ValueError) as exc:
        raise NwayError('PT-NWAY-PAIR', f'{Path(path).name}: preserved raw output is not strict JSON') from exc
    matches = raw.get('matches') if isinstance(raw, dict) else None
    if matches is None:
        return None, '', ('raw output has no matches section; unchanged functions have no edges',)
    if not isinstance(matches, dict):
        raise NwayError('PT-NWAY-PAIR', f'{Path(path).name}: raw matches section must be an object')
    sides = {a.side: a.sha256 for a in project.artifacts}
    return matches, raw_orientation(raw, sides['older'], sides['newer']), ()


def _inverted(matches: dict) -> dict:
    """The two relation tables keyed by their targets, for a project swapped after the run. An address entry with an
    EXTERNAL end is left out: every reader skips it whole, which its inverted halves would no longer show. Addresses
    were validated by `external_limitations`; a malformed name table is returned as it is, for its reader to reject."""
    out: dict = {}
    if (names := matches.get('name_matches')) is not None:
        out['name_matches'] = _invert(names, lambda text: text) if _is_relation_table(names) else names
    usable = {old: targets for old, targets in matches['address_matches'].items()
              if None not in (parse_address(old), *(parse_address(new) for new, _ in targets))}
    out['address_matches'] = _invert(usable, parse_address)
    return out


def _is_relation_table(table: object) -> bool:
    """Whether `table` is {source: [[target, [match types]]]}, the shape of both upstream relation tables."""
    return isinstance(table, dict) and all(isinstance(targets, list) and all(
        isinstance(t, list) and len(t) == 2 and isinstance(t[0], str) and isinstance(t[1], list)
        and all(isinstance(kind, str) for kind in t[1]) for t in targets) for targets in table.values())


def _invert(table: dict, identity: Callable[[str], object]) -> dict:
    out: dict = {}
    keys: dict = {}  # one key per function, even when the document spells its address in two ways
    for old, targets in table.items():
        for new, kinds in targets:
            out.setdefault(keys.setdefault(identity(new), new), []).append([old, kinds])
    return out


def pair_ref(root: Path, path: Path, project: ComparisonProject, from_ordinal: int, to_ordinal: int,
             notes: tuple[str, ...] = ()) -> PairRef:
    return PairRef(from_ordinal=from_ordinal, to_ordinal=to_ordinal,
                   path=Path(path).resolve().relative_to(Path(root).resolve()).as_posix(),
                   project_id=project.id, revision=project.revision, run_id=current_run_id(project), notes=notes)


@dataclass(frozen=True)
class Skipped:
    name: str
    code: Literal['unreadable', 'locked', 'not-a-project']
    reason: str


@dataclass(frozen=True)
class Discovery:
    found: dict[tuple[int, int], Path]
    skipped: tuple[Skipped, ...] = ()


def discover_pairs(root: Path, wanted: dict[tuple[str, str], tuple[int, int]]) -> Discovery:
    """Map wanted ordered hash pairs to the unique project directory below root holding each.

    A sibling that cannot be read (damaged, locked, foreign) is skipped and reported, never fatal.
    """
    found: dict[tuple[int, int], list[Path]] = {}
    skipped: list[Skipped] = []
    root = Path(root)
    if not root.is_dir():
        return Discovery({})
    for child in sorted(root.iterdir(), key=lambda p: p.name):
        if child.is_symlink() or not child.is_dir() or not (child / PROJECT_FILE).is_file():
            continue
        try:
            project = read_project(child)
            sides = {a.side: a.sha256 for a in project.artifacts}
            ordinals = wanted.get((sides['older'], sides['newer']))
        except NwayError as exc:
            reason = str(exc).removeprefix('PT-NWAY-PAIR: ')
            skipped.append(Skipped(child.name, 'locked' if 'locked' in reason.lower() else 'unreadable', reason))
            continue
        except (KeyError, ValueError, sqlite3.Error, OSError):
            skipped.append(Skipped(child.name, 'not-a-project', 'not a readable two-artifact project'))
            continue
        if ordinals is not None:
            found.setdefault(ordinals, []).append(child)
    duplicates = {k: v for k, v in found.items() if len(v) > 1}
    if duplicates:
        (i, j), paths = sorted(duplicates.items())[0]
        raise NwayError('PT-NWAY-PAIR', f'builds {i}→{j} have several pair projects '
                        f'({", ".join(p.name for p in paths)}); keep exactly one')
    return Discovery({k: v[0] for k, v in found.items()}, tuple(skipped))


@dataclass
class SeriesPlan:
    root: Path
    hashes: list[str]
    labels: list[str]
    pair_paths: list[Path]
    direct_path: Path | None = None
    created: list[Path] = field(default_factory=list)
    skipped: tuple[Skipped, ...] = ()


def prepare(files: list[Path], root: Path, labels: list[str] | None = None, direct: bool = False) -> SeriesPlan:
    """Validate builds, then reuse or create one pair project per adjacent pair (and first→last if asked)."""
    from ..service import ProjectService
    if not 3 <= len(files) <= MAX_BUILDS:
        raise NwayError('PT-NWAY-INPUT', f'a series needs 3–{MAX_BUILDS} builds, got {len(files)}')
    if labels is not None and len(labels) != len(files):
        raise NwayError('PT-NWAY-INPUT', '--labels must give one label per build')
    labels = list(labels) if labels is not None else [Path(f).name[:64] for f in files]
    if any(not label.strip() or len(label) > 64 for label in labels):
        raise NwayError('PT-NWAY-INPUT', 'build labels must be 1–64 characters')
    hashes = [sha256_file(f) for f in files]
    validate_builds(hashes)
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    wanted = {(hashes[i], hashes[i + 1]): (i, i + 1) for i in range(len(hashes) - 1)}
    if direct:
        wanted[(hashes[0], hashes[-1])] = (0, len(hashes) - 1)
    discovery = discover_pairs(root, wanted)
    existing = discovery.found
    unreadable = {s.name: s for s in discovery.skipped}
    plan = SeriesPlan(root, hashes, labels, [], skipped=discovery.skipped)
    for (older, newer), (i, j) in wanted.items():
        path = existing.get((i, j))
        if path is None:
            path = root / f'pair-{i}-{j}-{older[:12]}-{newer[:12]}'
            if path.name in unreadable:
                why = unreadable[path.name]
                raise NwayError('PT-NWAY-PAIR', f'{path.name} exists but cannot be read ({why.code}: {why.reason}); '
                                'repair or remove it')
            if path.exists():
                raise NwayError('PT-NWAY-PAIR', f'{path.name} exists but does not hold builds {i}→{j}')
            try:
                service = ProjectService.create(files[i], files[j], f'{labels[i]} → {labels[j]}', path)
            except ValueError as exc:
                raise NwayError('PT-NWAY-INPUT', f'cannot create pair project {i}→{j}: {exc}') from None
            service.close()
            plan.created.append(path)
        if (i, j) == (0, len(hashes) - 1) and direct:
            plan.direct_path = path
        else:
            plan.pair_paths.append(path)
    return plan


def compute(plan: SeriesPlan) -> Series:
    pairs = [read_project(p) for p in plan.pair_paths]
    direct = read_project(plan.direct_path) if plan.direct_path is not None else None
    raws = [read_raw_matches(path, project) for path, project in zip(plan.pair_paths, pairs, strict=True)]
    direct_raw = read_raw_matches(plan.direct_path, direct) if direct is not None else (None, ())
    chains, node_count = extract_chains(plan.hashes, pairs, direct, [r[0] for r in raws], direct_raw[0])
    return Series(
        series_id=series_id(plan.hashes),
        builds=tuple(BuildRef(ordinal=i, label=label, artifact_sha256=sha)
                     for i, (label, sha) in enumerate(zip(plan.labels, plan.hashes, strict=True))),
        pair_projects=tuple(pair_ref(plan.root, path, project, i, i + 1, raw[1])
                            for i, (path, project, raw) in enumerate(zip(plan.pair_paths, pairs, raws, strict=True))),
        direct_project=None if direct is None else pair_ref(plan.root, plan.direct_path, direct, 0,
                                                            len(plan.hashes) - 1, direct_raw[1]),
        node_count=node_count, raw_reader=RAW_READER, chains=tuple(chains))


def dumps(series: Series) -> str:
    # No timestamps or absolute paths: identical inputs must give byte-identical files.
    return json.dumps(series.model_dump(mode='json', by_alias=True), sort_keys=True, indent=2,
                      ensure_ascii=False, allow_nan=False) + '\n'


_RECOVERY_CHUNK = 1024 * 1024


def _recovery_state(info) -> tuple:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _open_recovery_file(path: Path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise OSError('recovery input is not a regular file')
    flags = os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NONBLOCK', 0)
    flags |= getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags)
    try:
        opened = os.fstat(fd)
        current = path.lstat()
        # Windows Python 3.12 path stat and fstat expose different ctime meanings.
        # Match identity/size/mtime across APIs; check ctime within each view only.
        if (not stat.S_ISREG(opened.st_mode) or not stat.S_ISREG(current.st_mode)
                or _recovery_state(opened)[:4] != _recovery_state(info)[:4]
                or _recovery_state(current) != _recovery_state(info)):
            raise OSError('recovery input changed while opening')
        return os.fdopen(fd, 'rb')
    except BaseException:
        os.close(fd)
        raise


def _unchanged_recovery_file(path: Path, stream, baseline: tuple, path_baseline: tuple) -> None:
    current = path.lstat()
    if (_recovery_state(os.fstat(stream.fileno())) != baseline
            or not stat.S_ISREG(current.st_mode)
            or _recovery_state(current) != path_baseline
            or path_baseline[:4] != baseline[:4]):
        raise OSError('recovery input changed')


def _recovery_chunks(stream, size: int):
    remaining = size
    while remaining:
        chunk = stream.read(min(_RECOVERY_CHUNK, remaining))
        if not chunk:
            raise OSError('short recovery read')
        remaining -= len(chunk)
        yield chunk
    if stream.read(1):
        raise OSError('recovery input grew')


def _keep_corrupt_copy(path: Path) -> None:
    copy, created_identity = None, None
    complete = False
    try:
        with _open_recovery_file(path) as source:
            baseline = _recovery_state(os.fstat(source.fileno()))
            path_baseline = _recovery_state(path.lstat())
            digest = hashlib.sha256()
            for chunk in _recovery_chunks(source, baseline[2]):
                digest.update(chunk)
            expected = digest.digest()
            _unchanged_recovery_file(path, source, baseline, path_baseline)
            copy = path.with_name(f'{path.name}.corrupt-{digest.hexdigest()[:8]}')
            source.seek(0)
            try:
                fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                # A short hash suffix is only a hint; compare exact bytes before reuse.
                with _open_recovery_file(copy) as previous:
                    previous_state = _recovery_state(os.fstat(previous.fileno()))
                    previous_path_state = _recovery_state(copy.lstat())
                    second = hashlib.sha256()
                    for chunk in _recovery_chunks(source, baseline[2]):
                        second.update(chunk)
                        if previous.read(len(chunk)) != chunk:
                            raise OSError('recovery copy differs from damaged series') from None
                    if previous.read(1) or second.digest() != expected:
                        raise OSError('recovery copy differs from damaged series') from None
                    _unchanged_recovery_file(copy, previous, previous_state, previous_path_state)
            else:
                try:
                    target_stream = os.fdopen(fd, 'wb')
                except BaseException:
                    os.close(fd)
                    raise
                with target_stream as target:
                    info = os.fstat(target.fileno())
                    created_identity = info.st_dev, info.st_ino
                    second = hashlib.sha256()
                    for chunk in _recovery_chunks(source, baseline[2]):
                        second.update(chunk)
                        target.write(chunk)
                    if second.digest() != expected:
                        raise OSError('damaged series changed while copying')
                    target.flush()
                    os.fsync(target.fileno())
                    _unchanged_recovery_file(copy, target, _recovery_state(os.fstat(target.fileno())),
                                             _recovery_state(copy.lstat()))
            _unchanged_recovery_file(path, source, baseline, path_baseline)
            complete = True
    except OSError:
        raise NwayError('PT-NWAY-STORAGE', f'{path.name} could not be preserved in a verified recovery copy; '
                        'the damaged series was retained') from None
    finally:
        if not complete and created_identity is not None:
            try:
                info = copy.lstat()
                if (info.st_dev, info.st_ino) == created_identity and stat.S_ISREG(info.st_mode):
                    copy.unlink()
            except OSError:
                pass  # Never remove a pre-existing or replaced recovery path.


def save(series: Series, path: Path, *, replace_corrupt: bool = False) -> None:
    path = Path(path)
    if path.exists():
        previous = None
        try:
            previous = load(path)
        except NwayError as exc:
            if exc.code not in ('PT-NWAY-STORAGE', 'PT-NWAY-LIMIT'):
                raise
            if not replace_corrupt:
                raise NwayError(exc.code, f'{str(exc).removeprefix(exc.code + ": ")}; '
                                'use --replace-corrupt to keep a copy and replace it') from None
            _keep_corrupt_copy(path)
        if previous is not None and previous.series_id != series.series_id:
            raise NwayError('PT-NWAY-STORAGE', f'{path.name} belongs to another series; use a different --root')
    text = dumps(series)
    if len(text.encode('utf-8')) > MAX_SERIES_BYTES:
        raise NwayError('PT-NWAY-LIMIT', f'{path.name} would exceed {MAX_SERIES_BYTES} bytes')
    fd, temporary = tempfile.mkstemp(prefix='.series-', dir=path.parent)
    stage = Path(temporary)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(stage, path)
    finally:
        stage.unlink(missing_ok=True)


def load(path: Path) -> Series:
    path = Path(path)
    try:
        if path.stat().st_size > MAX_SERIES_BYTES:
            raise NwayError('PT-NWAY-LIMIT', f'{path.name} exceeds {MAX_SERIES_BYTES} bytes')
        text = path.read_text(encoding='utf-8')
        strict_json(text)  # rejects duplicate keys and non-finite constants before validation
        return Series.model_validate_json(text)
    except NwayError:
        raise
    except (OSError, UnicodeError, ValueError) as exc:
        raise NwayError('PT-NWAY-STORAGE', f'{path.name} is not a valid nway/1 series: {exc}') from None


@dataclass(frozen=True)
class Staleness:
    pairs: frozenset[int]  # from_ordinal of each adjacent pair whose project changed
    direct: bool
    reasons: tuple[str, ...]
    chains: frozenset[str] = frozenset()  # ids of chains that are out of date by themselves, whatever their pairs say

    def chain_stale(self, chain: Chain, last: int) -> bool:
        """Whether a stale pair touches one of the chain's builds: its hops come from the pairs inside, and where it
        starts or stops, with the event or gap there, from the pair before and the pair after."""
        first, end = chain.nodes[0].ordinal, chain.nodes[-1].ordinal
        if chain.chain_id in self.chains:
            return True
        if any(first - 1 <= pair <= end for pair in self.pairs):
            return True
        return self.direct and first == 0 and end == last


def _read_the_same_before(path: Path, project: ComparisonProject) -> bool:
    """Whether the reader of files without `raw_reader` provably gave this pair the relations it has today: there is no
    raw table, or the document names its inputs in the project's order and the relation-group rule drops nothing. An
    order that is not known proves nothing."""
    matches, orientation, _ = _recorded_matches(path, project)
    return matches is None or (orientation == 'forward' and not entry_rule_differs(matches, project))


def _revert_on_unchanged_hop(chain: Chain) -> bool:
    """A `reverted` event at a build that an unchanged hop leads to. Only a version that counted a build without
    stored code as a change wrote one, and there the code did not go back."""
    first = chain.nodes[0].ordinal
    return any(e.kind == 'reverted' and 0 < e.ordinal - first <= len(chain.edges)
               and chain.edges[e.ordinal - first - 1].category == 'unchanged' for e in chain.events)


def staleness(series: Series, series_path: Path, cancel: threading.Event | None = None) -> Staleness:
    """What changed since the series was made. A file without `raw_reader` has the raw output of every pair read again,
    which takes seconds for a large one, so `cancel` is checked before each pair (`PT-NWAY-CANCEL`)."""
    root = Path(series_path).resolve().parent
    hashes = [b.artifact_sha256 for b in series.builds]
    stale, direct, reasons = set(), False, []
    refs = [*series.pair_projects, *([series.direct_project] if series.direct_project else [])]
    for ref in refs:
        if cancel is not None and cancel.is_set():
            raise NwayError('PT-NWAY-CANCEL', 'loading the series was cancelled')
        label = f'pair {ref.from_ordinal}→{ref.to_ordinal}'
        reason = None
        try:
            target = (root / ref.path).resolve()
            available = target.is_relative_to(root) and (target / PROJECT_FILE).is_file()
        except (OSError, RuntimeError, ValueError):
            target, available = None, False
            reason = f'{label}: project path cannot be read'
        if not available:
            reason = reason or f'{label}: project {ref.path} is missing'
        else:
            try:
                project = read_project(target)
                validate_pair(project, hashes[ref.from_ordinal], hashes[ref.to_ordinal])
                if project.id != ref.project_id:
                    reason = f'{label}: a different project now occupies {ref.path}'
                elif (project.revision, current_run_id(project)) != (ref.revision, ref.run_id):
                    reason = f'{label}: project changed (revision {ref.revision}→{project.revision})'
                elif series.raw_reader is None and not _read_the_same_before(target, project):
                    reason = (f'{label}: computed by an older reader of the raw matches; its unchanged hops '
                              'and events may be wrong or missing')
            except NwayError as exc:
                reason = f'{label}: {str(exc).removeprefix("PT-NWAY-PAIR: ")}'
            except (ValueError, OSError, sqlite3.Error):
                reason = f'{label}: project cannot be read'
        if reason:
            reasons.append(reason)
            if series.direct_project is ref:
                direct = True
            else:
                stale.add(ref.from_ordinal)
    wrong = frozenset(c.chain_id for c in series.chains if _revert_on_unchanged_hop(c))
    if wrong:
        reasons.append(f'series file: an older version wrote a wrong \'reverted\' event in {len(wrong)} chain(s); '
                       'the hop it stands on is unchanged')
    return Staleness(frozenset(stale), direct, tuple(reasons), wrong)
