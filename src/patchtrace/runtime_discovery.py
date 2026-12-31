"""Read-only bounded discovery of already-installed analysis runtimes.

Discovery does not execute Python, Ghidra, Java, pip or files from the input
directories. Runtime compatibility is checked separately by backend.diagnose.

Precedence of candidates (BUNDLE plan 7.6): explicit user setting (environment hint) > the
bundle next to the executable > a per-user installed runtime > any other discovered tool.
"""
from __future__ import annotations

import os
import shutil
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from itertools import islice
from pathlib import Path

from .backend_bundle import (
    BundleError,
    BundleProblem,
    BundleRef,
    _default_exe_dir,
    find_bundled_runtime,
    verify_bundle,
)

MAX_CHILDREN_PER_ROOT = 64
EXTRACT_AGAIN = 'extract the complete ZIP again'
JAVA = 'java.exe' if os.name == 'nt' else 'java'
# How a child gets its Java besides PATH: PyGhidra prefers the first, Ghidra looks at the second, and the
# restricted child environment also keeps the third.
JAVA_VARIABLES = ('JAVA_HOME_OVERRIDE', 'JAVA_HOME', 'JDK_HOME')


@dataclass(frozen=True)
class RuntimeCandidates:
    python_executables: tuple[Path, ...]
    ghidra_roots: tuple[Path, ...]
    # SPEC-29 §8: pre-fill only. Never found via PATH, never executed here; the BinDiff probe decides.
    bindiff_executables: tuple[Path, ...] = ()
    # BUNDLE B7: ``<exe dir>/backend`` when present (even if unusable, so callers can report why).
    bundle_roots: tuple[Path, ...] = ()


@dataclass(frozen=True)
class BundleStatus:
    """Result of the fast check of the bundle next to the executable (no process is started)."""
    ref: BundleRef | None
    problems: tuple[BundleProblem, ...] = ()
    files: int = 0
    bytes: int = 0
    runtime_id: str = ''
    # The environment variable that leads to the bundle, when none of the configured paths does.
    java_from: str = ''

    @property
    def ok(self) -> bool:
        return not self.problems

    @property
    def code(self) -> str:
        return self.problems[0].code if self.problems else ''

    def line(self) -> str:
        """The diagnose line: ``Bundled runtime <id>: fast check ok`` or the first PT-BUNDLE problem."""
        if self.ok:
            return f'Bundled runtime {self.runtime_id}: fast check ok'
        via = f' ({self.java_from} leads to the Java of the bundled runtime)' if self.java_from else ''
        return f'{self.problems[0]}{via} - {EXTRACT_AGAIN}'


_NO_BUNDLE = BundleStatus(None, (BundleProblem('PT-BUNDLE-MISSING', 'no bundled runtime at this location'),))


def bundle_work_dir(environ: Mapping[str, str] | None = None) -> Path:
    """Per-user writable work directory for the bundled runtime (never inside the install dir)."""
    env = os.environ if environ is None else environ
    if os.name == 'nt':
        base = Path(env['LOCALAPPDATA']) if env.get('LOCALAPPDATA') else Path.home() / 'AppData' / 'Local'
        return base / 'PatchTrace' / 'work'
    state = env.get('XDG_STATE_HOME')
    base = Path(state) if state and Path(state).is_absolute() else Path(env.get('HOME') or Path.home()) / '.local' / 'state'
    return base / 'patchtrace' / 'work'


def check_bundle(exe_dir: Path | None = None, environ: Mapping[str, str] | None = None, *,
                 cancel=None, host: str | None = None) -> BundleStatus | None:
    """Fast-check the bundle next to the executable; None when there is no ``backend`` directory.

    Blocking filesystem walk: call from a worker thread in the desktop. BundleCancelled propagates.
    """
    env = os.environ if environ is None else environ
    try:
        ref = find_bundled_runtime(exe_dir, env, host=host)
    except BundleError as exc:
        return BundleStatus(None, (BundleProblem(exc.code, str(exc).partition(': ')[2] or 'backend'),))
    if ref is None:
        return None
    report = verify_bundle(ref, mode='fast', cancel=cancel)
    return BundleStatus(ref, report.problems, report.checked, report.bytes, ref.runtime_id)


def _plain_form(path: str) -> str:
    """An absolute Windows path without the prefix of the extended-length form, which names the same file."""
    for prefix, plain in (('\\\\?\\UNC\\', '\\\\'), ('\\\\?\\', '')):
        if path[:len(prefix)].upper() == prefix:
            return plain + path[len(prefix):]
    return path


def _same_path(left: str, right: Path) -> bool:
    try:
        old, new = (os.path.normcase(_plain_form(str(path.resolve()))) for path in (Path(left), right))
        return old == new
    except (OSError, RuntimeError):
        return False


def _in_backend(path: str, environ: Mapping[str, str]) -> bool:
    """Whether ``path`` lies in ``<exe dir>/backend``, as written or resolved."""
    base = _default_exe_dir(environ)
    if base is None or not path:
        return False
    try:
        for spell in (os.path.abspath, os.path.realpath):
            root, own = (os.path.normcase(_plain_form(spell(at))) for at in (os.path.join(base, 'backend'), path))
            if own.startswith(root + os.sep):
                return True
    except (OSError, ValueError):
        pass  # no usable path: nothing can be started from it
    return False


def _runtime_paths(config) -> tuple[str, ...]:
    """The runtime paths that ``config`` names; empty ones are left out."""
    named = (config.python_executable, config.ghidra_dir, config.java_home)
    return tuple(str(path) for path in named if path and isinstance(path, str | os.PathLike))


def _java_programs(child_env: Mapping[str, str]) -> Iterator[tuple[str, str]]:
    """(variable, program) for every Java that a child with the environment ``child_env`` is led to."""
    env = {name.upper(): value for name, value in child_env.items()} if os.name == 'nt' else child_env
    for name in JAVA_VARIABLES:
        if home := env.get(name):
            program = os.path.join(home, 'bin', JAVA)
            if os.path.isfile(program):
                yield name, program
    if program := shutil.which('java', path=env.get('PATH', '')):
        yield 'PATH', program


def check_used_bundle(paths: Iterable[str | os.PathLike | None], child_env: Mapping[str, str],
                      cancel=None) -> BundleStatus | None:
    """Fast-check the bundle next to the executable when a child would use a part of it; None when it would not.

    ``paths`` are the runtime paths that the child is given, ``child_env`` its environment: the Java that
    JAVA_HOME or PATH leads to counts as well. This is the one place that decides whether a runtime is the
    bundle's; every start goes through it or through ``check_configured_bundle``. Blocking filesystem walk.
    """
    if _default_exe_dir(os.environ) is None:
        return None
    java_from = ''
    if not any(_in_backend(os.fspath(path), os.environ) for path in paths if path):
        java_from = next((name for name, java in _java_programs(child_env) if _in_backend(java, os.environ)), '')
        if not java_from:
            return None
    return replace(check_bundle(cancel=cancel) or _NO_BUNDLE, java_from=java_from)


def bundle_config(config, environ: Mapping[str, str] | None = None, work_dir: Path | None = None):
    """``config`` (a BackendConfig) switched to the isolated bundle mode when it points at the bundle.

    Applies when every runtime path of ``config`` is empty (first launch) or already equals the
    bundle's own path (Setup pre-fills them). A different explicit path always wins and the config is
    returned untouched. The profile's raw-cache opt-in (``cache_dir``) is preserved. Reads the manifest
    only; the fast file check runs where the analysis starts (``require_bundle_ok``, in a worker).

    When the bundle cannot be used (damaged or missing manifest, linked folder) and the saved paths point
    into it, the config stays in bundle mode and carries the error, so validation and the run refuse it.
    """
    import dataclasses

    from .backend_bundle import bundle_backend_kwargs
    env = os.environ if environ is None else environ
    given = (config.python_executable, config.ghidra_dir, config.java_home)
    try:
        ref = find_bundled_runtime(None, env)
        if ref is None:
            return config
        mine = (ref.python, ref.ghidra, ref.java_home)
        if not all(not g or _same_path(g, m) for g, m in zip(given, mine, strict=True)):
            return config
        kwargs = bundle_backend_kwargs(ref, work_dir or bundle_work_dir(environ))
    except BundleError as exc:
        saved = _runtime_paths(config)
        if not saved or not all(_in_backend(path, env) for path in saved):
            return config
        return dataclasses.replace(config, bundle=True, restrict_env=True,
                                   bundle_policy_error=f'{exc} - {EXTRACT_AGAIN}')
    kwargs.pop('cache_dir', None)
    return dataclasses.replace(config, **kwargs)


def missing_runtime_text(config, default: str) -> str:
    """Why ``config`` lacks a runtime path: the bundle next to the executable that cannot be used, else ``default``.
    The bundle is not the reason when another path of ``config`` lies outside it: it is not used then. Reads the
    manifest only."""
    if not all(_in_backend(path, os.environ) for path in _runtime_paths(config)):
        return default
    try:
        find_bundled_runtime()
    except BundleError as exc:
        return f'{exc} - {EXTRACT_AGAIN}'
    return default


def exclude_bundle(found: RuntimeCandidates) -> RuntimeCandidates:
    """``found`` without candidates inside a bundle root (an unusable bundle must not be offered)."""
    import dataclasses
    roots = [os.path.normcase(str(root.resolve())) for root in found.bundle_roots]

    def outside(path: Path) -> bool:
        text = os.path.normcase(str(path))
        return not any(text == root or text.startswith(root + os.sep) for root in roots)

    return dataclasses.replace(found, python_executables=tuple(filter(outside, found.python_executables)),
                               ghidra_roots=tuple(filter(outside, found.ghidra_roots)))


def _child_env(config) -> Mapping[str, str]:
    """The environment that the backend builds for its child; this process's own when ``config`` is invalid."""
    from .backend import _environment
    try:
        return _environment(config)
    except (OSError, RuntimeError, TypeError, ValueError):
        return os.environ


def check_configured_bundle(config, cancel=None) -> BundleStatus | None:
    """Fast-check the bundle that a run with ``config`` (a BackendConfig) would start; None when there is none.

    That is the bundle of a bundle config, and for any other config the one next to the executable when a path
    of it or the Java of its environment lies there (``check_used_bundle``). A config without any path can start
    nothing; a damaged bundle is reported for it too, because it is the reason why it has none. Walks the bundle:
    call it in a worker thread.
    """
    if error := getattr(config, 'bundle_policy_error', ''):
        code, _, problem = error.removesuffix(f' - {EXTRACT_AGAIN}').partition(': ')
        return BundleStatus(None, (BundleProblem(code, problem),))
    if getattr(config, 'bundle', False):
        try:  # config.ghidra_dir is <exe dir>/backend/payload/ghidra, as written: a link can lead to another bundle,
            # and `link/..` in the exe dir to the folder that the operating system takes, not the text
            exe_dir = Path(config.ghidra_dir).absolute().parents[2]
        except (OSError, RuntimeError, IndexError):
            return _NO_BUNDLE
        return check_bundle(exe_dir, cancel=cancel) or _NO_BUNDLE
    if paths := _runtime_paths(config):
        return check_used_bundle(paths, _child_env(config), cancel)
    status = check_bundle(cancel=cancel)
    return None if status is None or status.ok else status


def _refuse(status: BundleStatus | None) -> None:
    if status is not None and not status.ok:
        raise ValueError(status.line())


def require_bundle_ok(config, cancel=None) -> None:
    """Raise ValueError with the PT-BUNDLE line when a run with ``config`` would start a damaged bundle."""
    _refuse(check_configured_bundle(config, cancel))


def require_paths_ok(paths: Iterable[str | os.PathLike | None], child_env: Mapping[str, str], cancel=None) -> None:
    """``require_bundle_ok`` for a child that gets plain paths and an environment instead of a BackendConfig."""
    _refuse(check_used_bundle(paths, child_env, cancel))


def _safe_file(path: Path) -> Path | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.parent.is_symlink():
            return None
        return path.resolve()
    except (OSError, RuntimeError):
        return None


def _safe_ghidra(path: Path) -> Path | None:
    try:
        if path.is_symlink() or not path.is_dir():
            return None
        marker = path / 'Ghidra' / 'application.properties'
        if (marker.is_symlink() or marker.parent.is_symlink()
                or not marker.is_file()):
            return None
        return path.resolve()
    except (OSError, RuntimeError):
        return None


def _children(root: Path, prefix: str = ''):
    """Inspect at most one bounded level, without following directory symlinks.

    The name filter runs before the bound, so a crowded root such as Program
    Files cannot push a ghidra_* directory past the first 64 directories.
    """
    try:
        if root.is_symlink() or not root.is_dir():
            return ()
        with os.scandir(root) as entries:
            return tuple(
                Path(entry.path) for entry in islice(
                    (entry for entry in entries if entry.name.casefold().startswith(prefix)
                     and entry.is_dir(follow_symlinks=False)),
                    MAX_CHILDREN_PER_ROOT
                )
            )
    except (OSError, RuntimeError):
        return ()


def _bindiff_candidates(env: Mapping[str, str], system_paths: Sequence[Path] | None) -> tuple[set[Path], ...]:
    """Precedence tiers (explicit hint, per-user runtimes, other installs; BinDiff is never bundled): fixed
    install locations plus one bounded `bindiff*` level under PatchTrace runtime dirs; regular, non-symlink
    files only (so a probable `/usr/bin/bindiff` symlink is intentionally not discovered)."""
    explicit: set[Path] = set()
    user: set[Path] = set()
    other: set[Path] = set()

    def add(tier: set[Path], candidate: Path) -> None:
        if (resolved := _safe_file(candidate)) is not None:
            tier.add(resolved)

    if env.get('PATCHTRACE_BINDIFF'):
        add(explicit, Path(env['PATCHTRACE_BINDIFF']))
    if system_paths is None:
        system_paths = []
        if env.get('PROGRAMFILES'):
            system_paths.append(Path(env['PROGRAMFILES']) / 'BinDiff' / 'bin' / 'bindiff.exe')
        if os.name != 'nt':
            system_paths.append(Path('/opt/bindiff/bin/bindiff'))
    for path in system_paths:
        add(other, Path(path))
    runtime_roots = []
    if env.get('LOCALAPPDATA'):
        runtime_roots.append((Path(env['LOCALAPPDATA']) / 'PatchTrace' / 'runtimes', 'bindiff.exe'))
    if env.get('HOME'):
        runtime_roots.append((Path(env['HOME']) / '.local' / 'share' / 'patchtrace' / 'runtimes', 'bindiff'))
    for root, name in runtime_roots:
        for child in _children(root, 'bindiff'):
            add(user, child / 'bin' / name)
    return explicit, user, other


def _bundle_root(env: Mapping[str, str], exe_dir: Path | None) -> Path | None:
    base = Path(exe_dir) if exe_dir is not None else _default_exe_dir(env)
    if base is None:
        return None
    root = base / 'backend'
    return root if os.path.lexists(root) else None


def _ordered(*tiers) -> tuple[Path, ...]:
    """Concatenate precedence tiers (each sorted internally), dropping repeats of a higher tier."""
    seen: set[str] = set()
    result: list[Path] = []
    for tier in tiers:
        for path in sorted(tier, key=lambda p: os.path.normcase(str(p))):
            key = os.path.normcase(str(path))
            if key not in seen:
                seen.add(key)
                result.append(path)
    return tuple(result)


def discover_local_runtimes(
    environ: Mapping[str, str] | None = None,
    search_roots: Sequence[Path] = (),
    bindiff_system_paths: Sequence[Path] | None = None,
    bundle_exe_dir: Path | None = None,
) -> RuntimeCandidates:
    """Find existing tools without execution, downloads or disk mutation.

    Environment and roots are injectable for tests and portable deployments.
    A discovered candidate is *not* a verified runtime; diagnosis is required.
    Candidate order is the documented precedence: explicit hint, bundle, per-user, other.
    """
    env = os.environ if environ is None else environ
    tiers: dict[str, dict[str, set[Path]]] = {
        kind: {tier: set() for tier in ('explicit', 'bundle', 'user', 'other')} for kind in ('python', 'ghidra')}

    def add_python(candidate: Path, tier: str = 'other') -> None:
        found = _safe_file(candidate)
        if found is not None:
            tiers['python'][tier].add(found)

    def add_ghidra(candidate: Path, tier: str = 'other') -> None:
        found = _safe_ghidra(candidate)
        if found is not None:
            tiers['ghidra'][tier].add(found)

    explicit_python = env.get('PATCHTRACE_BACKEND_PYTHON')
    if explicit_python:
        add_python(Path(explicit_python), 'explicit')
    explicit_ghidra = env.get('GHIDRA_INSTALL_DIR')
    if explicit_ghidra:
        add_ghidra(Path(explicit_ghidra), 'explicit')

    bundle_roots: tuple[Path, ...] = ()
    if (bundle_root := _bundle_root(env, bundle_exe_dir)) is not None:
        bundle_roots = (bundle_root,)
        try:
            ref = find_bundled_runtime(bundle_root.parent, env)
        except BundleError:
            ref = None  # the Setup dialog reports the PT-BUNDLE code from bundle_roots
        if ref is not None:
            add_python(ref.python, 'bundle')
            add_ghidra(ref.ghidra, 'bundle')

    local = Path(env['LOCALAPPDATA']) if env.get('LOCALAPPDATA') else None
    if local is not None:
        add_python(local / 'PatchTrace-backend' / 'Scripts' / 'python.exe', 'user')
        runtimes = local / 'PatchTrace' / 'runtimes'
        for child in _children(runtimes):
            for relative in ('Scripts/python.exe', 'backend/Scripts/python.exe',
                             'python/Scripts/python.exe', 'payload/python/python.exe'):
                add_python(child / relative, 'user')
            add_ghidra(child, 'user')
            add_ghidra(child / 'payload' / 'ghidra', 'user')
            for subdir in _children(child, 'ghidra_'):
                add_ghidra(subdir, 'user')
    if env.get('HOME') and os.name != 'nt':
        for child in _children(Path(env['HOME']) / '.local' / 'share' / 'patchtrace' / 'runtimes'):
            add_python(child / 'payload' / 'python' / 'bin' / 'python3', 'user')
            add_ghidra(child / 'payload' / 'ghidra', 'user')

    roots = list(Path(root) for root in search_roots)
    if env.get('USERPROFILE'):
        roots.append(Path(env['USERPROFILE']) / 'Downloads')
    if env.get('PROGRAMFILES'):
        roots.append(Path(env['PROGRAMFILES']))
    if os.name == 'nt' and env.get('SYSTEMDRIVE'):
        roots.append(Path(env['SYSTEMDRIVE'] + os.sep) / 'Tools')

    for root in roots:
        add_ghidra(root)
        for child in _children(root, 'ghidra_'):
            add_ghidra(child)

    # A Windows filesystem may match two aliases with different case.
    order = ('explicit', 'bundle', 'user', 'other')
    return RuntimeCandidates(
        python_executables=_ordered(*(tiers['python'][t] for t in order)),
        ghidra_roots=_ordered(*(tiers['ghidra'][t] for t in order)),
        bindiff_executables=_ordered(*_bindiff_candidates(env, bindiff_system_paths)),
        bundle_roots=bundle_roots,
    )
