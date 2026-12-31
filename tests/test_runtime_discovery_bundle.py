"""BUNDLE B7: discovery precedence, fast bundle check, config fallback and the diagnose line.

Hermetic: tiny synthetic payloads only (never evidence about a real Ghidra/JDK/Python payload).
"""
from __future__ import annotations

import dataclasses
import os
import sys
from pathlib import Path

import pytest
from test_backend_bundle import make_bundle

from patchtrace import backend
from patchtrace.backend import BackendConfig, diagnose, interpreter
from patchtrace.backend_bundle import find_bundled_runtime
from patchtrace.runtime_discovery import (
    RuntimeCandidates,
    _plain_form,
    bundle_config,
    bundle_work_dir,
    check_bundle,
    discover_local_runtimes,
    exclude_bundle,
    require_bundle_ok,
)

HOST = 'windows' if os.name == 'nt' else 'linux'
PROBE = {'python': '3.12.0', 'ghidriff': 'fake-test-only', 'pyghidra': '3.0.2', 'available': True}


def make_ghidra(root: Path) -> Path:
    (root / 'Ghidra').mkdir(parents=True)
    (root / 'Ghidra' / 'application.properties').write_text('application.version=12.0.4')
    return root


@pytest.fixture
def exe(tmp_path):
    directory = tmp_path / 'App Dir é'
    directory.mkdir()
    make_bundle(directory, HOST)
    return directory


def env_for(exe: Path, **extra) -> dict:
    return {'PATCHTRACE_BUNDLE_DIR': str(exe), **extra}


def symlink_or_skip(link: Path, target: Path):
    try:                                        # on Windows a link of the other kind leads nowhere
        os.symlink(target, link, target_is_directory=target.is_dir())
    except (OSError, NotImplementedError):
        pytest.skip('symlinks unavailable on this platform or account')


# ---- discovery precedence ---------------------------------------------------------------

def test_candidates_default_keeps_old_callers():
    assert RuntimeCandidates((), ()).bundle_roots == ()
    assert discover_local_runtimes({}).bundle_roots == ()


def test_precedence_explicit_then_bundle_then_user_then_other(tmp_path, exe):
    explicit_py = tmp_path / 'explicit' / 'python-explicit'
    explicit_py.parent.mkdir()
    explicit_py.write_bytes(b'x')
    explicit_ghidra = make_ghidra(tmp_path / 'explicit-ghidra')
    home, local = tmp_path / 'home', tmp_path / 'local'
    if os.name == 'nt':
        user_py = local / 'PatchTrace/runtimes/r1/payload/python/python.exe'
        user_ghidra = make_ghidra(local / 'PatchTrace/runtimes/r1/payload/ghidra')
    else:
        user_py = home / '.local/share/patchtrace/runtimes/r1/payload/python/bin/python3'
        user_ghidra = make_ghidra(home / '.local/share/patchtrace/runtimes/r1/payload/ghidra')
    user_py.parent.mkdir(parents=True)
    user_py.write_bytes(b'x')
    other = make_ghidra(tmp_path / 'tools' / 'ghidra_11.0_PUBLIC')
    env = env_for(exe, PATCHTRACE_BACKEND_PYTHON=str(explicit_py), GHIDRA_INSTALL_DIR=str(explicit_ghidra),
                  HOME=str(home), LOCALAPPDATA=str(local))
    found = discover_local_runtimes(env, search_roots=[tmp_path / 'tools'])
    ref = find_bundled_runtime(exe, host=HOST)
    assert found.python_executables == tuple(p.resolve() for p in (explicit_py, ref.python, user_py))
    assert found.ghidra_roots == tuple(p.resolve() for p in (explicit_ghidra, ref.ghidra, user_ghidra, other))
    assert found.bundle_roots == (exe / 'backend',)


def test_bundle_alone_is_discovered_without_execution(exe, monkeypatch):
    monkeypatch.setattr('subprocess.run', lambda *a, **k: pytest.fail('must not execute tools'))
    found = discover_local_runtimes(env_for(exe))
    ref = find_bundled_runtime(exe, host=HOST)
    assert found.python_executables == (ref.python.resolve(),)
    assert found.ghidra_roots == (ref.ghidra.resolve(),)


def test_exclude_bundle_drops_only_candidates_inside_the_bundle(tmp_path, exe):
    other = make_ghidra(tmp_path / 'tools' / 'ghidra_11.0_PUBLIC')
    found = discover_local_runtimes(env_for(exe), search_roots=[tmp_path / 'tools'])
    assert len(found.ghidra_roots) == 2 and len(found.python_executables) == 1
    kept = exclude_bundle(found)
    assert kept.ghidra_roots == (other.resolve(),) and kept.python_executables == ()
    assert kept.bundle_roots == found.bundle_roots


def test_explicit_bundle_exe_dir_argument(exe):
    found = discover_local_runtimes({}, bundle_exe_dir=exe)
    assert found.bundle_roots == (exe / 'backend',) and len(found.python_executables) == 1


@pytest.mark.parametrize('breakage', ['no-manifest', 'bad-json'])
def test_unusable_bundle_is_reported_but_never_offered(exe, breakage):
    manifest = exe / 'backend' / 'manifest.json'
    if breakage == 'no-manifest':
        manifest.unlink()
    else:
        manifest.write_text('{not json', encoding='utf-8')
    found = discover_local_runtimes(env_for(exe))
    assert found.bundle_roots == (exe / 'backend',)
    assert not found.python_executables and not found.ghidra_roots
    status = check_bundle(exe)
    assert status.ref is None and not status.ok
    assert status.code == ('PT-BUNDLE-MISSING' if breakage == 'no-manifest' else 'PT-BUNDLE-MANIFEST')
    assert status.line().startswith(status.code) and status.line().endswith('extract the complete ZIP again')


def test_symlinked_backend_dir_is_refused(tmp_path):
    real = tmp_path / 'real'
    real.mkdir()
    make_bundle(real, HOST)
    exe = tmp_path / 'exe'
    exe.mkdir()
    symlink_or_skip(exe / 'backend', real / 'backend')
    assert check_bundle(exe).code == 'PT-BUNDLE-LINK'
    assert not discover_local_runtimes({}, bundle_exe_dir=exe).python_executables


# ---- check_bundle ------------------------------------------------------------------------

def test_check_none_without_backend_dir(tmp_path):
    assert check_bundle(tmp_path) is None


def test_check_ok_line_and_counts(exe):
    status = check_bundle(exe)
    assert status.ok and status.code == '' and status.files == 5 and status.bytes > 0
    assert status.line() == f'Bundled runtime {status.ref.runtime_id}: fast check ok'


@pytest.mark.parametrize('damage, code', [('extra', 'PT-BUNDLE-EXTRA'), ('size', 'PT-BUNDLE-SIZE'),
                                          ('missing', 'PT-BUNDLE-MISSING')])
def test_check_reports_pt_bundle_problem(exe, damage, code):
    payload = exe / 'backend' / 'payload'
    if damage == 'extra':
        (payload / 'surprise.txt').write_bytes(b'x')
    elif damage == 'size':
        (payload / 'ghidra/docs/a.txt').write_bytes(b'short')
    else:
        (payload / 'ghidra/docs/a.txt').unlink()
    status = check_bundle(exe)
    assert status.code == code and status.line().startswith(code + ':')
    assert 'extract the complete ZIP again' in status.line()


# ---- work dir ----------------------------------------------------------------------------

@pytest.mark.skipif(os.name == 'nt', reason='POSIX state directory')
@pytest.mark.parametrize('env, expected', [
    ({'XDG_STATE_HOME': '/state', 'HOME': '/h'}, '/state/patchtrace/work'),
    ({'HOME': '/h'}, '/h/.local/state/patchtrace/work'),
    ({'XDG_STATE_HOME': 'relative', 'HOME': '/h'}, '/h/.local/state/patchtrace/work')],
    ids=['xdg', 'home', 'relative-xdg-ignored'])
def test_work_dir_posix(env, expected):
    assert bundle_work_dir(env) == Path(expected)


@pytest.mark.skipif(os.name != 'nt', reason='Windows local app data')
def test_work_dir_windows():
    assert bundle_work_dir({'LOCALAPPDATA': r'C:\Users\a\AppData\Local'}) == Path(
        r'C:\Users\a\AppData\Local\PatchTrace\work')


# ---- bundle_config -----------------------------------------------------------------------

def test_config_fallback_on_empty_paths_keeps_other_settings(exe, tmp_path):
    ref = find_bundled_runtime(exe, host=HOST)
    base = BackendConfig('', '', timeout_seconds=99, allow_symbol_downloads=True, cache_dir='/profile/cache')
    config = bundle_config(base, env_for(exe), tmp_path / 'work')
    assert config.bundle and config.restrict_env
    assert config.python_executable == str(ref.python) and config.ghidra_dir == str(ref.ghidra)
    assert config.java_home == str(ref.java_home)
    assert config.timeout_seconds == 99 and config.allow_symbol_downloads is True
    assert config.cache_dir == '/profile/cache'  # raw reuse stays opt-in via the profile
    assert base.bundle is False  # input untouched


def test_config_without_profile_cache_has_no_cache(exe, tmp_path):
    config = bundle_config(BackendConfig('', ''), env_for(exe), tmp_path / 'work')
    assert config.bundle and config.cache_dir == ''


def test_config_saved_paths_win(exe, tmp_path):
    saved = BackendConfig('/my/python', '/my/ghidra')
    assert bundle_config(saved, env_for(exe), tmp_path / 'work') is saved
    mixed = BackendConfig('', '/my/ghidra')
    assert bundle_config(mixed, env_for(exe), tmp_path / 'work') is mixed


def test_config_with_prefilled_bundle_paths_stays_isolated(exe, tmp_path):
    ref = find_bundled_runtime(exe, host=HOST)
    prefilled = BackendConfig(str(ref.python), str(ref.ghidra), java_home=str(ref.java_home))
    assert bundle_config(prefilled, env_for(exe), tmp_path / 'work').bundle is True


def test_config_unchanged_without_or_with_broken_bundle(exe, tmp_path):
    empty = BackendConfig('', '')
    assert bundle_config(empty, {}, tmp_path / 'w') is empty
    (exe / 'backend' / 'manifest.json').write_text('{', encoding='utf-8')
    assert bundle_config(empty, env_for(exe), tmp_path / 'w') is empty


def saved_bundle_paths(exe, **extra):
    ref = find_bundled_runtime(exe, host=HOST)
    return BackendConfig(str(ref.python), str(ref.ghidra), java_home=str(ref.java_home), **extra)


@pytest.mark.parametrize(('damage', 'code'), [('cut', 'PT-BUNDLE-MANIFEST'), ('missing', 'PT-BUNDLE-MISSING'),
                                              ('link', 'PT-BUNDLE-LINK')])
def test_saved_bundle_paths_with_an_unusable_bundle_block(exe, tmp_path, damage, code):
    saved = saved_bundle_paths(exe, restrict_env=False)
    manifest = exe / 'backend' / 'manifest.json'
    if damage == 'cut':
        manifest.write_text('{', encoding='utf-8')
    elif damage == 'missing':
        manifest.unlink()
    else:
        moved = tmp_path / 'moved'
        (exe / 'backend').rename(moved)
        symlink_or_skip(exe / 'backend', moved)
    config = bundle_config(saved, env_for(exe), tmp_path / 'work')
    assert config.bundle and config.restrict_env
    with pytest.raises(ValueError, match=rf'^{code}: .*extract the complete ZIP again'):
        require_bundle_ok(config)
    assert any(line.startswith(code) for line in diagnose(config))


def test_one_saved_bundle_path_with_a_broken_manifest_adds_no_work_dir_claim(exe, tmp_path):
    saved = BackendConfig(saved_bundle_paths(exe).python_executable, '')
    (exe / 'backend' / 'manifest.json').unlink()
    lines = diagnose(bundle_config(saved, env_for(exe), tmp_path / 'work'))
    assert any(line.startswith('PT-BUNDLE-MISSING') for line in lines)
    assert not any('PT-BUNDLE-WORKDIR' in line for line in lines)


def test_external_path_with_a_broken_bundle_still_wins(exe, tmp_path):
    saved = dataclasses.replace(saved_bundle_paths(exe), ghidra_dir=str(tmp_path / 'own-ghidra'))
    (exe / 'backend' / 'manifest.json').unlink()
    assert bundle_config(saved, env_for(exe), tmp_path / 'work') is saved


def test_config_rejects_work_dir_inside_install(exe):
    empty = BackendConfig('', '')
    assert bundle_config(empty, env_for(exe), exe / 'backend' / 'work') is empty


# ---- require_bundle_ok ----------------------------------------------------------------------

def bundle_cfg(exe, tmp_path):
    return bundle_config(BackendConfig('', ''), env_for(exe), tmp_path / 'work')


def test_require_ok_noop_for_non_bundle_and_ok_bundle(exe, tmp_path):
    require_bundle_ok(BackendConfig('/p', '/g'))
    require_bundle_ok(bundle_cfg(exe, tmp_path))


def test_require_blocks_with_pt_bundle_line(exe, tmp_path):
    config = bundle_cfg(exe, tmp_path)
    (exe / 'backend' / 'payload' / 'surprise.txt').write_bytes(b'x')
    with pytest.raises(ValueError, match=r'^PT-BUNDLE-EXTRA: .*extract the complete ZIP again'):
        require_bundle_ok(config)


def test_require_names_the_way_out_of_a_refused_runtime_policy(exe, tmp_path):
    (exe / 'backend' / 'payload' / 'config').mkdir()
    (exe / 'backend' / 'payload' / 'config' / 'runtime-policy.json').write_text('{}', encoding='utf-8')
    line = r'^PT-BUNDLE-MANIFEST: runtime-policy.json .* - extract the complete ZIP again$'
    with pytest.raises(ValueError, match=line):
        require_bundle_ok(bundle_cfg(exe, tmp_path))


@pytest.mark.parametrize('ghidra', ['/ghidra', '/a/ghidra', '/a/payload/ghidra'])
def test_require_names_the_missing_bundle_for_a_path_without_a_bundle_above_it(ghidra):
    """A path with fewer than three folders above it has no bundle root to look at."""
    with pytest.raises(ValueError, match=r'^PT-BUNDLE-MISSING: .*extract the complete ZIP again'):
        require_bundle_ok(BackendConfig('/p', ghidra, java_home='/j', bundle=True))


def one_bundle_path(exe, tmp_path, own):
    """A configuration of the person's own paths, except one that is the bundle's."""
    ref = find_bundled_runtime(exe, host=HOST)
    mine = {'python_executable': tmp_path / 'own-python', 'ghidra_dir': make_ghidra(tmp_path / 'own')}
    its = {'python_executable': ref.python, 'ghidra_dir': ref.ghidra, 'java_home': ref.java_home}
    return BackendConfig(**{name: str(path) for name, path in {**mine, own: its[own]}.items()})


@pytest.mark.parametrize('own', ['python_executable', 'ghidra_dir', 'java_home'])
def test_require_checks_the_bundle_also_when_only_one_path_is_the_bundles(exe, tmp_path, monkeypatch, own):
    """Its own paths win, but the one part of a damaged bundle among them is not started either."""
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    mixed = one_bundle_path(exe, tmp_path, own)
    assert bundle_config(mixed, work_dir=tmp_path / 'work') is mixed
    require_bundle_ok(mixed)
    (exe / 'backend' / 'payload' / 'ghidra' / 'docs' / 'a.txt').write_bytes(b'cut')
    with pytest.raises(ValueError, match='^PT-BUNDLE-SIZE: ghidra/docs/a.txt - extract the complete ZIP'):
        require_bundle_ok(mixed)
    require_bundle_ok(BackendConfig(str(tmp_path / 'own-python'), str(tmp_path / 'own')))   # not the bundle


def test_require_names_a_bundle_folder_that_is_gone(exe, tmp_path, monkeypatch):
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    saved = saved_bundle_paths(exe)
    (exe / 'backend').rename(tmp_path / 'elsewhere')
    config = bundle_config(saved, work_dir=tmp_path / 'work')
    with pytest.raises(ValueError, match=r'^PT-BUNDLE-MISSING: .*extract the complete ZIP again'):
        require_bundle_ok(config)
    require_bundle_ok(BackendConfig('', ''))      # no path and no folder: nothing says there was a bundle


@pytest.mark.parametrize(('damage', 'code'), [('cut', 'PT-BUNDLE-MANIFEST'),
                                              ('missing', 'PT-BUNDLE-MISSING')])
def test_require_names_the_unusable_bundle_when_no_path_is_saved(exe, tmp_path, monkeypatch, damage, code):
    """Without saved paths the bundle is the runtime, and its damage is why there is none."""
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    manifest = exe / 'backend' / 'manifest.json'
    manifest.write_text('{', encoding='utf-8') if damage == 'cut' else manifest.unlink()
    config = bundle_config(BackendConfig('', ''), work_dir=tmp_path / 'work')
    assert not config.python_executable
    with pytest.raises(ValueError, match=rf'^{code}: .*extract the complete ZIP again'):
        require_bundle_ok(config)


@pytest.mark.parametrize('damage', ['python', 'java', 'extra', 'none'])
def test_a_link_to_another_intact_bundle_does_not_answer_for_this_one(exe, tmp_path, monkeypatch, damage):
    """Two extracted packages that share one Ghidra folder: the Python and Java that start are this bundle's."""
    other = tmp_path / 'other'
    other.mkdir()
    make_bundle(other, HOST)
    ref = find_bundled_runtime(exe, host=HOST)
    ref.python.chmod(0o755)
    if damage == 'extra':
        (ref.python.parent / 'surprise.py').write_bytes(b'x')
    elif damage != 'none':
        {'python': ref.python, 'java': ref.java_home / 'bin' / JAVA}[damage].write_bytes(b'cut')
    ref.ghidra.rename(tmp_path / 'aside')
    symlink_or_skip(ref.ghidra, find_bundled_runtime(other, host=HOST).ghidra)
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    monkeypatch.setattr(backend, 'run_process', lambda *a, **k: pytest.fail('a process was started'))
    for config in (bundle_cfg(exe, tmp_path), bundle_config(saved_bundle_paths(exe), work_dir=tmp_path / 'work')):
        assert config.bundle
        with pytest.raises(ValueError, match=r'^PT-BUNDLE-LINK: ghidra - extract the complete ZIP again$'):
            require_bundle_ok(config)
        assert any(line.startswith('PT-BUNDLE-LINK: ghidra') for line in diagnose(config))


# ---- the Java that a run takes from the environment ------------------------------------------

JAVA = 'java.exe' if os.name == 'nt' else 'java'


def own_runtime(tmp_path, monkeypatch, **more) -> BackendConfig:
    """The person's own Python and Ghidra; the environment names no Java."""
    for name in ('JAVA_HOME', 'JDK_HOME', 'JAVA_HOME_OVERRIDE', 'PATCHTRACE_CHILD_ENV'):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / 'empty').mkdir()
    monkeypatch.setenv('PATH', str(tmp_path / 'empty'))
    python = tmp_path / 'own-python'
    python.write_bytes(b'')
    python.chmod(0o755)
    return BackendConfig(str(python), str(make_ghidra(tmp_path / 'own')), **more)


def java_home(root: Path) -> Path:
    (root / 'bin').mkdir(parents=True, exist_ok=True)
    (root / 'bin' / JAVA).write_bytes(b'')
    (root / 'bin' / JAVA).chmod(0o755)
    return root


def java_of_the_bundle(exe, tmp_path, monkeypatch, how) -> str:
    """The environment leads to the bundle's Java; returns the variable that does."""
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    home = find_bundled_runtime(exe, host=HOST).java_home
    (home / 'bin' / JAVA).chmod(0o755)
    if how == 'link on PATH':
        (tmp_path / 'links').mkdir()
        symlink_or_skip(tmp_path / 'links' / JAVA, home / 'bin' / JAVA)
        monkeypatch.setenv('PATH', str(tmp_path / 'links'))
        return 'PATH'
    if how == 'linked JAVA_HOME':
        symlink_or_skip(tmp_path / 'jdk-link', home)
        monkeypatch.setenv('JAVA_HOME', str(tmp_path / 'jdk-link'))
        return 'JAVA_HOME'
    monkeypatch.setenv(how, str(home / 'bin' if how == 'PATH' else home))
    return how


FROM_ENVIRONMENT = ('JAVA_HOME', 'JDK_HOME', 'PATH', 'link on PATH', 'linked JAVA_HOME')


def cut_file(exe):
    (exe / 'backend' / 'payload' / 'ghidra' / 'docs' / 'a.txt').write_bytes(b'cut')


@pytest.mark.parametrize('how', FROM_ENVIRONMENT)
def test_require_checks_the_bundle_when_the_environment_leads_to_its_java(exe, tmp_path, monkeypatch, how):
    """No path of the configuration is the bundle's, but the child would start its Java."""
    config = own_runtime(tmp_path, monkeypatch)
    name = java_of_the_bundle(exe, tmp_path, monkeypatch, how)
    require_bundle_ok(config)
    cut_file(exe)
    line = (rf'^PT-BUNDLE-SIZE: ghidra/docs/a.txt \({name} leads to the Java of the bundled runtime\)'
            ' - extract the complete ZIP again$')
    with pytest.raises(ValueError, match=line):
        require_bundle_ok(config)


def test_require_looks_at_the_java_that_the_child_gets_only(exe, tmp_path, monkeypatch):
    """A private Java home replaces the one of the environment, and a folder without a Java starts nothing."""
    config = own_runtime(tmp_path, monkeypatch, java_home=str(java_home(tmp_path / 'own-jdk')))
    java_of_the_bundle(exe, tmp_path, monkeypatch, 'JAVA_HOME')
    cut_file(exe)
    require_bundle_ok(config)
    without = dataclasses.replace(config, java_home='')
    with pytest.raises(ValueError, match='^PT-BUNDLE-SIZE'):
        require_bundle_ok(without)
    (find_bundled_runtime(exe, host=HOST).java_home / 'bin' / JAVA).unlink()
    require_bundle_ok(without)


def test_require_looks_at_a_java_override_that_an_inherited_environment_passes_on(exe, tmp_path, monkeypatch):
    """PyGhidra takes JAVA_HOME_OVERRIDE before anything else; the restricted environment drops it."""
    config = own_runtime(tmp_path, monkeypatch, java_home=str(java_home(tmp_path / 'own-jdk')))
    java_of_the_bundle(exe, tmp_path, monkeypatch, 'JAVA_HOME_OVERRIDE')
    cut_file(exe)
    require_bundle_ok(config)
    with pytest.raises(ValueError, match=r'\(JAVA_HOME_OVERRIDE leads to'):
        require_bundle_ok(dataclasses.replace(config, restrict_env=False))


def test_require_follows_a_private_java_home_that_links_to_the_bundles_java(exe, tmp_path, monkeypatch):
    config = own_runtime(tmp_path, monkeypatch, java_home=str(tmp_path / 'own-jdk'))
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    (tmp_path / 'own-jdk' / 'bin').mkdir(parents=True)
    symlink_or_skip(tmp_path / 'own-jdk' / 'bin' / JAVA,
                    find_bundled_runtime(exe, host=HOST).java_home / 'bin' / JAVA)
    require_bundle_ok(config)
    cut_file(exe)
    with pytest.raises(ValueError, match='^PT-BUNDLE-SIZE: ghidra/docs/a.txt '):
        require_bundle_ok(config)


@pytest.mark.parametrize('wrong', [{'env_passthrough': ('LD_PRELOAD',)}, {'java_home': 7}])
def test_require_says_nothing_about_other_faults_of_a_configuration(exe, tmp_path, monkeypatch, wrong):
    config = own_runtime(tmp_path, monkeypatch, **wrong)
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    cut_file(exe)
    require_bundle_ok(config)


def test_a_relative_bundle_directory_gives_absolute_runtime_paths(exe, tmp_path, monkeypatch):
    """Validation refuses a relative path, so the bundle's own paths must not depend on the current folder."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', exe.name)
    absolute = find_bundled_runtime(exe, host=HOST)
    assert find_bundled_runtime(host=HOST) == absolute == find_bundled_runtime(Path(exe.name), host=HOST)
    config = bundle_config(saved_bundle_paths(exe), work_dir=tmp_path / 'work')
    assert config.bundle and Path(config.python_executable).is_absolute()


@pytest.mark.skipif(os.name == 'nt', reason='Windows takes x/.. out of a path as text, whatever x is')
def test_the_checked_bundle_is_the_one_that_starts_behind_a_link(exe, tmp_path, monkeypatch):
    """`link/../app` is the folder beside the target of the link, not the one beside the link."""
    real, near = tmp_path / 'real' / 'app', tmp_path / 'near' / 'app'
    (tmp_path / 'real' / 'inner').mkdir(parents=True)
    exe.rename(real)
    near.mkdir(parents=True)
    make_bundle(near, HOST)
    symlink_or_skip(near.parent / 'link', tmp_path / 'real' / 'inner')
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', f'{near.parent / "link"}/../app')
    config = bundle_config(BackendConfig('', ''), work_dir=tmp_path / 'work')
    assert config.bundle
    require_bundle_ok(config)
    # Python, Ghidra and Java of the run all come from there.
    argv = backend._ghidriff_argv(config, *(tmp_path / name for name in ('older', 'newer', 'raw', 'engine', 'gzfs')))
    assert argv[0] == interpreter(config)
    assert Path(argv[0]).samefile(real / 'backend' / 'payload' / 'python' / 'bin' / 'python3')
    assert all(Path(path).resolve().is_relative_to(real) for path in (config.ghidra_dir, config.java_home))
    cut_file(near)
    require_bundle_ok(config)
    cut_file(real)
    with pytest.raises(ValueError, match='^PT-BUNDLE-SIZE: '):
        require_bundle_ok(config)


@pytest.mark.parametrize(('written', 'plain'), [
    ('\\\\?\\C:\\PatchTrace\\backend', 'C:\\PatchTrace\\backend'), ('\\\\?\\unc\\host\\share\\x', '\\\\host\\share\\x'),
    ('\\\\host\\share\\x', '\\\\host\\share\\x'), ('C:\\x', 'C:\\x'), ('/opt/x', '/opt/x')])
def test_the_extended_length_form_names_the_same_path(written, plain):
    assert _plain_form(written) == plain


@pytest.mark.skipif(os.name != 'nt', reason='the extended-length form exists on Windows only')
@pytest.mark.parametrize('extended', ['paths', 'folder'])
def test_a_bundle_path_in_the_extended_length_form_is_the_bundles(exe, monkeypatch, extended):
    saved = saved_bundle_paths(exe)
    if extended == 'paths':
        saved = dataclasses.replace(saved, python_executable=f'\\\\?\\{saved.python_executable}',
                                    ghidra_dir=f'\\\\?\\{saved.ghidra_dir}', java_home='')
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', f'\\\\?\\{exe}' if extended == 'folder' else str(exe))
    cut_file(exe)
    with pytest.raises(ValueError, match='^PT-BUNDLE-SIZE: '):
        require_bundle_ok(saved)


# ---- backend.diagnose line ---------------------------------------------------------------

@pytest.fixture
def probed(monkeypatch):
    monkeypatch.setattr(backend, '_probe_backend', lambda *_: PROBE)
    monkeypatch.setattr(backend, '_java_version', lambda *_: '21.0.2')


def test_diagnose_reports_fast_check_ok(exe, tmp_path, probed):
    config = bundle_cfg(exe, tmp_path)
    ref = find_bundled_runtime(exe, host=HOST)
    ref.python.chmod(0o755)
    lines = diagnose(config)
    assert f'Bundled runtime {ref.runtime_id}: fast check ok' in lines
    assert not [line for line in lines if line.startswith('PT-')]
    assert not any('isolated mode' in line for line in lines)  # the generic B6 line is gone


def test_diagnose_reports_pt_bundle_problem(exe, tmp_path, probed):
    config = bundle_cfg(exe, tmp_path)
    find_bundled_runtime(exe, host=HOST).python.chmod(0o755)
    (exe / 'backend' / 'payload' / 'surprise.txt').write_bytes(b'x')
    lines = diagnose(config)
    assert any(line.startswith('PT-BUNDLE-EXTRA') for line in lines)
    assert not any(line.endswith('fast check ok') for line in lines)


def test_diagnose_starts_nothing_of_a_bundle_that_fails_the_check(exe, tmp_path, monkeypatch):
    config = bundle_cfg(exe, tmp_path)
    find_bundled_runtime(exe, host=HOST).python.chmod(0o755)
    (exe / 'backend' / 'payload' / 'ghidra' / 'docs' / 'a.txt').write_bytes(b'cut')
    started = []

    def start(argv, **_):
        started.append(argv[0])
        raise OSError('no process in this test')
    monkeypatch.setattr(backend, 'run_process', start)
    lines = diagnose(config)
    assert not started
    assert 'PT-BUNDLE-SIZE: ghidra/docs/a.txt - extract the complete ZIP again' in lines
    assert lines[-1] == 'The bundled runtime was not started, so its Python, ghidriff and Java were not checked'


def test_diagnose_starts_no_single_part_of_a_damaged_bundle(exe, tmp_path, monkeypatch):
    """The bundled Python together with another Ghidra."""
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    mixed = one_bundle_path(exe, tmp_path, 'python_executable')
    Path(mixed.python_executable).chmod(0o755)
    started = []

    def start(argv, **_):
        started.append(argv[0])
        raise OSError('no process in this test')
    monkeypatch.setattr(backend, 'run_process', start)
    assert not any('bundle' in line.lower() for line in diagnose(mixed)) and started
    started.clear()
    (exe / 'backend' / 'payload' / 'ghidra' / 'docs' / 'a.txt').write_bytes(b'cut')
    lines = diagnose(mixed)
    assert not started and 'PT-BUNDLE-SIZE: ghidra/docs/a.txt - extract the complete ZIP again' in lines
    assert lines[-1].startswith('The bundled runtime was not started')


@pytest.fixture
def no_start(monkeypatch):
    """What diagnose tried to start; nothing starts."""
    started = []

    def start(argv, **_):
        started.append(argv[0])
        raise OSError('no process in this test')
    monkeypatch.setattr(backend, 'run_process', start)
    return started


INCOMPLETE = {'no-python': 'PT-BUNDLE-MISSING: python/', 'no-ghidra': 'PT-BUNDLE-MISSING: ghidra/',
              'no-java': 'PT-BUNDLE-MISSING: jdk/bin/java', 'no-folder': 'PT-BUNDLE-MISSING: ',
              'no-manifest': 'PT-BUNDLE-MISSING: ', 'cut-manifest': 'PT-BUNDLE-MANIFEST: '}


def make_incomplete(exe, tmp_path, damage):
    ref = find_bundled_runtime(exe, host=HOST)
    ref.python.chmod(0o755)
    if damage in ('no-ghidra', 'no-folder'):
        (ref.ghidra if damage == 'no-ghidra' else ref.root).rename(tmp_path / 'aside')
    elif damage == 'cut-manifest':
        ref.manifest_path.write_text('{', encoding='utf-8')
    else:
        {'no-python': ref.python, 'no-java': ref.java_home / 'bin' / JAVA,
         'no-manifest': ref.manifest_path}[damage].unlink()


@pytest.mark.parametrize('damage', INCOMPLETE)
@pytest.mark.parametrize('saved', ['all', 'python'])
def test_diagnose_names_an_incomplete_bundle_and_not_a_missing_setup(exe, tmp_path, monkeypatch, no_start, damage,
                                                                     saved):
    """To select an external Python is no help when the bundle's own is gone."""
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    paths = saved_bundle_paths(exe)
    if saved == 'python':
        paths = dataclasses.replace(paths, ghidra_dir=str(tmp_path / 'not-there'), java_home='')
    make_incomplete(exe, tmp_path, damage)
    lines = diagnose(bundle_config(paths, work_dir=tmp_path / 'work'))
    assert not no_start and len(lines) == 2
    assert lines[0].startswith(INCOMPLETE[damage]) and lines[0].endswith('extract the complete ZIP again')
    assert lines[1].startswith('The bundled runtime was not started') and 'not checked' in lines[1]


def test_diagnose_keeps_the_plain_errors_when_no_bundle_is_the_reason(exe, tmp_path, monkeypatch, no_start):
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(exe))
    mixed = dataclasses.replace(saved_bundle_paths(exe), ghidra_dir=str(tmp_path / 'not-there'))
    Path(mixed.python_executable).chmod(0o755)
    assert diagnose(mixed) == ['PT-BACKEND: select an absolute path to the extracted Ghidra installation']
    cut_file(exe)
    outside = BackendConfig(str(tmp_path / 'not-there'), str(make_ghidra(tmp_path / 'own')))
    assert diagnose(outside) == ['PT-BACKEND: select the absolute path to an installed external Python executable']
    assert not no_start


@pytest.mark.parametrize('how', FROM_ENVIRONMENT)
def test_diagnose_starts_no_java_of_a_damaged_bundle_that_the_environment_names(exe, tmp_path, monkeypatch, no_start,
                                                                               how):
    config = own_runtime(tmp_path, monkeypatch)
    name = java_of_the_bundle(exe, tmp_path, monkeypatch, how)
    assert not any('bundle' in line.lower() for line in diagnose(config)) and len(no_start) >= 1
    no_start.clear()
    cut_file(exe)
    lines = diagnose(config)
    assert not no_start and any(line.startswith('PT-BUNDLE-SIZE: ') and f'({name} leads to' in line for line in lines)
    assert lines[-1] == 'The bundled runtime was not started; Python, ghidriff and Java were not checked'


def test_diagnose_without_bundle_flag_has_no_bundle_line(exe, tmp_path, probed):
    config = dataclasses.replace(bundle_cfg(exe, tmp_path), bundle=False)
    find_bundled_runtime(exe, host=HOST).python.chmod(0o755)
    assert not any('Bundled runtime' in line for line in diagnose(config))


def test_sys_executable_is_not_a_bundle_location(tmp_path, monkeypatch):
    monkeypatch.delattr(sys, 'frozen', raising=False)
    assert check_bundle(None, {}) is None
