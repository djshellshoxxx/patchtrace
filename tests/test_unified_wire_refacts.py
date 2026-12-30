"""SPEC-31 S3b wiring (05 s2.8, 01 s5): after the facts, the pairs worth a decompile are decompiled on both sides over the
retained programs (the owner spawns the extractor, never the capped worker), the worker judges those rows again with
the C text as the second channel, and the owner publishes the result. The extractor is a fake interpreter that answers
the real `decompile` request of the real runner; the project, the sidecars and the C text are synthetic. Nothing here
is live Ghidra evidence (the live end-to-end run of the extractor is docs/qa.md [S3b:decompile])."""
from __future__ import annotations

import dataclasses
import json
import threading

import pytest
from unified_s0_fixtures import addr_map, make_project, rich_inputs
from unified_wire_support import (
    DAMAGE,
    bundle_next_to,
    damage_bundle,
    fake_backend,
    keep_same_text,
    lead_to_bundled_java,
    place_gzfs,
    place_pair,
)

from patchtrace import cli, jobs
from patchtrace.backend import BackendConfig
from patchtrace.runtime_discovery import bundle_config
from patchtrace.unified import exchange, pipeline, store
from patchtrace.unified.fusion import arbiter
from patchtrace.unified.limits import Budget, UnifiedError
from patchtrace.unified.pipeline import UnifiedOptions
from patchtrace.unified.sources.ghidriff import GhidriffAdapter
from patchtrace.unified.sources.manual import ManualAdapter
from patchtrace.unified.sources.secondary import SecondaryAdapter

POPEN = jobs.subprocess.Popen
KEEP_SAME = {'older': 0x1300, 'newer': 0x1380}
SHOWN = {'older': keep_same_text('0x77'), 'newer': keep_same_text('0x78')}


@pytest.fixture
def project(tmp_path):
    service = make_project(tmp_path / 'project')
    place_pair(service, scratch=tmp_path, keep_same=0x78)          # a constant-only edit in a pair Ghidriff never read
    yield service
    service.close()


def options(tmp_path, *, texts=None, isolate=False, **kw) -> UnifiedOptions:
    backend = None if texts is None else fake_backend(tmp_path, {s: {KEEP_SAME[s]: t} for s, t in texts.items()})
    return UnifiedOptions(isolate=isolate, backend=backend, **kw)


def keep_same(service):
    loaded = pipeline.load_current(service, pipeline.make_plan(service))
    facts = {f.row_id: f for f in store.read_facts(loaded.directory, loaded.manifest)}
    row = next(r for r in store.read_rows(loaded.directory, loaded.manifest)
               if r.older and r.older[0].name == 'keep_same')
    return loaded.manifest, row, facts[row.row_id]


def stage(report, name):
    return next((s for s in report.stages if s.stage == name), None)


# --- the inverse of `to_match` --------------------------------------------------------------------------------------------

def test_a_stored_row_is_the_decided_row_it_came_from_for_every_kind_of_row():
    """Contested, one-sided, candidate, manual and plain rows: `decided_from_match(to_match(d)) == d`."""
    data = rich_inputs()
    addr = addr_map()
    outputs = [GhidriffAdapter().atoms(data, addr, Budget()), SecondaryAdapter().atoms(data, addr, Budget()),
               ManualAdapter().atoms(data, addr, Budget())]
    nodes = arbiter.merge_nodes(o.nodes for o in outputs)
    decided = arbiter.decide([a for o in outputs for a in o.atoms], [g for o in outputs for g in o.groups], nodes)
    assert {d.decision for d in decided} >= {'matched', 'contested', 'candidate', 'older-only', 'newer-only'}
    assert any(d.mapped for d in decided) and any(d.pair is None for d in decided)
    for d in decided:
        row = arbiter.to_match(d, nodes, data.older_sha256, data.newer_sha256)
        assert arbiter.decided_from_match(row) == d, d.decision
        assert arbiter.node_info(row) == {key: nodes[key] for key in arbiter.node_info(row)}


# --- the file that carries the C text to the worker -----------------------------------------------------------------------

def test_the_refacts_file_round_trips_and_refuses_what_it_should(tmp_path):
    path = tmp_path / 'refacts.json'
    described = exchange.write_refacts(path, pairs=[(0x1300, 0x1380), (0x1300, 0x1380)],
                                       texts={'older': {0x1300: 'a'}, 'newer': {0x1380: 'b'}})
    loaded = exchange.read_refacts(path, expected_sha256=described.sha256)
    assert loaded.pairs == ((0x1300, 0x1380),) and loaded.texts('older') == {0x1300: 'a'}
    assert loaded.texts('newer') == {0x1380: 'b'} and described.size == path.stat().st_size
    bad = {'wrong contract': {'contract': 'x/1'}, 'unknown key': {'extra': 1}, 'float': {'pairs': [[1.5, 2]]},
           'too many pairs': {'pairs': [[i, i] for i in range(65)]}, 'negative rva': {'older': [[-1, 'a']]}}
    for name, patch in bad.items():
        path.write_text(json.dumps(json.loads(described and path.read_text(encoding='utf-8') or '{}') | patch),
                        encoding='utf-8')
        with pytest.raises(UnifiedError) as error:
            exchange.read_refacts(path)
        assert error.value.reason == 'refacts-invalid', name
        exchange.write_refacts(path, pairs=[], texts={})
    with pytest.raises(UnifiedError) as changed:
        exchange.read_refacts(path, expected_sha256='0' * 64)
    assert changed.value.reason == 'refacts-invalid'


# --- the stage through the pipeline ---------------------------------------------------------------------------------------

def test_without_a_backend_the_pair_stays_in_review_and_the_report_says_why(project, tmp_path):
    report = pipeline.run_unified(project, options(tmp_path))
    manifest, _row, facts = keep_same(project)
    assert facts.verdict == 'review' and {d.cls for d in facts.deltas} == {'constant'}
    assert (stage(report, 'decompile').status, stage(report, 'decompile').reason) == ('skipped', 'no-backend')
    assert 'decompile-skipped:no-backend' in report.limitations and report.status == 'ok'
    assert 'decompile-skipped:no-backend' in manifest.limitations


def test_no_gzf_means_skipped_with_that_reason(project, tmp_path):
    report = pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    assert stage(report, 'decompile').reason == 'no-gzf' and 'decompile-skipped:no-gzf' in report.limitations


def test_the_decompiled_text_makes_the_constant_only_edit_material_through_the_second_channel(project, tmp_path):
    place_gzfs(project)
    report = pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    manifest, _row, facts = keep_same(project)
    assert (facts.verdict, facts.second_channel) == ('material', 'C6') and dict(facts.channels)['C6'] == 'differs'
    assert stage(report, 'decompile').status == 'ok' and not [x for x in report.limitations if 'decompile' in x]
    assert [s.stage for s in report.stages] == ['prepare', 'compute', 'decompile', 'verify', 'publish']
    assert report.counts.materiality.material == manifest.counts.materiality.material == 3      # + read_item, get_version
    assert report.counts.materiality.review == 0
    loaded = pipeline.load_current(project, pipeline.make_plan(project))
    assert store.verify_result_dir(loaded.directory).result_id == report.result_id


def test_the_result_id_does_not_depend_on_the_decompile_and_a_refresh_upgrades_the_rows(project, tmp_path):
    """The text is a second channel computed from the retained programs: the same inputs, the same id; the refresh
    that decompiled replaces the directory of that id (`upgrade`), a plain publish of other content is still refused."""
    place_gzfs(project)
    without = pipeline.run_unified(project, options(tmp_path))
    assert keep_same(project)[2].verdict == 'review'
    with_text = pipeline.run_unified(project, options(tmp_path, texts=SHOWN, refresh=True))
    assert with_text.result_id == without.result_id and with_text.counts != without.counts
    assert keep_same(project)[2].verdict == 'material'
    with pytest.raises(UnifiedError) as drift:
        pipeline.run_unified(project, options(tmp_path, decompile=False, refresh=True))
    assert drift.value.reason == 'result-drift'


def test_a_text_that_does_not_show_the_edit_promotes_nothing(project, tmp_path):
    place_gzfs(project)
    same = {'older': keep_same_text('0x77'), 'newer': keep_same_text('0x77')}
    pipeline.run_unified(project, options(tmp_path, texts=same))
    _manifest, _row, facts = keep_same(project)
    assert (facts.verdict, facts.second_channel) == ('review', None) and dict(facts.channels)['C6'] == 'equal'


@pytest.mark.parametrize('failure', ['no-backend', 'no-gzf', 'partial', 'failed', 'part-failed'])
def test_an_incomplete_decompile_refresh_preserves_the_committed_result(project, tmp_path, monkeypatch, failure):
    place_gzfs(project)
    first = pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    committed = {p.name: p.read_bytes() for p in first.directory.iterdir()}
    assert keep_same(project)[2].verdict == 'material'
    refresh = options(tmp_path, texts=SHOWN, refresh=True)
    if failure == 'no-backend':
        refresh = options(tmp_path, refresh=True)
    elif failure == 'no-gzf':
        for path in (project.root / 'runs' / project.project.runs[-1].id / 'unified' / 'gzf').iterdir():
            path.unlink()
    elif failure == 'partial':
        refresh = options(tmp_path, texts={'older': SHOWN['older']}, refresh=True)
    elif failure == 'part-failed':
        def fail_store(*args):
            raise OSError('simulated code part registration failure')
        monkeypatch.setattr(store, 'add_part', fail_store)
    else:
        def fail_decompile(*args, **kwargs):
            raise UnifiedError('PT-UNIFIED-UNSUPPORTED', 'decompiler unavailable', reason='decompiler-unavailable')
        monkeypatch.setattr(pipeline, 'decompile_side', fail_decompile)
    with pytest.raises(UnifiedError) as error:
        pipeline.run_unified(project, refresh)
    assert error.value.reason == 'result-drift'
    assert keep_same(project)[2].verdict == 'material'
    assert {p.name: p.read_bytes() for p in first.directory.iterdir()} == committed


def test_a_code_part_io_error_keeps_a_new_run_and_its_computed_facts(project, tmp_path, monkeypatch):
    place_gzfs(project)

    def fail_register(*args):
        raise OSError('simulated code part registration failure')

    monkeypatch.setattr(store, 'add_part', fail_register)
    report = pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    assert report.status == 'ok' and 'decompile-part-skipped:io-error' in report.limitations
    assert keep_same(project)[2].verdict == 'material'
    assert store.verify_result_dir(report.directory).result_id == report.result_id
    assert not (report.directory / store.DECOMP).exists()


def test_a_function_the_decompiler_failed_on_leaves_the_pair_in_review_and_is_counted(project, tmp_path):
    place_gzfs(project)
    report = pipeline.run_unified(project, options(tmp_path, texts={'older': SHOWN['older']}))   # nothing for newer
    _manifest, _row, facts = keep_same(project)
    assert facts.verdict == 'review' and 'decompile-failed:1' in report.limitations
    assert stage(report, 'decompile').status == 'partial'


def test_a_retained_program_that_changed_since_the_run_recorded_it_is_never_decompiled(project, tmp_path):
    place_gzfs(project)
    request = pipeline.prepare(project, options(tmp_path, texts=SHOWN))
    changed = dataclasses.replace(request, gzf_recorded={'older': '0' * 64})
    output = pipeline.execute(changed)
    assert output.report is not None and output.notes == ('decompile-skipped:gzf-changed',)
    assert (output.stages[0].status, output.stages[0].reason) == ('skipped', 'gzf-changed')
    pipeline._discard(output.staged)


@pytest.fixture
def bundled(tmp_path, monkeypatch):
    """The saved paths of a bundled runtime, and what a run makes of them once the bundle has the given damage."""
    ref = bundle_next_to(tmp_path / 'app')
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(tmp_path / 'app'))
    saved = BackendConfig(str(ref.python), str(ref.ghidra), java_home=str(ref.java_home))

    def configured(damage):
        damage_bundle(ref, damage)
        config = bundle_config(saved, work_dir=tmp_path / 'work')
        assert config.bundle
        return config
    return configured


@pytest.mark.parametrize('damage', DAMAGE)
def test_a_damaged_bundled_runtime_is_not_started_and_the_result_names_it(project, tmp_path, bundled, damage):
    """The first result needs nothing of the bundle, so only the decompile is left out."""
    place_gzfs(project)
    started = []
    report = pipeline.run_unified(project, UnifiedOptions(
        isolate=False, backend=bundled(damage), runner=lambda *a, **k: started.append(a)))
    assert not started and report.status == 'ok'
    slug = DAMAGE[damage].lower()
    assert (stage(report, 'decompile').status, stage(report, 'decompile').reason) == ('skipped', slug)
    manifest, _row, facts = keep_same(project)
    assert f'decompile-skipped:{slug}' in manifest.limitations and facts.verdict == 'review'
    [said] = [w for w in report.warnings if 'PT-BUNDLE' in w]
    assert DAMAGE[damage] in said and 'extract the complete ZIP again' in said and 'was not started' in said


@pytest.mark.parametrize('path', ['a.txt', 'ghidra/' + 'd' * 200 + '/' + 'e' * 200, '\u202e' * 400])
def test_the_notice_keeps_the_code_and_the_way_out_however_long_the_path_is(path):
    line = f'PT-BUNDLE-EXTRA: {path} - extract the complete ZIP again'
    text = pipeline.refusal_text(pipeline.WorkerOutput(None, None, None, refused=line))
    assert '(PT-BUNDLE-EXTRA: ' in text and text.endswith(' - extract the complete ZIP again)')
    assert len(text) < 450 and text.isprintable()
    assert pipeline.refusal_text(pipeline.WorkerOutput(None, None, None)) == ''


@pytest.mark.parametrize('why', ['no-gzf', 'no-decompile', 'nothing-to-decompile'])
def test_a_run_that_starts_nothing_says_nothing_about_a_damaged_bundle(project, tmp_path, bundled, why):
    if why != 'no-gzf':
        place_gzfs(project)
    if why == 'nothing-to-decompile':
        place_pair(project, scratch=tmp_path, created='2099-01-01T00:00:00+00:00')
    report = pipeline.run_unified(project, UnifiedOptions(isolate=False, backend=bundled('cut-jar'),
                                                         decompile=why != 'no-decompile'))
    ran = stage(report, 'decompile')
    assert (ran and ran.reason) == ('no-gzf' if why == 'no-gzf' else None)
    assert report.status == 'ok' and 'BUNDLE' not in repr((report.warnings, report.limitations)).upper()


def test_a_damaged_bundle_never_replaces_a_decompiled_result_and_the_refusal_names_it(project, tmp_path, bundled):
    place_gzfs(project)
    first = pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    committed = {p.name: p.read_bytes() for p in first.directory.iterdir()}
    with pytest.raises(UnifiedError) as error:
        pipeline.run_unified(project, UnifiedOptions(isolate=False, refresh=True, backend=bundled('cut-jar')))
    assert error.value.reason == 'result-drift' and 'PT-BUNDLE-SIZE: ghidra/Ghidra/lib.jar' in error.value.message
    assert 'extract the complete ZIP again' in error.value.message and 'the stored one' in error.value.message
    assert keep_same(project)[2].verdict == 'material'
    assert {p.name: p.read_bytes() for p in first.directory.iterdir()} == committed


def test_a_cancel_during_the_runtime_check_ends_the_run(project, tmp_path, bundled, monkeypatch):
    place_gzfs(project)
    backend, cancel, check = bundled('cut-jar'), threading.Event(), pipeline.require_bundle_ok

    def cancelled(config, token):
        token.set()
        return check(config, token)
    monkeypatch.setattr(pipeline, 'require_bundle_ok', cancelled)
    output = pipeline.execute(pipeline.prepare(project, UnifiedOptions(isolate=False, backend=backend)), cancel)
    assert output.error.code == 'PT-UNIFIED-CANCEL' and output.staged is None


def test_a_runtime_check_that_fails_itself_costs_the_decompile_only(project, tmp_path, bundled, monkeypatch):
    place_gzfs(project)
    backend = bundled('cut-jar')

    def unreadable(config, token):
        raise PermissionError('/private/path')
    monkeypatch.setattr(pipeline, 'require_bundle_ok', unreadable)
    report = pipeline.run_unified(project, UnifiedOptions(isolate=False, backend=backend))
    assert (stage(report, 'decompile').status, stage(report, 'decompile').reason) == ('failed', 'permissionerror')
    assert report.status == 'ok' and '/private/path' not in repr(report)


@pytest.fixture
def command_line(project, tmp_path, monkeypatch, capsys):
    """The real `unified run` with the bundle's own paths as flags. A start is recorded, nothing starts."""
    place_gzfs(project)
    ref = bundle_next_to(tmp_path / 'app')
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(tmp_path / 'app'))
    project.close()
    started = []

    def popen(argv, **kwargs):
        started.append((argv[0], kwargs['env'].get('JAVA_HOME_OVERRIDE')))
        raise OSError('no process in this test')

    def run(*flags, python=ref.python, ghidra=ref.ghidra, popen=popen):
        started.clear()
        monkeypatch.setattr(jobs.subprocess, 'Popen', popen)
        code = cli.main(['unified', 'run', str(project.root), '--in-process', '--python', str(python),
                         '--ghidra-dir', str(ghidra), *flags])
        return code, *capsys.readouterr()
    return ref, run, started


@pytest.mark.parametrize('damage', DAMAGE)
def test_the_command_line_starts_nothing_of_a_damaged_bundle_and_names_it(command_line, damage):
    ref, run, started = command_line
    damage_bundle(ref, damage)
    code, out, err = run()
    assert not started and code == 0 and f'decompile-skipped:{DAMAGE[damage].lower()}' in out
    [said] = [line for line in err.splitlines() if 'PT-BUNDLE' in line]
    assert f'{DAMAGE[damage]}: ' in said and 'was not started' in said
    assert 'extract the complete ZIP again' in said


def test_the_command_line_starts_no_java_of_a_damaged_bundle_that_the_environment_names(command_line, tmp_path,
                                                                                        monkeypatch):
    ref, run, started = command_line
    own = options(tmp_path, texts=SHOWN).backend
    lead_to_bundled_java(monkeypatch, ref, 'JAVA_HOME')
    damage_bundle(ref, 'cut-jar')
    code, out, err = run(python=own.python_executable, ghidra=own.ghidra_dir)
    assert not started and code == 0 and 'decompile-skipped:pt-bundle-size' in out
    assert '(JAVA_HOME leads to the Java of the bundled runtime)' in err and 'extract the complete ZIP again' in err


def test_the_command_line_starts_an_intact_bundle_in_its_own_mode(command_line):
    ref, run, started = command_line
    code, _, err = run()
    assert started == [(str(ref.python), str(ref.java_home))] and code == 0 and 'BUNDLE' not in err


def test_the_command_line_says_how_to_decompile_after_the_bundle_was_repaired(command_line, tmp_path):
    ref, run, started = command_line
    library = ref.root / 'payload' / 'ghidra' / 'Ghidra' / 'lib.jar'
    whole = library.read_bytes()
    damage_bundle(ref, 'cut-jar')
    run()
    library.write_bytes(whole)
    works = fake_backend(tmp_path, {s: {KEEP_SAME[s]: t} for s, t in SHOWN.items()})
    real = {'python': works.python_executable, 'ghidra': works.ghidra_dir, 'popen': POPEN}
    code, out, err = run(**real)
    assert code == 0 and 'stored result reused' in out and '--refresh' in err and 'pt-bundle-size' in err
    assert '--refresh' not in run('--no-decompile', **real)[2]
    code, out, err = run('--refresh', **real)
    assert code == 0 and 'decompile' not in out and '--refresh' not in err
    code, out, err = run(**real)
    assert code == 0 and 'stored result reused' in out and '--refresh' not in err


def test_disabling_the_decompile_is_silent_and_final(project, tmp_path):
    place_gzfs(project)
    report = pipeline.run_unified(project, options(tmp_path, texts=SHOWN, decompile=False))
    _manifest, _row, facts = keep_same(project)
    assert facts.verdict == 'review' and stage(report, 'decompile') is None
    assert not [x for x in report.limitations if 'decompile' in x]


def test_the_real_worker_child_gives_the_same_result_for_both_phases(project, tmp_path):
    place_gzfs(project)
    in_process = pipeline.run_unified(project, options(tmp_path, texts=SHOWN))
    child = pipeline.run_unified(project, options(tmp_path, texts=SHOWN, isolate=True, refresh=True, timeout_s=300))
    assert child.result_id == in_process.result_id and child.counts == in_process.counts
    assert stage(child, 'decompile').status == 'ok'
    assert keep_same(project)[2].verdict == 'material'


def test_a_cancel_during_the_decompile_ends_the_run_and_leaves_no_staged_directory(project, tmp_path):
    place_gzfs(project)
    cancel = threading.Event()
    slow = UnifiedOptions(isolate=False, backend=fake_backend(tmp_path, {s: {KEEP_SAME[s]: t}
                                                                         for s, t in SHOWN.items()}, slow=30.0))

    def watch(event):
        if event.stage == 'compute' or event.stage == 'write':
            threading.Timer(0.5, cancel.set).start()
    with pytest.raises(UnifiedError) as error:
        pipeline.run_unified(project, slow, cancel=cancel, emit=watch)
    assert error.value.code == 'PT-UNIFIED-CANCEL'
    results = project.root / 'runs' / project.project.runs[-1].id / 'unified' / 'results'
    assert not results.exists() or not [p for p in results.iterdir() if p.name.startswith('tmp-')]


def test_phase_one_picks_exactly_the_review_pair_with_a_constant_delta(project, tmp_path):
    output = pipeline.execute(pipeline.prepare(project, options(tmp_path, decompile=False)))
    assert output.report.refacts == ((0x1300, 0x1380),)
    manifest = store.verify_result_dir(output.staged)
    facts = {f.row_id: f for f in store.read_facts(output.staged, manifest)}
    chosen = [r for r in store.read_rows(output.staged, manifest)
              if r.older and r.newer and (r.older[0].rva, r.newer[0].rva) in output.report.refacts]
    assert len(chosen) == 1 and facts[chosen[0].row_id].verdict == 'review'
    pipeline._discard(output.staged)


def test_a_refacts_request_without_programir_is_refused_by_the_schema(project, tmp_path):
    request = pipeline.prepare(project, options(tmp_path, decompile=False))
    private = tmp_path / 'private'
    private.mkdir()
    base = json.loads(pipeline._write_request(request, private).read_text(encoding='utf-8'))
    described = exchange.write_refacts(private / 'refacts.json', pairs=[], texts={})
    for key in ('ir_older', 'ir_newer'):
        base.pop(key, None)
    base['refacts'] = described.model_dump()
    with pytest.raises(ValueError):
        exchange.WorkerRequest.model_validate(base)
