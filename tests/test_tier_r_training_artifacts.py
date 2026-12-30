"""LBL-31: labels and normalized outputs travel from Tier R shards to the merge, and the merge feeds `train --merge`.

The evaluation command is the real CLI over constructed providers, run in-process by a fake runner. No compiler, engine,
network or corpus is involved, so nothing here is live engine, artifact-service or accuracy evidence."""
from __future__ import annotations

import contextlib
import io
import json
import re
import shutil
import warnings
from pathlib import Path

import pytest
from test_train_helpers import engine_output, make_pair_labels

from tools.calibration import train as T
from tools.calibration.common import canonical_json
from tools.calibration.tier_r import cli
from tools.calibration.tier_r import contracts as C
from tools.calibration.tier_r import evaluate as E
from tools.calibration.tier_r import output_store as OS
from tools.calibration.tier_r import report_schemas as RS
from tools.calibration.tier_r import shard as S

ROW = 'evaluate:training-artifacts'
CASES = (('suite:g/proj00', 'suite:g/proj01'), ('suite:g/proj02',))
MANAGED = {f'outputs/{name}' for name in OS.MANAGED_FILES}


def answer(labels, engine):
    return RS.engine_output_from_doc(RS.load_engine_output(canonical_json(engine_output(labels, engine))))


class World:
    """A runner whose build step stores one label document and whose evaluate step is the real `evaluate` command."""

    def __init__(self, monkeypatch, *, broken=(), build=None, after=None, result=None, symbols='hidden'):
        self.broken, self.build, self.after, self.result = set(broken), build or make_pair_labels, after, result
        self.symbols = symbols
        self.labels: dict[str, C.KnownAnswerLabels] = {}
        self.evaluate_argv: list[list[str]] = []
        monkeypatch.delenv('PATCHTRACE_TIER_R_NO_EVAL', raising=False)
        monkeypatch.setattr(cli.E, 'default_providers', self.providers)
        monkeypatch.setattr(S, 'default_runner', self)

    def providers(self, store, imports=None, *, engines, **_):
        return [E.StaticProvider(engine, {p: E.failed(engine, 'constructed failure') if p in self.broken
                                          else answer(doc, engine) for p, doc in self.labels.items()})
                for engine in E.ENGINES if engine in engines]

    def __call__(self, argv, timeout, env):
        store = Path(env['PATCHTRACE_CALIB_ROOT']) / 'known-answer'
        if argv[3] != 'evaluate':
            labels = self.build(argv[-1].rsplit('/', 1)[-1])
            self.labels[labels.pair_id] = labels
            (store / 'labels').mkdir(parents=True, exist_ok=True)
            (store / 'labels' / f'{labels.pair_id}.json').write_bytes(C.dump_json(labels.model_dump(mode='json')))
            return 0, json.dumps({'command': argv[3], 'status': 'ok'}), None
        self.evaluate_argv.append(argv[3:])
        if self.result is not None:
            return self.result
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            code = cli.main([*(self.symbols if a == 'hidden' else a for a in argv[3:]), '--store', str(store)])
        if self.after is not None:
            self.after(store)
        return code, printed.getvalue(), None


def plan_file(folder: Path, engines=('rz-diff',), cases=CASES) -> Path:
    plan = {'contract': S.PLAN_CONTRACT, 'seed': 7, 'subset': 'suites', 'engines': list(engines), 'of': len(cases),
            'cases_total': sum(map(len, cases)), 'shards': [{'shard': i, 'cases': list(c)} for i, c in enumerate(cases)]}
    plan['plan_sha256'] = S.digest(plan, 'plan_sha256')
    path = folder / 'plan.json'
    path.write_text(json.dumps(plan), encoding='utf-8')
    return path


def run_shards(tmp_path: Path, plan: Path) -> list[int]:
    count = json.loads(plan.read_text(encoding='utf-8'))['of']
    return [S.main(['run-shard', '--plan', str(plan), '--shard', str(i), '--out', str(tmp_path / 'out'),
                    '--collect-artifacts']) for i in range(count)]


def run_merge(tmp_path: Path, plan: Path) -> int:
    return S.main(['merge', '--in', str(tmp_path / 'out'), '--plan', str(plan), '--out', str(tmp_path / 'merged'),
                   '--artifacts', str(tmp_path / 'out' / 'training')])


def files(folder: Path) -> set[str]:
    return {p.relative_to(folder).as_posix() for p in folder.rglob('*') if not p.is_dir()}


def shard_rows(tmp_path: Path, shard: int = 0) -> dict[str, dict]:
    doc = json.loads((tmp_path / 'out' / f'shard-{shard}.json').read_text(encoding='utf-8'))
    return {case['id']: case for case in doc['cases']}


# ---- the path end to end ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize('engines', [('rz-diff',), ('ghidriff', 'rz-diff')], ids=['one-engine', 'two-engines'])
def test_shards_feed_train_through_the_merge(tmp_path, monkeypatch, capsys, engines):
    world = World(monkeypatch, broken={'proj01-release'})
    plan = plan_file(tmp_path, engines)
    codes = run_shards(tmp_path, plan)
    assert codes == [S.OK, S.OK], capsys.readouterr().err
    training = tmp_path / 'out' / 'training'
    assert files(training / 'shard-0') == {'labels/proj00-release.json', 'labels/proj01-release.json', *MANAGED,
                                           *(f'outputs/proj00-release.{e}.json' for e in engines)}
    assert shard_rows(tmp_path)[ROW]['status'] == 'ok'
    assert run_merge(tmp_path, plan) == S.OK

    merged = tmp_path / 'merged'
    docs, info = T.read_merge(merged / 'tier-r-merge.json', merged / 'tier-r-aggregate.json')
    assert info['pairs_in_aggregate'] == 3
    assert {d.pair_id: bool(d.rows) for d in docs} == {'proj00-release': True, 'proj01-release': False,
                                                       'proj02-release': True}
    assert {d.label_digest for d in docs} == {d.digest_sha256 for d in world.labels.values()}
    assert {d.profile for d in docs} == {'G+R'}
    runs = {(d.pair_id, r.engine): r.output_sha256 for d in docs for r in d.engine_runs}
    aggregate = json.loads((merged / 'tier-r-aggregate.json').read_text(encoding='utf-8'))
    assert runs == {(p['pair_id'], p['engine']): p['output_sha256'] for p in aggregate['pairs'] if p['status'] == 'ok'}

    # The same verified files read directly give the same documents, and as managed evidence rather than legacy files.
    with warnings.catch_warnings():
        warnings.simplefilter('error', T.LegacyOutputWarning)
        direct = [d for i in (0, 1) for d in T.build_from_labels(training / f'shard-{i}' / 'labels',
                                                                 training / f'shard-{i}' / 'outputs')]
    assert sorted(direct, key=lambda d: d.pair_id) == sorted(docs, key=lambda d: d.pair_id)

    protocol = tmp_path / 'throwaway-protocol.md'
    protocol.write_bytes(b'rehearsal only\n')
    assert T.main(['run', '--merge', str(merged / 'tier-r-merge.json'), '--aggregate',
                   str(merged / 'tier-r-aggregate.json'), '--prereg', str(protocol), '--unlocked-prereg', '--smoke',
                   '--out', str(tmp_path / 'train')]) == T.FINDINGS       # three lineages: halted, never a number
    report = json.loads((tmp_path / 'train' / 'report.json').read_text(encoding='utf-8'))
    assert report['dataset']['origin'] == 'merge' and report['dataset']['preregistered'] is False
    assert report['dataset']['n_natural'] > 0 and report['gates']['G1']['status'] == 'insufficient-data'
    assert not list(tmp_path.rglob('*.lock'))


def test_the_shard_file_stays_aggregate_only_and_export_is_opt_in(tmp_path, monkeypatch):
    world = World(monkeypatch)
    plan = json.loads(plan_file(tmp_path).read_text(encoding='utf-8'))
    collected = S.run_shard(plan, 0, artifacts_dir=tmp_path / 'set')
    plain = S.run_shard(plan, 0)
    assert '--outputs' in world.evaluate_argv[0] and '--outputs' not in world.evaluate_argv[1]
    assert [c for c in collected['cases'] if c['id'] != ROW] == plain['cases']
    assert ROW not in {c['id'] for c in plain['cases']}
    assert (collected['reports'], collected['labels']) == (plain['reports'], plain['labels'])
    assert collected['features'] == [] and all('functions' not in meta for meta in collected['labels'])


def test_two_pairs_over_the_same_images_keep_their_own_rows(tmp_path, monkeypatch):
    """A release card and a CVE card may pin the same two commits; the pair id, not the image pair, owns an output."""
    def build(name):
        labels = make_pair_labels('proj00').model_dump(mode='json')
        return C.load_labels(C.dump_json(C.finalize_labels({**labels, 'pair_id': f'{name}-release'})))

    World(monkeypatch, build=build)
    plan = plan_file(tmp_path)
    assert run_shards(tmp_path, plan) == [S.OK, S.OK] and run_merge(tmp_path, plan) == S.OK
    docs, _ = T.read_merge(tmp_path / 'merged' / 'tier-r-merge.json')
    assert sorted(d.pair_id for d in docs) == ['proj00-release', 'proj01-release', 'proj02-release']
    assert all(d.rows for d in docs)


def test_without_a_usable_engine_the_merge_stays_blocked_for_training(tmp_path, monkeypatch, capsys):
    World(monkeypatch)
    plan = plan_file(tmp_path, ('bindiff',))
    assert run_shards(tmp_path, plan) == [S.OK, S.OK] and run_merge(tmp_path, plan) == S.OK
    with pytest.raises(T.TrainError) as caught:
        T.read_merge(tmp_path / 'merged' / 'tier-r-merge.json')
    assert caught.value.exit_code == T.BLOCKED


# ---- export refuses, and leaves nothing half done --------------------------------------------------------------------

LABEL = 'labels/proj00-release.json'
OUTPUT = 'outputs/rz-diff/proj00-release.rz-diff.json'


def rewrite(path: Path, raw: bytes) -> None:
    path.unlink()
    path.write_bytes(raw)


def link(path: Path, outside: Path) -> Path:
    """The same content behind a link; the target lies outside the set, so only the link itself is wrong."""
    outside.mkdir(exist_ok=True)
    target = outside / path.name
    path.rename(target)
    try:
        path.symlink_to(target)
    except OSError:
        pytest.skip('BLOCKED: this account cannot create symbolic links')
    return target


def other_label(path: Path) -> None:
    """A valid label document with its own correct digest, but not the one that was scored."""
    doc = json.loads(path.read_bytes())
    doc['notes'] = ['edited after scoring']
    rewrite(path, C.dump_json(C.finalize_labels(doc)))


def drop_marker(store: Path) -> None:
    (store / OUTPUT).with_name(OS.MANAGED_MARKER).unlink()


@pytest.mark.parametrize('damage', [
    pytest.param(lambda s: (s / LABEL).unlink(), id='label-missing'),
    pytest.param(lambda s: other_label(s / LABEL), id='label-replaced'),
    pytest.param(lambda s: rewrite(s / LABEL, (s / LABEL).read_bytes() + b' '), id='label-bytes'),
    pytest.param(lambda s: link(s / LABEL, s / 'elsewhere'), id='label-linked'),
    pytest.param(lambda s: (s / OUTPUT).unlink(), id='output-missing'),
    pytest.param(lambda s: rewrite(s / OUTPUT, (s / OUTPUT).read_bytes().replace(b'"changed":true', b'"changed":false')),
                 id='output-altered'),
    pytest.param(lambda s: link(s / OUTPUT, s / 'elsewhere'), id='output-linked'),
    pytest.param(drop_marker, id='marker-missing'),
])
def test_a_damaged_source_fails_the_export_visibly(tmp_path, monkeypatch, capsys, damage):
    World(monkeypatch, after=damage)
    plan = plan_file(tmp_path, cases=(('suite:g/proj00', 'suite:g/proj01'),))
    assert run_shards(tmp_path, plan) == [S.FINDINGS]
    rows = shard_rows(tmp_path)
    assert rows[ROW]['status'] == 'failed' and rows[ROW]['reason'] and rows['evaluate:rz-diff']['status'] == 'ok'
    assert ROW in capsys.readouterr().err
    assert not (tmp_path / 'out' / 'training' / 'shard-0').exists()
    assert run_merge(tmp_path, plan) == S.USAGE and not (tmp_path / 'merged').exists()


@pytest.mark.parametrize('symbols', ['hidden', 'visible'])
def test_a_credited_output_for_other_images_is_not_exported(tmp_path, monkeypatch, symbols):
    World(monkeypatch, symbols=symbols)
    produce, foreign = E.engine_output_doc, {'newer_sha256': '0' * 64} if symbols == 'hidden' else {}
    monkeypatch.setattr(E, 'engine_output_doc', lambda *args: {**produce(*args), **foreign})
    plan = plan_file(tmp_path, cases=(('suite:g/proj00',),))
    assert run_shards(tmp_path, plan) == [S.FINDINGS]
    assert 'other images' in shard_rows(tmp_path)[ROW]['reason']


def unstripped_label(name):
    """A build whose engine image is its debug image, so the hashes cannot tell a visible-symbol answer apart."""
    doc = make_pair_labels(name).model_dump(mode='json')
    for side in (doc['older'], doc['newer']):
        side['debug_sha256'] = side['sha256']
    return C.load_labels(C.dump_json(C.finalize_labels(doc)))


@pytest.mark.parametrize(('symbols', 'code'), [('hidden', S.OK), ('visible', S.FINDINGS)])
def test_a_visible_symbol_output_is_refused_also_for_equal_images(tmp_path, monkeypatch, symbols, code):
    World(monkeypatch, build=unstripped_label, symbols=symbols)
    assert run_shards(tmp_path, plan_file(tmp_path, cases=(('suite:g/proj00',),))) == [code]
    row = shard_rows(tmp_path)[ROW]
    assert row['reason'] == (None if code == S.OK else 'proj00-release: the rz-diff output was made with visible symbols')


def test_labels_that_changed_between_two_engines_are_not_exported(tmp_path, monkeypatch):
    World(monkeypatch, after=lambda store: other_label(store / LABEL))
    plan = plan_file(tmp_path, ('ghidriff', 'rz-diff'), cases=(('suite:g/proj00',),))
    assert run_shards(tmp_path, plan) == [S.FINDINGS]
    assert 'different labels' in shard_rows(tmp_path)[ROW]['reason']


def test_a_failure_while_writing_removes_the_partial_set(tmp_path, monkeypatch):
    World(monkeypatch)

    def fail(self, reports):
        raise OS.OutputError('constructed completion failure')

    plan = json.loads(plan_file(tmp_path).read_text(encoding='utf-8'))
    original = OS.OutputStore.finalize
    monkeypatch.setattr(OS.OutputStore, 'finalize', lambda self, reports: (
        fail if self.folder.parent.name == 'set' else original)(self, reports))
    doc = S.run_shard(plan, 0, artifacts_dir=tmp_path / 'set')
    row = next(c for c in doc['cases'] if c['id'] == ROW)
    assert row['status'] == 'failed' and 'constructed completion failure' in row['reason']
    assert not (tmp_path / 'set').exists()


def test_an_existing_destination_is_never_adopted_or_removed(tmp_path, monkeypatch):
    World(monkeypatch)
    (tmp_path / 'set').mkdir()
    (tmp_path / 'set' / 'keep.txt').write_text('mine', encoding='utf-8')
    plan = json.loads(plan_file(tmp_path).read_text(encoding='utf-8'))
    doc = S.run_shard(plan, 0, artifacts_dir=tmp_path / 'set')
    assert next(c for c in doc['cases'] if c['id'] == ROW)['status'] == 'failed'
    assert files(tmp_path / 'set') == {'keep.txt'}


@pytest.mark.parametrize(('result', 'evaluated', 'exported', 'code'), [
    ((0, '{"status":"ok"}', None), 'failed', 'skipped', S.FINDINGS),
    ((None, '', 'timeout after 5s'), 'timeout', 'skipped', S.FINDINGS),
    ((3, '{"status":"blocked","reason":"BLOCKED: no engine"}', None), 'blocked', 'skipped', S.BLOCKED),
], ids=['no-report', 'timeout', 'blocked'])
def test_an_evaluation_without_a_report_exports_nothing(tmp_path, monkeypatch, result, evaluated, exported, code):
    World(monkeypatch, result=result)
    plan = plan_file(tmp_path, cases=(('suite:g/proj00',),))
    assert run_shards(tmp_path, plan) == [code]
    rows = shard_rows(tmp_path)
    assert (rows['evaluate:rz-diff']['status'], rows[ROW]['status']) == (evaluated, exported)
    assert not (tmp_path / 'out' / 'training').exists()
    assert run_merge(tmp_path, plan) == S.FINDINGS       # nothing was referenced, so nothing is missing


def test_a_lost_report_of_one_engine_keeps_the_export_of_the_other(tmp_path, monkeypatch):
    class LostGhidriff(World):
        def __call__(self, argv, timeout, env):
            lost = argv[3:6] == ['evaluate', '--engine', 'ghidriff']
            return (0, '{"status":"ok"}', None) if lost else super().__call__(argv, timeout, env)

    LostGhidriff(monkeypatch)
    plan = plan_file(tmp_path, ('ghidriff', 'rz-diff'), cases=(('suite:g/proj00',),))
    assert run_shards(tmp_path, plan) == [S.FINDINGS]
    rows = shard_rows(tmp_path)
    assert {name: rows[name]['status'] for name in ('evaluate:ghidriff', 'evaluate:rz-diff', ROW)} == {
        'evaluate:ghidriff': 'failed', 'evaluate:rz-diff': 'ok', ROW: 'ok'}
    assert {n for n in files(tmp_path / 'out' / 'training' / 'shard-0') if 'ghidriff' in n} == set()
    assert run_merge(tmp_path, plan) == S.FINDINGS       # the lost evaluation is a failing case of the merge


def windows_label(name):
    doc = make_pair_labels(name).model_dump(mode='json')
    doc['older']['file_name'] = 'ntdll.dll'
    return C.load_labels(C.dump_json(C.finalize_labels(doc)))


def test_microsoft_material_is_refused_on_export_and_on_merge(tmp_path, monkeypatch, capsys):
    World(monkeypatch, build=windows_label)
    plan = plan_file(tmp_path, cases=(('suite:g/proj00',),))
    assert run_shards(tmp_path, plan) == [S.USAGE]
    assert "refused: 'ntdll.dll'" in capsys.readouterr().err and not (tmp_path / 'out').exists()
    with monkeypatch.context() as patched:
        patched.setattr(S, 'refuse_microsoft', lambda *texts: None)
        assert run_shards(tmp_path, plan) == [S.OK]
    assert run_merge(tmp_path, plan) == S.USAGE
    assert "refused: 'ntdll.dll'" in capsys.readouterr().err and not (tmp_path / 'merged').exists()


def test_the_refusal_reads_every_transferred_file(tmp_path, monkeypatch):
    World(monkeypatch)
    plan = plan_file(tmp_path, cases=(('suite:g/proj00',),))
    seen: set[str] = set()
    refuse = S.refuse_microsoft
    monkeypatch.setattr(S, 'refuse_microsoft', lambda *texts: (seen.update(texts), refuse(*texts)))
    contracts = {'known-answer-labels/1', RS.OUTPUT_CONTRACT, RS.CREDITS_CONTRACT}
    for run in (run_shards, run_merge):
        seen.clear()
        run(tmp_path, plan)
        assert contracts <= seen, run.__name__


def test_a_destination_inside_tier_w_is_refused(tmp_path, monkeypatch):
    World(monkeypatch)
    plan = json.loads(plan_file(tmp_path).read_text(encoding='utf-8'))
    with pytest.raises(S.ShardError, match='tier-w'):
        S.run_shard(plan, 0, artifacts_dir=tmp_path / 'tier-w' / 'set')
    assert not (tmp_path / 'tier-w').exists()


# ---- merge refuses ---------------------------------------------------------------------------------------------------

SET = 'shard-0'


def same_images_label(name):
    """Two cards over the same commits: another pair id, the same two images."""
    doc = make_pair_labels('proj00').model_dump(mode='json') | {'pair_id': f'{name}-release', 'digest_sha256': '0' * 64}
    return C.load_labels(C.dump_json(C.finalize_labels(doc)))


def test_pairs_that_share_both_images_keep_their_own_document_only_in_the_merge(tmp_path, monkeypatch):
    World(monkeypatch, build=same_images_label)
    plan = plan_file(tmp_path, cases=(('suite:g/proj00', 'suite:g/proj01'),))
    assert run_shards(tmp_path, plan) == [S.OK] and run_merge(tmp_path, plan) == S.OK
    features = json.loads((tmp_path / 'merged' / 'tier-r-merge.json').read_text(encoding='utf-8'))['features']
    assert sorted((d['pair_id'], bool(d['rows'])) for d in features) == [('proj00-release', True), ('proj01-release', True)]
    folder = tmp_path / 'out' / 'training' / SET
    with pytest.raises(T.TrainError, match='second engine output for the same pair'):
        T.build_from_labels(folder / 'labels', folder / 'outputs')


def edit_credits(root: Path) -> None:
    """Consistent digests over a different report: the credit manifest no longer states this shard's report."""
    path = root / SET / 'outputs' / OS.CREDIT_FILE
    doc = json.loads(path.read_bytes())
    report = doc['reports'][0]
    report['notes'] = ['another report']
    report['report_sha256'] = S.digest(report, 'report_sha256')
    for record in doc['outputs']:
        record['report_sha256'] = report['report_sha256']
    rewrite(path, canonical_json(doc))


def swap_outputs(root: Path) -> None:
    a, b = (root / SET / 'outputs' / f'proj0{i}-release.rz-diff.json' for i in (0, 1))
    one, two = a.read_bytes(), b.read_bytes()
    rewrite(a, two)
    rewrite(b, one)


def damage_report(root: Path, change) -> None:
    """Change the report inside the shard file, with a consistent shard digest."""
    path = root.parent / 'shard-0.json'
    doc = json.loads(path.read_text(encoding='utf-8'))
    change(doc['reports'][0])
    doc['shard_sha256'] = S.digest(doc, 'shard_sha256')
    path.write_text(json.dumps(doc), encoding='utf-8')


@pytest.mark.parametrize('damage', [
    pytest.param(lambda r: damage_report(r, lambda report: report.pop('pairs')), id='report-without-pairs'),
    pytest.param(lambda r: damage_report(r, lambda report: report['pairs'][0].pop('status')), id='pair-without-status'),
    pytest.param(lambda r: (r / SET / LABEL).unlink(), id='label-missing'),
    pytest.param(lambda r: (r / SET / 'outputs/proj00-release.rz-diff.json').unlink(), id='output-missing'),
    pytest.param(lambda r: (r / SET / 'outputs' / OS.MANAGED_MARKER).unlink(), id='marker-missing'),
    pytest.param(lambda r: (r / SET / 'outputs' / OS.CREDIT_FILE).unlink(), id='credits-missing'),
    pytest.param(lambda r: shutil.rmtree(r / SET), id='shard-missing'),
    pytest.param(shutil.rmtree, id='all-missing'),
    pytest.param(lambda r: (r / SET / 'labels/extra.json').write_text('{}'), id='extra-label'),
    pytest.param(lambda r: (r / SET / 'outputs/image.dll').write_bytes(b'MZ'), id='extra-binary'),
    pytest.param(lambda r: (r / SET / 'notes.txt').write_text('x'), id='extra-file'),
    pytest.param(lambda r: (r / SET / 'images').mkdir(), id='extra-directory'),
    pytest.param(lambda r: shutil.copytree(r / SET, r / 'shard-9'), id='extra-shard'),
    pytest.param(lambda r: other_label(r / SET / LABEL), id='label-replaced'),
    pytest.param(lambda r: rewrite(r / SET / LABEL, (r / SET / LABEL).read_bytes() + b'\n'), id='label-bytes'),
    pytest.param(swap_outputs, id='outputs-swapped'),
    pytest.param(edit_credits, id='credits-altered'),
    pytest.param(lambda r: rewrite(r / SET / 'outputs' / OS.MANAGED_MARKER, b'{}'), id='marker-altered'),
    pytest.param(lambda r: link(r / SET / LABEL, r.parent / 'elsewhere'), id='label-linked'),
    pytest.param(lambda r: link(r / SET / 'labels', r.parent / 'elsewhere'), id='directory-linked'),
    pytest.param(lambda r: link(r / SET, r.parent / 'elsewhere'), id='shard-linked'),
])
def test_merge_rejects_any_difference_from_the_referenced_set(tmp_path, monkeypatch, capsys, damage):
    World(monkeypatch)
    plan = plan_file(tmp_path)
    assert run_shards(tmp_path, plan) == [S.OK, S.OK]
    damage(tmp_path / 'out' / 'training')
    capsys.readouterr()
    assert run_merge(tmp_path, plan) == S.USAGE
    assert capsys.readouterr().err.startswith('tier_r.shard: ')
    assert not (tmp_path / 'merged').exists()


def test_an_unreadable_link_is_present_not_missing(tmp_path, monkeypatch, capsys):
    World(monkeypatch)
    plan = plan_file(tmp_path)
    assert run_shards(tmp_path, plan) == [S.OK, S.OK]
    link(tmp_path / 'out' / 'training' / SET / LABEL, tmp_path / 'elsewhere').unlink()
    capsys.readouterr()
    assert run_merge(tmp_path, plan) == S.USAGE and 'link' in capsys.readouterr().err


@pytest.mark.parametrize('limit', ['MAX_SET_BYTES', 'MAX_FEATURE_BYTES'])
def test_size_bounds_fail_instead_of_truncating(tmp_path, monkeypatch, limit):
    from tools.calibration.tier_r import training_artifacts as TA
    World(monkeypatch)
    plan = plan_file(tmp_path)
    assert run_shards(tmp_path, plan) == [S.OK, S.OK]
    monkeypatch.setattr(TA, limit, 5000)
    assert run_merge(tmp_path, plan) == S.USAGE and not (tmp_path / 'merged').exists()
    if limit == 'MAX_SET_BYTES':
        doc = S.run_shard(json.loads(plan.read_text(encoding='utf-8')), 0, artifacts_dir=tmp_path / 'set')
        row = next(c for c in doc['cases'] if c['id'] == ROW)
        assert row['status'] == 'failed' and '5000 bytes' in row['reason'] and not (tmp_path / 'set').exists()


# ---- workflow --------------------------------------------------------------------------------------------------------

def test_workflow_transfers_one_bounded_set_per_shard():
    yaml = pytest.importorskip('yaml')
    text = (Path(__file__).resolve().parents[1] / '.github/workflows/corpus-tier-r.yml').read_text(encoding='utf-8')
    doc = yaml.safe_load(text)
    assert doc['permissions'] == {'contents': 'read'} and not any('permissions' in job for job in doc['jobs'].values())
    shard, merge = doc['jobs']['shard']['steps'], doc['jobs']['merge']['steps']
    run = next(s['run'] for s in shard if s.get('name') == 'Run shard')
    assert '--collect-artifacts' in run and '--out shard-out' in run
    upload = next(s for s in shard if s.get('with', {}).get('name') == 'tier-r-outputs-${{ matrix.shard }}')
    assert upload['uses'].startswith('actions/upload-artifact@') and upload['if'] == 'always()'
    # upload-artifact skips dotfiles by default, which would strip the managed-run marker from every set.
    assert upload['with']['include-hidden-files'] is True and OS.MANAGED_MARKER.startswith('.')
    assert upload['with']['path'] == 'shard-out/training/' and upload['with']['retention-days'] == 14
    download = next(s for s in merge if s.get('with', {}).get('pattern') == 'tier-r-outputs-*')
    assert download['with']['path'] == 'training' and download['with']['merge-multiple'] is True
    runs = [s.get('run', '') for s in merge]
    assert sum('shard merge' in r and '--artifacts training --out merged' in r for r in runs) == 1
    assert '--collect-artifacts' not in str(doc['jobs']['windows-advisory'])
    assert not re.search(r'calibration\.train\b', text), 'the workflow has no training job'
