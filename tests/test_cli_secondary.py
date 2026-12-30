"""CLI wiring for SPEC-10/11 secondary match sets (import, reconcile, orientation)."""
from __future__ import annotations

import json

import pytest
from test_secondary_bindiff import build

from patchtrace import cli
from patchtrace.service import ProjectService


@pytest.fixture
def project(tmp_path):
    service = ProjectService.sample(tmp_path / 'case')
    sides = {a.side: a.sha256 for a in service.project.artifacts}
    root = service.root
    service.close()
    return root, sides


def test_import_bindiff_then_reconcile(project, tmp_path, capsys):
    root, sides = project
    db = build(tmp_path / 'x.BinDiff', hashes=(sides['older'], sides['newer']))
    assert cli.main(['secondary', 'import-bindiff', str(root), str(db), '--json']) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc['command'] == 'secondary import-bindiff' and doc['result']['matches'] == 2
    assert cli.main(['secondary', 'reconcile', str(root), '--json']) == 0
    report = json.loads(capsys.readouterr().out)['result']['reports'][0]
    assert report['engine'] == 'bindiff' and sum(report['counts'].values()) >= 1
    assert any('proof' in line.lower() or 'not' in line.lower() for line in report['limitations'])


def test_reversed_bindiff_rejected_as_environment_error(project, tmp_path, capsys):
    root, sides = project
    db = build(tmp_path / 'r.BinDiff', hashes=(sides['newer'], sides['older']))
    assert cli.main(['secondary', 'import-bindiff', str(root), str(db), '--json']) == 2
    assert 'ORIENTATION' in json.loads(capsys.readouterr().out)['error']


def test_reconcile_without_sets_exits_4(project, capsys):
    root, _ = project
    assert cli.main(['secondary', 'reconcile', str(root), '--json']) == 4


def test_rzdiff_missing_executable_is_environment_error(project, capsys, tmp_path):
    root, _ = project
    assert cli.main(['secondary', 'rzdiff', str(root), '--rz-diff', str(tmp_path / 'absent-rz-diff')]) == 2


def import_two(root, sides, tmp_path, capsys):
    db = build(tmp_path / 'x.BinDiff', hashes=(sides['older'], sides['newer']))
    assert cli.main(['secondary', 'import-bindiff', str(root), str(db), '--json']) == 0
    capsys.readouterr()


@pytest.mark.parametrize('flags', [['--json'], []])
def test_reconcile_leaves_out_a_set_stored_for_the_reversed_pair(project, tmp_path, capsys, flags):
    root, sides = project
    import_two(root, sides, tmp_path, capsys)
    with ProjectService.open(root) as service:
        service.swap_orientation()
    assert cli.main(['secondary', 'reconcile', str(root), *flags]) == 4
    out = capsys.readouterr()
    if flags:
        doc = json.loads(out.out)
        assert doc['result'] == {'reports': []}
        [warning] = doc['warnings']
        said = doc['status'], warning
    else:
        assert 'agreement' not in out.out and 'another file pair' in out.out
        said = out.err, out.err
    assert 'bindiff' in said[1] and 'reversed pair' in said[1]


def test_reconcile_keeps_the_engine_whose_set_is_of_this_pair(project, tmp_path, capsys):
    from test_secondary_store import _publish, _set
    root, sides = project
    import_two(root, sides, tmp_path, capsys)                                    # bindiff, this pair
    with ProjectService.open(root) as service:
        run = next(r for r in service.project.runs if r.status == 'completed' and r.raw_sha256)
        revision, pid = service.project.revision, service.project.id
    _publish(root, run, pid, revision, _set(sides['newer'], sides['older'], '1' * 64))   # rz-diff, reversed
    assert cli.main(['secondary', 'reconcile', str(root), '--json']) == 0
    doc = json.loads(capsys.readouterr().out)
    assert [r['engine'] for r in doc['result']['reports']] == ['bindiff']
    assert any('rz-diff' in w and 'reversed pair' in w for w in doc['warnings'])


def test_a_newer_set_of_the_reversed_pair_does_not_hide_the_set_of_this_pair_from_the_leads(project):
    from test_secondary_store import _publish, _set

    from patchtrace.enrichment.storage import EnrichmentStore
    from patchtrace.pilot import collect
    root, sides = project
    with ProjectService.open(root) as service:
        run = next(r for r in service.project.runs if r.status == 'completed' and r.raw_sha256)
        revision, pid = service.project.revision, service.project.id
    pair = sides['older'], sides['newer']
    _publish(root, run, pid, revision, _set(*pair, '1' * 64))
    _publish(root, run, pid, revision, _set(*pair[::-1], '2' * 64))
    with ProjectService.open(root) as service:
        [chosen] = collect._secondary_sets(EnrichmentStore(service.store), pair)
    assert (chosen.older_sha256, chosen.newer_sha256) == pair
