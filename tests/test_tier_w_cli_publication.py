"""Selected Tier-W CLI generations remain coherent across failed writes and foreign evidence."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from test_tier_w_cli import CID, invoke, place, prepare, source, step, write_matches

from tools.calibration.tier_w import paths
from tools.calibration.tier_w.contracts import load_pairs
from tools.calibration.tier_w.paths import Layout, PublicationGroup, TierWError, dumps


def _fail_once(monkeypatch, target: Path):
    replace = os.replace
    failed = False

    def fail(source, destination):
        nonlocal failed
        if Path(destination) == target and not failed:
            failed = True
            raise OSError(5, 'injected publication failure')
        return replace(source, destination)

    monkeypatch.setattr(paths.os, 'replace', fail)


def _bytes(paths_to_read):
    return {path: path.read_bytes() for path in paths_to_read}


def test_pairs_sidecar_failure_restores_manifest_and_prior_pair(tmp_path, capsys, monkeypatch):
    root = tmp_path / 'ptcal'
    prepare(tmp_path, capsys, root)
    layout = Layout(root)
    selected = (layout.manifest(CID), layout.pairs(CID))
    before = _bytes(selected)
    _fail_once(monkeypatch, selected[1])
    code, result = invoke(capsys, root, 'pairs', '--allow-incomplete', '--corpus-id', CID)
    assert code == 2 and result['code'] == 'PT-TIERW-CONFIG'
    assert _bytes(selected) == before
    assert not (layout.base / 'publication' / 'active.json').exists()


def test_later_label_failure_restores_all_prior_labels(tmp_path, capsys, monkeypatch):
    root = tmp_path / 'ptcal'
    prepare(tmp_path, capsys, root)
    place(root)
    step(capsys, root, 'symbols')
    step(capsys, root, 'labels')
    layout = Layout(root)
    selected = sorted(layout.labels_dir(CID).glob('*.jsonl'))
    before = _bytes(selected)
    _fail_once(monkeypatch, next(path for path in selected if path.name.endswith('.candidates.jsonl')))
    code, result = invoke(capsys, root, 'labels', '--corpus-id', CID)
    assert code == 2 and result['code'] == 'PT-TIERW-CONFIG'
    assert _bytes(selected) == before
    assert not (layout.base / 'publication' / 'active.json').exists()


def test_aggregate_failure_restores_report_and_both_exports(tmp_path, capsys, monkeypatch):
    root = tmp_path / 'ptcal'
    prepare(tmp_path, capsys, root)
    place(root)
    step(capsys, root, 'symbols')
    step(capsys, root, 'labels')
    write_matches(root)
    step(capsys, root, 'labels')
    step(capsys, root, 'evaluate')
    layout = Layout(root)
    selected = (layout.report(CID), layout.base / 'export' / 'aggregate.json',
                layout.base / 'export' / 'aggregate.md')
    before = _bytes(selected)
    _fail_once(monkeypatch, selected[2])
    code, result = invoke(capsys, root, 'evaluate', '--corpus-id', CID)
    assert code == 2 and result['code'] == 'PT-TIERW-CONFIG'
    assert _bytes(selected) == before
    assert not (layout.base / 'publication' / 'active.json').exists()


def test_incomplete_marker_blocks_readers_and_new_publications(tmp_path, capsys):
    root = tmp_path / 'ptcal'
    layout = Layout(root)
    marker = layout.base / 'publication' / 'active.json'
    marker.parent.mkdir(parents=True)
    marker.write_bytes(dumps({'tier': 'W', 'corpus_id': CID, 'phase': 'pairs', 'backup': '.publication-lost'}))
    for command in ('status', 'pairs', 'evaluate'):
        code, result = invoke(capsys, root, command, '--corpus-id', CID)
        assert code == 3 and result['code'] == 'PT-TIERW-BLOCKED'
    assert marker.exists()


def test_concurrent_publication_cannot_overwrite_another_marker(tmp_path):
    layout = Layout(tmp_path / 'ptcal')
    first_a, first_b = layout.manifest(CID), layout.pairs(CID)
    first_a.parent.mkdir(parents=True)
    first_a.write_bytes(b'old-a\n')
    first_b.write_bytes(b'old-b\n')
    first = PublicationGroup(layout, CID, 'pairs')
    first.stage(first_a, b'first-a\n')
    first.stage(first_b, b'first-b\n')
    with pytest.raises(TierWError, match='incomplete Tier-W publication'):
        PublicationGroup(layout, CID, 'pairs')  # second attempt cannot snapshot stale prior bytes
    assert first.marker.exists() and first_a.read_bytes() == b'old-a\n' and first_b.read_bytes() == b'old-b\n'
    first.commit()
    assert first_a.read_bytes() == b'first-a\n' and first_b.read_bytes() == b'first-b\n'
    assert not first.marker.exists()


@pytest.mark.parametrize('mutation', ['missing', 'foreign', 'digest', 'pair-count', 'foreign-row', 'cancelled'])
def test_run_receipt_and_row_ownership_fail_closed(tmp_path, capsys, mutation):
    root = tmp_path / 'ptcal'
    prepare(tmp_path, capsys, root)
    place(root)
    step(capsys, root, 'symbols')
    step(capsys, root, 'labels')
    write_matches(root)
    layout = Layout(root)
    matches = layout.matches(CID)
    receipt = matches.with_name('run.json')
    previous_labels = _bytes(layout.labels_dir(CID).glob('*.jsonl'))
    record = json.loads(receipt.read_bytes())
    if mutation == 'missing':
        receipt.unlink()
    elif mutation == 'foreign':
        record['corpus_id'] = 'tier-w-foreign'
    elif mutation == 'digest':
        matches.write_bytes(matches.read_bytes() + b'\n')
    elif mutation == 'pair-count':
        record['pairs'] = 2
    elif mutation == 'cancelled':
        record['status'] = 'cancelled'
    else:
        rows = [json.loads(line) for line in matches.read_text().splitlines()]
        rows[0]['pair'] = 'tw.foreign'
        raw = (''.join(json.dumps(row) + '\n' for row in rows)).encode()
        matches.write_bytes(raw)
        record['matches_sha256'] = hashlib.sha256(raw).hexdigest()
    if mutation in {'foreign', 'pair-count', 'foreign-row', 'cancelled'}:
        receipt.write_bytes(dumps(record))
    for command in ('labels', 'evaluate'):
        code, result = invoke(capsys, root, command, '--corpus-id', CID)
        assert code in {1, 2} and result['code'] in {'PT-TIERW-VERIFY', 'PT-TIERW-INPUT'}
    assert _bytes(layout.labels_dir(CID).glob('*.jsonl')) == previous_labels
    assert not layout.report(CID).exists()


def test_foreign_detail_row_does_not_change_evaluation(tmp_path, capsys):
    root = tmp_path / 'ptcal'
    prepare(tmp_path, capsys, root)
    place(root)
    step(capsys, root, 'symbols')
    step(capsys, root, 'labels')
    write_matches(root)
    step(capsys, root, 'labels')
    step(capsys, root, 'evaluate')
    layout = Layout(root)
    selected = (layout.report(CID), layout.base / 'export' / 'aggregate.json',
                layout.base / 'export' / 'aggregate.md')
    before = _bytes(selected)
    detail = next(layout.labels_dir(CID).glob('*.detail.jsonl'))
    rows = [json.loads(line) for line in detail.read_text().splitlines()]
    rows[0]['pair'] = 'tw.foreign'
    detail.write_text(''.join(json.dumps(row) + '\n' for row in rows), encoding='utf-8')
    code, result = invoke(capsys, root, 'evaluate', '--corpus-id', CID)
    assert code == 1 and result['code'] == 'PT-TIERW-VERIFY'
    assert _bytes(selected) == before


def test_stale_labels_after_missing_map_cannot_be_scored(tmp_path, capsys):
    root = tmp_path / 'ptcal'
    prepare(tmp_path, capsys, root)
    place(root)
    step(capsys, root, 'symbols')
    step(capsys, root, 'labels')
    write_matches(root)
    step(capsys, root, 'labels')
    step(capsys, root, 'evaluate')
    layout = Layout(root)
    selected = (layout.report(CID), layout.base / 'export' / 'aggregate.json',
                layout.base / 'export' / 'aggregate.md')
    before = _bytes(selected)
    binary = load_pairs(layout.pairs(CID).read_bytes()).binaries[0]
    layout.symbols(binary.sha256, 'msf').unlink()
    code, result = invoke(capsys, root, 'labels', '--corpus-id', CID)
    assert code == 1 and result['missing_maps'] == 1 and result['labelled'] == 0
    code, result = invoke(capsys, root, 'evaluate', '--corpus-id', CID)
    assert code == 1 and result['code'] == 'PT-TIERW-VERIFY'
    assert _bytes(selected) == before


def test_new_valid_run_selection_requires_candidate_relabelling(tmp_path, capsys):
    root = tmp_path / 'ptcal'
    prepare(tmp_path, capsys, root)
    place(root)
    step(capsys, root, 'symbols')
    step(capsys, root, 'labels')
    write_matches(root)
    step(capsys, root, 'labels')
    step(capsys, root, 'evaluate')
    layout = Layout(root)
    selected = (layout.report(CID), layout.base / 'export' / 'aggregate.json',
                layout.base / 'export' / 'aggregate.md')
    before = _bytes(selected)
    matches = layout.matches(CID)
    rows = [json.loads(line) for line in matches.read_text().splitlines()]
    rows[0]['match_id'] = 'new-selection'
    raw = (''.join(json.dumps(row) + '\n' for row in rows)).encode()
    matches.write_bytes(raw)
    receipt = matches.with_name('run.json')
    record = json.loads(receipt.read_bytes())
    record['matches_sha256'] = hashlib.sha256(raw).hexdigest()
    receipt.write_bytes(dumps(record))
    code, result = invoke(capsys, root, 'evaluate', '--corpus-id', CID)
    assert code == 1 and result['code'] == 'PT-TIERW-VERIFY'
    assert _bytes(selected) == before
    step(capsys, root, 'labels')
    step(capsys, root, 'evaluate')


@pytest.mark.parametrize('linked_root', [False, True], ids=['tier-w', 'root'])
def test_symlinked_tier_w_root_cannot_receive_catalogue(tmp_path, capsys, linked_root):
    root = tmp_path / 'ptcal'
    outside = tmp_path / 'outside'
    outside.mkdir()
    try:
        if linked_root:
            root.symlink_to(outside, target_is_directory=True)
        else:
            root.mkdir()
            (root / 'tier-w').symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip('directory symlinks unavailable')
    code, result = invoke(capsys, root, 'catalogue', '--from-file', str(source(tmp_path)), '--corpus-id', CID)
    assert code == 2 and result['code'] == 'PT-TIERW-CONFIG'
    assert not list(outside.iterdir())
