"""SPEC-33 s11: `python -m tools.calibration.tier_w <cmd>`. Hermetic: the self-made tiny_v1/tiny_v2 PE+PDB
fixtures and made-up Winbindex records; sockets are patched to raise. No Microsoft data, no Ghidra, nothing
executed."""
from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
from argparse import Namespace
from pathlib import Path

import pytest
from tier_w_builders import ROOT, TIER_W_FIXTURES, TINY, gz, monthly_line, tiny_winbindex_doc, wb_doc

sys.path.insert(0, str(ROOT))
from tools.calibration import corpus  # noqa: E402
from tools.calibration.common import strict_json  # noqa: E402
from tools.calibration.contracts import load_manifest  # noqa: E402
from tools.calibration.tier_w import catalogue as CAT  # noqa: E402
from tools.calibration.tier_w import run_local as R  # noqa: E402
from tools.calibration.tier_w.contracts import load_catalogue, load_pairs, load_symbol_map  # noqa: E402
from tools.calibration.tier_w.fetch import guid_age, pdb_request, sha256_file  # noqa: E402
from tools.calibration.tier_w.paths import Layout  # noqa: E402

CID = 'tier-w-t'
NAME = 'tiny.dll'
HOSTS = 'winbindex.m417z.com,msdl.microsoft.com'
UNWIRED = ('labels', 'audit', 'review', 'audit-report', 'run', 'evaluate')


def cli():
    from tools.calibration.tier_w import cli as module
    return module


@pytest.fixture
def root(tmp_path, monkeypatch):
    def refuse(*_a, **_k):
        raise AssertionError('Tier-W CLI test attempted network access')
    monkeypatch.setattr(socket, 'create_connection', refuse)
    monkeypatch.setattr(socket.socket, 'connect', refuse)
    path = tmp_path / 'ptcal'
    monkeypatch.setenv(corpus.ROOT_ENV, str(path))
    return path


@pytest.fixture
def invoke(root, capsys):
    """Run one command in-process; every outcome must be exactly one strict-JSON line on stdout."""
    def call(*argv, corpus_id=CID):
        code = cli().main([*argv, *(('--corpus-id', corpus_id) if corpus_id is not None else ())])
        lines = capsys.readouterr().out.strip().splitlines()
        assert len(lines) == 1, lines
        doc = strict_json(lines[0].encode())
        assert doc['exit'] == code
        return code, doc
    return call


def source(tmp_path, name=f'{NAME}.json.gz', doc=None) -> Path:
    path = tmp_path / 'in' / name
    path.parent.mkdir(parents=True, exist_ok=True)
    data = tiny_winbindex_doc() if doc is None else doc
    path.write_bytes(gz(data) if name.endswith('.gz') else json.dumps(data).encode())
    return path


def import_tiny(tmp_path, invoke, *extra):
    return invoke('catalogue', '--from-file', str(source(tmp_path)), '--data-date', '2026-10-01',
                  '--family', f'{NAME}=usermode-dll', *extra)


@pytest.fixture
def tiny(tmp_path, root, invoke) -> Layout:
    """A corpus of one pair over the two self-made PEs, before anything is stored."""
    assert import_tiny(tmp_path, invoke)[0] == 0
    assert invoke('pairs', '--allow-incomplete')[0] == 0
    return Layout(root)


def store(layout: Layout, *, pdbs=True):
    """What `fetch` would leave behind."""
    for name in TINY:
        pe = TIER_W_FIXTURES / f'{name}.pe'
        target = layout.root / 'binaries' / sha256_file(pe) / NAME
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(pe, target)
        if pdbs:
            pdb_name, guid, age = pdb_request(pe)
            pdb = layout.pdb(pdb_name, guid_age(guid, age))
            pdb.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(TIER_W_FIXTURES / f'{name}.pdb', pdb)


def tree(root: Path) -> dict[str, bytes]:
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in sorted(root.rglob('*')) if p.is_file()}


# ---- the offline stages ----------------------------------------------------------------------------------

def test_offline_stages_end_to_end(tmp_path, root, invoke, monkeypatch):
    cwd = tmp_path / 'cwd'
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    layout = Layout(root)
    docs = {}
    code, docs['catalogue'] = import_tiny(tmp_path, invoke)
    assert code == 0 and docs['catalogue']['status'] == 'ok' and docs['catalogue']['tier_w'] == 'catalogue'
    assert [docs['catalogue'][key] for key in ('catalogues', 'builds', 'eligible')] == [1, 2, 2]
    stored = load_catalogue(layout.catalogue(NAME).read_bytes())
    assert stored.source == 'winbindex@2026-10-01' and stored.family == 'usermode-dll'

    code, docs['pairs'] = invoke('pairs', '--allow-incomplete')
    assert code == 0 and docs['pairs']['pairs'] == 1 and docs['pairs']['binaries'] == 2
    assert docs['pairs']['complete'] is False and 'class:kernel' in docs['pairs']['missing']
    manifest = load_manifest(layout.manifest(CID).read_bytes())
    sidecar = load_pairs(layout.pairs(CID).read_bytes())
    assert manifest.corpus_id == sidecar.corpus_id == CID and manifest.created == sidecar.created

    before = tree(root)
    code, docs['fetch-plan'] = invoke('fetch-plan')
    sizes = sum((TIER_W_FIXTURES / f'{n}.pe').stat().st_size for n in TINY)
    plan = docs['fetch-plan']
    assert code == 0 and (plan['planned'], plan['missing'], plan['missing_bytes']) == (2, 2, sizes)
    assert plan['disk_needed'] > sizes and tree(root) == before
    stored_at = [f'binaries/{b.sha256}/{NAME}' for b in manifest.binaries]
    assert [d['path'] for d in plan['downloads']] == stored_at
    assert all(re.fullmatch(rf'https://msdl\.microsoft\.com/download/symbols/{re.escape(NAME)}/[0-9A-Fa-f]+/'
                            rf'{re.escape(NAME)}', d['url']) for d in plan['downloads'])

    store(layout)
    code, docs['symbols'] = invoke('symbols')
    assert code == 0 and docs['symbols']['exported'] == 2 and docs['symbols']['problems'] == []
    for binary in manifest.binaries:
        doc = load_symbol_map(layout.symbols(binary.sha256, 'msf').read_bytes())
        assert doc.image.sha256 == binary.sha256 and doc.symbols and doc.tier == 'W'

    code, docs['status'] = invoke('status')
    assert code == 0
    assert docs['status']['binaries'] == {'planned': 2, 'verified': 2, 'missing': 0, 'mismatched': 0}
    assert (docs['status']['catalogues'], docs['status']['pairs'], docs['status']['maps']) == (1, 1, 2)
    assert docs['status']['cancel'] is False and not any(cwd.iterdir())

    # Whatever a stage prints, run_local lets through numbers only.
    secrets = (str(root), NAME, 'tiny', sidecar.pairs[0].id, manifest.binaries[0].id, '.pdb', 'https', 'KB50')
    for stage, doc in docs.items():
        view = json.dumps(R.aggregate_only(doc))
        assert not any(s in view for s in secrets) and not re.search('[0-9a-f]{16,}', view), (stage, view)


def test_fetch_plan_lists_the_pdb_once_its_binary_is_stored(tiny, invoke):
    store(tiny, pdbs=False)
    code, plan = invoke('fetch-plan')
    assert code == 0 and plan['missing'] == plan['missing_bytes'] == 0 and plan['missing_pdbs'] == 2
    for name, item in zip(TINY, sorted(plan['downloads'], key=lambda d: d['path']), strict=True):
        key = item['path'].split('/')[3]
        assert item['path'] == f'tier-w/pdbs/{name}.pdb/{key}/{name}.pdb'
        assert item['url'] == f'https://msdl.microsoft.com/download/symbols/{name}.pdb/{key}/{name}.pdb'
    store(tiny)
    assert invoke('fetch-plan')[1]['downloads'] == []


@pytest.mark.parametrize('content', [b'', b'garbage', 'other'], ids=['empty', 'garbage', 'other-pdb'])
def test_fetch_plan_lists_a_stored_pdb_that_symbols_rejects(tiny, invoke, content):
    store(tiny)
    first, second = sorted(p for p in (tiny.base / 'pdbs').rglob('*.pdb') if p.is_file())
    first.write_bytes(second.read_bytes() if content == 'other' else content)
    assert invoke('symbols')[1]['rejected_pdbs'] == 1
    code, plan = invoke('fetch-plan')
    assert code == 0 and (plan['missing_pdbs'], plan['rejected_pdbs']) == (0, 1)
    assert [d['path'] for d in plan['downloads']] == [first.relative_to(tiny.root).as_posix()]


@pytest.mark.parametrize('damage', ['truncated', 'other-image'])
def test_status_counts_only_maps_that_load_and_belong_to_their_binary(tiny, invoke, damage):
    store(tiny)
    assert invoke('symbols')[0] == 0
    first, second = sorted((tiny.base / 'symbols').glob('*.json'))
    first.write_bytes(b'' if damage == 'truncated' else second.read_bytes())
    code, doc = invoke('status')
    assert code == 0 and doc['maps'] == 1


def test_a_damaged_binary_is_planned_again_and_never_exported(tiny, invoke):
    store(tiny)
    target = next((tiny.root / 'binaries').rglob(NAME))
    target.write_bytes(target.read_bytes() + b'\0')
    plan = invoke('fetch-plan')[1]
    assert plan['missing'] == 1
    assert [d['path'] for d in plan['downloads']] == [target.relative_to(tiny.root).as_posix()]
    code, doc = invoke('symbols')
    assert code == 1 and doc['status'] == 'partial' and (doc['exported'], doc['mismatched']) == (1, 1)
    assert not tiny.symbols(target.parent.name, 'msf').exists()
    assert invoke('status')[1]['binaries'] == {'planned': 2, 'verified': 1, 'missing': 0, 'mismatched': 1}


@pytest.mark.parametrize('damage, outcome', [('binaries', 'missing_binaries'), ('pdbs', 'missing_pdbs'),
                                             ('swap', 'rejected_pdbs'), ('garbage', 'rejected_pdbs')])
def test_symbols_reports_each_shortfall_as_partial(tiny, invoke, damage, outcome):
    if damage != 'binaries':
        store(tiny, pdbs=damage != 'pdbs')
    stored = sorted(p for p in (tiny.base / 'pdbs').rglob('*.pdb') if p.is_file())
    if damage == 'swap':
        first, second = (p.read_bytes() for p in stored)
        stored[0].write_bytes(second)
        stored[1].write_bytes(first)
    elif damage == 'garbage':
        for path in stored:
            path.write_bytes(b'not a pdb')
    code, doc = invoke('symbols')
    assert code == 1 and doc['status'] == 'partial' and doc[outcome] == 2 and doc['exported'] == 0
    assert len(doc['problems']) == 2 and all(outcome in p for p in doc['problems'])
    assert not (tiny.base / 'symbols').exists()


def test_one_unexportable_binary_does_not_stop_the_others(tiny, invoke, monkeypatch):
    """pydantic and the PE/MSF readers all raise ValueError subclasses for bad input."""
    store(tiny)
    real, seen = cli().export_msf, []

    def flaky(pe, pdb, layout):
        seen.append(pe)
        if len(seen) == 1:
            raise ValueError('bad table')
        return real(pe, pdb, layout)
    monkeypatch.setattr(cli(), 'export_msf', flaky)
    code, doc = invoke('symbols')
    assert code == 1 and (doc['failed'], doc['exported']) == (1, 1) and 'bad table' in doc['problems'][0]


# ---- catalogue import ------------------------------------------------------------------------------------

def test_catalogue_accepts_plain_json_and_explicit_names(tmp_path, root, invoke):
    path = source(tmp_path, 'download(1).json')
    code, doc = invoke('catalogue', NAME, '--from-file', str(path), '--data-date', '2026-10-01',
                       '--family', f'{NAME}=usermode-dll')
    assert code == 0 and doc['builds'] == 2 and Layout(root).catalogue(NAME).is_file()


@pytest.mark.parametrize('date', [None, '2026/10/01', '20261001', '2026-02-29', '2026-W40-1'])
def test_catalogue_needs_a_real_data_date(tmp_path, root, invoke, date):
    """The copy does not carry its data date, so it is asked for and never guessed from the file's mtime."""
    extra = ('--data-date', date) if date else ()
    code, doc = invoke('catalogue', '--from-file', str(source(tmp_path)), '--family', f'{NAME}=usermode-dll',
                       *extra)
    assert code == 2 and doc['code'] == 'PT-TIERW-INPUT' and 'data-date' in doc['message']
    assert not root.exists()


@pytest.mark.parametrize('argv, expected', [
    ([NAME, 'other.dll'], 'one NAME'), (['--family', NAME], '--family'),
    (['--family', f'{NAME}=game'], '--family'), ([], 'unknown family')],
    ids=['names', 'family-shape', 'family-class', 'family-missing'])
def test_catalogue_input_errors_write_nothing(tmp_path, root, invoke, argv, expected):
    code, doc = invoke('catalogue', *argv, '--from-file', str(source(tmp_path)), '--data-date', '2026-10-01')
    assert code == 2 and doc['code'] == 'PT-TIERW-INPUT' and expected in doc['message'] and not root.exists()


@pytest.mark.parametrize('second', ['afd.sys.json', f'{NAME}.json'], ids=['damaged', 'same-name'])
def test_catalogue_writes_all_or_nothing(tmp_path, root, invoke, second):
    good, bad = source(tmp_path), source(tmp_path, second)
    if second == 'afd.sys.json':
        bad.write_bytes(b'{"broken": ')
    code, doc = invoke('catalogue', '--from-file', str(good), '--from-file', str(bad),
                       '--data-date', '2026-10-01', '--family', f'{NAME}=usermode-dll')
    assert code == 2 and doc['code'] == 'PT-TIERW-INPUT' and not root.exists()


NOTHING_USABLE = {
    'empty': lambda good: {}, 'error-body': lambda good: {'error': 'not found'},
    'uppercase-hashes': lambda good: {digest.upper(): entry for digest, entry in good.items()},
    'no-x64': lambda good: {digest: {**entry, 'fileInfo': {**entry['fileInfo'], 'machineType': 332}}
                            for digest, entry in good.items()}}


@pytest.mark.parametrize('existing', [True, False], ids=['replace', 'first'])
@pytest.mark.parametrize('damage', NOTHING_USABLE)
def test_a_document_without_a_usable_build_is_not_a_catalogue(tmp_path, root, invoke, damage, existing):
    """Stored, it would drop the family out of the corpus while `pairs` still reports full coverage."""
    if existing:
        assert import_tiny(tmp_path, invoke)[0] == 0
    before = tree(root)
    good = source(tmp_path, 'afd.sys.json', wb_doc(*monthly_line('a', '11-24H2', 26100, 3)))
    bad = source(tmp_path, f'{NAME}.json', NOTHING_USABLE[damage](tiny_winbindex_doc()))
    code, doc = invoke('catalogue', '--from-file', str(good), '--from-file', str(bad),
                       '--data-date', '2026-10-02', '--family', f'{NAME}=usermode-dll')
    assert code == 2 and doc['code'] == 'PT-TIERW-INPUT' and NAME in doc['message'], doc
    skipped, non_x64 = {'empty': (0, 0), 'error-body': (1, 0), 'uppercase-hashes': (2, 0),
                        'no-x64': (0, 2)}[damage]
    assert f'{skipped} skipped' in doc['message'] and f'{non_x64} not x64' in doc['message']
    assert tree(root) == before


# ---- pairs: one generation of two documents --------------------------------------------------------------

def test_pairs_input_errors(tmp_path, root, invoke):
    code, doc = invoke('pairs')
    assert code == 2 and 'catalogue' in doc['message']
    import_tiny(tmp_path, invoke)
    code, doc = invoke('pairs')
    assert code == 2 and '--allow-incomplete' in doc['message'] and not Layout(root).manifest(CID).exists()
    code, doc = invoke('pairs', '--allow-incomplete', '--max-adjacent', '-1')
    assert code == 2 and 'max_adjacent' in doc['message']


def test_pairs_options_reach_the_builder(tmp_path, root, invoke):
    import_tiny(tmp_path, invoke)
    code, doc = invoke('pairs', '--allow-incomplete', '--lines', '11-24H2, 11-26H1', '--since', '2025-01-01',
                       '--max-adjacent', '7', '--recent-lines', '3', '--security-only')
    assert code == 0 and doc['pairs'] == 0
    params = load_pairs(Layout(root).pairs(CID).read_bytes()).params
    assert params == {'lines': ('11-24H2', '11-26H1'), 'since': '2025-01-01', 'max_adjacent': 7,
                      'recent_lines': 3, 'security_only': True, 'cross': True}
    assert invoke('symbols')[0] == 1  # nothing to export is not a success


def test_pairs_names_the_families_that_yield_no_pair(tmp_path, root, invoke):
    """One build makes no pair and is not an exclusion either, so nothing else in the summary shows it."""
    import_tiny(tmp_path, invoke)
    lone = source(tmp_path, 'afd.sys.json', wb_doc(*monthly_line('a', '11-24H2', 26100, 1)))
    assert invoke('catalogue', '--from-file', str(lone), '--data-date', '2026-10-01')[0] == 0
    code, doc = invoke('pairs', '--allow-incomplete')
    assert code == 0 and doc['excluded_builds'] == 0 and doc['without_pairs'] == ['afd.sys']
    # run_local drops the names, so the number is what tells its reader that a family is absent.
    view = R.aggregate_only(doc)
    assert view['without_pairs_count'] == 1 and 'without_pairs' not in view


@pytest.mark.parametrize('existing', [True, False], ids=['replace', 'first'])
def test_a_failed_sidecar_write_keeps_the_previous_pair(tmp_path, root, invoke, monkeypatch, existing):
    import_tiny(tmp_path, invoke)
    if existing:
        invoke('pairs', '--allow-incomplete')
    layout, before = Layout(root), tree(root)
    real = cli().write_json

    def full(path, document):
        if path == layout.pairs(CID):
            raise OSError(28, 'No space left on device')
        return real(path, document)
    monkeypatch.setattr(cli(), 'write_json', full)
    code, doc = invoke('pairs', '--allow-incomplete', '--since', '2025-01-01')
    assert code == 2 and 'No space left' in doc['message'] and tree(root) == before


def test_pairs_never_replaces_the_documents_of_another_corpus(tiny, invoke):
    """`<id>.pairs` names the sidecar of `<id>`; ids that differ only in case are one file on Windows."""
    before = tree(tiny.root)
    for corpus_id in (f'{CID}.pairs', f'{CID}.PAIRS'):
        code, doc = invoke('pairs', '--allow-incomplete', corpus_id=corpus_id)
        assert code == 2 and doc['code'] == 'PT-TIERW-INPUT' and '.pairs' in doc['message']
    assert tree(tiny.root) == before
    # What a case-insensitive file system shows for the id tier-w-T (there this writes the same file again).
    tiny.manifest('tier-w-T').write_bytes(tiny.manifest(CID).read_bytes())
    before = tree(tiny.root)
    code, doc = invoke('pairs', '--allow-incomplete', corpus_id='tier-w-T')
    assert code == 2 and doc['code'] == 'PT-TIERW-INPUT' and CID in doc['message']
    assert tree(tiny.root) == before


def test_pairs_repairs_a_damaged_manifest(tiny, invoke):
    tiny.manifest(CID).write_bytes(b'{"broken": ')
    assert invoke('status')[0] == 2
    assert invoke('pairs', '--allow-incomplete')[0] == 0 and invoke('status')[0] == 0


@pytest.mark.parametrize('command', ['fetch-plan', 'symbols', 'status'])
@pytest.mark.parametrize('damage', ['created', 'corpus-id', 'binary', 'pair', 'no-manifest', 'no-sidecar'])
def test_documents_of_different_generations_are_refused(tiny, invoke, command, damage):
    path = tiny.pairs(CID)
    doc = json.loads(path.read_bytes())
    if damage == 'created':
        doc['created'] = '2020-01-01T00:00:00Z'
    elif damage == 'corpus-id':
        doc['corpus_id'] = 'tier-w-other'
    elif damage == 'binary':
        doc['binaries'][0]['sha256'] = 'f' * 64
    elif damage == 'pair':
        doc['pairs'][0]['older'] = doc['pairs'][0]['newer']
    path.write_text(json.dumps(doc), encoding='utf-8')
    if damage in ('no-manifest', 'no-sidecar'):
        (tiny.manifest(CID) if damage == 'no-manifest' else path).unlink()
    code, out = invoke(command)
    assert code == 2 and out['code'] == 'PT-TIERW-INPUT' and 'pairs' in out['message']


# ---- network, unwired stages and explicit exits ----------------------------------------------------------

@pytest.mark.parametrize('argv, code', [
    (['catalogue'], 2), (['catalogue', NAME, '--consent-hosts', ''], 2),
    (['catalogue', '--consent-hosts', 'example.com'], 2),
    (['catalogue', '--consent-hosts', 'msdl.microsoft.com'], 2),
    (['catalogue', '--consent-hosts', HOSTS], 3), (['resolve'], 2),
    (['resolve', '--consent-hosts', f'{HOSTS},example.com'], 2), (['resolve', '--consent-hosts', HOSTS], 3),
    (['fetch'], 2), (['fetch', '--consent-hosts', 'winbindex.m417z.com'], 2),
    (['fetch', '--consent', HOSTS], 2), (['fetch', '--consent-hosts', 'msdl.microsoft.com'], 3),
], ids=['cat', 'cat-empty', 'cat-foreign', 'cat-wrong', 'cat-ok', 'res', 'res-foreign', 'res-ok', 'fet',
        'fet-wrong', 'fet-abbreviated', 'fet-ok'])
def test_network_stages_refuse_without_consent_and_are_blocked_with_it(root, invoke, argv, code):
    got, doc = invoke(*argv)
    assert got == code and doc['status'] == ('blocked' if code == 3 else 'failed') and not root.exists()
    assert ('not wired' in doc['message']) == (code == 3)


@pytest.mark.parametrize('stage', UNWIRED)
def test_unwired_stages_are_blocked_with_a_reason_whatever_the_options(root, invoke, stage):
    for extra in ((), ('--producer', 'msf', '--python', 'py', '--condition=symbols-hidden')):
        code, doc = invoke(stage, *extra)
        assert code == 3 and doc['status'] == 'blocked' and doc['code'] == 'PT-TIERW-BLOCKED'
        assert stage in doc['message'] and len(doc['message']) > len(stage) + 20
    assert not root.exists()


@pytest.mark.parametrize('producer', ['ghidra', 'llvm-pdbutil'])
def test_symbols_with_an_unwired_producer_is_blocked(tiny, invoke, producer):
    store(tiny)
    code, doc = invoke('symbols', '--producer', producer)
    assert code == 3 and producer in doc['message'] and not (tiny.base / 'symbols').exists()


def test_cancel_file_stops_symbols(tiny, invoke):
    store(tiny)
    tiny.cancel_file.write_text('stop', encoding='utf-8')
    code, doc = invoke('symbols')
    assert code == 5 and doc['status'] == 'cancelled' and not (tiny.base / 'symbols').exists()
    assert invoke('status')[1]['cancel'] is True


def test_root_inside_the_work_tree_is_refused(invoke, monkeypatch):
    inside = ROOT / 'tmp-tier-w-root'
    monkeypatch.setenv(corpus.ROOT_ENV, str(inside))
    code, doc = invoke('status')
    assert code == 2 and 'inside the work tree' in doc['message'] and not inside.exists()


@pytest.mark.parametrize('argv, corpus_id', [
    (['status'], 'bad id'), (['status'], 'tier-x-1'), (['status'], ''), (['run'], 'bad id'),
    (['pairs'], None), (['nope'], CID), ([], None), (['pairs', '--bogus'], CID), (['status', 'extra'], CID),
    (['pairs', '--recent-lines', 'x'], CID)],
    ids=['space', 'prefix', 'empty', 'unwired', 'no-id', 'command', 'none', 'option', 'positional', 'type'])
def test_usage_errors_are_one_json_line(root, invoke, argv, corpus_id):
    code, doc = invoke(*argv, corpus_id=corpus_id)
    assert code == 2 and doc['status'] == 'failed' and doc['code'] == 'PT-TIERW-INPUT' and not root.exists()


@pytest.mark.parametrize('error, code, expected', [
    (RuntimeError('boom'), 2, 'PT-TIERW-INTERNAL'), (KeyboardInterrupt(), 5, 'PT-TIERW-CANCEL'),
    (PermissionError(13, 'Permission denied'), 2, 'PT-TIERW-CONFIG')], ids=['crash', 'ctrl-c', 'os'])
def test_a_crash_never_exits_like_a_partial_result(invoke, monkeypatch, error, code, expected):
    """Python's own crash exit is 1, which run_local reads as `partial` and carries on."""
    def broken(args, layout):
        raise error
    monkeypatch.setitem(cli().HANDLERS, 'status', broken)
    got, doc = invoke('status')
    assert got == code and doc['code'] == expected


@pytest.mark.parametrize('problems, code', [([], 0), (['x: PDB file'], 1)], ids=['clean', 'finding'])
def test_guard_reports_findings(tiny, invoke, monkeypatch, problems, code):
    seen = {}

    def fake(worktree, manifest=None):
        seen.update(worktree=worktree, manifest=manifest)
        return problems
    monkeypatch.setattr(corpus, 'guard', fake)
    got, doc = invoke('guard')
    assert got == code and doc['findings'] == len(problems) and doc['problems'] == problems
    assert seen['worktree'] == ROOT and seen['manifest'].corpus_id == CID and doc['manifest_checked'] is True


def test_guard_without_a_manifest_is_not_a_clean_result(tiny, invoke, monkeypatch):
    """A mistyped corpus id must not read as `no stored binary is in the repository`."""
    monkeypatch.setattr(corpus, 'guard', lambda worktree, manifest=None: [])
    code, doc = invoke('guard', corpus_id='tier-w-typo')
    assert code == 1 and doc['status'] == 'partial' and doc['manifest_checked'] is False
    assert doc['findings'] == 0 and 'not compared' in doc['problems'][0]


# ---- run_local over the real CLI -------------------------------------------------------------------------

def test_every_run_local_stage_is_understood(root, invoke):
    """The argv run_local builds must reach the stage: an input or BLOCKED answer, never a usage error."""
    args = Namespace(corpus_id=CID, consent_hosts=HOSTS, python='py', ghidra_dir='gd', timeout=99)
    codes = {}
    for stage in R.STAGES:
        argv = R.stage_argv(stage, args, 'python')
        assert argv[1:3] == ['-m', 'tools.calibration.tier_w']
        codes[stage], doc = invoke(*argv[3:], corpus_id=None)
        assert doc['tier_w'] == stage and 'unrecognized' not in doc.get('message', ''), doc
    assert codes == {'catalogue': 3, 'resolve': 3, 'pairs': 2, 'fetch': 3, 'symbols': 2, 'labels': 3,
                     'run': 3, 'evaluate': 3, 'status': 0}


def test_run_local_reports_real_stage_states(tmp_path, root, invoke):
    """No fake runner: run_local starts the module itself, over catalogues imported beforehand."""
    names = [*list(CAT.FAMILIES)[:6], 'ntdll.dll']
    argv = []
    for name in names:
        doc = wb_doc(*monthly_line(f'{name}-', '11-24H2', 26100, 3))
        argv += ['--from-file', str(source(tmp_path, f'{name}.json', doc))]
    assert invoke('catalogue', *argv, '--data-date', '2026-10-01')[0] == 0
    assert R.cli_available()
    lines = []
    code = R.run_pipeline(R.build_parser().parse_args(['--corpus-id', CID]), {corpus.ROOT_ENV: str(root)},
                          out=lines.append)
    out = '\n'.join(lines)
    report = json.loads((Layout(root).base / 'reports' / f'{CID}.run-local.json').read_text(encoding='utf-8'))
    assert code == report['exit'] == 3 and 'not landed' not in out
    assert {stage: result['status'] for stage, result in report['stages'].items()} == {
        'catalogue': 'skipped', 'resolve': 'skipped', 'pairs': 'ok', 'fetch': 'skipped', 'symbols': 'partial',
        'labels': 'blocked'}
    assert report['stages']['symbols']['aggregate']['missing_binaries'] == 7 * 3
    assert not any(name in out for name in names) and 'tw.' not in out
    log = Layout(root).base / 'run-local' / CID / 'labels.log'
    assert 'PT-TIERW-BLOCKED' in log.read_text(encoding='utf-8')


@pytest.mark.parametrize('corpus_id, manifest_checked, findings', [(CID, True, 2), ('tier-w-typo', False, 0)],
                         ids=['stored-binaries-in-the-repository', 'no-manifest'])
def test_run_local_guard_compares_the_repository_with_the_corpus_binaries(tiny, corpus_id, manifest_checked,
                                                                          findings):
    """The self-made fixtures are tracked files, so a corpus of them must not end in `guard: ok`. No fake runner."""
    lines = []
    code = R.run_pipeline(R.build_parser().parse_args(['--corpus-id', corpus_id, '--only', 'status']),
                          {corpus.ROOT_ENV: str(tiny.root)}, out=lines.append)
    report = json.loads((tiny.base / 'reports' / f'{corpus_id}.run-local.json').read_text(encoding='utf-8'))
    guard = report['stages']['guard']
    assert code == 1 and (guard['status'], guard['exit']) == ('failed', 1), guard
    assert guard['aggregate']['manifest_checked'] is manifest_checked and guard['aggregate']['findings'] == findings
    log = (tiny.base / 'run-local' / corpus_id / 'guard.log').read_text(encoding='utf-8')
    assert log.count('tests/fixtures/tier_w/tiny_v') == findings and 'tiny_v' not in '\n'.join(lines)


def test_module_entry_point(tmp_path):
    env = {**os.environ, corpus.ROOT_ENV: str(tmp_path / 'ptcal'),
           'PYTHONPATH': os.pathsep.join((str(ROOT / 'src'), str(ROOT)))}
    done = subprocess.run([sys.executable, '-m', 'tools.calibration.tier_w', 'run', '--corpus-id', CID],
                          cwd=ROOT, env=env, capture_output=True, timeout=120, check=False)
    lines = done.stdout.decode('utf-8').strip().splitlines()
    assert done.returncode == 3 and len(lines) == 1 and strict_json(lines[0].encode())['status'] == 'blocked'
