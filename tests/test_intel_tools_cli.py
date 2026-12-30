"""`patchtrace intel-tools` (SPEC-29 tools T8) through the real `cli.main`, with FAKE engine executables that print
committed real-tool output captured on SYNTHETIC PE pairs. Orchestration and envelope only; not live evidence."""
from __future__ import annotations

import json
import shutil
from types import SimpleNamespace

import pytest
from intel_tools_support import fake_engine, golden
from test_intel_tools_pe import PAIRS
from unified_wire_support import DAMAGE, bundle_next_to, bundled_java, damage_bundle

from patchtrace import cli
from patchtrace.intelligence.tools import cli as tools_cli
from patchtrace.intelligence.tools.runner import ToolManifest, _status_for_unavailable
from patchtrace.service import ProjectService


def make_project(tmp_path, pair: str):
    older, newer = PAIRS[pair]()
    files = {}
    for side, data in (('older', older), ('newer', newer)):
        files[side] = tmp_path / f'{side}.exe'
        files[side].write_bytes(data)
    service = ProjectService.create(files['older'], files['newer'], 'tools', tmp_path / 'case')
    mapping = {a.sha256: golden(f'capa/{pair}-{a.side}.json').decode() for a in service.project.artifacts}
    root = service.root
    service.store.close()
    return root, mapping


def fake_capa(tmp_path, mapping):
    body = ('import hashlib\nsha = hashlib.sha256(open(ARGS[-1], "rb").read()).hexdigest()\n'
            f'OUT = {mapping!r}\nsys.stdout.write(OUT[sha])\n')
    return fake_engine(tmp_path / 'bin', 'capa', run_body=body)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in tools_cli.ENV.values():
        monkeypatch.delenv(name, raising=False)


def invoke(capsys, *argv):
    code = cli.main(['intel-tools', *argv])
    out, err = capsys.readouterr()
    return code, out, err


def test_probe_reports_configured_engines_in_the_envelope(tmp_path, capsys):
    _root, mapping = make_project(tmp_path, 'capa-api')
    exe = fake_capa(tmp_path, mapping)
    code, out, _err = invoke(capsys, 'probe', '--capa', str(exe), '--capa-accept-untested', '--json')
    document = json.loads(out)
    assert code == 0 and document['contract'] == 'enrichment-cli/1' and document['command'] == 'intel-tools probe'
    row = document['result']['engines'][0]
    assert row['engine'] == 'capa' and row['supported'] and row['untested_version'] and row['executable'] == exe.name
    assert str(tmp_path) not in out        # basenames only
    code, out, _err = invoke(capsys, 'probe', '--capa', str(exe), '--json')   # unpinned, no opt-in
    assert code == 2 and not json.loads(out)['result']['engines'][0]['supported']


def test_probe_with_nothing_configured_or_a_relative_path_is_exit_2(tmp_path, capsys, monkeypatch):
    code, out, _err = invoke(capsys, 'probe', '--json')
    assert code == 2 and len(json.loads(out)['result']['engines']) == 3
    code, out, err = invoke(capsys, 'probe', '--capa', 'capa', '--json')
    assert code == 2 and 'absolute' in err and json.loads(out)['status'] == 'failed'
    monkeypatch.setenv('PATCHTRACE_CAPA', 'relative/capa')
    assert invoke(capsys, 'probe', '--json')[0] == 2


def test_run_then_delta_end_to_end(tmp_path, capsys):
    root, mapping = make_project(tmp_path, 'capa-api')
    exe = fake_capa(tmp_path, mapping)
    code, out, _err = invoke(capsys, 'run', str(root), '--capa', str(exe), '--capa-accept-untested', '--json')
    document = json.loads(out)
    assert code == 0 and document['status'] == 'complete'
    assert [(r['engine'], r['side'], r['status']) for r in document['result']['runs']] == [
        ('capa', 'older', 'ok'), ('capa', 'newer', 'ok')]
    assert 'stderr' not in out and str(tmp_path) not in out
    code, out, _err = invoke(capsys, 'delta', str(root), '--json')
    deltas = json.loads(out)['result']['deltas']
    assert code == 0 and deltas[0]['engine'] == 'capa' and deltas[0]['comparable']
    assert deltas[0]['value_gate'] == 'unvalidated'


def test_delta_of_an_unchanged_pair_is_exit_4(tmp_path, capsys):
    root, mapping = make_project(tmp_path, 'capa-control')
    exe = fake_capa(tmp_path, mapping)
    assert invoke(capsys, 'run', str(root), '--capa', str(exe), '--capa-accept-untested', '--json')[0] == 0
    assert invoke(capsys, 'delta', str(root), '--json')[0] == 4


def test_delta_without_evidence_is_exit_2(tmp_path, capsys):
    root, _mapping = make_project(tmp_path, 'capa-api')
    code, out, _err = invoke(capsys, 'delta', str(root), '--json')
    assert code == 2 and json.loads(out)['result']['deltas'] == []


def test_run_exit_codes_partial_nothing_runnable_and_invalid(tmp_path, capsys):
    root, mapping = make_project(tmp_path, 'capa-api')
    exe = fake_capa(tmp_path, mapping)
    code, out, _err = invoke(capsys, 'run', str(root), '--profile', 'context', '--capa', str(exe),
                             '--capa-accept-untested', '--json')
    assert code == 3 and json.loads(out)['status'] == 'partial'          # capa ok, FLOSS absent
    assert invoke(capsys, 'run', str(root), '--json')[0] == 2             # nothing configured: nothing runnable
    assert invoke(capsys, 'run', str(root), '--engines', 'floss', '--capa', str(exe), '--json')[0] == 2
    assert invoke(capsys, 'run', str(root), '--engines', 'bogus', '--json')[0] == 2


# --- the Ghidra backend of capa and the runtime that ships next to PatchTrace -------------------------------------

@pytest.fixture
def ghidra_capa(tmp_path, monkeypatch, capsys):
    """`run --capa-backend ghidra` with the bundle's own paths, and the Java each start of capa was given."""
    root, mapping = make_project(tmp_path, 'capa-api')
    given = tmp_path / 'given'
    given.mkdir()
    body = ('import hashlib, os, pathlib, uuid\n'
            f'(pathlib.Path({str(given)!r}) / uuid.uuid4().hex).write_text(os.environ.get("JAVA_HOME", ""))\n'
            'sha = hashlib.sha256(open(ARGS[-1], "rb").read()).hexdigest()\n'
            f'OUT = {mapping!r}\nsys.stdout.write(OUT[sha])\n')
    exe = fake_engine(tmp_path / 'bin', 'capa', run_body=body)
    ref = bundle_next_to(tmp_path / 'app')
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(tmp_path / 'app'))

    def start(ghidra=ref.ghidra, java=ref.java_home, backend='ghidra', extra=()):
        for path in given.iterdir():
            path.unlink()
        code, out, _err = invoke(capsys, 'run', str(root), '--capa', str(exe), '--capa-accept-untested',
                                 '--capa-backend', backend, '--ghidra-dir', str(ghidra), '--java-home', str(java),
                                 '--json', *extra)
        return code, json.loads(out), [path.read_text() for path in given.iterdir()]
    return ref, start


def refused(document, code: str) -> bool:
    rows = document['result']['runs']
    return len(rows) == 2 and document['status'] == 'failed' and all(
        (row['status'], row['error_code'], row['evidence']) == ('unsupported', 'PT-TOOL-UNSUPPORTED', 0)
        and row['error'].startswith(f'{code}: ') and row['error'].endswith('extract the complete ZIP again')
        for row in rows)


@pytest.mark.parametrize('damage', [*DAMAGE, 'no-java', 'no-ghidra', 'no-folder'])
def test_capa_is_not_given_the_ghidra_and_java_of_a_damaged_bundle(ghidra_capa, tmp_path, damage):
    ref, start = ghidra_capa
    if damage in DAMAGE:
        damage_bundle(ref, damage)
    else:
        {'no-java': bundled_java(ref), 'no-ghidra': ref.ghidra, 'no-folder': ref.root}[damage].rename(tmp_path / 'aside')
    code, document, given = start()
    assert not given and code == 2 and refused(document, DAMAGE.get(damage, 'PT-BUNDLE-MISSING')), document


def test_a_bundle_that_is_complete_again_is_used_at_once(ghidra_capa, tmp_path):
    """The refusal is not remembered, and a file name in it does not make the tool look absent."""
    ref, start = ghidra_capa
    java, aside = bundled_java(ref), tmp_path / 'aside'
    java.rename(aside)
    code, document, given = start()
    assert not given and code == 2 and refused(document, 'PT-BUNDLE-MISSING')
    aside.rename(java)
    code, _document, given = start()
    assert code == 0 and len(given) == 2
    manifest = ToolManifest(engine='capa', license='Apache-2.0', supported=False, cli_path='/capa',
                            reason='PT-BUNDLE-EXTRA: python/missing.txt - extract the complete ZIP again')
    assert _status_for_unavailable(manifest) == ('unsupported', 'PT-TOOL-UNSUPPORTED')


@pytest.mark.parametrize('own', ['ghidra', 'java'])
def test_capa_is_not_given_one_part_of_a_damaged_bundle_either(ghidra_capa, tmp_path, own):
    ref, start = ghidra_capa
    path = tmp_path / 'own'
    if own == 'ghidra':
        shutil.copytree(ref.ghidra, path)
    else:
        shutil.copytree(ref.java_home, path)
    code, _document, given = start(**{own: path})
    assert code == 0 and len(given) == 2
    damage_bundle(ref, 'extra-file')
    code, document, given = start(**{own: path}, extra=['--no-cache'])
    assert not given and code == 2 and refused(document, 'PT-BUNDLE-EXTRA')


def test_an_intact_bundle_a_stored_result_and_the_other_backend_run_as_before(ghidra_capa):
    ref, start = ghidra_capa
    code, _document, given = start()
    assert code == 0 and given == [str(ref.java_home)] * 2
    damage_bundle(ref, 'cut-jar')
    code, document, given = start()                              # the stored result: nothing starts
    assert code == 0 and not given and all(row['cache_hit'] for row in document['result']['runs'])
    code, document, given = start(backend='vivisect')            # capa's own analysis uses no Ghidra
    assert code == 0 and given == [''] * 2


def test_a_long_file_name_in_the_bundle_does_not_hide_the_way_out(ghidra_capa):
    ref, start = ghidra_capa
    folder = ref.ghidra
    for _ in range(3):
        folder = folder / ('d' * 180)
    folder.mkdir(parents=True)
    (folder / 'extra').write_bytes(b'x')
    code, document, given = start()
    assert not given and code == 2 and refused(document, 'PT-BUNDLE-EXTRA')


def test_exit_code_table():
    def result(status, evidence=0):
        return SimpleNamespace(run=SimpleNamespace(status=status, evidence_count=evidence))
    assert tools_cli._run_exit([result('ok', 3), result('ok', 1)], False)[0] == 0
    assert tools_cli._run_exit([result('none-found'), result('none-found')], False)[0] == 4
    assert tools_cli._run_exit([result('ok', 3), result('failed')], False)[0] == 3
    assert tools_cli._run_exit([result('absent'), result('unsupported')], False)[0] == 2
    assert tools_cli._run_exit([result('ok', 3), result('cancelled')], False)[0] == 5
    assert tools_cli._run_exit([result('ok', 3)], True)[0] == 5


def test_hook_in_cli_is_registered():
    assert 'intel-tools' in cli.COMMANDS and cli.HANDLERS['intel-tools'] is tools_cli.dispatch
