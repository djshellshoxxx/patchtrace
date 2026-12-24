"""A recorded preregistration is spent by one declared final run (LBL-30, spec 2.1).

Constructed protocol bytes, synthetic digests and temporary folders only: no real lock row, receipt or corpus is used.
"""
from __future__ import annotations

import hashlib
import json
import os

import pytest

from tools.calibration import prereg_gate as G
from tools.calibration import train as T


@pytest.fixture
def lock(tmp_path):
    protocol = tmp_path / 'protocol.md'
    protocol.write_bytes(b'constructed protocol, not a real preregistration\n')
    digest = hashlib.sha256(protocol.read_bytes()).hexdigest()
    qa = tmp_path / 'qa.md'
    qa.write_text(f'| C9-PREREG-v1 | {digest} | 2000-01-01 | Owner approved |\n', encoding='utf-8')
    (tmp_path / 'corpus').mkdir()
    (tmp_path / 'rows').mkdir()
    return protocol, qa, digest


@pytest.fixture
def no_inputs(monkeypatch):
    monkeypatch.setattr(T, '_inputs', lambda *_: pytest.fail('evaluation inputs opened'))


def request(tmp_path, lock, *extra, command='run', prereg=True, inputs=None):
    inputs = ('--rows', str(tmp_path / 'rows')) if inputs is None else inputs
    names = [command, *inputs, '--out', str(tmp_path / 'out'), '--qa', str(lock[1])]
    return [*names, *(['--prereg', str(lock[0])] if prereg else []), *extra]


def final(tmp_path, lock, *extra, corpus=None, **kwargs):
    corpus = tmp_path / 'corpus' if corpus is None else corpus
    return request(tmp_path, lock, '--final-locked-test', '--corpus-dir', str(corpus), *extra, **kwargs)


def refused(argv, capsys, code='PT-KA-LOCK') -> str:
    assert T.main(argv) == T.USAGE
    error = json.loads(capsys.readouterr().err)
    assert error['code'] == code
    return error['error']


def receipts(tmp_path):
    return sorted(tmp_path.rglob('*.lock'))


@pytest.mark.parametrize('command', ['run', 'shift'])
def test_recorded_protocol_never_runs_without_the_final_option(tmp_path, lock, no_inputs, capsys, command):
    assert '--final-locked-test' in refused(request(tmp_path, lock, command=command), capsys)
    assert not receipts(tmp_path) and not (tmp_path / 'out').exists()


@pytest.mark.parametrize('extra', [(), ('--unlocked-prereg',)])
@pytest.mark.parametrize('command', ['run', 'shift'])
def test_locked_form_never_runs_without_the_final_option(tmp_path, lock, no_inputs, capsys, command, extra):
    argv = request(tmp_path, lock, '--locked-form', *extra, command=command, prereg=bool(extra))
    assert '--final-locked-test' in refused(argv, capsys)
    assert not receipts(tmp_path)


@pytest.mark.parametrize('case', [
    'shift', 'no-prereg', 'smoke', 'unlocked', 'no-corpus-dir', 'missing-corpus-dir',
    'corpus-dir-in-repository', 'linked-into-repository', 'output-is-a-file'])
def test_malformed_final_request_does_not_spend_the_look(tmp_path, lock, no_inputs, monkeypatch, capsys, case):
    repository = tmp_path / 'repository'
    (repository / 'corpus').mkdir(parents=True)
    monkeypatch.setattr(T, 'REPO_ROOT', repository, raising=False)
    argv = {
        'shift': lambda: final(tmp_path, lock, command='shift'),
        'no-prereg': lambda: final(tmp_path, lock, prereg=False),
        'smoke': lambda: final(tmp_path, lock, '--smoke'),
        'unlocked': lambda: final(tmp_path, lock, '--unlocked-prereg'),
        'no-corpus-dir': lambda: request(tmp_path, lock, '--final-locked-test'),
        'missing-corpus-dir': lambda: final(tmp_path, lock, corpus=tmp_path / 'mistyped'),
        'corpus-dir-in-repository': lambda: final(tmp_path, lock, corpus=repository / 'corpus'),
        'linked-into-repository': lambda: final(tmp_path, lock, corpus=tmp_path / 'link'),
        'output-is-a-file': lambda: final(tmp_path, lock),
    }[case]()
    if case == 'linked-into-repository':
        try:
            (tmp_path / 'link').symlink_to(repository / 'corpus', target_is_directory=True)
        except OSError:
            pytest.skip('symbolic links are not available')
    if case == 'output-is-a-file':
        (tmp_path / 'out').write_text('occupied', encoding='utf-8')
    refused(argv, capsys)
    assert not receipts(tmp_path) and not (tmp_path / 'mistyped').exists()


@pytest.mark.parametrize('inputs', [(), ('--rows', 'rows', '--merge', 'merge.json'), ('--labels', 'labels')])
def test_wrong_input_mode_does_not_spend_the_look(tmp_path, lock, capsys, inputs):
    refused(final(tmp_path, lock, inputs=inputs), capsys, 'PT-KA-EVAL')
    assert not receipts(tmp_path)


@pytest.mark.parametrize('blocker', ['folder', 'dangling-link', 'read-only-file', 'read-only-folder'])
@pytest.mark.parametrize('name', ['report.json', 'report.md', 'artifact.dev-only.json'])
def test_output_that_cannot_be_written_does_not_spend_the_look(tmp_path, lock, no_inputs, capsys, name, blocker):
    out = tmp_path / 'out'
    out.mkdir()
    if blocker.startswith('read-only') and getattr(os, 'geteuid', lambda: 1)() == 0:
        pytest.skip('root ignores file modes')
    if blocker == 'folder':
        (out / name).mkdir()
    elif blocker == 'dangling-link':
        try:
            (out / name).symlink_to(tmp_path / 'nowhere' / name)
        except OSError:
            pytest.skip('symbolic links are not available')
    elif blocker == 'read-only-file':
        (out / name).write_bytes(b'earlier result')
        (out / name).chmod(0o444)
    elif os.name == 'nt':
        pytest.skip('Windows folders have no write mode')
    else:
        out.chmod(0o555)
    before = sorted(p.name for p in out.iterdir())
    try:
        refused(final(tmp_path, lock, '--artifact'), capsys)
        assert not receipts(tmp_path) and sorted(p.name for p in out.iterdir()) == before
        assert blocker != 'read-only-file' or (out / name).read_bytes() == b'earlier result'
    finally:
        out.chmod(0o755)


def test_output_check_leaves_an_earlier_report_and_no_probe_file(tmp_path, lock, monkeypatch, capsys):
    out = tmp_path / 'out'
    out.mkdir()
    (out / 'report.json').write_bytes(b'earlier result')
    seen = []

    def crash(_args):
        seen.append({p.name: p.read_bytes() for p in out.iterdir()})
        raise T.TrainError('PT-KA-EVAL', 'bad rows')

    monkeypatch.setattr(T, '_inputs', crash)
    refused(final(tmp_path, lock), capsys, 'PT-KA-EVAL')
    assert seen == [{'report.json': b'earlier result'}]


@pytest.mark.parametrize('option', ['--rows', '--labels', '--outputs', '--merge', '--aggregate'])
@pytest.mark.parametrize('wrong', ['missing', 'wrong-type'])
def test_mistyped_input_path_does_not_spend_the_look(tmp_path, lock, no_inputs, capsys, option, wrong):
    folder, file = tmp_path / 'rows', tmp_path / 'merge.json'
    file.write_text('{}', encoding='utf-8')
    given = {'--rows': {'--rows': folder}, '--labels': {'--labels': folder, '--outputs': folder},
             '--merge': {'--merge': file, '--aggregate': file}}
    given['--outputs'], given['--aggregate'] = given['--labels'], given['--merge']
    paths = dict(given[option])
    paths[option] = tmp_path / 'mistyped' if wrong == 'missing' else (file if paths[option] == folder else folder)
    assert T.main(final(tmp_path, lock, inputs=[str(x) for pair in paths.items() for x in pair])) == T.BLOCKED
    error = json.loads(capsys.readouterr().err)
    assert error['code'] == 'PT-KA-BLOCKED' and option in error['error']
    assert not receipts(tmp_path) and not (tmp_path / 'out').exists()


def test_input_check_opens_nothing_and_opened_input_spends_the_look(tmp_path, lock, capsys):
    """Content is only seen after the receipt, so an empty or malformed input still costs the look."""
    assert T.main(final(tmp_path, lock)) == T.BLOCKED                # an existing folder without feature rows
    error = json.loads(capsys.readouterr().err)['error']
    assert 'no tier-r-feature-rows/1 documents' in error and 'spent' in error
    assert len(receipts(tmp_path)) == 1
    assert 'already run' in refused(final(tmp_path, lock), capsys)


def test_repository_root_is_this_checkout():
    assert (T.REPO_ROOT / 'tools' / 'calibration' / 'train.py').samefile(T.__file__)


@pytest.mark.parametrize('row', [
    '| C9-PREREG-v1 | {sha} | pending |',
    '| C9-PREREG-v1 | {sha} | not owner approved |',
    '| C9-PREREG-v1 | {sha} | owner approved: pending |',
    '| C9-PREREG-v1 | {sha} | pending |\n| other | owner approved |',
])
def test_final_run_needs_the_sign_off_cell_in_the_matching_row(tmp_path, lock, no_inputs, capsys, row):
    lock[1].write_text(row.format(sha=lock[2]) + '\n', encoding='utf-8')
    assert 'owner approved' in refused(final(tmp_path, lock), capsys, 'PT-KA-PREREG')
    assert not receipts(tmp_path) and not (tmp_path / 'out').exists()
    assert G.select(lock[0], lock[1]).sha == lock[2]                 # identity alone still needs no sign-off


@pytest.mark.parametrize('failure', [T.TrainError('PT-KA-EVAL', 'bad rows'), RuntimeError('bug'), KeyboardInterrupt()])
def test_receipt_precedes_the_inputs_and_survives_a_crash(tmp_path, lock, monkeypatch, capsys, failure):
    receipt = tmp_path / 'corpus' / f'locked-test-{lock[2]}.lock'
    looks = []

    def crash(_args):
        looks.append(json.loads(receipt.read_bytes())['prereg_sha256'])
        raise failure

    monkeypatch.setattr(T, '_inputs', crash)
    if isinstance(failure, T.TrainError):
        assert 'spent' in refused(final(tmp_path, lock), capsys, 'PT-KA-EVAL')
    else:
        with pytest.raises(type(failure)):
            T.main(final(tmp_path, lock))
    spent = receipt.read_bytes()
    assert 'already run' in refused(final(tmp_path, lock), capsys)
    assert looks == [lock[2]] and receipt.read_bytes() == spent and receipts(tmp_path) == [receipt]


def test_unwritable_receipt_stops_the_run_before_the_inputs(tmp_path, lock, no_inputs, monkeypatch, capsys):
    def deny(*_args, **_kwargs):
        raise PermissionError(13, 'denied')

    monkeypatch.setattr(T, 'run_locked_test', deny, raising=False)
    assert 'receipt' in refused(final(tmp_path, lock), capsys)


@pytest.mark.skipif(os.name == 'nt', reason='Windows cannot open a folder to sync it')
@pytest.mark.parametrize('spent', [False, True], ids=['before-the-receipt', 'after-the-receipt'])
def test_a_corpus_folder_that_cannot_be_flushed(tmp_path, lock, no_inputs, monkeypatch, capsys, spent):
    """Found before the receipt it costs nothing; found after it, the error says that the SHA is gone."""
    real = os.fsync

    def fsync(fd):
        if os.path.samestat(os.fstat(fd), os.stat(tmp_path / 'corpus')) and bool(receipts(tmp_path)) == spent:
            raise OSError(5, 'Input/output error')
        real(fd)

    monkeypatch.setattr(os, 'fsync', fsync)
    error = refused(final(tmp_path, lock), capsys)
    assert 'Input/output error' in error and ('spent' in error) is spent and len(receipts(tmp_path)) == spent


@pytest.mark.parametrize('form', [(), ('--locked-form',)])
def test_completed_final_run_names_its_receipt_and_cannot_repeat(tmp_path, lock, monkeypatch, capsys, form):
    seen = []

    def execute(args, only_shift, selection):
        seen.append((args.locked_form, only_shift, selection.sha))
        return T.FINDINGS, {'command': 'run', 'status': 'halted'}

    monkeypatch.setattr(T, '_execute', execute, raising=False)
    assert T.main(final(tmp_path, lock, *form)) == T.FINDINGS
    summary = json.loads(capsys.readouterr().out)
    assert summary['locked_test_receipt'] == str(tmp_path / 'corpus' / f'locked-test-{lock[2]}.lock')
    assert summary['locked_form'] is bool(form)
    for again in ((), ('--locked-form',)):                           # one run per SHA, not one per form
        refused(final(tmp_path, lock, *again), capsys)
    assert seen == [(bool(form), False, lock[2])]
