"""``kb attach`` with and without ``--repair`` when the project or one of its rows cannot be read, on an attached
project, on a folder that holds another project, and for an acquired project. Synthetic; offline."""
from __future__ import annotations

import sqlite3

import pytest
from kbc_k1_support import no_sockets  # noqa: F401
from kbc_k3_support import FixedClock, Kb, write_pair
from test_kbc_acquire_cli import (  # noqa: F401  (ready and staging_root are fixtures)
    HOSTS,
    NEWER,
    OLDER,
    URL_N,
    URL_O,
    Server,
    acquirer,
    plan_of,
    ready,
    staging_root,
)
from test_kbc_attach_repair import (
    Interrupt,
    changes,
    interrupted_attach,
    pending,
    project_rows,
    repair_backups,
    tree,
    unfinished,
    workspace_state,
)

from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.kbcorrelation import wiring
from patchtrace.kbcorrelation.store import KbcStoreError, WorkspaceStore
from patchtrace.models import AnalysisRun
from patchtrace.persistence import ProjectStore
from patchtrace.sample import synthetic_pe
from patchtrace.service import ProjectService

pytestmark = pytest.mark.usefixtures('no_sockets')


def locked(project):
    return ProjectService.open(project, maintenance=False)


def assert_links_without_preview(kb, inv, project, state='context-pending'):
    code, doc, _ = kb('attach', str(project), '--investigation', inv)
    assert code == 3 and doc['status'] == 'partial' and doc['result']['repair_plan'] == []
    assert [link['state'] for link in doc['result']['links']] == [state]
    assert any(warning.startswith('PT-KBC-STORAGE: the project cannot be') for warning in doc['warnings'])
    assert str(project.parent) not in doc['warnings'][-1]
    text = kb('attach', str(project), '--investigation', inv, as_json=False)[1]
    assert 'could not be previewed' in text
    code, doc, err = kb('attach', str(project), '--investigation', inv, '--repair')
    assert code == 3 and doc['status'] == 'failed' and doc['error'].startswith('PT-KBC-STORAGE')
    assert 'Traceback' not in err


@pytest.mark.parametrize('stopped', [pending, unfinished])
def test_a_project_that_is_open_elsewhere_keeps_its_links_and_names_the_reason(tmp_path, capsys, stopped):
    kb, inv, project = stopped(tmp_path, capsys)
    before = (workspace_state(kb, inv), project_rows(project), tree(project))
    holder = locked(project)
    try:
        assert_links_without_preview(kb, inv, project, 'intent' if stopped is unfinished else 'context-pending')
    finally:
        holder.close()
    assert (workspace_state(kb, inv), project_rows(project), tree(project)) == before
    assert repair_backups(project) == []
    assert kb('attach', str(project), '--investigation', inv, '--repair')[0] == 0


@pytest.mark.parametrize('lost', ['database', 'folder'])
def test_a_missing_database_or_folder_keeps_the_links_and_writes_nothing(tmp_path, capsys, lost):
    kb, inv, project = pending(tmp_path, capsys)
    if lost == 'database':
        (project / 'project.sqlite3').rename(tmp_path / 'moved.sqlite3')
    else:
        project.rename(tmp_path / 'moved')
    before = (workspace_state(kb, inv), tree(project) if project.exists() else None)
    assert_links_without_preview(kb, inv, project)
    assert (workspace_state(kb, inv), tree(project) if project.exists() else None) == before


@pytest.mark.parametrize('call', [
    lambda port, pid: port.list_rows(pid, 'kb-context'),
    lambda port, pid: port.get_row(pid, 'kb-context', 'k'),
    lambda port, pid: port.put_row(pid, 'kb-context', 'k', b'{}'),
    lambda port, pid: port.backup(pid, 'kb-repair'),
    lambda port, pid: port.write_acquisition_sidecar(pid, b'{}'),
], ids=['list_rows', 'get_row', 'put_row', 'backup', 'write_acquisition_sidecar'])
def test_every_project_read_or_write_names_a_project_it_cannot_open(tmp_path, capsys, call):
    _, _, project = pending(tmp_path, capsys)
    port = wiring.RealProjectPort()
    project_id = port.open_project(str(project))
    holder = locked(project)
    try:
        with pytest.raises(KbcStoreError) as raised:
            call(port, project_id)
        assert raised.value.code == 'PT-KBC-STORAGE'
    finally:
        holder.close()


def test_a_table_that_cannot_be_queried_is_named_too(tmp_path, capsys):
    kb, inv, project = pending(tmp_path, capsys)
    port = wiring.RealProjectPort()
    project_id = port.open_project(str(project))
    port.put_row(project_id, 'kb-context', 'k', b'{}')
    db = sqlite3.connect(project / 'project.sqlite3')
    with db:
        db.execute('ALTER TABLE enrichment_entries RENAME COLUMN body_sha256 TO gone')
    db.close()
    for read in (lambda: port.list_rows(project_id, 'kb-context'),
                 lambda: port.get_row(project_id, 'kb-context', 'k')):
        with pytest.raises(KbcStoreError) as raised:
            read()
        assert raised.value.code == 'PT-KBC-STORAGE'


def bad_utf8(column, at):
    """``column`` with its byte ``at`` (1-based) turned into one that no UTF-8 text can hold there."""
    blob = f'CAST({column} AS BLOB)'
    return f"{column} = CAST(substr({blob}, 1, {at - 1}) || X'80' || substr({blob}, {at + 1}) AS TEXT)"


DAMAGE = {'hash': "body = replace(body, 'unknowns', 'unknownz')", 'json': "body = '{'", 'utf8': bad_utf8('body', 41),
          **{name: bad_utf8(name, 1) for name in ('body_sha256', 'status', 'created', 'project_id', 'run_id', 'input_digest')}}


def damage(project, kind, how):
    db = sqlite3.connect(project / 'project.sqlite3')
    with db:
        assert db.execute(f'UPDATE enrichment_entries SET {DAMAGE[how]} WHERE kind=?', (kind,)).rowcount == 1
    db.close()


@pytest.mark.parametrize('how', list(DAMAGE))
def test_a_damaged_context_row_is_backed_up_and_then_replaced(tmp_path, capsys, how):
    kb, inv, project = unfinished(tmp_path, capsys)
    damage(project, 'kb-context', how)
    code, doc, _ = kb('explain', str(project))
    assert code == 3 and doc['error'].startswith('PT-KBC-VERIFY')
    code, doc, _ = kb('attach', str(project), '--investigation', inv)
    assert code == 3
    assert [a for _, a, name in changes(doc) if (name or '').startswith('kb-context:')] == ['replace']
    code, doc, _ = kb('attach', str(project), '--investigation', inv, '--repair')
    assert code == 0 and [link['state'] for link in doc['result']['links']] == ['attached']
    assert len(repair_backups(project)) == 1 and len(doc['result']['backups']) == 1
    assert kb('explain', str(project))[0] == 0


def test_an_attached_project_needs_no_plan_so_the_index_is_not_read(tmp_path, capsys):
    kb, inv, project = pending(tmp_path, capsys)
    assert kb('attach', str(project), '--investigation', inv, '--repair')[0] == 0
    for stored in (kb.workspace / 'objects').rglob('*.gz'):
        stored.write_bytes(b'x')
    code, doc, _ = kb('attach', str(project), '--investigation', inv)
    assert code == 0 and doc['status'] == 'complete' and doc['warnings'] == []
    assert doc['result']['repair_plan'] == []


def test_the_preview_stops_at_a_folder_that_holds_another_project(tmp_path, capsys, monkeypatch):
    kb = Kb(tmp_path, capsys)
    kb.loaded()
    inv = kb.search('KB5099001')[1]['result']['investigation_id']
    older, newer = write_pair(tmp_path)
    project = tmp_path / 'P'

    def full(*args, **kwargs):
        raise OSError(28, 'full')

    with monkeypatch.context() as patched:
        patched.setattr(wiring.RealProjectPort, 'create_project', full)
        assert kb('import-pair', inv, '--older', str(older), '--newer', str(newer), '--project',
                  str(project))[0] == 3
    others = tmp_path / 'x1.sys', tmp_path / 'x2.sys'
    for seed, path in enumerate(others, 4):
        path.write_bytes(synthetic_pe(seed))
    ProjectService.create(*others, 'another', project).close()
    before = tree(project)
    code, doc, _ = kb('attach', str(project), '--investigation', inv)
    (step,) = doc['result']['repair_plan']
    assert code == 3 and step['changes'] == [] and step['blocked'].startswith('PT-KBC-VERIFY')
    code, doc, _ = kb('attach', str(project), '--investigation', inv, '--repair')
    assert code == 3 and doc['result']['issues'][0]['code'] == 'PT-KBC-VERIFY' and tree(project) == before


def acquire_stopped(ready, tmp_path, capsys, fault):  # noqa: F811
    kb, _, inv, flags, project = ready
    sha = plan_of(kb, inv, flags, project)['plan_sha']
    env = wiring.build_env(clock=FixedClock(), acquirer=acquirer(Server({URL_O: OLDER, URL_N: NEWER})),
                           fault=fault)
    Kb(tmp_path, capsys, env=env)('acquire', inv, '--project', str(project), *flags, '--consent-hosts', HOSTS,
                                  '--consent-plan', sha)
    assert fault.fired
    return kb, inv, project


def test_the_preview_of_an_acquired_project_names_its_evidence(ready, staging_root, tmp_path,  # noqa: F811
                                                              capsys):
    kb, inv, project = acquire_stopped(ready, tmp_path, capsys,
                                       Interrupt('before_cas', after='attach_before_row'))
    planned = changes(kb('attach', str(project), '--investigation', inv)[1])
    with WorkspaceStore(kb.workspace, create=False) as ws:
        ((_, _, body),) = ws.journal_ops()
    evidence = body['acquisition_id']
    assert [(a, name.split('/')[1]) for t, a, name in planned if t == 'sidecar'] == [
        ('keep', 'winbindex'), ('keep', 'acquisitions'), ('keep', 'sources'), ('keep', 'investigations')]
    assert [(a, name.split(':')[0]) for t, a, name in planned if t == 'row'] == [
        ('keep', 'kb-investigation'), ('keep', 'kb-acquisition'), ('keep', 'kb-context')]
    (sidecar,) = (project / 'kb' / 'acquisitions').glob('*.json')
    altered = sidecar.read_bytes() + b' '
    sidecar.write_bytes(altered)
    damage(project, 'kb-acquisition', 'json')
    planned = changes(kb('attach', str(project), '--investigation', inv)[1])
    assert ('sidecar', 'conflict', f'kb/acquisitions/{evidence}.json') in planned
    assert ('row', 'conflict', f'kb-acquisition:{evidence}') in planned
    code, doc, _ = kb('attach', str(project), '--investigation', inv, '--repair')
    assert code == 3 and doc['result']['issues'] and sidecar.read_bytes() == altered


def test_a_preview_of_an_unrecorded_create_reads_the_database_it_would_reuse(tmp_path, capsys):
    kb, inv, project = interrupted_attach(tmp_path, capsys, Interrupt('after_project_create'))
    assert ('project', 'keep', None) in changes(kb('attach', str(project), '--investigation', inv)[1])
    holder = locked(project)
    try:
        code, doc, _ = kb('attach', str(project), '--investigation', inv)
        assert code == 3 and doc['result']['repair_plan'] == []
        assert any(warning.startswith('PT-KBC-STORAGE') for warning in doc['warnings'])
    finally:
        holder.close()


def test_a_damaged_investigation_row_is_backed_up_and_then_replaced(tmp_path, capsys):
    kb, inv, project = unfinished(tmp_path, capsys)
    damage(project, 'kb-investigation', 'utf8')
    code, doc, _ = kb('attach', str(project), '--investigation', inv)
    assert [a for _, a, name in changes(doc) if (name or '').startswith('kb-investigation:')] == ['replace']
    code, doc, _ = kb('attach', str(project), '--investigation', inv, '--repair')
    assert code == 0 and [link['state'] for link in doc['result']['links']] == ['attached']
    assert len(repair_backups(project)) == 1


def full_disk(*args, **kwargs):
    raise sqlite3.OperationalError('database or disk is full')


def test_a_row_that_cannot_be_written_is_not_reported_as_a_project_that_cannot_be_opened(tmp_path, capsys,
                                                                                        monkeypatch):
    kb, inv, project = pending(tmp_path, capsys)
    monkeypatch.setattr(EnrichmentStore, 'publish', full_disk)
    code, doc, _ = kb('attach', str(project), '--investigation', inv, '--repair')
    (issue,) = doc['result']['issues']
    assert code == 3 and (issue['code'], issue['message']) == ('PT-KBC-STORAGE', 'a project row could not be written')
    assert issue['details'] == {'cause': 'OperationalError'}


def test_a_backup_that_cannot_be_written_is_named_as_the_backup(tmp_path, capsys, monkeypatch):
    kb, inv, project = unfinished(tmp_path, capsys)
    damage(project, 'kb-context', 'hash')
    monkeypatch.setattr(ProjectStore, 'copy_verified', full_disk)
    code, doc, _ = kb('attach', str(project), '--investigation', inv, '--repair')
    assert code == 3 and doc['error'].startswith('PT-KBC-STORAGE: the verified backup')


@pytest.mark.parametrize('stopped', [pending, unfinished])
def test_a_preview_and_explain_leave_an_unfinished_run_as_it_was_saved(tmp_path, capsys, stopped):
    kb, inv, project = stopped(tmp_path, capsys)
    store = ProjectStore(project)
    saved = store.load()
    saved.runs.append(AnalysisRun(status='running', id='r1'))
    store.save(saved)
    digest = store.snapshot_sha256()
    store.close()
    assert kb('attach', str(project), '--investigation', inv)[0] == 3
    kb('explain', str(project))
    kb('leads', str(project))
    store = ProjectStore(project)
    try:
        assert store.snapshot_sha256() == digest
        assert [run.status for run in store.load(recover_interrupted=False).runs] == ['running']
    finally:
        store.close()


def unrecorded(tmp_path, capsys):
    return interrupted_attach(tmp_path, capsys, Interrupt('after_project_create'))


@pytest.mark.parametrize('stopped', [pending, unfinished, unrecorded])
def test_a_repair_saves_no_recovery_of_an_unfinished_run_either(tmp_path, capsys, stopped):
    """The rows do not need it, and a disk that fills at that save read as a project that cannot be opened."""
    kb, inv, project = stopped(tmp_path, capsys)
    store = ProjectStore(project)
    saved = store.load()
    saved.runs.append(AnalysisRun(status='running', id='r1'))
    store.save(saved)
    digest = store.snapshot_sha256()
    store.close()
    assert kb('attach', str(project), '--investigation', inv, '--repair')[0] == 0
    store = ProjectStore(project)
    try:
        assert store.snapshot_sha256() == digest
        assert [run.status for run in store.load(recover_interrupted=False).runs] == ['running']
    finally:
        store.close()


@pytest.mark.parametrize('kind', ['kb-context', 'kb-investigation'])
def test_an_unreadable_row_that_the_repair_cannot_replace_is_named_before_and_after(tmp_path, capsys, kind):
    """A damaged row id names no row: the repair adds the right one beside it, and the damaged one stays."""
    kb, inv, project = unfinished(tmp_path, capsys)
    db = sqlite3.connect(project / 'project.sqlite3')
    with db:
        db.execute(f"UPDATE enrichment_entries SET {bad_utf8('id', len(kind) + 3)} WHERE kind=?", (kind,))
    db.close()
    attach = ('attach', str(project), '--investigation', inv)
    texts = []
    for flags, expected in (((), 3), (('--repair',), 0)):
        code, doc, _ = kb(*attach, *flags)
        assert code == expected
        assert [a for _, a, name in changes(doc) if (name or '').startswith(f'{kind}:')] == ['add']
        (warning,) = doc['warnings']
        assert warning.startswith('PT-KBC-VERIFY: ') and 'does not replace' in warning
        texts.append(warning)
        assert ('kb explain' in warning) is (kind == 'kb-context')
    assert texts[0] == texts[1]
    code, doc, _ = kb('explain', str(project))
    assert code == (3 if kind == 'kb-context' else 0)


def test_an_unreadable_row_that_spells_the_same_id_is_named_too(tmp_path, capsys):
    """An id that became a BLOB reads like the planned one, but it is another row: the repair adds the right one."""
    kb, inv, project = unfinished(tmp_path, capsys)
    db = sqlite3.connect(project / 'project.sqlite3')
    with db:
        db.execute("UPDATE enrichment_entries SET id=CAST(id AS BLOB) WHERE kind='kb-context'")
    db.close()
    for flags in ((), ('--repair',)):
        (warning,) = kb('attach', str(project), '--investigation', inv, *flags)[1]['warnings']
        assert warning.startswith('PT-KBC-VERIFY: ') and 'kb explain' in warning


def test_the_text_answer_names_the_unreadable_row_too(tmp_path, capsys):
    kb, inv, project = unfinished(tmp_path, capsys)
    db = sqlite3.connect(project / 'project.sqlite3')
    with db:
        db.execute(f"UPDATE enrichment_entries SET {bad_utf8('id', 15)} WHERE kind='kb-context'")
    db.close()
    for flags in ((), ('--repair',)):
        text = kb('attach', str(project), '--investigation', inv, *flags, as_json=False)[1]
        assert 'PT-KBC-VERIFY: ' in text and '\ufffd' not in text and '\\x' not in text


def test_a_damaged_row_that_the_repair_replaces_needs_no_warning(tmp_path, capsys):
    kb, inv, project = unfinished(tmp_path, capsys)
    damage(project, 'kb-context', 'hash')
    for flags in ((), ('--repair',)):
        assert kb('attach', str(project), '--investigation', inv, *flags)[1]['warnings'] == []
