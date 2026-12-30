"""``kb attach`` on a project whose stored analysis results fill the enrichment limit: the advisory context is
refused, the preview says so, and no stored result makes room for it. Synthetic; offline."""
from __future__ import annotations

import sqlite3

import pytest
from kbc_k1_support import no_sockets  # noqa: F401
from kbc_k3_support import Kb, write_pair
from test_kbc_attach_repair import (
    Interrupt,
    changes,
    interrupted_attach,
    make_context_differ,
    pending,
    project_rows,
    tree,
    unfinished,
)

from patchtrace.enrichment import storage
from patchtrace.enrichment.contracts import EnrichmentError
from patchtrace.enrichment.storage import EnrichmentStore, Guard
from patchtrace.service import ProjectService

pytestmark = pytest.mark.usefixtures('no_sockets')


def stored(project) -> dict[str, tuple[int, str]]:
    db = sqlite3.connect(f'{(project / "project.sqlite3").as_uri()}?mode=ro', uri=True)
    try:
        return {row_id: (size, sha) for row_id, size, sha in db.execute(
            'SELECT id, LENGTH(CAST(body AS BLOB)), body_sha256 FROM enrichment_entries')}
    finally:
        db.close()


def used(project) -> int:
    return sum(size for size, _ in stored(project).values())


def analysed(project) -> None:
    """Three generations of stored analysis results, all but the newest of which a full project may evict."""
    with ProjectService.open(project, maintenance=False) as service:
        store = EnrichmentStore(service.store)
        guard = Guard(service.project.id, 'run', 'a' * 64, 'b' * 64)
        for rid in ('r0', 'r1', 'r2'):
            for kind in ('signals', 'ranking', 'pipeline'):
                store.publish(kind, guard, guard, 0, 'complete',
                              {'stage_ids': {'ranking': rid}, 'config_digest': 'c', 'default_profile': True,
                               'pad': 'x' * 40_000}, f'{kind}:{rid}')


def differing(tmp_path, capsys):
    kb, inv, project = unfinished(tmp_path, capsys)
    make_context_differ(project)
    return kb, inv, project


def unrecorded(tmp_path, capsys):
    return interrupted_attach(tmp_path, capsys, Interrupt('after_project_create'))


@pytest.mark.parametrize('stopped', [pending, differing, unrecorded])
def test_a_full_project_refuses_the_context_and_keeps_every_result(tmp_path, capsys, monkeypatch, stopped):
    kb, inv, project = stopped(tmp_path, capsys)
    analysed(project)
    before = (stored(project), tree(project))
    backups = sorted((project / 'backups').iterdir())
    with monkeypatch.context() as full:
        full.setattr(storage, 'MAX_TOTAL', used(project) - 1)
        code, doc, _ = kb('attach', str(project), '--investigation', inv)
        (step,) = doc['result']['repair_plan']
        assert code == 3 and step['changes'] == [] and step['blocked'].startswith('PT-KBC-LIMIT')
        text = kb('attach', str(project), '--investigation', inv, as_json=False)[1]
        assert 'would stop: PT-KBC-LIMIT' in text and 'Nothing is deleted' in text
        code, doc, _ = kb('attach', str(project), '--investigation', inv, '--repair')
        (issue,) = doc['result']['issues']
        assert code == 3 and [link['state'] for link in doc['result']['links']] == ['context-pending']
        assert issue['code'] == 'PT-KBC-LIMIT' and issue['details'] == {'cause': 'PT-ENRICH-LIMIT'}
        assert 'no stored result was removed' in issue['message'] and doc['result']['backups'] == []
        assert (stored(project), tree(project)) == before
        assert sorted((project / 'backups').iterdir()) == backups
        text = kb('attach', str(project), '--investigation', inv, '--repair', as_json=False)[1]
        assert 'PT-KBC-LIMIT' in text  # the text answer names the reason too
    assert kb('attach', str(project), '--investigation', inv, '--repair')[0] == 0
    assert before[0].keys() <= stored(project).keys() and kb('explain', str(project))[0] == 0


@pytest.mark.parametrize('stopped', [pending, differing, unrecorded])
def test_a_project_of_a_newer_patchtrace_is_refused_before_anything_is_written(tmp_path, capsys, stopped):
    kb, inv, project = stopped(tmp_path, capsys)
    analysed(project)
    db = sqlite3.connect(project / 'project.sqlite3')
    with db:
        db.execute("UPDATE enrichment_meta SET value=? WHERE key='extension_version'",
                   (str(storage.EXTENSION_VERSION + 1),))
    db.close()
    before = (stored(project), tree(project), sorted((project / 'backups').iterdir()))
    (step,) = kb('attach', str(project), '--investigation', inv)[1]['result']['repair_plan']
    assert step['changes'] == [] and 'newer PatchTrace' in step['blocked']
    code, doc, _ = kb('attach', str(project), '--investigation', inv, '--repair')
    (issue,) = doc['result']['issues']
    assert code == 3 and issue['code'] == 'PT-KBC-STORAGE' and issue['details'] == {'cause': 'PT-ENRICH-STALE'}
    assert 'newer PatchTrace' in issue['message'] and doc['result']['backups'] == []
    assert (stored(project), tree(project), sorted((project / 'backups').iterdir())) == before


@pytest.mark.parametrize('spare', [0, -1])
def test_the_preview_and_the_repair_agree_at_the_last_byte(tmp_path, capsys, monkeypatch, spare):
    sizes = []
    for name in ('measured', 'limited'):
        (tmp_path / name).mkdir()
        kb, inv, project = pending(tmp_path / name, capsys)
        analysed(project)
        if name == 'measured':
            assert kb('attach', str(project), '--investigation', inv, '--repair')[0] == 0
            sizes.append(used(project))
    monkeypatch.setattr(storage, 'MAX_TOTAL', sizes[0] + spare)
    before = stored(project)
    (step,) = kb('attach', str(project), '--investigation', inv)[1]['result']['repair_plan']
    assert (step['blocked'] is None) is (spare == 0)
    code, _, _ = kb('attach', str(project), '--investigation', inv, '--repair')
    assert code == (0 if spare == 0 else 3)
    assert before.items() <= stored(project).items() and used(project) <= sizes[0] + spare


def test_a_row_written_after_the_check_still_removes_nothing(tmp_path, capsys, monkeypatch):
    """The limit is checked again by the write itself, which must not make room either."""
    from patchtrace.kbcorrelation.wiring import RealProjectPort
    kb, inv, project = pending(tmp_path, capsys)
    analysed(project)
    before = stored(project)
    monkeypatch.setattr(RealProjectPort, 'check_room', lambda *_: None)
    monkeypatch.setattr(storage, 'MAX_TOTAL', used(project) + 1)
    code, doc, _ = kb('attach', str(project), '--investigation', inv, '--repair')
    assert code == 3 and [i['code'] for i in doc['result']['issues']] == ['PT-KBC-LIMIT']
    assert stored(project) == before


def test_a_new_project_attaches_as_before(tmp_path, capsys):
    kb = Kb(tmp_path, capsys)
    kb.loaded()
    inv = kb.search('KB5099001')[1]['result']['investigation_id']
    older, newer = write_pair(tmp_path)
    project = tmp_path / 'P'
    code, _, _ = kb('import-pair', inv, '--older', str(older), '--newer', str(newer),
                    '--project', str(project))
    assert code == 0
    assert len(project_rows(project)) == 2
    assert changes(kb('attach', str(project), '--investigation', inv)[1]) == []


def test_a_store_write_that_may_not_evict_is_refused_and_can_be_asked_before(tmp_path, monkeypatch):
    with ProjectService.sample(tmp_path / 'case') as service:
        store, guard = EnrichmentStore(service.store), Guard('p', 'r', 'a' * 64, 'b' * 64)
        body = {'pad': 'x' * 100}
        store.check_room([('kb-context:a', body)])  # no table yet: nothing is created
        assert 'enrichment_entries' not in store._tables()
        for rid in ('r0', 'r1'):
            store.publish('pipeline', guard, guard, 0, 'complete', {'config_digest': 'c', **body},
                          f'pipeline:{rid}')
        size = len('{"pad":""}') + 100
        kept = [e.id for e in store.entries('pipeline')]
        total = 'SELECT SUM(LENGTH(body)) FROM enrichment_entries'
        full = service.store.connection.execute(total).fetchone()[0]
        monkeypatch.setattr(storage, 'MAX_TOTAL', full + size)
        store.check_room([('kb-context:a', body)])
        for refused in (lambda: store.check_room([('kb-context:a', body), ('kb-context:b', body)]),
                        lambda: store.check_room([('kb-context:a', {'pad': 'x' * 101})]),
                        lambda: store.publish('kb-context', guard, guard, 0, 'ok', {'pad': 'x' * 101},
                                              'kb-context:a', evict=False)):
            with pytest.raises(EnrichmentError) as error:
                refused()
            assert error.value.code == 'PT-ENRICH-LIMIT' and error.value.recoverable
        assert [e.id for e in store.entries('pipeline')] == kept and store.entries('kb-context') == []
        store.publish('kb-context', guard, guard, 0, 'ok', body, 'kb-context:a', evict=False)
        store.check_room([('kb-context:a', body)])  # the row it replaces makes room for itself
        assert not list((service.root / 'backups').glob('*retention*'))
