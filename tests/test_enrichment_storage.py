"""SPEC-07 §10: additive enrichment tables keep v1 project compatibility."""
from __future__ import annotations

import hashlib
import sqlite3

import pytest

from patchtrace.enrichment.contracts import EnrichmentError
from patchtrace.enrichment.storage import EnrichmentStore, Guard
from patchtrace.service import ProjectService

G = Guard('p', 'r', 'a' * 64, 'b' * 64)


@pytest.fixture
def service(tmp_path):
    svc = ProjectService.sample(tmp_path / 'case')
    yield svc
    if not svc.store.closed:
        svc.close()


def guard_for(svc):
    run = next(r for r in svc.project.runs if r.raw_sha256)
    return Guard(svc.project.id, run.id, run.raw_sha256, 'c' * 64)


def test_first_use_backs_up_then_creates_tables(service):
    store = EnrichmentStore(service.store)
    store.ensure()
    backups = list((service.root / 'backups').glob('project-pre-enrichment-*.sqlite3'))
    assert len(backups) == 1
    copy = sqlite3.connect(backups[0])
    try:
        names = {r[0] for r in copy.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    finally:
        copy.close()
    assert 'enrichment_entries' not in names and 'current_snapshot' in names
    store.ensure()
    assert len(list((service.root / 'backups').iterdir())) == 1


def test_v1_open_save_backup_still_work_with_extension_tables(service, tmp_path):
    g = guard_for(service)
    EnrichmentStore(service.store).publish('ranking', g, g, service.project.revision, 'complete', {'x': 1}, 'e1')
    root = service.root
    service.close()
    reopened = ProjectService.open(root)
    try:
        assert reopened.store.connection.execute('PRAGMA user_version').fetchone()[0] == 1
        reopened.save()
        copy = reopened.backup(tmp_path / 'backup-copy')
        assert EnrichmentStore(reopened.store).current('ranking', g).body == {'x': 1}
    finally:
        reopened.close()
    restored = ProjectService.open(copy)
    try:
        assert EnrichmentStore(restored.store).current('ranking', g).body == {'x': 1}
    finally:
        restored.close()


def test_table_creation_failure_rolls_back(service, monkeypatch):
    store = EnrichmentStore(service.store)
    real = service.store.connection

    class Failing:
        def __getattr__(self, name):
            return getattr(real, name)

        def execute(self, sql, *args):
            if sql.startswith('CREATE INDEX'):
                raise sqlite3.OperationalError('simulated failure')
            return real.execute(sql, *args)

        def __enter__(self):
            return real.__enter__()

        def __exit__(self, *exc):
            return real.__exit__(*exc)

    monkeypatch.setattr(service.store, 'connection', Failing())
    with pytest.raises(sqlite3.OperationalError):
        store.ensure()
    monkeypatch.undo()
    names = {r[0] for r in real.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert 'enrichment_meta' not in names and 'enrichment_entries' not in names
    assert service.store.load().id == service.project.id


def test_late_result_is_stored_stale_not_current(service):
    store = EnrichmentStore(service.store)
    g = guard_for(service)
    moved = Guard(g.project_id, g.run_id, g.raw_sha256, 'd' * 64)
    entry = store.publish('signals', g, moved, 1, 'complete', {'v': 1}, 'late')
    assert entry.stale
    assert store.current('signals', g) is None
    assert store.entries('signals')[0].stale


def test_current_entry_becomes_stale_when_inputs_change(service):
    store = EnrichmentStore(service.store)
    g = guard_for(service)
    store.publish('ranking', g, g, 1, 'complete', {'v': 1}, 'r1')
    assert store.current('ranking', g) is not None
    rematched = Guard(g.project_id, g.run_id, g.raw_sha256, 'e' * 64)
    assert store.current('ranking', rematched) is None
    assert store.entries('ranking', rematched)[0].stale  # history retained


def test_newer_extension_version_is_read_only_and_preserved(service):
    store = EnrichmentStore(service.store)
    store.ensure()
    with service.store.connection:
        service.store.connection.execute("UPDATE enrichment_meta SET value='99' WHERE key='extension_version'")
    fresh = EnrichmentStore(service.store)
    fresh.ensure()
    assert fresh.read_only
    with pytest.raises(EnrichmentError, match='newer'):
        fresh.publish('ranking', G, G, 1, 'complete', {}, 'x')


def test_publishing_over_an_id_whose_kind_is_damaged_makes_the_row_visible_again(service):
    store, guard = EnrichmentStore(service.store), guard_for(service)
    store.publish('signals', guard, guard, 1, 'complete', {'n': 1}, 'e')
    service.store.connection.execute(f'UPDATE enrichment_entries SET kind={BAD_BYTE}')
    store.publish('signals', guard, guard, 1, 'complete', {'n': 2}, 'e')
    assert [entry.body for entry in store.entries('signals')] == [{'n': 2}]


def test_limits_kind_and_integrity(service, monkeypatch):
    from patchtrace.enrichment import storage
    store = EnrichmentStore(service.store)
    with pytest.raises(EnrichmentError, match='kind'):
        store.publish('bogus', G, G, 1, 'complete', {}, 'x')
    monkeypatch.setattr(storage, 'MAX_ROW', 10)
    with pytest.raises(EnrichmentError, match='32 MiB'):
        store.publish('ranking', G, G, 1, 'complete', {'big': 'x' * 100}, 'x')
    monkeypatch.setattr(storage, 'MAX_ROW', 10_000)
    monkeypatch.setattr(storage, 'MAX_TOTAL', 50)
    store.publish('ranking', G, G, 1, 'complete', {'a': 'x' * 20}, 'one')
    with pytest.raises(EnrichmentError, match='128 MiB'):
        store.publish('ranking', G, G, 1, 'complete', {'a': 'y' * 20}, 'two')
    with service.store.connection:
        service.store.connection.execute("UPDATE enrichment_entries SET body='{\"a\":\"tampered\"}'")
    with pytest.raises(EnrichmentError, match='integrity'):
        store.entries('ranking')


@pytest.mark.parametrize('body', [b'{}', '{', '[' * 200_000, '9' * 5000], ids=['blob', 'cut', 'nested', 'long-number'])
def test_a_row_whose_body_is_no_json_text_is_reported_like_a_failed_hash(service, body):
    store, guard = EnrichmentStore(service.store), guard_for(service)
    for name in ('good', 'bad'):
        store.publish('signals', guard, guard, 1, 'complete', {'n': name}, name)
    data = body if isinstance(body, bytes) else body.encode()
    service.store.connection.execute('UPDATE enrichment_entries SET body=?, body_sha256=? WHERE id=?',
                                     (body, hashlib.sha256(data).hexdigest(), 'bad'))
    seen = []
    [good] = store.entries('signals', on_corrupt=seen.append)
    assert seen == ['bad'] and (good.id, good.body, good.body_json) == ('good', {'n': 'good'}, '{"n":"good"}')
    assert good.body_sha256 == hashlib.sha256(good.body_json.encode()).hexdigest()
    with pytest.raises(EnrichmentError) as error:
        store.entries('signals')
    assert error.value.code == 'PT-ENRICH-INPUT'


BAD_BYTE = "CAST(X'41FF42' AS TEXT)"  # stored as text, but no UTF-8: SQLite refuses to return it
TEXT_COLUMNS = ('id', 'project_id', 'run_id', 'raw_sha256', 'input_digest', 'status', 'created')
DAMAGE = [(column, value) for column in TEXT_COLUMNS for value in (BAD_BYTE, "X'41FF42'")] + [
    ('id', 'NULL'), ('id', "''"), ('project_revision', BAD_BYTE), ('project_revision', "'seven'"),
    ('project_revision', '1.5')]


def two_rows(service, column, value):
    store, guard = EnrichmentStore(service.store), guard_for(service)
    for name in ('good', 'bad'):
        store.publish('signals', guard, guard, 1, 'complete', {'n': name}, name)
    service.store.connection.execute(f"UPDATE enrichment_entries SET {column}={value} WHERE id='bad'")
    return store


@pytest.mark.parametrize(('column', 'value'), DAMAGE)
def test_a_damaged_column_hides_only_its_own_row(service, column, value):
    """One bad byte in any text column failed the query for every row of the kind."""
    store = two_rows(service, column, value)
    seen = []
    [good] = store.entries('signals', on_corrupt=seen.append)
    assert (good.id, good.body, good.guard, good.project_revision) == ('good', {'n': 'good'}, guard_for(service), 1)
    names = {'NULL': '(no id)', "''": '(no id)'}
    assert seen == [names.get(value, 'A\\xffB') if column == 'id' else 'bad']
    with pytest.raises(EnrichmentError) as error:
        store.entries('signals')
    assert error.value.code == 'PT-ENRICH-INPUT'


@pytest.mark.parametrize(('column', 'value'), [case for case in DAMAGE if case[0] != 'id'] + [
    ('body', BAD_BYTE), ('body_sha256', BAD_BYTE), ('body', "X'7B7D'"), ('kind', BAD_BYTE)])
def test_one_damaged_row_read_by_its_id_is_an_enrichment_error(service, column, value):
    store = two_rows(service, column, value)
    with pytest.raises(EnrichmentError) as error:
        store.entry('signals', 'bad')
    assert error.value.code == 'PT-ENRICH-INPUT'
    assert store.entry('signals', 'good').body == {'n': 'good'} and store.entry('signals', 'absent') is None


def test_a_body_nested_past_the_parser_read_by_its_id_is_an_enrichment_error(service):
    store = two_rows(service, 'status', "'complete'")
    body = '[' * 200_000 + ']' * 200_000
    service.store.connection.execute("UPDATE enrichment_entries SET body=?, body_sha256=? WHERE id='bad'",
                                     (body, hashlib.sha256(body.encode()).hexdigest()))
    with pytest.raises(EnrichmentError):
        store.entry('signals', 'bad')
