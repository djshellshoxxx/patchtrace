"""A stored snapshot that is not bounded text is refused with a PT-STORAGE code, before it reaches Python.

docs/specs/architecture.md, "Stored snapshot admission". Hermetic: the synthetic sample project, altered with sqlite3.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing

import pytest

from patchtrace import cli, persistence
from patchtrace.persistence import ProjectStore, verify_backup_copy
from patchtrace.service import ProjectService

NOT_TEXT = {
    'blob-of-the-same-bytes': 'UPDATE current_snapshot SET payload=CAST(payload AS BLOB)',
    'blob-that-is-not-utf8': "UPDATE current_snapshot SET payload=X'ff00fe'",
}


@pytest.fixture
def project(tmp_path):
    ProjectService.sample(tmp_path / 'project').close()
    return tmp_path / 'project'


def alter(root, *statements):
    with closing(sqlite3.connect(root / 'project.sqlite3')) as connection:
        for statement in statements:
            connection.execute(statement)
        connection.commit()
    return (root / 'project.sqlite3').read_bytes()


@pytest.mark.parametrize('case', list(NOT_TEXT))
def test_a_snapshot_that_is_not_text_is_refused_and_left_alone(project, case, capsys):
    before = alter(project, NOT_TEXT[case])
    for _ in range(2):  # the refusal releases the lock, so the second open is refused for the same reason
        with pytest.raises(ValueError, match='^PT-STORAGE: project snapshot is not stored as text$'):
            ProjectService.open(project)
    assert cli.main(['project', 'info', str(project)]) == 2
    printed = capsys.readouterr()
    assert 'PT-STORAGE: project snapshot is not stored as text' in printed.err and 'Traceback' not in printed.err
    assert (project / 'project.sqlite3').read_bytes() == before


@pytest.mark.parametrize('stored', ['NULL', '7'])
def test_a_rebuilt_table_with_another_payload_type_is_refused(project, stored):
    alter(project, 'ALTER TABLE current_snapshot RENAME TO kept',
          'CREATE TABLE current_snapshot (singleton INTEGER PRIMARY KEY, payload, sha256 TEXT)',
          f"INSERT INTO current_snapshot VALUES(1,{stored},'0')")
    with pytest.raises(ValueError, match='^PT-STORAGE: project snapshot is not stored as text$'):
        ProjectService.open(project)


def test_an_oversized_snapshot_is_refused_without_being_fetched(project, monkeypatch):
    with ProjectStore(project) as store:
        size = store.connection.execute('SELECT length(CAST(payload AS BLOB)) FROM current_snapshot').fetchone()[0]
        monkeypatch.setattr(persistence, 'MAX_SNAPSHOT_BYTES', size)
        assert store.load(recover_interrupted=False).sample  # exactly the bound is accepted
        monkeypatch.setattr(persistence, 'MAX_SNAPSHOT_BYTES', size - 1)
        fetched = []
        store.connection.text_factory = lambda raw: fetched.append(len(raw)) or raw.decode()
        with pytest.raises(ValueError, match='^PT-STORAGE: project snapshot exceeds 256 MiB$'):
            store.load(recover_interrupted=False)
        assert all(length < size for length in fetched)


def test_a_backup_copy_whose_snapshot_is_not_text_does_not_verify(project, tmp_path):
    with ProjectService.open(project) as service:
        copy = service.backup(tmp_path / 'copy')
        expected = service.store.snapshot_sha256()
    verify_backup_copy(copy, expected)
    alter(copy, NOT_TEXT['blob-of-the-same-bytes'])
    with pytest.raises(ValueError, match='^PT-STORAGE: project snapshot is not stored as text$'):
        verify_backup_copy(copy, expected)


def test_a_changed_text_snapshot_still_fails_its_hash(project):
    alter(project, "UPDATE current_snapshot SET payload=payload || ' '")
    with pytest.raises(ValueError, match='^PT-STORAGE: project snapshot hash failed$'):
        ProjectService.open(project)
