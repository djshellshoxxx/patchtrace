"""A record of a pair in the log of a job (tools/unified/msvc_record.py): it holds all that ingest reads from an image,
goes through the log as text, and nothing else comes out of it."""
from __future__ import annotations

import base64
import gzip
import json
import struct
import sys
from pathlib import Path

import pytest
from test_unified_switch_tables import NAMES, READERS, TAIL
from test_unified_uncovered_code import DATA_RVA, TEXT, Side
from unified_facts_builder import BASE, assemble

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from patchtrace.artifact_bytes import VerifiedArtifactReader  # noqa: E402
from patchtrace.unified.ir.ingest import ExpectedSide, ingest  # noqa: E402
from patchtrace.unified.ir.pe_tables import read_pe_tables  # noqa: E402
from tools.unified import msvc_record as record  # noqa: E402

FILES = {'pair_old.ir.jsonl': '{"a":1}\n' * 400, 'pair_old.pe.json': '{"b":"\u00e4"}\n'}


def test_a_block_comes_back_as_the_same_files():
    text = record.pack('pair', FILES)
    assert record.unpack(text) == ('pair', FILES)
    assert text == record.pack('pair', FILES)                               # the same input gives the same block
    assert max(map(len, text.splitlines())) < 200 and text.isascii()


def test_a_block_in_the_log_of_a_job():
    """GitHub puts the time in front of each line, and other lines stand around the block."""
    lines = ['PASS something', *record.pack('pair', FILES).splitlines(), 'results: x.json']
    log = '\ufeff' + '\r\n'.join(f'2026-12-31T06:11:00.{n:07d}Z {line}' for n, line in enumerate(lines)) + '\r\n'
    assert record.unpack(log) == ('pair', FILES)
    # gh run view --log puts the names of the job and the step in front of that
    assert record.unpack('\n'.join(f'windows\tcheck\t{line}' for line in log.splitlines())) == ('pair', FILES)


@pytest.mark.parametrize('held, found', [
    (r'{"path":"C:\\Users\\runner\\work\\x.gpr"}', True), ('at c:/users/RUNNER/work/x', True),
    (r'C:\Users\runner\work', True), (r'C:\Users\other\work', False), ('users runner work', False), ('', False),
])
def test_a_path_is_found_in_each_way_to_write_it(held, found):
    """Windows takes both slashes and any case, and JSON doubles a backslash."""
    private = [r'C:\Users\runner\work']
    assert record.paths_in(held, private) == (private if found else [])


def test_a_root_is_no_private_path():
    assert record.paths_in('a/b C:/x', ['/', 'C:\\']) == []


def block(document: object) -> str:
    """One with any content. The digest in the head is right."""
    return record.wrap('pair', gzip.compress(json.dumps(document).encode(), mtime=0))


@pytest.mark.parametrize('text, reason', [
    ('', 'no record'),
    (record.pack('pair', FILES).rsplit('\n', 2)[0], 'end'),                                # the end is cut off
    ('\n'.join(line for n, line in enumerate(record.pack('pair', FILES).splitlines()) if n != 1), 'digest'),
    (block({'../x': 'a'}), 'name'),
    (block({'a/b.json': 'a'}), 'name'),
    (block({'C:x.json': 'a'}), 'name'),
    (block({'..': 'a'}), 'name'),
    (block({'x.json': 5}), 'text'),
    (block(['x.json']), 'text'),
    (record.wrap('pair', b'no gzip'), 'gzip'),
])
def test_a_damaged_block_gives_no_file(text, reason):
    with pytest.raises(ValueError, match=reason):
        record.unpack(text)


def test_a_block_that_unpacks_to_too_much(monkeypatch):
    monkeypatch.setattr(record, 'MAX_BYTES', 1000)
    with pytest.raises(ValueError, match='large'):
        record.unpack(record.pack('pair', FILES))


def test_the_text_between_the_marks_is_gzip_and_base64():
    lines = record.pack('pair', FILES).splitlines()
    assert json.loads(gzip.decompress(base64.b64decode(''.join(lines[1:-1])))) == FILES


def test_files_are_written_into_the_directory_and_replace_nothing(tmp_path):
    log = tmp_path / 'job.log'
    log.write_text(record.pack('pair', FILES), encoding='utf-8')
    assert record.write_files(log, tmp_path / 'out') == ['pair_old.ir.jsonl', 'pair_old.pe.json']
    assert (tmp_path / 'out' / 'pair_old.pe.json').read_text(encoding='utf-8') == FILES['pair_old.pe.json']
    with pytest.raises(FileExistsError):
        record.write_files(log, tmp_path / 'out')
    # a log can have the records of several pairs, and none of them may be lost without a word
    other = record.pack('other', {'other.json': '{}'})
    log.write_text(f'{log.read_text(encoding="utf-8")}\nPASS M3\n{other}', encoding='utf-8')
    assert len(record.write_files(log, tmp_path / 'both')) == 3
    log.write_text(record.pack('pair', FILES) + other[:-20], encoding='utf-8')
    with pytest.raises(ValueError):
        record.write_files(log, tmp_path / 'none')
    assert not (tmp_path / 'none').exists()


# --- the parsed image -------------------------------------------------------------------------------------------------

def built(tmp_path) -> Side:
    """A function with a jump table and code behind it that no flow reaches, and other functions."""
    code = [('lea_g', 'RBX', DATA_RVA), ('and_ri', 'ECX', 7), ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    places = assemble(TEXT, code, {})[1]
    order = ('two', 'one', 'zero', 'other', 'two', 'two', 'one', 'zero')
    return Side(tmp_path, 'old', code, b'\x33\xc0\xc3', others=READERS,
                data=struct.pack('<8Q', *(BASE + places[name] for name in order)))


def digest(tmp_path: Path, name: str, side: Side, tables) -> str:
    (tmp_path / name).mkdir()
    return ingest(tmp_path / 'old' / 'ir.jsonl', ExpectedSide('older', side.sha, tables, mode='analyze'),
                  out_dir=tmp_path / name).manifest.content_digest


def recorded(tmp_path) -> tuple[Side, str, dict]:
    side = built(tmp_path)
    with VerifiedArtifactReader.open_path(tmp_path / 'old.dll') as reader:
        recorder = record.Recorder(read_pe_tables(reader))
        live = digest(tmp_path, 'live', side, recorder.tables)
        return side, live, json.loads(json.dumps(record.pe_document(reader, recorder)))


def test_the_recorded_image_gives_the_same_content(tmp_path):
    side, live, document = recorded(tmp_path)
    assert live == side.reader.manifest.content_digest
    assert digest(tmp_path, 'again', side, record.tables_of(document)) == live
    # without the bytes of the image the table of the jump is not there, nor the code that no flow reaches
    assert digest(tmp_path, 'bare', side, record.tables_of({**document, 'image': None})) != live
    held = sum(len(data) // 2 for data in document['image']['bytes'].values())
    assert 0 < held < (tmp_path / 'old.dll').stat().st_size


def test_a_byte_that_nobody_read_is_an_error_and_not_the_end_of_the_file(tmp_path):
    _side, _live, document = recorded(tmp_path)
    tables = record.tables_of(document)
    assert len(tables.prefix_loader(DATA_RVA, 64)) == 64
    for load in (tables.prefix_loader, tables.code_loader):
        with pytest.raises(LookupError, match='not recorded'):
            load(TEXT, 4)
