"""Audit D-02: the synthetic ``cvrf-json/0`` and ``cvrf-xml/0`` readers apply ``text_field_bytes`` as a number of
characters. Counting bytes there lost or corrupted the KB edges of a non-ASCII description that the reader had
always read whole, also in documents a workspace already holds, because stored documents are parsed again on every
read. Text that is cut is reported, never dropped in silence. The native MSRC reader counts bytes and refuses the row
(``test_kbc_msrc_cvrf.py``)."""
from __future__ import annotations

import json

import pytest

from patchtrace.kbcorrelation.cli_index import IndexPorts, load_index
from patchtrace.kbcorrelation.limits import DEFAULT_LIMITS, KbcLimits
from patchtrace.kbcorrelation.sources import cvrf
from patchtrace.kbcorrelation.sources.importer import import_bytes
from patchtrace.kbcorrelation.store import WorkspaceStore

NOW = '2099-02-15T00:00:00Z'
KB = 'KB5034765'
AT = '/vulnerabilities/0/remediations/0/description'
LIMIT = DEFAULT_LIMITS.text_field_bytes
# Both are over the limit in UTF-8 bytes and under it in characters.
PAST_THE_BYTES = 'é' * 40_000 + '\n' + KB          # the KB line lies past the first 65536 bytes
ACROSS_THE_BYTES = 'é' * 32_764 + '\n' + KB        # byte 65536 falls inside the KB number (it read KB50347)


def json_raw(text: str) -> bytes:
    return json.dumps({
        'dialect': 'cvrf-json/0', 'document': {'release_id': '2099-Feb'},
        'product_tree': [{'product_id': 'P1', 'name': 'Windows 11'}],
        'vulnerabilities': [{'cve': 'CVE-2099-0001', 'remediations': [
            {'type': 2, 'description': text, 'product_ids': ['P1']}]}]}, ensure_ascii=False).encode('utf-8')


def xml_raw(text: str) -> bytes:
    return (f'<CvrfDoc xmlns="{cvrf.XML_NS}" ReleaseId="2099-Feb">'
            '<ProductTree><FullProductName ProductID="P1">Windows 11</FullProductName></ProductTree>'
            '<Vulnerabilities><Vulnerability CVE="CVE-2099-0001"><Remediations><Remediation Type="2">'
            f'<Description>{text}</Description><ProductID>P1</ProductID>'
            '</Remediation></Remediations></Vulnerability></Vulnerabilities></CvrfDoc>').encode()


both_readers = pytest.mark.parametrize('raw', [json_raw, xml_raw], ids=['json', 'xml'])
over_in_bytes_only = pytest.mark.parametrize('text', [PAST_THE_BYTES, ACROSS_THE_BYTES], ids=['past', 'across'])


def description(raw: bytes, limit: int) -> tuple[str, list[str]]:
    doc = cvrf.parse_cvrf(raw, KbcLimits(text_field_bytes=limit))
    (text,) = (r.description for v in doc.vulnerabilities for r in v.remediations)
    return text, [p.pointer for p in doc.problems if p.code == 'TEXT_LIMIT']


@both_readers
def test_text_within_the_limit_in_characters_is_read_whole(raw):
    assert description(raw('é' * 10), 10) == ('é' * 10, [])


@both_readers
def test_text_over_the_limit_is_cut_by_characters_and_reported(raw):
    assert description(raw('é' * 11), 10) == ('é' * 10, [AT])


@both_readers
@over_in_bytes_only
def test_a_long_non_ascii_description_keeps_its_exact_kb_edge(raw, text):
    assert len(text) < LIMIT < len(text.encode('utf-8'))
    doc = import_bytes(raw(text), now=NOW)
    assert [(e.kb, e.relation) for e in doc.edges] == [(KB, 'vendor-remediation')]
    assert 'TEXT_LIMIT' not in {p.code for p in doc.problems}


@both_readers
@over_in_bytes_only
def test_a_stored_document_still_parses_to_the_rows_recorded_for_it(tmp_path, raw, text):
    data = raw(text)
    # The rows every earlier release recorded: the whole description was read, whatever its size in bytes.
    recorded = import_bytes(data, now=NOW, limits=KbcLimits(text_field_bytes=2 * LIMIT))
    assert [e.kb for e in recorded.edges] == [KB]
    with WorkspaceStore(tmp_path / 'ws') as ws:
        ws.add_document(recorded, data)
        assert [e.kb for d in ws.load_index().documents for e in d.edges] == [KB]
        index, unreadable = load_index(ws, IndexPorts())
    assert unreadable == [] and index.lookup_kb(KB, now=NOW).status == 'found'
