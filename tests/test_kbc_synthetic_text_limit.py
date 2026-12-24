"""Audit D-02: the synthetic ``cvrf-json/0`` and ``cvrf-xml/0`` readers apply ``text_field_bytes`` as a number of
characters. Counting bytes there lost or corrupted the KB edges of a non-ASCII description that the reader had
always read whole, also in documents a workspace already holds, because stored documents are parsed again on every
read. Text that is cut is reported, never dropped in silence. The native MSRC reader counts bytes and refuses the row
(``test_kbc_msrc_cvrf.py``)."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest

from patchtrace.kbcorrelation.cli_index import IndexPorts, load_index
from patchtrace.kbcorrelation.limits import DEFAULT_LIMITS, KbcLimits
from patchtrace.kbcorrelation.sources import cvrf
from patchtrace.kbcorrelation.sources.importer import import_bytes
from patchtrace.kbcorrelation.store import KbcStoreError, WorkspaceStore

NOW = '2099-02-15T00:00:00Z'
KB = 'KB5034765'
AT = '/vulnerabilities/0/remediations/0/description'
LIMIT = DEFAULT_LIMITS.text_field_bytes
# Both are over the limit in UTF-8 bytes and under it in characters.
PAST_THE_BYTES = 'é' * 40_000 + '\n' + KB          # the KB line lies past the first 65536 bytes
ACROSS_THE_BYTES = 'é' * 32_764 + '\n' + KB        # byte 65536 falls inside the KB number (it read KB50347)


def json_raw(text: str, kind: int = 2) -> bytes:
    return json.dumps({
        'dialect': 'cvrf-json/0', 'document': {'release_id': '2099-Feb'},
        'product_tree': [{'product_id': 'P1', 'name': 'Windows 11'}],
        'vulnerabilities': [{'cve': 'CVE-2099-0001', 'remediations': [
            {'type': kind, 'description': text, 'product_ids': ['P1']}]}]}, ensure_ascii=False).encode('utf-8')


def xml_raw(text: str, kind: int = 2) -> bytes:
    return (f'<CvrfDoc xmlns="{cvrf.XML_NS}" ReleaseId="2099-Feb">'
            '<ProductTree><FullProductName ProductID="P1">Windows 11</FullProductName></ProductTree>'
            '<Vulnerabilities><Vulnerability CVE="CVE-2099-0001"><Remediations>'
            f'<Remediation Type="{kind}">'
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


OTHER = 'KB5031358'


def cut_after(head: str, rest: str, first: str = '') -> str:
    """A description whose 65536th character is the last one of `head`; `rest` is what the reader drops."""
    return first + 'a' * (LIMIT - len(first) - len(head)) + head + rest


def rows(doc) -> list[tuple[str, str]]:
    return sorted((e.kb, e.relation) for e in doc.edges)


@both_readers
@pytest.mark.parametrize('head, rest', [('\nKB50347', '65'), ('\nKB5034765', '12'), ('\n50347', '65'),
                                        ('\nKB 50347', '65'), ('\nKB5034765', '')],
                         ids=['shortened', 'looks-whole', 'bare-digits', 'spaced', 'last'])
def test_a_number_at_the_cut_is_never_an_edge(raw, head, rest):
    doc = import_bytes(raw(cut_after(head, rest + '\n', first=OTHER + '\n')), now=NOW)
    assert rows(doc) == [(OTHER, 'vendor-remediation')]
    assert AT in [p.pointer for p in doc.problems if p.code == 'TEXT_LIMIT']


@both_readers
def test_a_line_that_goes_on_past_the_cut_is_no_vendor_remediation(raw):
    """Read whole, `KB5034765 replaces nothing` is not a KB id line, only a mention of one."""
    text = '\n' + KB + ' replaces nothing'
    assert rows(import_bytes(raw(text), now=NOW)) == [(KB, 'mention-only')]
    for shown in (len(KB) + 2, len(KB) + 6):          # after the blank, and inside `replaces`
        doc = import_bytes(raw(cut_after(text[:shown], text[shown:])), now=NOW)
        assert rows(doc) == [(KB, 'mention-only')], shown


@both_readers
def test_free_text_mentions_no_number_at_the_cut(raw):
    doc = import_bytes(raw(cut_after(' KB50347', '65', first=f'see {OTHER} '), kind=1), now=NOW)
    assert rows(doc) == [(OTHER, 'mention-only')]


def earlier(doc, kb: str):
    """`doc` with the row an earlier release recorded for the number at the cut."""
    kept = tuple(e for e in doc.edges if e.kb != kb)
    (scope,) = doc.scopes
    return replace(doc, edges=(*kept, cvrf.make_edge(
        kb=kb, cve='CVE-2099-0001', scope_id=scope.scope_id, relation='vendor-remediation', doc_id=doc.doc_id,
        ptr='/vulnerabilities/0/remediations/0', assertion='advisory_fact', release_id='2099-Feb')))


@both_readers
def test_a_stored_document_with_the_shortened_number_still_loads_and_no_longer_says_it(tmp_path, raw):
    data = raw(cut_after('\nKB50347', '65', first=OTHER + '\n'))
    with WorkspaceStore(tmp_path / 'ws') as ws:
        ws.add_document(earlier(import_bytes(data, now=NOW), 'KB50347'), data)
        assert sum(n for name, n in ws.segments(ws.sources()[0].doc_id).items() if name != 'vulnerabilities') == 2
        cli, unreadable = load_index(ws, IndexPorts())
        for index in (ws.load_index(), cli):
            assert index.lookup_kb('KB50347', now=NOW).edges == ()
            assert [e.kb for e in index.lookup_kb(OTHER, now=NOW).edges] == [OTHER]
    assert unreadable == []


@both_readers
@pytest.mark.parametrize('case', ['not-cut', 'row-missing'])
def test_other_differences_to_the_recorded_rows_are_still_refused(tmp_path, raw, case):
    text = f'{OTHER}\n{KB}\n'
    data = raw(text if case == 'not-cut' else cut_after('\n', 'b', first=text))
    doc = import_bytes(data, now=NOW)
    assert len(doc.edges) == 2
    stored = earlier(doc, 'KB50347') if case == 'not-cut' else replace(doc, edges=doc.edges[:1])
    with WorkspaceStore(tmp_path / 'ws') as ws:
        ws.add_document(stored, data)
        with pytest.raises(KbcStoreError) as caught:
            ws.load_index()
    assert caught.value.code == 'PT-KBC-VERIFY'
