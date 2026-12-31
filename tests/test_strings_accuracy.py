"""Accuracy of string changes: complete function sets, honest one-sided claims and edit pairs (WB3 s7)."""
from __future__ import annotations

import hashlib
import json
import time
from types import SimpleNamespace

import pytest
from test_intel_tools_pe import KERNEL32, MSVC_RICH, _image
from test_strings_basis import basis
from test_strings_delta import sha, table, with_basis
from test_strings_links import GROUP, IMAGE_BASE, project, record

from patchtrace import cli
from patchtrace.intelligence.contracts import Anchor, AnchorSet
from patchtrace.intelligence.tools.common import display_text
from patchtrace.intelligence.tools.normalize import FunctionPairing
from patchtrace.models import FunctionMatch
from patchtrace.pe_overview.models import SectionInfo
from patchtrace.service import ProjectService
from patchtrace.strings.anchors import attach_anchors
from patchtrace.strings.delta import compute_delta
from patchtrace.strings.edits import Candidate, pair_edits
from patchtrace.strings.links import SideCode, SideFunctions, link_strings
from patchtrace.strings.pairing import LinkOutcome, offsets_after_text
from patchtrace.strings.table import CONFIDENCE, StringRow, align_wide_overlaps, wide_overlaps
from patchtrace.strings.view_model import StringsFilter, apply_filter, build_rows


def code(*literals):
    return 'void f(void) { ' + ' '.join(f'g("{text}");' for text in literals) + ' }'


def linked_delta(older_texts, newer_texts, older_code, newer_code, **tables):
    """`older_code`/`newer_code` map a function name to its literals; equal names are one modified pair."""
    older = [record('older', name, code(*text), rva=0x1000 + 16 * i) for i, (name, text) in enumerate(older_code.items())]
    newer = [record('newer', name, code(*text), rva=0x1000 + 16 * i) for i, (name, text) in enumerate(newer_code.items())]
    matches, pairing, functions = project(older, newer)
    both = {'older': table('older', older_texts), 'newer': table('newer', newer_texts), **tables}
    links = link_strings(both, pairing=pairing, functions=functions, ghidra_group=GROUP)
    ids = {m.newer[0].name: m.id for m in matches}
    return compute_delta(both['older'], both['newer'], pairing=pairing, links=links), ids


def only(result, text):
    (change,) = [c for c in result.changes if c.display == text]
    return change


# ---- a string held as the end of a longer one (tail merging) --------------------------------------------------

def test_tail_of_a_longer_string_is_not_claimed_as_only_newer():
    result, _ = linked_delta(['connection was refused by policy'], ['refused by policy', 'connection closed'],
                             {'f_tail': ['refused by policy'], 'f_long': ['connection was refused by policy']},
                             {'f_tail': ['refused by policy'], 'f_long': ['connection closed']})
    change = only(result, 'refused by policy')
    assert change.status == 'indeterminate' and change.review_tier == 5
    assert 'inside-longer' in change.reasons and any('end of a longer string' in n for n in change.notes)
    assert only(result, 'connection was refused by policy').status == 'only-older'


def test_tail_is_found_in_the_newer_build_too():
    result, _ = linked_delta(['refused by policy'], ['connection was refused by policy'], {'a': [], 'b': []},
                             {'a': [], 'b': []})
    assert only(result, 'refused by policy').status == 'indeterminate'


def test_a_tail_needs_the_same_encoding():
    result = compute_delta(table('older', ['connection was refused by policy'], enc='UTF-16LE'),
                           table('newer', ['refused by policy']), pairing=project([], [])[1])
    assert only(result, 'refused by policy').status == 'only-newer'


def test_a_shortened_string_of_one_function_stays_an_edit():
    result, _ = linked_delta(['the connection closed'], ['connection closed'], {'f': ['the connection closed']},
                             {'f': ['connection closed']})
    (change,) = result.changes
    assert change.status == 'edited' and change.edit.kind == 'delete' or change.edit.kind == 'prefix'


# ---- complete function sets; the cap is for display only ------------------------------------------------------

def shared():
    older = {f'op{i}': ['request rejected'] for i in range(9)}
    newer = {f'op{i}': ['request rejected by policy'] for i in range(8)}
    newer['op8'] = []
    older_fns = [record('older', n, code(*t), rva=0x1000 + 16 * i) for i, (n, t) in enumerate(older.items())]
    newer_fns = [record('newer', n, code(*t), rva=0x1000 + 16 * i) for i, (n, t) in enumerate(newer.items())]
    matches, _, _ = project(older_fns, newer_fns)
    added = record('newer', 'validate_len', code('request rejected by policy'), rva=0x3000)
    from patchtrace.intelligence.tools.normalize import FunctionPairing
    from patchtrace.models import FunctionMatch
    from patchtrace.strings.links import SideFunctions
    matches.append(FunctionMatch(run_id='r', category='added', newer=[added]))
    base = 0x180000000
    from strings_pe import IMAGE_BASE
    base = IMAGE_BASE
    pairing = FunctionPairing.from_project(matches, None, older_base=base, newer_base=base)
    functions = {s: SideFunctions.from_matches(matches, s, base) for s in ('older', 'newer')}
    both = {'older': table('older', ['request rejected']), 'newer': table('newer', ['request rejected by policy'])}
    links = link_strings(both, pairing=pairing, functions=functions, ghidra_group=GROUP)
    return compute_delta(both['older'], both['newer'], pairing=pairing, links=links), matches[-1].id, added.id


def test_every_function_of_both_builds_stays_findable_past_the_cap():
    result, added_match, added_id = shared()
    change = only(result, 'request rejected by policy')
    assert change.status == 'edited' and len(change.links) == 8
    assert {link.function.side for link in change.links} == {'older', 'newer'}
    assert 'pair-added' in change.reasons
    every = [link.function for link in change.links] + list(change.unlisted_functions)
    assert len(every) == 18 and any(f.name == 'validate_len' for f in every)
    (row,) = build_rows(result)
    assert apply_filter([row], StringsFilter(function=added_match)).rows == (row,)
    assert apply_filter([row], StringsFilter(function=added_id)).rows == (row,)
    assert row.open_target is None and row.unlisted > 0 and f'{row.unlisted} more' in row.unlisted_note
    assert any('more functions than' in n for n in result.pairing.notes)


def test_cli_function_filter_and_export_use_the_complete_set():
    import argparse

    from patchtrace.strings.cli import _keep
    from patchtrace.strings.export import document, render
    from patchtrace.strings.search_rows import search_rows
    result, added_match, added_id = shared()
    change = only(result, 'request rejected by policy')
    for wanted in (added_match, added_id, 'validate_len'):
        args = argparse.Namespace(side='both', change='changed', types=None, function=wanted, cue=None)
        assert _keep(change, args)
    assert 'validate_len' in render(document(result), 'csv').decode()
    (row,) = search_rows(result)
    assert added_id in row.function_ids


def test_many_lines_of_one_function_do_not_crowd_out_another():
    many = 'void f(void) {\n' + '  g("bad argument seen");\n' * 9 + '}'
    older = [record('older', 'many', code()), record('older', 'zz_small', code(), rva=0x1010)]
    newer = [record('newer', 'many', many), record('newer', 'zz_small', code('bad argument seen'), rva=0x1010)]
    matches, pairing, functions = project(older, newer)
    both = {'older': table('older', []), 'newer': table('newer', ['bad argument seen'])}
    links = link_strings(both, pairing=pairing, functions=functions, ghidra_group=GROUP)
    result = compute_delta(both['older'], both['newer'], pairing=pairing, links=links)
    ids = {m.newer[0].name: m.id for m in matches}
    change = only(result, 'bad argument seen')
    assert {link.function.name for link in change.links} == {'many', 'zz_small'}
    (row,) = build_rows(result)
    assert ids['zz_small'] in row.function_ids and row.unlisted == 0 and row.unlisted_note == ''


# ---- look-alikes and edit pairs -------------------------------------------------------------------------------

def test_case_only_difference_in_unrelated_functions_is_not_one_edit():
    result, _ = linked_delta(['GetValue', 'fetchall'], ['ReadKey', 'getvalue'],
                             {'reg_read': ['GetValue'], 'js_emit': ['fetchall']},
                             {'reg_read': ['ReadKey'], 'js_emit': ['getvalue']})
    assert {c.display: c.status for c in result.changes} == {
        'GetValue': 'only-older', 'fetchall': 'only-older', 'ReadKey': 'only-newer', 'getvalue': 'only-newer'}


def test_homoglyph_in_unrelated_functions_is_not_one_edit():
    def cand(text, *functions):
        return Candidate(sha(text), text, frozenset(functions))
    assert pair_edits([cand('Error', 'm1')], [cand('Еrror', 'm2')]).pairs == ()
    (pair,) = pair_edits([cand('Error', 'm1')], [cand('Еrror', 'm1', 'm2')]).pairs
    assert pair.lookalike


def test_a_change_of_case_is_an_ordinary_edit():
    for before, after in (('could not open file: %s', 'could not open file: %S'), ('length accepted', 'Length Accepted')):
        result, _ = linked_delta([before], [after], {'f': [before]}, {'f': [after]})
        (change,) = result.changes
        assert change.status == 'edited' and change.review_tier == 1, after
        assert change.lookalike_of is None and 'lookalike' not in change.cues and 'lookalike' not in change.reasons


def test_an_escaped_percent_sign_is_not_a_specifier():
    (pair,) = pair_edits([Candidate(b'a' * 32, 'Progress: 100%% done', frozenset({'m'}))],
                         [Candidate(b'b' * 32, 'Progress: 100%% complete', frozenset({'m'}))]).pairs
    assert not pair.format_spec


def test_a_name_that_ends_a_longer_name_keeps_its_one_sided_claim():
    result = compute_delta(table('older', ['GetValue']), table('newer', ['TlsGetValue']), pairing=project([], [])[1])
    assert only(result, 'GetValue').status == 'only-older'


# ---- a wide string read with the last letter of the ASCII string before it -------------------------------------

def after_ascii(side, ascii_text, wide_text):
    """The layout of `struct {char a[8]; wchar_t w[...]}`: the ASCII string's last letter and NUL read as one unit."""
    start = 0x600
    seen = ascii_text[-1] + wide_text
    return with_basis([StringRow(sha(ascii_text), 0, 0, len(ascii_text), offset=start, rva=0x2000, display=ascii_text),
                       StringRow(sha(seen), 0, 1, len(seen), offset=start + len(ascii_text) - 1,
                                 rva=0x2000 + len(ascii_text) - 1, display=seen)], basis(side))


def test_wide_text_behind_a_changed_ascii_string_is_not_added_and_removed():
    older, newer, count = align_wide_overlaps(after_ascii('older', 'level_a', 'Unchanged wide text'),
                                              after_ascii('newer', 'level_b', 'Unchanged wide text'))
    result = compute_delta(older, newer, pairing=project([], [])[1])
    assert count == 2 and {c.display for c in result.changes} == {'level_a', 'level_b'}


def test_a_wide_string_that_really_differs_is_left_alone():
    older, newer, count = align_wide_overlaps(after_ascii('older', 'level_a', 'first wide text'),
                                              after_ascii('newer', 'level_b', 'other words'))
    # the ASCII row ends on the first letter, so the letter is not part of the text even when neither build shares it
    assert count == 2 and {'first wide text', 'other words'} <= {r.display for t in (older, newer) for r in t}


def test_wide_text_behind_an_ascii_string_still_links_to_its_literal():
    table_ = after_ascii('newer', 'level_b', 'Unchanged wide text')
    fn = [record('newer', 'f', 'void f(void) { g(L"Unchanged wide text"); }')]
    _, pairing, functions = project([record('older', 'f')], fn)
    result = link_strings({'newer': table_}, pairing=pairing, functions=functions, ghidra_group=GROUP)
    assert result.links[('newer', sha('bUnchanged wide text'))][0].join == 'contains'


# ---- advisory anchors read each build's own text ---------------------------------------------------------------

@pytest.mark.parametrize('phrase, presence', [('rejected by policy', (False, True)), ('request rejected', (True, True)),
                                              ('old wording only', (True, False))])
def test_anchor_presence_is_read_from_each_builds_own_text(phrase, presence):
    before = 'request rejected, old wording only' if phrase == 'old wording only' else 'request rejected'
    result, _ = linked_delta([before], ['request rejected by policy'], {'f': [before]},
                             {'f': ['request rejected by policy']})
    anchor = Anchor(anchor_id='a' * 64, kind='string', value=phrase, source='csaf-note', quality='explicit', label=phrase)
    (hit,) = attach_anchors(result, AnchorSet(cve='CVE-2026-0001', anchors=(anchor,)),
                            older_texts={result.changes[0].edit.of: before}).anchors.hits
    assert (hit.presence_older, hit.presence_newer) == presence
    assert {link.function.side for link in hit.links} == {s for s, on in zip(('older', 'newer'), presence, strict=True) if on}


# ---- the other build's own code decides what a tail means (review 1) ------------------------------------------

def test_an_unchanged_tail_is_not_paired_as_the_newer_text_of_an_edit():
    result, _ = linked_delta(['config: file not found'], ['file not found', 'using defaults'],
                             {'load': ['config: file not found', 'file not found']},
                             {'load': ['using defaults', 'file not found']})
    held = only(result, 'file not found')
    assert held.status == 'indeterminate' and held.edit is None and 'inside-longer' in held.reasons
    assert only(result, 'config: file not found').status == 'only-older'


def test_an_unchanged_tail_does_not_swallow_the_string_that_was_really_edited():
    result, _ = linked_delta(['connection was refused by policy', 'refused by rules'],
                             ['refused by policy', 'access denied', 'connection closed'],
                             {'f_tail': ['refused by policy', 'refused by rules'],
                              'f_long': ['connection was refused by policy']},
                             {'f_tail': ['refused by policy', 'access denied'], 'f_long': ['connection closed']})
    assert only(result, 'refused by policy').status == 'indeterminate'
    assert not any(c.edit and c.display == 'refused by policy' for c in result.changes)


def test_an_identifier_tail_held_by_the_other_builds_code_is_not_claimed():
    result, _ = linked_delta(['TlsGetValue'], ['GetValue', 'TlsSetData'],
                             {'ident': ['GetValue'], 'identl': ['TlsGetValue']},
                             {'ident': ['GetValue'], 'identl': ['TlsSetData']})
    change = only(result, 'GetValue')
    assert change.status == 'indeterminate' and 'inside-longer' in change.reasons and change.edit is None


def test_a_new_use_of_a_tail_text_keeps_its_tier():
    result, _ = linked_delta(['login: access denied', 'checking the length'],
                             ['login: access denied', 'access denied', 'checking the length'],
                             {'check': ['checking the length'], 'login': ['login: access denied']},
                             {'check': ['checking the length', 'access denied'], 'login': ['login: access denied']})
    change = only(result, 'access denied')
    assert change.status == 'only-newer' and change.review_tier == 1
    assert 'pair-modified' in change.reasons and 'inside-longer' in change.reasons
    assert any('end of a longer string' in note for note in change.notes)


@pytest.mark.parametrize('older, newer, anchor', [('prefix-TlsSetData', 'TlsSetData', 'TlsSetData'),
                                                  ('x|xkqzvbnm;;==', 'xkqzvbnm;;==', 'xkqzvbnm;;==')])
def test_a_low_ranked_tail_still_says_both_builds_hold_it(older, newer, anchor):
    result = compute_delta(table('older', [older]), table('newer', [newer]), pairing=project([], [])[1])
    change = only(result, newer)
    assert 'inside-longer' in change.reasons
    found = Anchor(anchor_id='a' * 64, kind='string', value=anchor, source='csaf-note', quality='explicit', label='x')
    hits = attach_anchors(result, AnchorSet(cve='CVE-2026-0001', anchors=(found,))).anchors.hits
    (hit,) = [h for h in hits if h.string_id == change.value_sha256]
    assert hit.presence_older and hit.presence_newer


def test_many_one_sided_rows_against_many_longer_strings_stay_linear():
    count = 20_000
    older = table('older', [f'x{i:05d}none' for i in range(count)])
    newer = table('newer', ['none'] * count)
    started = time.perf_counter()
    result = compute_delta(older, newer, pairing=project([], [])[1])
    assert only(result, 'none').status == 'only-newer'
    assert time.perf_counter() - started < 20  # quadratic took more than a minute


# ---- a wide string behind an ASCII string too short to have a row of its own -----------------------------------

def behind_short_text(side, seen):
    return with_basis([StringRow(sha(seen), 0, 1, len(seen), offset=0x602, rva=0x2002, display=seen)], basis(side))


def test_first_letter_that_cannot_be_placed_is_not_claimed():
    result = compute_delta(behind_short_text('older', 'xUnchanged after one'),
                           behind_short_text('newer', 'yUnchanged after one'), pairing=project([], [])[1])
    assert [c.status for c in result.changes] == ['indeterminate', 'indeterminate']
    assert all('first-letter' in c.reasons and c.edit is None and c.notes for c in result.changes)


def test_a_wide_literal_settles_the_first_letter_and_links_it():
    fns = {side: [record(side, 'report', 'void f(void) { g(L"Service ended"); }')] for side in ('older', 'newer')}
    _, pairing, functions = project(fns['older'], fns['newer'])
    tables = {'older': behind_short_text('older', 'dService ended'), 'newer': behind_short_text('newer', 'uService ended')}
    after = {'older': {0x602}, 'newer': {0x602}}  # the bytes: a printable byte before each row
    links = link_strings(tables, pairing=pairing, functions=functions, ghidra_group=GROUP, after_text=after)
    assert links.links[('newer', sha('uService ended'))][0].join == 'contains'
    assert not link_strings(tables, pairing=pairing, functions=functions, ghidra_group=GROUP).links
    after = {'older': {0x602}, 'newer': {0x602}}  # the bytes: a printable byte before each row
    older, newer, count = align_wide_overlaps(tables['older'], tables['newer'], after)
    assert count == 2 and compute_delta(older, newer, pairing=pairing).changes == ()


def test_a_real_first_letter_change_that_the_code_shows_keeps_its_claim():
    result, _ = linked_delta([], [], {'f': []}, {'f': []},
                             older=behind_short_text('older', 'Xerror text'),
                             newer=behind_short_text('newer', 'Yerror text'))
    assert [c.status for c in result.changes] == ['indeterminate', 'indeterminate']
    older_fn = [record('older', 'f', 'void f(void) { g(L"Xerror text"); }')]
    newer_fn = [record('newer', 'f', 'void f(void) { g(L"Yerror text"); }')]
    _, pairing, functions = project(older_fn, newer_fn)
    both = {'older': behind_short_text('older', 'Xerror text'), 'newer': behind_short_text('newer', 'Yerror text')}
    links = link_strings(both, pairing=pairing, functions=functions, ghidra_group=GROUP)
    (change,) = compute_delta(both['older'], both['newer'], pairing=pairing, links=links).changes
    assert change.status == 'edited'


# ---- the composition, on real bytes (CLI) ----------------------------------------------------------------------

def pe_with(data: bytes) -> bytes:
    def body(asm, _rd):
        asm.label('main')
        asm.raw(b'\x31\xc0\xc3')
    return _image(body, {KERNEL32: ['OutputDebugStringA']}, {'s_data': data}, rich=MSVC_RICH)


def built_project(base, older: bytes, newer: bytes):
    for side, data in (('older', older), ('newer', newer)):
        (base / f'{side}.bin').write_bytes(pe_with(data))
    service = ProjectService.create(base / 'older.bin', base / 'newer.bin', 'accuracy', base / 'case')
    root = service.root
    service.store.close()
    return root


def strings_json(capsys, *argv):
    assert cli.main(['strings', *argv, '--json']) == 0
    return json.loads(capsys.readouterr().out)


def test_cli_reads_a_wide_string_behind_an_ascii_string_without_its_first_letter(tmp_path, capsys):
    def image(tag: bytes) -> bytes:
        return b'\0' * 16 + tag + b'\0' + 'Unchanged wide text'.encode('utf-16-le') + b'\0' * 16
    doc = strings_json(capsys, 'list', str(built_project(tmp_path, image(b'level_a'), image(b'level_b'))))
    shown = {c['display'] for c in doc['result']['changes']}
    assert {'level_a', 'level_b'} <= shown and not any('Unchanged wide text' in text for text in shown)
    assert any('without their first letter' in note for note in doc['result']['notes'])


def test_cli_anchors_read_the_older_text_of_an_edited_row(tmp_path, capsys, monkeypatch):
    before, after = 'request rejected, old wording', 'request rejected by policy'
    result, _ = linked_delta([before], [after], {'f': [before]}, {'f': [after]})
    root = built_project(tmp_path, before.encode() + b'\0', after.encode() + b'\0')
    monkeypatch.setattr('patchtrace.strings.pairing.project_links',
                        lambda *args, **kwargs: linked_outcome(before, after))
    assert result.changes[0].status == 'edited'
    anchor = Anchor(anchor_id='a' * 64, kind='string', value='old wording', source='csaf-note', quality='explicit',
                    label='x')
    path = tmp_path / 'anchors.json'
    path.write_text(AnchorSet(cve='CVE-2026-0001', anchors=(anchor,)).model_dump_json(), encoding='utf-8')
    doc = strings_json(capsys, 'delta', str(root), '--anchors', str(path))
    (hit,) = doc['result']['anchors']['hits']
    assert (hit['presence_older'], hit['presence_newer']) == (True, False)


def linked_outcome(before, after):
    matches, pairing, functions = project([record('older', 'f', code(before))], [record('newer', 'f', code(after))])
    both = {'older': table('older', [before]), 'newer': table('newer', [after])}
    return LinkOutcome(pairing, link_strings(both, pairing=pairing, functions=functions, ghidra_group=GROUP))


def test_cli_explain_names_each_side_the_unlisted_functions_and_the_notes():
    from patchtrace.strings.cli import _explain_lines
    result, _, _ = shared()
    change = only(result, 'request rejected by policy')
    lines = _explain_lines(change.model_dump(mode='json'), change)
    assert any(line.startswith('link older ') for line in lines) and any(line.startswith('link newer ') for line in lines)
    named = [line.split()[-1] for line in lines if line.startswith(('link ', 'function '))]
    assert {f'op{i}' for i in range(9)} | {'validate_len'} <= set(named)
    assert any('10 more functions' in line for line in lines)
    marked, _ = linked_delta(['refused by policy'], ['connection was refused by policy'], {'a': []}, {'a': []})
    tail = only(marked, 'refused by policy')
    assert any(line.startswith('note: ') for line in _explain_lines(tail.model_dump(mode='json'), tail))


def test_a_resource_string_keeps_its_first_letter():
    sections = (SectionInfo(name='.rsrc', virtual_address=0x2000, virtual_size=0x1000, raw_offset=0x400,
                            raw_size=0x1000, characteristics=0x40000040, flags=(), entropy=None, entropy_bytes=0,
                            sampled=False),)
    result = compute_delta(behind_short_text('older', 'w64.exe'), behind_short_text('newer', 't64.exe'),
                           pairing=project([], [])[1], sections={'older': sections, 'newer': sections})
    assert sorted(c.status for c in result.changes) != ['indeterminate', 'indeterminate']
    assert not any('first-letter' in c.reasons for c in result.changes)


# ---- only the bytes can place a first letter (review 2) --------------------------------------------------------

def wide(*texts) -> bytes:
    """Wide strings stored one after another, each after the NUL of the one before it."""
    return b''.join((text + '\0').encode('utf-16-le') for text in texts)


def cli_with_code(tmp_path, capsys, monkeypatch, older: bytes, newer: bytes, older_code, newer_code, *argv):
    """The real CLI and real bytes; the stored analysis is replaced by the given decompiled functions."""
    fns = {side: [record(side, name, 'void f(void) { ' + ' '.join(f'g(L"{t}");' for t in texts) + ' }',
                         rva=0x1000 + 16 * i) for i, (name, texts) in enumerate(found.items())]
           for side, found in (('older', older_code), ('newer', newer_code))}
    _, pairing, functions = project(fns['older'], fns['newer'])

    def links(_root, _project, tables, _images, _notes, **kwargs):
        return LinkOutcome(pairing, link_strings(tables, pairing=pairing, functions=functions, ghidra_group=GROUP,
                                                 **kwargs))
    monkeypatch.setattr('patchtrace.strings.pairing.project_links', links)
    pad = b'\0' * 16
    root = built_project(tmp_path, pad + older + pad, pad + newer + pad)
    exit_code = cli.main(['strings', 'delta', str(root), '--source', 'builtin', *argv, '--json'])
    assert exit_code in (0, 4)  # 4: no change to list
    result = json.loads(capsys.readouterr().out)['result']
    return {c['display']: c for c in result['changes']}, result


def _mkdir(path):
    path.mkdir()
    return path


def functions_of(change) -> set:
    return {link['function']['name'] for link in change['links']}


@pytest.mark.parametrize('options', [['-help', '/force'], ['-no-verify', '/no-verify']])
def test_an_option_table_entry_is_not_read_as_a_misplaced_first_letter(tmp_path, capsys, monkeypatch, options):
    words = [option[1:] for option in options]
    changes, _ = cli_with_code(tmp_path, capsys, monkeypatch, wide('--verbose', *words),
                               wide('--verbose', *words, *options), {'usage': words}, {'usage': words})
    assert {changes[option]['status'] for option in options} == {'only-newer'}


def test_a_replaced_option_is_listed_on_both_sides(tmp_path, capsys, monkeypatch):
    changes, _ = cli_with_code(tmp_path, capsys, monkeypatch, wide('-no-verify', 'no-verify'),
                               wide('/no-verify', 'no-verify'), {'set': ['no-verify']}, {'set': ['no-verify']})
    assert changes['-no-verify']['status'] == 'only-older' and changes['/no-verify']['status'] == 'only-newer'


def test_a_merged_wide_tail_links_no_function_to_the_longer_string(tmp_path, capsys, monkeypatch):
    # the linker keeps L"quiet" inside L"-quiet": the function uses the tail, not the option
    code_ = {'set_mode': ['quiet']}
    changes, result = cli_with_code(tmp_path, capsys, monkeypatch, wide('-quiet', '/quiet'),
                                    wide('-quiet', '/quiet', '/purge'), {**code_, 'wipe': []},
                                    {**code_, 'wipe': ['purge']})
    assert not any(functions_of(change) for change in changes.values())
    assert changes['/purge']['status'] == 'only-newer'


@pytest.mark.parametrize('letters', [b'ab', b'xyz'])
def test_a_text_too_short_for_a_row_is_shown_by_the_byte_before_the_wide_row(tmp_path, capsys, monkeypatch,
                                                                          letters):
    def image(last: bytes) -> bytes:
        return letters[:-1] + last + b'\0' + wide('Service ended')
    code_ = {'report': ['Service ended']}
    changes, _ = cli_with_code(tmp_path, capsys, monkeypatch, image(b'd'), image(b'u'), code_, code_)
    assert changes == {}, changes
    # the other build stores the text with nothing before it: the same string, moved
    moved, _ = cli_with_code(_mkdir(tmp_path / 'other'), capsys, monkeypatch, image(b'd'), wide('Service ended'),
                             code_, code_)
    assert {text: change['status'] for text, change in moved.items()} == {'Service ended': 'both'}


def test_a_literal_with_its_own_row_is_not_linked_to_the_longer_one(tmp_path, capsys, monkeypatch):
    data = b'ab\0' + wide('ervice ended') + wide('ervice ended')
    code_ = {'report': ['ervice ended']}
    changes, _ = cli_with_code(tmp_path, capsys, monkeypatch, wide('nothing'), data, code_, code_)
    assert functions_of(changes['ervice ended']) == {'report'}
    assert functions_of(changes['bervice ended']) == set()


def test_a_changed_wide_string_behind_an_ascii_string_is_shown_without_the_letter():
    older, newer, count = align_wide_overlaps(after_ascii('older', 'level_a', 'the access denied'),
                                              after_ascii('newer', 'level_a', 'the access denied now'))
    assert count == 2 and {r.display for t in (older, newer) for r in t} == {
        'level_a', 'the access denied', 'the access denied now'}


def test_a_copy_of_the_long_text_on_its_own_is_not_shortened():
    seen = after_ascii('newer', 'level_a', 'wide text')
    own = StringRow(sha('awide text'), 0, 1, len('awide text'), offset=0x900, rva=0x2900, display='awide text')
    newer = with_basis([*seen, own], basis('newer'))
    _, newer, _ = align_wide_overlaps(after_ascii('older', 'level_a', 'other'), newer)
    assert sorted((r.display, r.offset) for r in newer if r.encoding == 1) == [
        ('awide text', 0x900), ('wide text', 0x608)]


def test_a_long_text_the_other_build_holds_on_its_own_is_not_shortened():
    own = StringRow(sha('awide text'), 0, 1, len('awide text'), offset=0x900, rva=0x2900, display='awide text')
    older = with_basis([own], basis('older'))
    _, newer, count = align_wide_overlaps(older, after_ascii('newer', 'level_a', 'wide text'))
    assert count == 0 and 'awide text' in {r.display for r in newer}


def test_a_reading_below_the_minimum_length_does_not_drop_the_row():
    _, newer, count = align_wide_overlaps(table('older', []), after_ascii('newer', 'level_a', 'abc'))
    assert count == 0 and 'aabc' in {r.display for r in newer}


# ---- a tail claim needs complete code (review 2) ---------------------------------------------------------------

@pytest.mark.parametrize('how', ['cut', 'capped'])
def test_a_tail_stays_unclaimed_when_the_other_builds_code_is_not_complete(monkeypatch, how):
    text, longer = 'access denied for this account', 'login: access denied for this account'
    if how == 'cut':  # the decompiler cut a literal that the text starts with
        older_code = f'void f(void) {{ g("access denied for ..." /* TRUNCATED STRING LITERAL */); g("{longer}"); }}'
    else:  # the literal scan stopped before the end of the function
        monkeypatch.setattr('patchtrace.strings.clit.MAX_LITERALS_PER_FUNCTION', 1)
        older_code = f'void f(void) {{ g("{longer}"); g("another"); }}'
    older_fn = [record('older', 'f', older_code)]
    newer_fn = [record('newer', 'f', code(text))]
    _, pairing, functions = project(older_fn, newer_fn)
    both = {'older': table('older', [longer]), 'newer': table('newer', [text])}
    links = link_strings(both, pairing=pairing, functions=functions, ghidra_group=GROUP)
    change = only(compute_delta(both['older'], both['newer'], pairing=pairing, links=links), text)
    assert change.status == 'indeterminate'


# ---- a held tail on an edited row and inside a longer word (review 3) ------------------------------------------

def tail_anchor(result, value):
    anchor = Anchor(anchor_id='a' * 64, kind='string', value=value, source='csaf-note', quality='explicit', label='x')
    return attach_anchors(result, AnchorSet(cve='CVE-2026-0001', anchors=(anchor,))).anchors.hits


@pytest.mark.parametrize('held, older, newer, note', [
    ('older', 'access denied', 'login: access denied',
     'The newer build holds the older text of this edit as the end of a longer string.'),
    ('newer', 'login: access denied', 'access denied',
     'The older build holds the newer text of this edit as the end of a longer string.')])
def test_an_edited_row_keeps_the_reason_and_note_of_its_held_half(held, older, newer, note):
    # the longer build still has the short text as a tail; the users' code shows only the longer one
    texts = {'older': [older], 'newer': [newer]}
    codes = {'older': {'login': [older]}, 'newer': {'login': [newer]}}
    result, _ = linked_delta(texts['older'], texts['newer'], codes['older'], codes['newer'])
    (change,) = result.changes
    assert change.status == 'edited', held
    assert 'inside-longer' in change.reasons and change.notes == (note,)


@pytest.mark.parametrize('older, newer, holder, status', [
    ('invalid', 'valid', 'older', 'only-newer'), ('valid', 'invalid', 'newer', 'only-older')])
def test_a_tail_of_a_longer_word_keeps_its_claim_and_says_so(older, newer, holder, status):
    result = compute_delta(table('older', [older]), table('newer', [newer]), pairing=project([], [])[1])
    change = only(result, 'valid')
    assert change.status == status and 'inside-longer' in change.reasons
    assert change.notes == (f'The {holder} build holds this text as the end of a longer word.',)
    # anchors still read each build's own text: a name ending is not a use of it (GetValue in TlsGetValue)
    (hit,) = [h for h in tail_anchor(result, 'valid') if h.string_id == change.value_sha256]
    assert (hit.presence_older, hit.presence_newer) == (status == 'only-older', status == 'only-newer')


def test_an_edit_whose_older_text_only_ends_a_longer_word_says_word():
    result, _ = linked_delta(['validate_request'], ['validate_requests', 'invalidate_request'], {'f': ['validate_request']},
                             {'f': ['validate_requests']})
    change = only(result, 'validate_requests')
    assert change.status == 'edited' and 'inside-longer' in change.reasons
    assert change.notes == ('The newer build holds the older text of this edit as the end of a longer word.',)


def escaped(side, display, length):
    """A row whose control characters are shown as escapes: `length` counts the characters, not the display."""
    return with_basis([StringRow(sha(display), 0, 0, length, offset=0x600, rva=0x2000, display=display)],
                      basis(side))


@pytest.mark.parametrize('display, length, tail', [
    (r'\tEnabled', 8, 'Enabled'), (r'\nEnabled', 8, 'Enabled'), (r'\x1bEnabled', 8, 'Enabled'),
    (r'\u200bEnabled', 8, 'Enabled'), (r'\U000e0001Enabled', 8, 'Enabled'), (r'Open\tCtrl+O', 11, 'Ctrl+O'),
    (r'\nC:\tEnabled', 12, 'Enabled')])
def test_a_tail_behind_an_escaped_character_does_not_end_a_longer_word(display, length, tail):
    result = compute_delta(escaped('older', display, length), table('newer', [tail]), pairing=project([], [])[1])
    change = only(result, tail)
    assert change.status == 'indeterminate' and 'inside-longer' in change.reasons
    assert 'end of a longer string' in change.notes[0]
    (hit,) = [h for h in tail_anchor(result, tail) if h.string_id == change.value_sha256]
    assert hit.presence_older and hit.presence_newer


@pytest.mark.parametrize('held, status', [
    ('\t' * 120 + ' statusfailed followed by more text', 'only-newer'),  # shown as 240 + 16 characters: cut
    ('\t' * 117 + ' statusfailed...', 'indeterminate'),  # 250 characters that end in dots of their own
    ('x' * 235 + ' statusfailed...', 'indeterminate')])
def test_the_dots_of_a_cut_display_are_not_the_end_of_its_text(held, status):
    older = with_basis([StringRow(sha(held), 0, 0, len(held), offset=0x600, rva=0x2000, display=display_text(held))],
                       basis('older'))
    assert older.row(0).display.endswith(' statusfailed...') and len(older.row(0).display) >= max(len(held), 247)
    result = compute_delta(older, table('newer', ['statusfailed...']), pairing=project([], [])[1])
    change = only(result, 'statusfailed...')
    assert change.status == status and ('inside-longer' in change.reasons) == (status == 'indeterminate')


def test_a_typed_backslash_is_not_an_escape():
    result = compute_delta(table('older', [r'C:\tEnabled']), table('newer', ['Enabled']), pairing=project([], [])[1])
    change = only(result, 'Enabled')
    assert change.status == 'only-newer'
    assert change.notes == ('The older build holds this text as the end of a longer word.',)


@pytest.mark.parametrize('display, length, inner', [(r'\tEnabled', 8, 'tEnabled'), (r'\x1bfoobar', 7, '1bfoobar')])
def test_the_spelling_of_an_escape_is_not_text_of_the_other_build(display, length, inner):
    result = compute_delta(escaped('older', display, length), table('newer', [inner]), pairing=project([], [])[1])
    change = only(result, inner)
    assert change.status == 'only-newer' and 'inside-longer' not in change.reasons and change.notes == ()


@pytest.mark.parametrize('display, length, tail, tail_length', [
    (r'Menu\tOpen', 9, r'\tOpen', 5),  # the tail starts with the escaped character
    (r'\nC:\tEnabled', 12, 'tEnabled', 8),  # a typed backslash-t next to a real escape: the text may be there
    (r'\nC:\tEnabled', 12, r'\tEnabled', 9), (r'\nC:\tEnabled', 12, r'\tEnabled', 8)])
def test_a_tail_at_an_escape_is_found_and_not_called_part_of_a_word(display, length, tail, tail_length):
    newer = escaped('newer', tail, tail_length)
    result = compute_delta(escaped('older', display, length), newer, pairing=project([], [])[1])
    change = only(result, tail)
    assert change.status == 'indeterminate' and 'end of a longer string' in change.notes[0]


@pytest.mark.parametrize('held, held_length, text, length', [
    (r'/export/home\troot', 18, r'\troot', 5),  # typed in the older build, a TAB in the newer
    (r'Name\tOwner', 10, r'\tOwner', 7)])  # a TAB in the older build, typed in the newer
def test_a_tab_and_a_typed_backslash_t_are_different_texts(held, held_length, text, length):
    result = compute_delta(escaped('older', held, held_length), escaped('newer', text, length),
                           pairing=project([], [])[1])
    change = only(result, text)
    assert change.status == 'only-newer' and 'inside-longer' not in change.reasons and change.notes == ()


def test_code_that_holds_the_text_in_the_second_encoding_outweighs_a_word_tail_in_the_first():
    def rows(side, *texts):
        return with_basis([StringRow(sha(text), 0, encoding, len(text), offset=0x600 + 64 * i, display=text)
                           for i, (encoding, text) in enumerate(texts)], basis(side))
    both = {'older': rows('older', (0, 'xaccess'), (1, 'yaccess')), 'newer': rows('newer', (0, 'access'), (1, 'access'))}
    fns = {side: [record(side, 'f', 'void f(void) { g(L"access"); }')] for side in ('older', 'newer')}
    _, pairing, functions = project(fns['older'], fns['newer'])
    links = link_strings(both, pairing=pairing, functions=functions, ghidra_group=GROUP)
    change = only(compute_delta(both['older'], both['newer'], pairing=pairing, links=links), 'access')
    assert change.status == 'indeterminate' and 'end of a longer string' in change.notes[0]


@pytest.mark.parametrize('word_encoding', [0, 1])
def test_a_boundary_tail_in_either_encoding_outweighs_a_word_tail(word_encoding):
    def rows(side, *texts):
        return with_basis([StringRow(sha(text), 0, encoding, len(text), offset=0x600 + 64 * i, display=text)
                           for i, (encoding, text) in enumerate(texts)], basis(side))
    older = rows('older', (word_encoding, 'xaccess'), (1 - word_encoding, 'login: access'))
    result = compute_delta(older, rows('newer', (0, 'access'), (1, 'access')), pairing=project([], [])[1])
    change = only(result, 'access')
    assert change.status == 'indeterminate' and 'longer string' in change.notes[0]


# ---- the first letter of a wide string with nothing printable before it -------------------------------------

def alone(side, *seen):
    """Wide rows 64 bytes apart, each on its own."""
    return with_basis([StringRow(sha(text), 0, 1, len(text), offset=0x602 + 64 * i, rva=0x2002 + 64 * i, display=text)
                       for i, text in enumerate(seen)], basis(side))


def first_letters(older, newer, after=None, **kwargs):
    result = compute_delta(older, newer, pairing=project([], [])[1],
                           after_text={'older': set(), 'newer': set()} if after is None else after, **kwargs)
    return {c.display: c.status for c in result.changes}, result


@pytest.mark.parametrize('newer_text', ['Settings', 'dettings'])
def test_a_changed_first_letter_alone_is_not_claimed(newer_text):
    """The letter can be a text of its own: a table of keys and labels where only the key `s` became `S`."""
    shown, result = first_letters(alone('older', 'settings'), alone('newer', newer_text))
    assert shown == {'settings': 'indeterminate', newer_text: 'indeterminate'}
    assert all(c.reasons == ('first-letter',) and 'not established' in c.notes[0] for c in result.changes)


def test_a_row_with_a_shorter_text_beside_it_is_claimed_only_when_nothing_is_known_to_stand_before_it():
    older, newer = alone('older', 'settings', 'ettings'), alone('newer', 'ettings')
    for after, expected in (({'older': set(), 'newer': set()}, 'only-older'),
                            ({}, 'indeterminate'),                       # the bytes before the rows are not known
                            ({'older': {0x602, 0x642}, 'newer': set()}, 'indeterminate')):
        assert first_letters(older, newer, after)[0]['settings'] == expected


def test_a_shorter_text_is_not_claimed_when_the_other_build_may_hold_it_behind_a_letter():
    shown, _ = first_letters(alone('older', 'ettings'), alone('newer', 'settings'))
    assert shown == {'ettings': 'indeterminate', 'settings': 'indeterminate'}


def test_code_that_holds_the_longer_text_settles_the_shorter_one_of_the_other_build():
    fns = {'older': [record('older', 'f', 'void f(void) { g(L"settings"); }')],
           'newer': [record('newer', 'f', 'void f(void) { }')]}
    _, pairing, functions = project(fns['older'], fns['newer'])
    both = {'older': alone('older', 'settings'), 'newer': alone('newer', 'ettings')}
    links = link_strings(both, pairing=pairing, functions=functions, ghidra_group=GROUP)
    result = compute_delta(both['older'], both['newer'], pairing=pairing, links=links,
                           after_text={'older': set(), 'newer': set()})
    assert only(result, 'ettings').status == 'only-newer'


# ---- conditions the third review found no test for ------------------------------------------------------------

def test_code_that_was_never_read_completely_shows_no_use_for_nobody():
    assert not SideCode(frozenset(), (), frozenset(), frozenset()).shows_no_use(['m'], False, 'text')
    assert SideCode(frozenset(), (), frozenset({'other'}), frozenset({'other'})).shows_no_use(['m'], False, 'text')


def test_a_match_with_one_unread_record_is_not_read_completely():
    older, read, unread = record('older', 'f', code('a')), record('newer', 'f', code('a')), record('newer', 'g', rva=0x1010)
    matches = [FunctionMatch(run_id='r', category='modified', older=[older], newer=[read, unread])]
    pairing = FunctionPairing.from_project(matches, None, older_base=IMAGE_BASE, newer_base=IMAGE_BASE)
    functions = {side: SideFunctions.from_matches(matches, side, IMAGE_BASE) for side in ('older', 'newer')}
    links = link_strings({'older': table('older', ['a']), 'newer': table('newer', ['a'])}, pairing=pairing,
                         functions=functions, ghidra_group=GROUP)
    assert links.code['newer'].matched == {matches[0].id} and not links.code['newer'].complete
    assert links.code['older'].complete == {matches[0].id}


def test_a_row_whose_bytes_were_not_verified_is_not_proof_that_nothing_is_before_it():
    rows = [StringRow(sha(text), 0, 1, len(text), offset=0x602 + 64 * i, rva=0x2002 + 64 * i, display=text,
                      confidence=CONFIDENCE.index('tool-reported'))
            for i, text in enumerate(('dService ended', 'Service ended'))]
    older = with_basis(rows, basis('older'))
    shown, _ = first_letters(older, alone('newer', 'Service ended'))
    assert shown['dService ended'] == 'indeterminate'


def test_a_wide_row_with_nothing_before_it_is_unclaimed_when_only_the_other_build_has_the_shorter_text():
    shown, _ = first_letters(alone('older', 'dService ended'), alone('newer', 'Service ended'))
    assert shown == {'dService ended': 'indeterminate', 'Service ended': 'indeterminate'}


def test_the_code_of_its_own_build_keeps_a_shorter_text_claimed():
    older = alone('older', 'service ended')
    newer = alone('newer', 'ervice ended')
    fns = {'older': [record('older', 'f', 'void f(void) { }')],
           'newer': [record('newer', 'f', 'void f(void) { g(L"ervice ended"); }')]}
    _, pairing, functions = project(fns['older'], fns['newer'])
    links = link_strings({'older': older, 'newer': newer}, pairing=pairing, functions=functions, ghidra_group=GROUP)
    result = compute_delta(older, newer, pairing=pairing, links=links, after_text={'older': {0x602}, 'newer': set()})
    assert only(result, 'ervice ended').status == 'only-newer'


def test_the_ascii_row_must_end_on_the_wide_rows_first_letter():
    rows = [StringRow(sha('level_a'), 0, 0, 7, offset=0x600, display='level_a'),
            StringRow(sha('zwide text'), 0, 1, 10, offset=0x606, display='zwide text')]
    assert wide_overlaps(with_basis(rows, basis('newer'))) == {}


def test_a_cut_ascii_row_says_nothing_about_its_last_letter():
    rows = [StringRow(sha('a longer ascii text'), 0, 0, 19, offset=0x600, display='a cut t'),
            StringRow(sha('twide text'), 0, 1, 10, offset=0x612, display='twide text')]
    assert wide_overlaps(with_basis(rows, basis('newer'))) == {}


def test_a_tab_and_a_block_edge_before_a_wide_row(tmp_path):
    block = 1 << 20
    data = bytearray(block + 64)
    first, second = 8, 8 + block  # the byte before `second` is the first one past the block read for `first`
    data[first - 1], data[second - 1] = 9, ord('a')
    path = tmp_path / 'image.bin'
    path.write_bytes(bytes(data))
    image = SimpleNamespace(path=path, sha256=hashlib.sha256(bytes(data)).hexdigest())
    assert offsets_after_text(image, [first, second, 40]) == {first, second}
