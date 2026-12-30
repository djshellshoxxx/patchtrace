"""Accuracy of string changes: complete function sets, honest one-sided claims and edit pairs (WB3 s7)."""
from __future__ import annotations

from test_strings_delta import sha, table
from test_strings_links import GROUP, project, record

from patchtrace.strings.delta import compute_delta
from patchtrace.strings.edits import Candidate, pair_edits
from patchtrace.strings.links import link_strings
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
                             {'f_tail': [], 'f_long': ['connection was refused by policy']},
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
    older = {f'op{i}': ['request rejected'] for i in range(8)}
    newer = {f'op{i}': ['request rejected by policy'] for i in range(7)}
    newer['op7'] = []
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
    assert len(every) == 16 and any(f.name == 'validate_len' for f in every)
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
    older = {'many': [], 'zz_small': []}
    newer = {'many': ['bad argument seen'] * 9, 'zz_small': ['bad argument seen']}
    result, ids = linked_delta([], ['bad argument seen'], older, newer)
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
