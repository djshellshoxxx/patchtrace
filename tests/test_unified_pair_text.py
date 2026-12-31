"""SPEC-31 07 s3 code panes: the code text of a unified row, read from what the result stores. The project, the
hand-assembled functions and the sidecars are the synthetic ones of the wiring tests; the real pipeline publishes the
result, so the view model, the sidecar directories and the rows are the product's own. Decompiled C is stored by the
test with the product's own part writer (`store.write_part`), the way a decompiling run would."""
from __future__ import annotations

import dataclasses
import gzip
import hashlib
import json
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest
from hypothesis import given
from hypothesis import strategies as st
from test_unified_gu_mutants import recorded
from unified_facts_builder import function
from unified_s0_fixtures import make_project
from unified_wire_support import new_functions, old_functions, place, place_pair

from patchtrace.gui.pair_text import align_pair
from patchtrace.unified import pair_text, pipeline, store
from patchtrace.unified.contracts import Delta, SideRef
from patchtrace.unified.facts import irchannels
from patchtrace.unified.ir import reader as ir_reader
from patchtrace.unified.limits import DEFAULT_LIMITS
from patchtrace.unified.pair_targets import Functions
from patchtrace.unified.pair_text import DECOMPILED, DISASSEMBLY, RowCodeSource
from patchtrace.unified.pipeline import UnifiedOptions
from patchtrace.unified.read_model import (
    FunctionPairs,
    load_unified,
    records_for,
    request_from_service,
)


@pytest.fixture
def world(tmp_path):
    service = make_project(tmp_path / 'project')
    place_pair(service, scratch=tmp_path)
    pipeline.run_unified(service, UnifiedOptions(isolate=False))
    vm = load_unified(request_from_service(service, extraction_configured=True))
    source = RowCodeSource()
    yield vm, source
    source.close()
    service.close()


@pytest.fixture
def publish(tmp_path):
    """`(older items, newer items) -> (view model, source)`: one more function, `stay`, that both builds hold at 0x1900."""
    opened = []

    def build(old_items, new_items, *, old_more=(), new_more=()):
        service = make_project(tmp_path / f'project-{len(opened)}')
        for side, functions, items, more in (('older', old_functions(), old_items, old_more),
                                             ('newer', new_functions(), new_items, new_more)):
            place(service, side, sorted([*functions, function(0x1900, items, name='stay'), *more],
                                        key=lambda fn: fn['rva']), scratch=tmp_path)
        pipeline.run_unified(service, UnifiedOptions(isolate=False))
        source = RowCodeSource()
        opened.append((source, service))
        return load_unified(request_from_service(service, extraction_configured=True)), source
    yield build
    for source, service in opened:
        source.close()
        service.close()


def row_named(vm, name):
    return next(r for r in vm.rows if name in r.function_label)


def facts_of(vm, name):
    row = row_named(vm, name)
    return records_for(vm, [row])[row.row_id].facts


def marked(pair):
    """The rows of every hunk as (older line, newer line) without the addresses."""
    older, newer = rows_of(pair.older), rows_of(pair.newer)
    return [[(older[k][10:], newer[k][10:]) for k in range(h.start, h.start + h.length)] for h in pair.hunks]


def with_decomp(vm, records):
    """The view model of a result that carries a `decomp.jsonl.gz` part with these `(side, rva, status, code)`."""
    part = store.write_part(vm.result_dir, pair_text.DECOMP_PART,
                            [{'side': s, 'rva': r, 'status': st_, 'code': c} for s, r, st_, c in records])
    manifest = vm.manifest.model_copy(update={'parts': (*vm.manifest.parts, part)})
    return dataclasses.replace(vm, manifest=manifest)


def rvas(vm, row):
    match = records_for(vm, [row])[row.row_id].match
    return match.older[0].rva, match.newer[0].rva


def rows_of(text):
    return text.split('\n')


# ---- disassembly with alignment gaps from the stored IR ------------------------------------------------------------


def test_the_module_has_no_qt():
    code = 'import sys, patchtrace.unified.pair_text; sys.exit(any(n.split(".")[0] == "PySide6" for n in sys.modules))'
    assert subprocess.run([sys.executable, '-I', '-c', code], check=False).returncode == 0


def test_a_changed_pair_aligns_the_stored_instructions_and_marks_only_the_changed_rows(world):
    vm, source = world
    channel = source(vm, row_named(vm, 'read_item')).disassembly
    pair = channel.pair
    older, newer = rows_of(pair.older), rows_of(pair.newer)
    assert len(older) == len(newer) == 7                      # one aligned row per line, gaps padded
    assert [(h.start, h.length, h.operation) for h in pair.hunks] == [(2, 2, 'replace')]
    assert older[3] == '' and 'CALL' in newer[3]               # the inserted call is a gap on the older side
    assert 'MOV' in older[0] and older[0][:8] == '00001000' and newer[0][:8] == '00001080'
    assert len(pair.older_map) == 6 and len(pair.newer_map) == 7 and 3 not in pair.older_map
    assert channel.label == 'Disassembly from ProgramIR (Ghidra 12.0.4)' and channel.reason == ''


def test_an_identical_function_has_no_hunk(world):
    vm, source = world
    pair = source(vm, row_named(vm, 'keep_same')).disassembly.pair
    assert pair.hunks == () and len(rows_of(pair.older)) == 6


def test_one_changed_instruction_is_one_single_row_hunk(world):
    vm, source = world
    pair = source(vm, row_named(vm, 'get_version')).disassembly.pair
    assert [(h.start, h.length) for h in pair.hunks] == [(0, 1)]
    assert 'MOV EAX,0x1' in rows_of(pair.older)[0] and 'MOV EAX,0x2' in rows_of(pair.newer)[0]


@pytest.mark.parametrize('stem', ['probe_old', 'mingw_old'])
def test_a_function_against_itself_has_no_hunk(world, tmp_path, monkeypatch, stem):
    """Real Ghidra 12 instructions (recorded): branches, padding, switches and look-alike blocks included."""
    vm, source = world
    reader = recorded(tmp_path, stem)[0]
    monkeypatch.setattr(source, '_reader', lambda *_: reader)
    found = {}
    for fid, rva in enumerate(reader.functions.rva):
        ref = SideRef(rva=rva, kind='function')
        record = SimpleNamespace(match=SimpleNamespace(older=(ref,), newer=(ref,)), facts=None)
        monkeypatch.setattr(pair_text, 'records_for', lambda _vm, rows, record=record: {rows[0].row_id: record})
        pair = source(vm, vm.rows[0]).disassembly.pair
        if pair is not None:
            assert pair.older == pair.newer
            found[reader.functions.name[fid]] = pair.hunks
    assert len(found) >= 6 and {name for name, hunks in found.items() if hunks} == set()
    reader.close()


BRANCHES = [('cmp_ri', 'ECX', 6), ('jcc', 'A', 'done'), ('mov_ri', 'EAX', 1), ('cmp_ri', 'EDX', 9), ('jcc', 'Z', 'done'),
            ('add_ri', 'EAX', 3), ('nop',), ('label', 'done'), ('mov_rr', 'EDX', 'EAX'), ('ret',)]


def test_only_the_changed_branch_between_equal_blocks_is_marked(publish):
    changed = [('jcc', 'NC', 'done') if item[:2] == ('jcc', 'A') else item for item in BRANCHES]
    vm, source = publish(BRANCHES, changed)
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert marked(pair) == [[('JA 0x180001913', 'JNC 0x180001913')]]


def test_padding_beside_an_inserted_call_is_not_part_of_the_change(publish):
    old = [('mov_ri', 'EAX', 1), ('nop',), ('nop',), ('ret',)]
    new = [('mov_ri', 'EAX', 1), ('nop',), ('call', 0x1800), ('nop',), ('ret',)]
    vm, source = publish(old, new)
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert marked(pair) == [[('', 'CALL 0x180001800')]]


# ---- what the change facts say and the instruction text does not ----------------------------------------------------


def text_change(old_text, new_text):
    """The same instructions and addresses in both builds; only the string at 0xf00 is another one."""
    return [[('mov_ri', 'EAX', 1), ('lea_g', 'RCX', 0xf00, text), ('call', 0x1300), ('ret',)] for text in (old_text, new_text)]


def test_a_string_replaced_at_the_same_address_is_one_hunk_that_names_both(publish):
    vm, source = publish(*text_change('value too long', 'value rejected'))
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[('LEA RCX,[0x180000f00] ; "value too long"', 'LEA RCX,[0x180000f00] ; "value rejected"')]]
    delta = next(d for d in facts_of(vm, 'stay').deltas if d.cls == 'string')
    assert (delta.old, delta.new) == marked(channel.pair)[0][0]                 # search and export find the same text
    assert len(channel.pair.older_map) == len(channel.pair.newer_map) == 4
    # only the older build has a function at 0x1300: the facts list the callee (C4), and the text of the call is equal
    assert channel.notes == (pair_text.NOT_AT_A_LINE.format(classes='1 callee'),)


def test_a_replaced_string_is_marked_without_a_stored_delta(publish, monkeypatch):
    """The facts keep 64 changes of a row, and an older result has no string in its text: the stored strings decide."""
    vm, source = publish(*text_change('value too long', 'value rejected'))
    row = row_named(vm, 'stay')
    record = records_for(vm, [row])[row.row_id]
    bare = SimpleNamespace(match=record.match, facts=record.facts.model_copy(update={'deltas': (), 'deltas_omitted': 3}))
    monkeypatch.setattr(pair_text, 'records_for', lambda _vm, _rows: {row.row_id: bare})
    channel = source(vm, row).disassembly
    assert marked(channel.pair) == [[('LEA RCX,[0x180000f00] ; "value too long"', 'LEA RCX,[0x180000f00] ; "value rejected"')]]
    # only the older build has a function at 0x1300, and nothing says that both calls reach the same one
    assert channel.notes == (pair_text.NOT_CONFIRMED.format(count=1), pair_text.OMITTED.format(count=3))


HOSTILE_STRINGS = {
    'arrow': ('a" -> "b', 'a" -> "c'), 'backslash': ('C:\\temp\\', 'C:\\temp\\"'), 'lines': ('one\ntwo\r', 'one\u2028two'),
    'bidi': ('\u202eabc\u200b', 'abc\u2066\x1b'), 'markup': ('<b>%s</b>{0}', '<i>%n</i>{1}'), 'empty': ('', ' '),
    'same-start': ('A' * 64 + 'x', 'A' * 64 + 'y'), 'long-escaped': ('"' * 90, '"' * 91), 'replaced': ('a\x01b', 'a\x02b')}


@pytest.mark.parametrize(('old_text', 'new_text'), HOSTILE_STRINGS.values(), ids=HOSTILE_STRINGS)
def test_a_hostile_string_is_one_quoted_literal_on_its_own_line(publish, old_text, new_text):
    vm, source = publish(*text_change(old_text, new_text))
    channel = source(vm, row_named(vm, 'stay')).disassembly
    (((older, newer),),) = marked(channel.pair)
    assert older != newer and len(rows_of(channel.pair.older)) == len(rows_of(channel.pair.newer)) == 4
    for line in (older, newer):
        assert line.startswith('LEA RCX,[0x180000f00] ; "') and line.isprintable() and len(line) <= 120
        literal = line.split(' ; ', 1)[1].removeprefix('"')
        body, rest = re.fullmatch(r'((?:[^"\\]|\\.)*)"(.*)', literal).groups()      # the literal ends at its own quote
        assert rest in ('', '...') or re.fullmatch(r'(\.\.\.)? sha256 [0-9a-f]{12}', rest)
    delta = next(d for d in facts_of(vm, 'stay').deltas if d.cls == 'string')
    assert (delta.old, delta.new) == (older, newer)


def test_a_call_that_reaches_another_function_at_the_same_address_is_marked(publish):
    """`swap_a` and `swap_b` changed places: the call text is equal, and the facts call it a changed callee."""
    a, b = [('mov_ri', 'EAX', 0x31), ('add_ri', 'EAX', 7), ('ret',)], [('mov_ri', 'EDX', 0x52), ('sub_ri', 'EDX', 8), ('ret',)]
    at = lambda one, two: (function(0x1a00, a, name=one), function(0x1a40, b, name=two))  # noqa: E731
    vm, source = publish([('mov_ri', 'EAX', 1), ('call', 0x1a00), ('ret',)], [('mov_ri', 'EAX', 1), ('call', 0x1a00), ('ret',)],
                         old_more=at('swap_a', 'swap_b'),
                         new_more=(function(0x1a00, b, name='swap_b'), function(0x1a40, a, name='swap_a')))
    assert [d.cls for d in facts_of(vm, 'stay').deltas] == ['callee']
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[('CALL 0x180001a00 ; swap_a', 'CALL 0x180001a00 ; swap_b')]] and channel.notes == ()


OLD_LEA, NEW_LEA = ('LEA RCX,[0x180000f00] ; "value too long"', 'LEA RCX,[0x180000f00] ; "value rejected"')
BESIDE = {      # what stands around the LEA whose string changed: (older items, newer items, rows of the one hunk)
    'inserted-before': (([], []), ([('xor_rr', 'EDX', 'EDX')], []), [('', 'XOR EDX,EDX'), (OLD_LEA, NEW_LEA)]),
    'inserted-after': (([], []), ([], [('xor_rr', 'EDX', 'EDX')]), [(OLD_LEA, NEW_LEA), ('', 'XOR EDX,EDX')]),
    'removed-before': (([('push', 'RSI'), ('push', 'RDI')], []), ([], []),
                       [('PUSH RSI', ''), ('PUSH RDI', ''), (OLD_LEA, NEW_LEA)]),
    'both-sides': (([('push', 'RSI')], []), ([], [('xor_rr', 'EDX', 'EDX')]),
                   [('PUSH RSI', ''), (OLD_LEA, NEW_LEA), ('', 'XOR EDX,EDX')])}


@pytest.mark.parametrize(('old', 'new', 'rows'), BESIDE.values(), ids=BESIDE)
def test_a_changed_pair_stands_on_one_row_beside_an_insertion_or_a_removal(publish, old, new, rows):
    """One change to walk to, and in it the two strings of one delta stand side by side."""
    build = lambda around, text: [('mov_ri', 'EAX', 1), *around[0], ('lea_g', 'RCX', 0xf00, text), *around[1],  # noqa: E731
                                  ('call', 0x1300), ('ret',)]
    vm, source = publish(build(old, 'value too long'), build(new, 'value rejected'))
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert marked(pair) == [rows]
    assert [h.operation for h in pair.hunks] == ['replace']


def test_a_changed_callee_stands_on_one_row_beside_an_insertion(publish):
    a, b = [('mov_ri', 'EAX', 0x31), ('add_ri', 'EAX', 7), ('ret',)], [('mov_ri', 'EDX', 0x52), ('sub_ri', 'EDX', 8), ('ret',)]
    vm, source = publish([('mov_ri', 'EAX', 1), ('call', 0x1a00), ('ret',)],
                         [('mov_ri', 'EAX', 1), ('push', 'RSI'), ('call', 0x1a00), ('ret',)],
                         old_more=(function(0x1a00, a, name='swap_a'), function(0x1a40, b, name='swap_b')),
                         new_more=(function(0x1a00, b, name='swap_b'), function(0x1a40, a, name='swap_a')))
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert marked(pair) == [[('', 'PUSH RSI'), ('CALL 0x180001a00 ; swap_a', 'CALL 0x180001a00 ; swap_b')]]


def test_a_branch_that_reaches_other_code_at_the_same_address_is_marked_and_explained(publish):
    """The text cannot show the change, and the facts have no more words for it: the pane says where it comes from."""
    start = [('cmp_ri', 'ECX', 6), ('jcc', 'A', 'far'), ('mov_ri', 'EAX', 1), ('ret',), ('label', 'far')]
    body = [('mov_ri', 'EDX', 5), ('xor_rr', 'EAX', 'EAX'), ('test_rr', 'EAX', 'EDX'), ('ret',)]
    vm, source = publish([*start, *body], [*start, ('mov_ri', 'EAX', 0x44), ('push', 'RSI'), ('ret',), *body])
    assert ('cfg', 'JA 0x18000190b', 'JA 0x18000190b') in {(d.cls, d.old, d.new) for d in facts_of(vm, 'stay').deltas}
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair)[0] == [('JA 0x18000190b', 'JA 0x18000190b')]
    assert channel.notes == (pair_text.SAME_TEXT.format(count=1),)


def test_the_first_instruction_of_a_block_that_ends_differently_is_not_marked(publish):
    """The facts quote it for a block without a branch: `cfg PUSH RBX -> JA ...`. Only the branch is new."""
    head, tail = [('push', 'RBX'), ('mov_ri', 'EAX', 1)], [('label', 'out'), ('add_ri', 'EAX', 3), ('jmp', 'out')]
    check = [('cmp_ri', 'EDX', 9), ('jcc', 'A', 'done')]
    vm, source = publish([*head, *tail], [*head, *check, *tail, ('label', 'done'), ('mov_ri', 'EAX', 0x55), ('ret',)])
    assert any(d.cls == 'cfg' and d.old == 'PUSH RBX' for d in facts_of(vm, 'stay').deltas)
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair)[0] == [('', 'CMP EDX,0x9'), ('', 'JA 0x180001910')] and channel.notes == ()


def test_a_row_without_a_marked_line_is_called_unchanged_only_with_a_proof(publish):
    """`lone` has no matched row, so the facts cannot tell what `stay` calls now; the text of the call is the same."""
    call = [('mov_ri', 'EAX', 1), ('call', 0x1a00), ('ret',)]
    lone = function(0x1a00, [('mov_ri', 'EDX', 0x52), ('ret',)], name='FUN_180001a00', name_src='DEFAULT')
    other = function(0x1a00, [('xor_rr', 'ESI', 'ESI'), ('push', 'RSI'), ('pop', 'RDI'), ('ret',)], name='FUN_180001a00',
                     name_src='DEFAULT')
    vm, source = publish(call, call, old_more=(lone,), new_more=(other,))
    assert facts_of(vm, 'stay').verdict == 'review'
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert channel.pair.hunks == () and channel.unmarked == pair_text.NO_MARKS
    assert channel.notes == (pair_text.NOT_SHOWN_EQUAL,)
    proven = source(vm, row_named(vm, 'keep_same')).disassembly
    assert proven.unmarked == pair_text.NO_CHANGES and proven.notes == ()


def test_equal_lines_of_a_function_that_is_too_long_to_align_are_not_marked(publish, monkeypatch):
    same = [('mov_ri', 'EAX', 1), ('lea_g', 'RCX', 0xf00, 'kept'), ('call', 0x1300), ('ret',)]
    monkeypatch.setattr(pair_text, 'MAX_LINES', 3)
    vm, source = publish(same, same)
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert channel.pair.hunks == () and pair_text.NOT_ALIGNED in channel.notes and len(rows_of(channel.pair.older)) == 4
    vm, source = publish(*text_change('old text', 'new text'))
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[('LEA RCX,[0x180000f00] ; "old text"', 'LEA RCX,[0x180000f00] ; "new text"')]]


@pytest.mark.parametrize('longer', ['older', 'newer'])
def test_a_function_that_only_one_build_cuts_keeps_every_line(publish, monkeypatch, longer):
    monkeypatch.setattr(pair_text, 'MAX_LINES', 3)
    short, long = [('mov_ri', 'EAX', 1), ('nop',), ('nop',)], [('mov_ri', 'EAX', 1), ('nop',), ('nop',), ('nop',), ('ret',)]
    vm, source = publish(*((long, short) if longer == 'older' else (short, long)))
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert (len(pair.older_map), len(pair.newer_map)) == ((4, 3) if longer == 'older' else (3, 4))
    (hunk,) = pair.hunks
    assert (hunk.start, hunk.length, hunk.operation) == (3, 1, 'delete' if longer == 'older' else 'insert')
    assert rows_of(getattr(pair, longer))[3] == '... 2 more instructions not shown'


def test_a_string_that_only_one_build_refers_to_is_named_on_that_side(publish):
    """A code address (0x1f00) is no data for the operand rules: only the string list (C5) of the facts shows it."""
    old = [('mov_ri', 'EAX', 1), ('lea_g', 'RCX', 0x1f00), ('ret',)]
    new = [('mov_ri', 'EAX', 1), ('lea_g', 'RCX', 0x1f00, 'only here'), ('ret',)]
    vm, source = publish(old, new)
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert marked(pair) == [[('LEA RCX,[0x180001f00]', 'LEA RCX,[0x180001f00] ; "only here"')]]


@pytest.mark.parametrize('side', ['older', 'newer'])
@pytest.mark.parametrize('at', [0xf00, 0x1f00], ids=['data', 'code'])
def test_every_use_of_a_string_that_only_one_build_has_is_marked_and_named(publish, side, at):
    """The facts list each use, and all of these entries lie at the first one."""
    text, bare = ([('mov_ri', 'EAX', 1), ('lea_g', 'RCX', at, *text), ('push', 'RSI'), ('lea_g', 'RDX', at, *text),
                   ('pop', 'RSI'), ('ret',)] for text in (('backdoor',), ()))
    vm, source = publish(*((text, bare) if side == 'older' else (bare, text)))
    assert [d.channel for d in facts_of(vm, 'stay').deltas if d.cls == 'string'] == ['C5', 'C5']
    channel = source(vm, row_named(vm, 'stay')).disassembly
    lines = [f'LEA {register},[0x18000{at:04x}]' for register in ('RCX', 'RDX')]
    rows = [(f'{line} ; "backdoor"', line) for line in lines]
    assert marked(channel.pair) == [[row if side == 'older' else row[::-1]] for row in rows]
    assert channel.notes == ()


def test_a_string_that_stands_at_another_address_now_is_marked_at_both(publish):
    """Both builds use the same strings, so the facts list none. The images say what each address stands for."""
    old, new = ([('mov_ri', 'EAX', 1), ('lea_g', 'RCX', 0x1f00, *one), ('push', 'RSI'), ('lea_g', 'RDX', 0x1f20, *two),
                 ('pop', 'RSI'), ('ret',)] for one, two in ((('text',), ()), ((), ('text',))))
    vm, source = publish(old, new)
    assert not any(d.cls == 'string' for d in facts_of(vm, 'stay').deltas)
    assert marked(source(vm, row_named(vm, 'stay')).disassembly.pair) == [
        [('LEA RCX,[0x180001f00] ; "text"', 'LEA RCX,[0x180001f00]')],
        [('LEA RDX,[0x180001f20]', 'LEA RDX,[0x180001f20] ; "text"')]]


def test_a_new_use_of_a_string_is_named_and_the_old_one_is_not(publish):
    old = [('lea_g', 'RCX', 0xf00, 'text'), ('ret',)]
    vm, source = publish(old, [old[0], ('push', 'RSI'), ('lea_g', 'RDX', 0xf00, 'text'), old[1]])
    assert marked(source(vm, row_named(vm, 'stay')).disassembly.pair) == [
        [('', 'PUSH RSI'), ('', 'LEA RDX,[0x180000f00] ; "text"')]]


def switch(*bodies):
    """A jump table with one case for each body. The alignment cannot pair two cases that differ in an address only."""
    items = [('xor_rr', 'EDX', 'EDX'), ('switch_jmp', 'RAX', [f'c{k}' for k in range(len(bodies))])]
    for k, body in enumerate(bodies):
        items += [('label', f'c{k}'), *body, ('ret',)]
    return items


def said(number, text, *more, at=0xf00):
    """The body of one case: the string `number` of a table goes to a call of the function itself."""
    return [('lea_g', 'RCX', at + 0x20 * number, text), ('call', 0x1900), *more]


def added(value):
    return ('add_ri', 'EAX', value)


OPEN, READ, CLOSE = said(0, 'open'), said(1, 'read'), said(3, 'close')
LEA = [f'LEA RCX,[0x180000f{k:02x}]' for k in (0x00, 0x20, 0x40, 0x60)]
TWINS = {       # (older cases, newer cases, the rows of every hunk)
    'constant': ([OPEN, READ, said(2, 'write', added(1)), CLOSE], [OPEN, READ, said(2, 'write', added(2)), CLOSE],
                 [[('ADD EAX,0x1', 'ADD EAX,0x2')]]),
    'inserted': ([OPEN, READ, CLOSE], [OPEN, [READ[0], ('push', 'RSI'), READ[1]], CLOSE], [[('', 'PUSH RSI')]]),
    'removed': ([OPEN, said(1, 'read', ('push', 'RSI')), CLOSE], [OPEN, READ, CLOSE], [[('PUSH RSI', '')]]),
    'two-edits': ([said(0, 'open', added(1)), READ, CLOSE, said(2, 'write', added(3))],
                  [said(0, 'open', added(2)), READ, CLOSE, said(2, 'write', ('push', 'RSI'), added(3))],
                  [[('ADD EAX,0x1', 'ADD EAX,0x2')], [('', 'PUSH RSI')]]),
    'padding-inside': ([OPEN, [READ[0], ('nop',), READ[1]], CLOSE],
                       [OPEN, [READ[0], ('push', 'RSI'), ('nop',), ('push', 'RDI'), READ[1]], CLOSE],
                       [[('', 'PUSH RSI')], [('', 'PUSH RDI')]]),
    'strings-exchanged': (
        [OPEN, READ, said(2, 'write', added(1)), CLOSE],
        [said(0, 'read'), said(1, 'open'), said(2, 'write', added(2)), CLOSE],
        [[(f'{LEA[0]} ; "open"', f'{LEA[0]} ; "read"')], [(f'{LEA[1]} ; "read"', f'{LEA[1]} ; "open"')],
         [('ADD EAX,0x1', 'ADD EAX,0x2')]]),
    'strings-moved': (
        [OPEN, READ, CLOSE], [said(1, 'open', ('push', 'RSI')), said(2, 'wrote'), said(3, 'close')],
        [[(LEA[0], LEA[1])], [('', 'PUSH RSI')], [(f'{LEA[1]} ; "read"', f'{LEA[2]} ; "wrote"')]])}


@pytest.mark.parametrize(('old', 'new', 'rows'), TWINS.values(), ids=TWINS)
def test_only_the_edit_is_marked_among_cases_that_look_alike(publish, old, new, rows):
    """One edit leaves all of these cases without a counterpart in the facts, which list them as added and removed."""
    vm, source = publish(switch(*old), switch(*new))
    assert {'block-added', 'block-removed'} <= {d.cls for d in facts_of(vm, 'stay').deltas}
    assert marked(source(vm, row_named(vm, 'stay')).disassembly.pair) == rows


@pytest.mark.parametrize('end', [[], [('cmp_ri', 'EAX', 5), ('jcc', 'Z', 'head')]], ids=['call', 'check'])
def test_a_check_in_a_block_marks_the_check_and_not_the_rest_of_the_block(publish, end):
    """The new branch cuts the block in two. The facts pair the old block with the first half only, and where the block
    ended with a check itself they call the new check a changed one."""
    head, tail = [('label', 'head'), ('mov_ri', 'EAX', 1), ('push', 'RSI')], [('call', 0x1900), ('mov_rr', 'EDX', 'EAX'), *end]
    check, fail = [('cmp_ri', 'EDX', 9), ('jcc', 'A', 'bad')], [('label', 'bad'), ('mov_ri', 'EAX', 0x55), ('jmp', 'out')]
    out = [('label', 'out'), ('pop', 'RSI'), ('ret',)]
    vm, source = publish([*head, *tail, *out], [*head, *check, *tail, *out, *fail])
    assert any((d.cls, d.old, d.new) == ('condition', 'JZ 0x180001900', 'JA 0x180001919')
               for d in facts_of(vm, 'stay').deltas) == bool(end)
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    bad, out_at = (0x19, 0x17) if end else (0x14, 0x12)
    assert marked(pair) == [[('', 'CMP EDX,0x9'), ('', f'JA 0x1800019{bad:02x}')],
                            [('', 'MOV EAX,0x55'), ('', f'JMP 0x1800019{out_at:02x}')]]


def test_a_new_case_in_front_of_others_does_not_shift_them(publish):
    """All strings moved, so no line that names one reads the same: the strings themselves say which case is which."""
    vm, source = publish(switch(OPEN, READ, CLOSE), switch(said(4, 'fresh'), said(1, 'open'), said(2, 'read'), said(5, 'close')))
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    (new_case, *moved) = marked(pair)
    assert new_case[:3] == [('', 'LEA RCX,[0x180000f80] ; "fresh"'), ('', 'CALL 0x180001900'), ('', 'RET')]
    assert [new_case[3:], *moved] == [[(LEA[0], LEA[1])], [(LEA[1], LEA[2])], [(LEA[3], 'LEA RCX,[0x180000fa0]')]]


# ---- what the addresses in a block without a counterpart stand for -------------------------------------------


EDIT = [('ADD EAX,0x1', 'ADD EAX,0x2')]


def imported(number, name, *more):
    """The body of one case: a call through the import slot `number`."""
    return [('call_iat', 0xe00 + 8 * number, f'kernel32.dll!{name}'), *more]


def slot(number, note=''):
    return f'CALL qword ptr [0x180000e{8 * number:02x}]{note}'


def test_a_call_that_reaches_another_import_through_the_same_slot_is_marked_and_names_both(publish):
    """strcpy -> strncpy in a switch: the new import takes the slot of the old one, so the call reads the
    same."""
    rest = [imported(1, 'lstrcatA'), *[imported(1, 'lstrcatA', ('push', 'RSI'))] * 2]
    vm, source = publish(switch(imported(0, 'lstrcpyA'), *rest),
                         switch([('mov_ri', 'EDX', 0x40), *imported(0, 'lstrcpynA')], *rest))
    assert ('callee', 'C4', 'kernel32.dll!lstrcpyA', 'kernel32.dll!lstrcpynA') in {
        (d.cls, d.channel, d.old, d.new) for d in facts_of(vm, 'stay').deltas}
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[
        ('', 'MOV EDX,0x40'), (slot(0, ' ; kernel32.dll!lstrcpyA'), slot(0, ' ; kernel32.dll!lstrcpynA'))]]
    assert not any('callee' in note for note in channel.notes)


def test_a_new_import_that_moves_the_slots_leaves_every_call_beside_its_own(publish):
    """Slot k of the older build is the slot of the import before it in the newer one, and one constant
    changed."""
    names = ['GetFileType', 'GetPriorityClass', 'GetProcessId', 'GetThreadPriority']
    old, new = ([*(imported(first + k, name) for k, name in enumerate(names[:3])),
                 imported(first + 3, names[3], added(value))] for first, value in ((0, 1), (1, 2)))
    vm, source = publish(switch(*old), switch(*new))
    assert not any(d.cls == 'callee' for d in facts_of(vm, 'stay').deltas)
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert marked(pair) == [[(slot(k), slot(k + 1))] for k in range(3)] + [[(slot(3), slot(4)), *EDIT]]


def handlers(first):
    """Three functions of their own, one behind the other, from the address `first` on."""
    return tuple(function(first + 0x10 * k, [('mov_ri', 'EAX', 0x31 + k), ('ret',)], name=name)
                 for k, name in enumerate(('do_open', 'do_read', 'do_write')))


def direct(address, *more):
    return [('call', address), *more]


def test_a_new_function_that_moves_the_callees_leaves_every_call_beside_its_own(publish):
    old, new = (switch(*(direct(first + 0x10 * k) for k in range(3)), direct(0x1900, added(value)))
                for first, value in ((0x1a00, 1), (0x1a10, 2)))
    fresh = function(0x1a00, [('mov_ri', 'EAX', 0x77), ('ret',)], name='is_valid')
    vm, source = publish(old, new, old_more=handlers(0x1a00), new_more=(fresh, *handlers(0x1a10)))
    assert not any(d.cls == 'callee' for d in facts_of(vm, 'stay').deltas)
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert marked(pair) == [[(f'CALL 0x180001a{k}0', f'CALL 0x180001a{k + 1}0')] for k in range(3)] + [EDIT]


def test_a_call_in_a_block_without_a_counterpart_names_the_functions_that_changed_places(publish):
    old, new = swapped()
    builds = one_edit(direct(0x1a00), direct(0x1900), direct(0x1a10))
    channel = pane_of(publish, *builds, old_more=old, new_more=new)
    assert marked(channel.pair) == [*CALLS_SWAPPED, EDIT]


def pane_of(publish, old, new, **more):
    vm, source = publish(old, new, **more)
    return source(vm, row_named(vm, 'stay')).disassembly


def one_edit(*bodies):
    """The two builds of a switch whose last case has another constant, so that the alignment pairs none of
    its cases."""
    return tuple(switch(*bodies, direct(0x1900, added(value))) for value in (1, 2))


@pytest.mark.parametrize('call', [('call_reg', 'RAX'), ('call', 0x1a40)], ids=['register', 'no-function'])
def test_a_call_of_an_unknown_callee_is_not_called_equal_in_a_block_without_a_counterpart(publish, call):
    channel = pane_of(publish, *one_edit([OPEN[0], call], [READ[0], call]))
    (first, second, edit) = marked(channel.pair)
    assert first == second == [(first[0][0],) * 2] and first[0][0].startswith('CALL ') and edit == EDIT
    assert pair_text.NOT_KNOWN.format(count=2) in channel.notes
    assert not any(note.startswith(pair_text.SAME_TEXT[:80]) for note in channel.notes)


def test_a_row_that_only_the_bodies_support_does_not_say_which_look_alike_is_called(publish):
    """Two functions with the same code: the ladder tells them apart by their calls, which are what the pane
    shows."""
    body = [('mov_ri', 'EAX', 0x31), ('ret',)]
    twins = tuple(function(rva, body, name=f'FUN_18000{rva:x}', name_src='DEFAULT')
                  for rva in (0x1a00, 0x1a10))
    channel = pane_of(publish, *one_edit(direct(0x1a00), direct(0x1a10)), old_more=twins, new_more=twins)
    assert marked(channel.pair) == [[(f'CALL 0x180001a{k}0',) * 2] for k in range(2)] + [EDIT]
    assert pair_text.NOT_KNOWN.format(count=2) in channel.notes


def load(at):
    return [('load_g', 'EAX', at)]


def test_an_address_of_data_that_nothing_identifies_is_not_called_equal(publish):
    """A new global moves the others by one place, so the older address of one is the newer address of its
    neighbour."""
    old, new = (switch(*(load(at + 4 * k) for k in range(3)), load(0xf80), direct(0x1900, added(value)))
                for at, value in ((0xf00, 1), (0xf04, 2)))
    moved = pane_of(publish, old, new)
    text = 'MOV EAX,dword ptr [0x180000f{:02x}]'.format
    assert marked(moved.pair) == [
        *([(text(4 * k), text(4 * k + 4))] for k in range(3)), [(text(0x80), text(0x80))], EDIT]
    assert pair_text.NOT_KNOWN.format(count=1) in moved.notes


def test_data_that_the_facts_compared_at_another_line_is_not_marked(publish):
    channel = pane_of(publish, *([*load(0xf00), *items] for items in one_edit(load(0xf00), load(0xf00))))
    assert marked(channel.pair) == [EDIT]
    assert not any(note.startswith(pair_text.NOT_KNOWN[:80]) for note in channel.notes)


def test_a_function_that_calls_itself_is_the_same_callee_when_its_first_line_is_new(publish):
    old, new = one_edit(OPEN, READ)
    assert marked(pane_of(publish, old, [('push', 'RSI'), *new]).pair) == [[('', 'PUSH RSI')], EDIT]


def test_the_address_of_the_function_itself_is_the_same_when_its_first_line_is_new(publish):
    """It is a function and no place in one: a callback that installs itself again."""
    old, new = one_edit([('lea_g', 'RCX', 0x1900), READ[1]], READ)
    channel = pane_of(publish, old, [('push', 'RSI'), *new])
    assert marked(channel.pair) == [[('', 'PUSH RSI')], EDIT]
    said_unknown = pair_text.NOT_KNOWN[:80], pair_text.NOT_CONFIRMED[:60]
    assert not any(note.startswith(said_unknown) for note in channel.notes)


@pytest.mark.parametrize('there', [(), handlers(0x1b00)[:1]], ids=['nothing', 'another-function'])
@pytest.mark.parametrize('turned', [False, True], ids=['gone', 'new'])
def test_the_address_of_the_function_itself_is_named_when_it_stands_elsewhere_now(publish, there, turned):
    code = [('lea_g', 'RCX', 0x1b00), ('push', 'RSI'), ('pop', 'RDI'), ('ret',)]
    here, moved = (function(at, code, name='again') for at in (0x1b00, 0x1c00))
    sides = [(here,), (*there, moved)]
    old, new = sides[::-1] if turned else sides
    vm, source = publish([('ret',)], [('ret',)], old_more=old, new_more=new)
    channel = source(vm, row_named(vm, 'again')).disassembly
    row = tuple(f'LEA RCX,[0x180001b00] ; {name}'
                for name in ('again', 'do_open' if there else 'no confirmed counterpart'))
    assert marked(channel.pair) == [[row[::-1] if turned else row]]
    assert channel.notes == ()


def test_a_branch_to_another_line_is_not_called_equal(publish):
    """In the second case the branch goes over one instruction, and another one takes the address of its
    target."""
    def body(number, *tail):
        return [*said(number, f'text {number}'), ('jcc', 'Z', f'to{number}'), *tail, ('push', 'RSI')]
    one, two, three = ('mov_ri', 'EDX', 0x11), ('mov_ri', 'ECX', 0x22), ('mov_ri', 'EDI', 0x33)
    old = switch(body(0, one, ('label', 'to0'), two), body(1, one, ('label', 'to1'), two), [added(1)])
    new = switch(body(0, one, ('label', 'to0'), two), body(1, two, ('label', 'to1'), three), [added(2)])
    channel = pane_of(publish, old, new)
    assert marked(channel.pair) == [
        [('JZ 0x180001931',) * 2, ('MOV EDX,0x11', '')], [('', 'MOV EDI,0x33')], EDIT]
    assert pair_text.NOT_KNOWN.format(count=1) in channel.notes


LONG = 'msvcp140.dll!??0?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU'


@pytest.mark.parametrize(('old', 'new'), [
    (f'{LONG}@A', f'{LONG}@B'), ('a.dll!one ; RET', 'a.dll!one ; "RET" ...')], ids=['long', 'hostile'])
@pytest.mark.parametrize('alone', [False, True], ids=['aligned', 'without-a-counterpart'])
def test_two_imports_are_told_apart_on_one_line(publish, old, new, alone):
    def calls(name, value):
        call = ('call_iat', 0xe00, name)
        other = 'call_iat', 0xe08, 'a.dll!other'
        return switch([call], [other], [added(value)]) if alone else [call, ('ret',)]
    channel = pane_of(publish, calls(old, 1), calls(new, 2))
    assert len(rows_of(channel.pair.older)) == len(channel.pair.older_map)
    ((row,), *_) = marked(channel.pair)
    assert row[0] != row[1] and all(line.startswith(slot(0, ' ; ')) and line.isprintable() for line in row)
    assert not any('no confirmed' in line for line in row)
    assert not any(note.startswith(pair_text.SAME_TEXT[:80]) for note in channel.notes)


def swapped():
    """Two functions of the older build and the same two in the newer one, each at the address of the
    other."""
    a, b, _ = handlers(0x1a00)
    return (a, b), tuple(function(rva, [('mov_ri', 'EAX', value), ('ret',)], name=name)
                         for rva, value, name in ((0x1a00, 0x32, 'do_read'), (0x1a10, 0x31, 'do_open')))


CALLS_SWAPPED = [[('CALL 0x180001a00 ; do_open', 'CALL 0x180001a00 ; do_read')],
                 [('CALL 0x180001a10 ; do_read', 'CALL 0x180001a10 ; do_open')]]


def test_equal_lines_in_other_blocks_mark_the_calls_that_reach_another_function(publish):
    """Every line reads the same, but the facts have no counterpart for the block with the calls."""
    items = [('mov_ri', 'EAX', 1), ('push', 'RSI'),
             ('call', 0x1a00), ('pop', 'RSI'), ('call', 0x1a10), ('ret',)]
    size = function(0x1b00, items)['ranges'][0][1]
    halves = [[0x1b00, 6, 2, [0x1b06], ['fall']], [0x1b06, size - 6, 4, [], []]]
    old, new = swapped()
    vm, source = publish([('ret',)], [('ret',)], old_more=(*old, function(0x1b00, items, name='split')),
                         new_more=(*new, function(0x1b00, items, name='split', blocks=halves)))
    assert not any(d.cls == 'callee' and d.channel == 'C2' for d in facts_of(vm, 'split').deltas)
    assert marked(source(vm, row_named(vm, 'split')).disassembly.pair) == CALLS_SWAPPED


@pytest.mark.parametrize('cut', [False, True], ids=['deltas-omitted', 'cut'])
def test_the_rows_name_the_callee_where_the_facts_do_not(publish, monkeypatch, cut):
    """The facts of the row were not stored in full, or the function is too long to align."""
    items = [('call', 0x1a00), ('push', 'RSI'), ('call', 0x1a10), ('pop', 'RSI'), ('ret',)]
    old, new = swapped()
    vm, source = publish(items, items, old_more=old, new_more=new)
    row = row_named(vm, 'stay')
    record = records_for(vm, [row])[row.row_id]
    short_facts = record.facts.model_copy(update={'deltas': (), 'deltas_omitted': 0 if cut else 2})
    monkeypatch.setattr(pair_text, 'records_for', lambda _vm, _rows: {
        row.row_id: SimpleNamespace(match=record.match, facts=short_facts)})
    if cut:
        monkeypatch.setattr(pair_text, 'MAX_LINES', 4)
    assert marked(source(vm, row).disassembly.pair) == CALLS_SWAPPED


def test_a_call_that_the_facts_follow_through_a_thunk_is_not_marked(publish):
    """The rows pair the two targets with two others, but the thunk leads to the same function."""
    def thunk(at, to):
        return function(at, [('tail_call', to)], name='open_thunk', kind='thunk', thunk_target=to)
    body = [('mov_ri', 'EAX', 0x31), ('ret',)]
    items = [('call', 0x1a00), ('push', 'RSI'), ('pop', 'RSI'), ('ret',)]
    vm, source = publish([('mov_ri', 'ECX', 1), *items], [('mov_ri', 'ECX', 2), *items],
                         old_more=(function(0x1a00, body, name='do_open'), thunk(0x1a20, 0x1a00)),
                         new_more=(thunk(0x1a00, 0x1a40), function(0x1a40, body, name='do_open')))
    assert {0x1a00: 0x1a40, 0x1a20: 0x1a00}.items() <= vm.function_pairs.newer_of.items()
    assert not any(d.cls == 'callee' for d in facts_of(vm, 'stay').deltas)
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert marked(pair) == [[('MOV ECX,0x1', 'MOV ECX,0x2')]]


def test_a_call_with_two_callees_is_unknown(publish):
    """The disassembler found two targets for one site, and the first of them alone would be the same."""
    old, new = one_edit([OPEN[0], ('call', 0x1a00)], [READ[0], ('call', 0x1a00)])
    vm, source = publish([('ret',)], [('ret',)], old_more=(*handlers(0x1a00), two_callees(old)),
                         new_more=(*handlers(0x1a00), two_callees(new)))
    channel = source(vm, row_named(vm, 'twice')).disassembly
    assert marked(channel.pair) == [*[[('CALL 0x180001a00',) * 2]] * 2, EDIT]


def two_callees(items):
    found = function(0x1b00, items, name='twice')
    calls = [[site, target, *rest] for site, first, *rest in found['calls']
             for target in ([first, 0x1a10] if first == 0x1a00 else [first])]
    return {**found, 'calls': calls}


def test_the_two_shown_functions_are_a_pair_without_a_row_that_proves_it(publish):
    vm, source = publish(*one_edit(OPEN, READ))
    vm = dataclasses.replace(vm, function_pairs=FunctionPairs([]))
    assert marked(source(vm, row_named(vm, 'stay')).disassembly.pair) == [EDIT]


def test_the_text_of_a_call_of_an_unknown_callee_does_not_say_which_lines_belong_together(publish):
    """No function stands at the targets, and each of them moved to the older address of the next one."""
    old, new = (switch(*[[('call', first + 0x10 * k) for k in range(3)]] * 2, direct(0x1900, added(value)))
                for first, value in ((0x1a40, 1), (0x1a50, 2)))
    moved = [(f'CALL 0x180001a{k}0', f'CALL 0x180001a{k + 1}0') for k in (4, 5, 6)]
    assert marked(pane_of(publish, old, new).pair) == [moved, moved, EDIT]


# ---- callees that the facts list as gone and as new (C4) ---------------------------------------------------------


def legacy(at=0x1a00, name='check_legacy', **more):
    return function(at, [('mov_ri', 'EAX', 0x55), ('add_ri', 'EAX', 3), ('ret',)], name=name, **more)


def signed(at=0x1a00, name='check_signature', **more):
    return function(at, [('xor_rr', 'EAX', 'EAX'), ('push', 'RDI'), ('pop', 'RDI'), ('ret',)], name=name, **more)


def third(at=0x1a00, name='check_third', **more):
    code = [('mov_ri', 'ECX', 0x99), ('push', 'RBX'), ('pop', 'RBX'), ('ret',)]
    return function(at, code, name=name, **more)


def nameless(build, at=0x1a00):
    return build(at, f'FUN_18000{at:x}', name_src='DEFAULT')


def import_stub(name):
    return function(0x1a00, [('jmp_iat', 0xe00, f'msvcrt.dll!{name}')], name=name, name_src='IMPORTED', kind='thunk',
                    imp={'dll': 'msvcrt.dll', 'name': name, 'ordinal': None})


LONG_NAMES = f'{LONG[13:]}@A', f'{LONG[13:]}@B'


def cut_with_digest(name):
    """The words of the facts for one of two names that read the same up to the 77 characters of a note."""
    digest = f' sha256 {hashlib.sha256(name.encode()).hexdigest()[:12]}'
    return name[:77 - len(digest)] + digest


HOSTILE_NAMES = 'x ; RET" \\ no confirmed counterpart <b>', 'x ; RET" \\ 0x1a00'
REPLACED = {        # (function of the older build, the one at its address in the newer build, their names)
    'function': (legacy(), signed(), 'check_legacy', 'check_signature'),
    'import-by-function': (import_stub('strcpy'), signed(), 'msvcrt.dll!strcpy', 'check_signature'),
    'function-by-import': (legacy(), import_stub('strncpy'), 'check_legacy', 'msvcrt.dll!strncpy'),
    'import-by-nameless': (import_stub('strcpy'), nameless(signed), 'msvcrt.dll!strcpy', 'no confirmed counterpart'),
    'hostile': (legacy(name=HOSTILE_NAMES[0]), signed(name=HOSTILE_NAMES[1]), *HOSTILE_NAMES),
    'long': (legacy(name=LONG_NAMES[0]), signed(name=LONG_NAMES[1]), *map(cut_with_digest, LONG_NAMES))}
CALLERS = {         # the older and the newer code, and the changes beside the call
    'aligned': ([('call', 0x1a00), ('push', 'RSI'), ('pop', 'RSI'), ('ret',)],) * 2 + ([],),
    'jump': ([('push', 'RSI'), ('pop', 'RSI'), ('tail_call', 0x1a00)],) * 2 + ([],),
    'without-a-counterpart': (*one_edit([('call', 0x1a00)], direct(0x1900), direct(0x1900, ('push', 'RSI'))), [EDIT])}


@pytest.mark.parametrize('caller', CALLERS)
@pytest.mark.parametrize('replaced', REPLACED)
def test_a_callee_replaced_at_its_address_is_marked_and_both_are_named(publish, caller, replaced):
    """No row pairs the two functions, so nothing but the facts says that the call changed."""
    (before, after, *names), (old, new, others) = REPLACED[replaced], CALLERS[caller]
    vm, source = publish(old, new, old_more=(before,), new_more=(after,))
    assert callees_of(vm) == [tuple(f'0x1a00 ; {name}' for name in names)]
    channel = source(vm, row_named(vm, 'stay')).disassembly
    call = 'JMP 0x180001a00' if caller == 'jump' else 'CALL 0x180001a00'
    assert marked(channel.pair) == [[tuple(f'{call} ; {name}' for name in names)], *others]
    assert not any(note.startswith((pair_text.SAME_TEXT[:80], pair_text.NOT_KNOWN[:80])) or 'callee' in note
                   for note in channel.notes)


@pytest.mark.parametrize('caller', CALLERS)
@pytest.mark.parametrize('names', [('older',), ('newer',), ()], ids=['older-name', 'newer-name', 'no-name'])
def test_a_name_that_one_build_does_not_have_tells_no_two_callees_apart(publish, caller, names):
    """One build has no symbols: this can be one function that changed. The facts list it, and the pane counts it."""
    before, after = (build() if side in names else nameless(build) for side, build in (('older', legacy), ('newer', signed)))
    old, new, others = CALLERS[caller]
    vm, source = publish([('mov_ri', 'ECX', 1), *old], [('mov_ri', 'ECX', 2), *new], old_more=(before,), new_more=(after,))
    assert len(callees_of(vm)) == 1
    channel = source(vm, row_named(vm, 'stay')).disassembly
    first, *more = marked(channel.pair)
    assert first == [('MOV ECX,0x1', 'MOV ECX,0x2')] and not any(' ; ' in line for rows in more for row in rows for line in row)
    if caller == 'without-a-counterpart':
        assert more == [[('CALL 0x180001a00',) * 2], EDIT] and pair_text.NOT_KNOWN.format(count=1) in channel.notes
    else:
        assert more == others == [] and channel.notes == (pair_text.NOT_AT_A_LINE.format(classes='1 callee'),)


def only_newer(at):
    """One more function beside another one: the place between two pairs then does not pair the other one with the
    function that stands there now (`P18`), and nothing says that the two could be one that was edited."""
    return function(at, [('mov_ri', 'EDX', 0x52), ('push', 'RBX'), ('pop', 'RBX'), ('ret',)], name='only_newer')


def callees_of(vm, name='stay'):
    """What the facts say of the callees at the entry of the function."""
    return [(d.old, d.new) for d in facts_of(vm, name).deltas if d.channel == 'C4']


REPLACED_CALL = ('CALL 0x180001a00 ; check_legacy', 'CALL 0x180001a00 ; check_signature')


def test_a_replaced_callee_is_named_in_a_function_that_is_too_long_to_align(publish, monkeypatch):
    items = CALLERS['aligned'][0]
    vm, source = publish(items, items, old_more=(legacy(),), new_more=(signed(),))
    monkeypatch.setattr(pair_text, 'MAX_LINES', 3)
    assert marked(source(vm, row_named(vm, 'stay')).disassembly.pair) == [[REPLACED_CALL]]


@pytest.mark.parametrize('replaced', ['function', 'import-by-function'])
def test_a_replaced_callee_is_named_when_the_stored_facts_do_not_name_it(publish, monkeypatch, replaced):
    """A result of an older version lists the address alone. The pane finds the words that the facts have now."""
    items, (before, after, *names) = CALLERS['aligned'][0], REPLACED[replaced]
    vm, source = publish(items, items, old_more=(before,), new_more=(after,))
    row = row_named(vm, 'stay')
    record = records_for(vm, [row])[row.row_id]
    (delta,) = record.facts.deltas
    facts = record.facts.model_copy(update={'deltas': (delta.model_copy(update={'old': '0x1a00', 'new': '0x1a00'}),)})
    monkeypatch.setattr(pair_text, 'records_for', lambda _vm, _rows: {
        row.row_id: SimpleNamespace(match=record.match, facts=facts)})
    assert marked(source(vm, row).disassembly.pair) == [[tuple(f'CALL 0x180001a00 ; {name}' for name in names)]]


def test_a_replaced_callee_is_named_beside_a_call_that_went_to_another_function(publish):
    old = [('call', 0x1a00), ('push', 'RSI'), ('call', 0x1a00), ('pop', 'RSI'), ('ret',)]
    log = function(0x1a20, [('mov_ri', 'EDX', 0x77), ('ret',)], name='log_it')
    channel = pane_of(publish, old, [*old[:2], ('call', 0x1a20), *old[3:]],
                      old_more=(legacy(), log), new_more=(signed(), log))
    assert marked(channel.pair) == [[REPLACED_CALL], [('CALL 0x180001a00', 'CALL 0x180001a20')]]
    assert channel.notes == ()


def test_a_replaced_callee_is_named_at_a_call_that_stands_in_another_place(publish):
    """The two calls read the same and are no pair, so they look like one call that moved."""
    old = switch(direct(0x1a00, ('push', 'RSI')), [added(1)], [added(2), ('push', 'RDI')])
    new = switch([added(3), ('push', 'RDI')], [added(4)], [('push', 'RSI'), ('call', 0x1a00)])
    vm, source = publish(old, new, old_more=(legacy(),), new_more=(signed(),))
    assert callees_of(vm) == [('0x1a00 ; check_legacy', '0x1a00 ; check_signature')]
    channel = source(vm, row_named(vm, 'stay')).disassembly
    lines = [[line for line in side if 'CALL' in line] for side in zip(*sum(marked(channel.pair), []), strict=True)]
    assert lines == [[REPLACED_CALL[0]], [REPLACED_CALL[1]]]
    assert not any('callee' in note for note in channel.notes)


def takes(*more, at=0x1a00):
    """A function that gives the address `at` to a call."""
    return [('lea_g', 'RCX', at), ('push', 'RSI'), ('call', 0x1a80), ('pop', 'RSI'), *more, ('ret',)]


def callback(name=''):
    return f'LEA RCX,[0x180001a00]{name and " ; "}{name}'


@pytest.mark.parametrize('called', [False, True], ids=['address', 'address-and-call'])
@pytest.mark.parametrize('replaced', REPLACED)
def test_the_address_of_a_function_replaced_at_its_place_is_marked_and_both_are_named(publish, replaced, called):
    """A callback is what its address stands for in each build, whether the function also calls it or not."""
    before, after, *names = REPLACED[replaced]
    items = takes(*[('call', 0x1a00)] * called)
    vm, source = publish(items, items, old_more=(before, HANDLER), new_more=(after, only_newer(0x1a60), HANDLER))
    assert callees_of(vm) == [tuple(f'0x1a00 ; {name}' for name in names)] * called
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [
        [tuple(f'{text} ; {name}' for name in names)] for text in [callback(), *['CALL 0x180001a00'] * called]]
    assert channel.notes == ()


HANDLER = function(0x1a80, [('mov_ri', 'EDX', 0x77), ('ret',)], name='install')


@pytest.mark.parametrize('named', [True, False], ids=['names', 'no-names'])
def test_a_function_that_may_be_an_edited_one_is_marked_by_its_names_alone(publish, named):
    """It stands alone between two pairs in both builds: a tentative row, so the facts list no changed callee."""
    before, after = (legacy(), signed()) if named else (nameless(legacy), nameless(signed))
    vm, source = publish(takes(('call', 0x1a00)), takes(('call', 0x1a00)),
                         old_more=(before, HANDLER), new_more=(after, HANDLER))
    assert callees_of(vm) == []
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[tuple(f'{text} ; {name}' for name in ('check_legacy', 'check_signature'))]
                                    for text in (callback(), 'CALL 0x180001a00') if named]
    assert channel.notes == (() if named else (pair_text.NOT_CONFIRMED.format(count=2), pair_text.NOT_SHOWN_EQUAL))


@pytest.mark.parametrize('names', [('older',), ('newer',), ()], ids=['older-name', 'newer-name', 'no-name'])
def test_the_address_of_a_function_that_nothing_tells_apart_is_counted(publish, names):
    before, after = (build() if side in names else nameless(build) for side, build in (('older', legacy), ('newer', signed)))
    channel = pane_of(publish, takes(added(1)), takes(added(2)), old_more=(before, HANDLER), new_more=(after, HANDLER))
    assert marked(channel.pair) == [EDIT] and channel.notes == (pair_text.NOT_CONFIRMED.format(count=1),)
    channel = pane_of(publish, takes(), takes(), old_more=(before, HANDLER), new_more=(after, HANDLER))
    assert channel.pair.hunks == () and channel.notes == (pair_text.NOT_CONFIRMED.format(count=1), pair_text.NOT_SHOWN_EQUAL)


def named_run(build, at=0x1a00):
    """A function with a name that several ones have: the ProgramIR stores no class and no namespace."""
    return build(at, 'run')


@pytest.mark.parametrize('called', [False, True], ids=['address', 'address-and-call'])
@pytest.mark.parametrize('second', [True, False], ids=['twice-in-each-build', 'twice-in-one-build'])
def test_a_name_that_several_functions_have_does_not_make_two_of_them_the_same(publish, second, called):
    """`Weak::run` gave way to `Strict::run` at its address. Another `run` keeps them from being paired."""
    other = function(0x1a40, [('mov_ri', 'EDX', 0x52), ('sub_ri', 'EDX', 8), ('ret',)], name='run')
    old, new = ([*[('call', 0x1a00)] * called, *takes(added(value))] for value in (1, 2))
    vm, source = publish(old, new, old_more=(named_run(legacy), other, HANDLER),
                         new_more=(named_run(signed), *[named_run(legacy, 0x1a60)] * second, HANDLER))
    assert 0x1a00 not in {*vm.function_pairs.newer_of, *vm.function_pairs.older_of}
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [EDIT]
    assert channel.notes == (pair_text.NOT_CONFIRMED.format(count=1),
                             *[pair_text.NOT_AT_A_LINE.format(classes='1 callee')] * called)


def test_the_address_of_a_place_where_one_build_has_no_function_is_counted(publish):
    channel = pane_of(publish, takes(added(1)), takes(added(2)), old_more=(legacy(), HANDLER), new_more=(HANDLER,))
    assert marked(channel.pair) == [EDIT] and channel.notes == (pair_text.NOT_CONFIRMED.format(count=1),)


@pytest.mark.parametrize('more', [
    (legacy(name='on_msg'), legacy(name='on_message')),                         # the same bytes under a new name
    (legacy(), legacy()), (nameless(legacy), nameless(legacy)), (legacy(), nameless(legacy))],
    ids=['renamed', 'same', 'no-names', 'one-name'])
def test_the_address_of_the_same_function_is_neither_marked_nor_counted(publish, more):
    channel = pane_of(publish, takes(added(1)), takes(added(2)), old_more=(more[0], HANDLER), new_more=(more[1], HANDLER))
    assert marked(channel.pair) == [EDIT] and channel.notes == ()


def test_the_address_of_a_function_that_went_elsewhere_is_named_where_the_facts_compared_nothing(publish, monkeypatch):
    """The older function stands at another place now, and what took its place has no name and no counterpart."""
    monkeypatch.setattr(pair_text, 'MAX_LINES', 4)
    channel = pane_of(publish, takes(), takes(), old_more=(legacy(), HANDLER),
                      new_more=(nameless(signed), legacy(0x1a20), HANDLER))
    assert marked(channel.pair) == [[(callback('check_legacy'), callback('no confirmed counterpart'))]]


@pytest.mark.parametrize('code', ['aligned', 'without-a-counterpart'])
@pytest.mark.parametrize('item', [('call', 0x1a00), ('lea_g', 'RCX', 0x1a00)], ids=['call', 'address'])
def test_a_thunk_stands_for_the_function_that_it_leads_to(publish, item, code):
    """The new build goes through a jump that it did not have. The rows pair the function with the one behind it."""
    jump = function(0x1a00, [('tail_call', 0x1a40)], name='jump_to_it', kind='thunk', thunk_target=0x1a40)
    old, new = ([item, ('push', 'RSI'), added(1), ('ret',)], [item, ('push', 'RSI'), added(2), ('ret',)]) \
        if code == 'aligned' else one_edit([item], direct(0x1900), direct(0x1900, ('push', 'RSI')))
    channel = pane_of(publish, old, new, old_more=(legacy(),), new_more=(jump, legacy(0x1a40)))
    assert marked(channel.pair) == [EDIT]
    assert not any(note.startswith((pair_text.NOT_KNOWN[:80], pair_text.NOT_CONFIRMED[:60])) for note in channel.notes)


def test_a_thunk_that_a_row_pairs_shows_its_changed_jump_in_its_own_row_only(publish):
    """An exported `do_work` hands over to another function. A caller still calls and passes on `do_work`."""
    def jump(to):
        return function(0x1a00, [('tail_call', to)], name='do_work', kind='thunk', thunk_target=to)
    workers = legacy(0x1a40), signed(0x1a20)
    old, new = ([('call', 0x1a00), *takes(added(value))] for value in (1, 2))
    vm, source = publish(old, new, old_more=(jump(0x1a40), *workers, HANDLER),
                         new_more=(jump(0x1a20), *workers, HANDLER))
    assert {at: at for at in (0x1a00, 0x1a20, 0x1a40)}.items() <= vm.function_pairs.newer_of.items()
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [EDIT] and channel.notes == ()
    assert marked(source(vm, row_named(vm, 'do_work')).disassembly.pair) == [
        [('JMP 0x180001a40 ; check_legacy', 'JMP 0x180001a20 ; check_signature')]]


@pytest.mark.parametrize('called', [False, True], ids=['address', 'call'])
def test_a_thunk_that_leads_nowhere_can_be_the_stub_of_the_import_that_stood_there(publish, called):
    thunk = function(0x1a00, [('call_reg', 'RAX'), ('ret',)], name='FUN_180001a00', name_src='DEFAULT', kind='thunk')
    items = [('call', 0x1a00), added(1), ('ret',)] if called else takes(added(1))
    vm, source = publish(items, [*items[:-2], added(2), items[-1]], old_more=(import_stub('strcpy'), HANDLER),
                         new_more=(thunk, HANDLER))
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [EDIT]
    assert channel.notes == ((pair_text.NOT_AT_A_LINE.format(classes='1 callee') if called
                              else pair_text.NOT_CONFIRMED.format(count=1)),)


def test_a_call_that_nothing_tells_apart_is_counted_without_facts_too(publish, monkeypatch):
    old, new = ([('call', 0x1a00), added(value), ('ret',)] for value in (1, 2))
    vm, source = publish(old, new, old_more=(nameless(legacy),), new_more=(nameless(signed),))
    row = row_named(vm, 'stay')
    bare = SimpleNamespace(match=records_for(vm, [row])[row.row_id].match, facts=None)
    monkeypatch.setattr(pair_text, 'records_for', lambda _vm, _rows: {row.row_id: bare})
    channel = source(vm, row).disassembly
    assert marked(channel.pair) == [EDIT] and channel.notes == (pair_text.NOT_CONFIRMED.format(count=1),)


@pytest.mark.parametrize('turned', [False, True], ids=['gone', 'new'])
def test_a_slot_that_only_one_build_imports_through_is_named_on_that_side(publish, turned):
    """The address of the import is loaded and not called, so no list of callees has it."""
    fn = function(0x1b00, [('load_g', 'EAX', 0xe00), ('push', 'RSI'), ('pop', 'RSI'), ('ret',)], name='through')
    imports = json.loads(json.dumps(fn).replace('"rva:3584"', '"ext:kernel32.dll!lstrcpyA"'))
    old, new = (fn, imports) if turned else (imports, fn)
    vm, source = publish([('ret',)], [('ret',)], old_more=(old,), new_more=(new,))
    text = 'MOV EAX,dword ptr [0x180000e00]'
    row = f'{text} ; kernel32.dll!lstrcpyA', text
    assert marked(source(vm, row_named(vm, 'through')).disassembly.pair) == [[row[::-1] if turned else row]]


def crossed(older, newer):
    """Four functions of which none has a counterpart. The facts pair them in the order of their addresses, so they
    list the two that the second call reaches at `0x1a10` beside others."""
    old, new = ([('call', at), ('push', 'RSI'), ('call', 0x1a10), ('pop', 'RSI'), ('ret',)] for at in (0x1a00, 0x1a20))
    gone, fresh = (function(at, [('mov_ri', 'EDX', at), ('ret',)], name=f'FUN_18000{at:x}', name_src='DEFAULT')
                   for at in (0x1a00, 0x1a20))
    return (old, new), {'old_more': (gone, older), 'new_more': (newer, fresh)}


MOVED_CALL = [('CALL 0x180001a00', 'CALL 0x180001a20')]


def test_a_replaced_callee_that_the_facts_list_beside_another_one_is_marked_and_named(publish):
    code, more = crossed(legacy(0x1a10), signed(0x1a10))
    vm, source = publish(*code, **more)
    assert callees_of(vm) == [('0x1a00', '0x1a10'), ('0x1a10', '0x1a20')]
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [
        MOVED_CALL, [('CALL 0x180001a10 ; check_legacy', 'CALL 0x180001a10 ; check_signature')]]
    assert channel.notes == ()


def through(*callees, more=()):
    """A function with one call through each of the slots from 0xe00 on: an import, or a pointer to a function
    (None: to a place that nothing shows)."""
    keys = [callee if isinstance(callee, str) else f'slot!{k}' for k, callee in enumerate(callees)]
    code = [item for k, key in enumerate(keys)
            for item in (('call_iat', 0xe00 + 8 * k, key), ('push', 'RSI'), ('pop', 'RSI'))]
    text = json.dumps(function(0x1b00, [*code, *more, ('ret',)], name='through'))
    for k in range(len(keys)):
        text = text.replace(f'"ext:slot!{k}"', f'"rva:{0xe00 + 8 * k}"')
    found = json.loads(text)
    targets = [(None, callee) if isinstance(callee, str) else (callee, None) for callee in callees]
    return {**found, 'calls': [[site, *target, kind] for (site, _target, _key, kind), target in zip(
        found['calls'], targets, strict=True)]}


@pytest.mark.parametrize('build', [lambda fn, at: fn(at), nameless], ids=['names', 'no-names'])
@pytest.mark.parametrize(('old', 'new'), [
    ('kernel32.dll!lstrcpyA', None), ('kernel32.dll!lstrcpyA', 0x1a20), (0x1a00, 0x1a20), (0x1a00, None)],
    ids=['import-unknown', 'import-function', 'functions', 'function-unknown'])
def test_a_call_through_one_slot_that_the_facts_list_with_two_callees_is_marked(publish, old, new, build):
    """The text names the slot and not what is called, so both sides read the same."""
    vm, source = publish([('ret',)], [('ret',)], old_more=(build(legacy, 0x1a00), through(old)),
                         new_more=(build(signed, 0x1a20), only_newer(0x1a60), through(new)))
    words = [f'0x{value:x}' if isinstance(value, int) else value or 'indirect call' for value in (old, new)]
    assert callees_of(vm, 'through') == [tuple(words)]
    names = {'0x1a00': 'check_legacy', '0x1a20': 'check_signature'} if build is not nameless else {}
    channel = source(vm, row_named(vm, 'through')).disassembly
    assert marked(channel.pair) == [[tuple(slot(0, f' ; {names.get(word, word)}') for word in words)]]
    assert channel.notes == ()


@pytest.mark.parametrize('build', [lambda fn, at: fn(at), nameless], ids=['names', 'no-names'])
@pytest.mark.parametrize('known', [0x1a00, 'kernel32.dll!lstrcpyA'], ids=['function', 'import'])
def test_two_calls_that_trade_an_unknown_callee_are_counted(publish, known, build):
    """The first slot leads to the callee in one build and to an unknown place in the other one, and the
    second slot does the reverse. The two even out in the callees that the facts compare: none is listed."""
    vm, source = publish([('ret',)], [('ret',)],
                         old_more=(build(legacy, 0x1a00), through(known, None, more=[added(1)])),
                         new_more=(build(legacy, 0x1a00), through(None, known, more=[added(2)])))
    assert callees_of(vm, 'through') == []
    channel = source(vm, row_named(vm, 'through')).disassembly
    assert marked(channel.pair) == [EDIT] and channel.notes == (pair_text.NOT_CONFIRMED.format(count=2),)


def test_calls_of_an_address_where_only_one_build_has_a_function_are_counted(publish):
    """The function moved from one of the two addresses to the other one, and both builds call both."""
    old, new = ([('call', 0x1a00), ('push', 'RSI'), ('call', 0x1a40), added(value), ('ret',)]
                for value in (1, 2))
    vm, source = publish(old, new, old_more=(legacy(),), new_more=(legacy(0x1a40),))
    assert callees_of(vm) == []
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [EDIT] and channel.notes == (pair_text.NOT_CONFIRMED.format(count=2),)


@pytest.mark.parametrize(('new', 'count'), [
    ((legacy(), signed(0x1a10)), 0), ((legacy(0x1a10), signed()), 0),
    ((legacy(), nameless(third, 0x1a10)), 1), ((nameless(third), signed(0x1a10)), 1)],
    ids=['same', 'changed-places', 'second-replaced', 'first-replaced'])
def test_a_site_with_several_callees_is_counted_when_one_is_not_confirmed(publish, monkeypatch, new, count):
    """The facts of the row are not there. The order of the callees does not matter."""
    old_site, new_site = (two_callees([('call', 0x1a00), added(value), ('ret',)]) for value in (1, 2))
    vm, source = publish([('ret',)], [('ret',)], old_more=(legacy(), signed(0x1a10), old_site),
                         new_more=(*new, new_site))
    row = row_named(vm, 'twice')
    bare = SimpleNamespace(match=records_for(vm, [row])[row.row_id].match, facts=None)
    monkeypatch.setattr(pair_text, 'records_for', lambda _vm, _rows: {row.row_id: bare})
    channel = source(vm, row).disassembly
    assert marked(channel.pair) == [EDIT]
    assert channel.notes == (pair_text.NOT_CONFIRMED.format(count=1),) * count


@pytest.mark.parametrize('call', ['call', 'tail_call'])
@pytest.mark.parametrize(('second', 'count'), [((None, 'k.dll!Close'), 0), ((0x1a40, None), 1)],
                         ids=['import', 'no-function'])
def test_a_site_with_a_function_and_a_callee_of_another_kind_is_shown(publish, call, second, count):
    """The two callees have no order of their own: one has no address, or its address no function."""
    sides = []
    for value in (1, 2):
        site = function(0x1b00, [added(value), ('push', 'RSI'), (call, 0x1a00), ('ret',)], name='twice')
        (at, target, key, kind), = site['calls']
        sides.append({**site, 'calls': [[at, target, key, kind], [at, *second, kind]]})
    vm, source = publish([('ret',)], [('ret',)], old_more=(legacy(), sides[0]), new_more=(legacy(), sides[1]))
    channel = source(vm, row_named(vm, 'twice')).disassembly
    assert marked(channel.pair) == [EDIT] and channel.notes == (pair_text.NOT_CONFIRMED.format(count=1),) * count


def test_many_callees_at_many_sites_are_compared_in_time(publish, monkeypatch):
    """Those that are known to be the same in both builds need no comparison with each other."""
    places = [0x1a00 + 0x10 * number for number in range(40)]
    more = [function(at, [('mov_ri', 'EAX', 0x100 + number), ('push', 'RBX'), ('pop', 'RBX'), ('ret',)],
                     name=f'handler_{number}') for number, at in enumerate(places)]
    sides = []
    for value in (1, 2):
        site = function(0x1d00, [added(value), ('push', 'RSI'), ('call', places[0]), ('ret',)], name='twice')
        (at, _, key, kind), = site['calls']
        sides.append({**site, 'calls': [[at, place, key, kind] for place in places]})
    vm, source = publish([('ret',)], [('ret',)], old_more=(*more, sides[0]), new_more=(*more, sides[1]))
    asked = []
    same = Functions.same
    monkeypatch.setattr(Functions, 'same', lambda *args, **more: asked.append(args) or same(*args, **more))
    channel = source(vm, row_named(vm, 'twice')).disassembly
    assert marked(channel.pair) == [EDIT] and channel.notes == () and len(asked) <= len(places)


def test_a_call_of_nothing_known_is_not_counted_as_one_of_a_function(publish):
    old, new = ([('call_reg', 'RAX'), ('push', 'RSI'), ('call', 0x1a40), added(value), ('ret',)]
                for value in (1, 2))
    channel = pane_of(publish, old, new)
    assert marked(channel.pair) == [EDIT] and channel.notes == ()


@pytest.mark.parametrize('turned', [False, True], ids=['place-then-function', 'function-then-place'])
def test_an_address_in_the_function_that_is_another_function_in_the_other_build_is_counted(publish, turned):
    """The code at the end of `stay` is gone, and a function starts where it was."""
    tail = [('mov_ri', 'ECX', 0x77), ('add_ri', 'ECX', 3), ('ret',)]
    head = [('lea_g', 'RCX', 0x190d), ('call', 0x1a80), ('ret',)]
    whole, short_one = (head + tail, ()), (head, (signed(0x190d, 'other'),))
    (old, old_more), (new, new_more) = (short_one, whole) if turned else (whole, short_one)
    channel = pane_of(publish, old, new, old_more=(*old_more, HANDLER), new_more=(*new_more, HANDLER))
    gone = [('MOV ECX,0x77', ''), ('ADD ECX,0x3', ''), ('RET', '')]
    assert marked(channel.pair) == [[row[::-1] for row in gone] if turned else gone]
    assert channel.notes == (pair_text.NOT_CONFIRMED.format(count=1),)


def test_a_part_with_too_many_lines_to_compare_is_named(publish, monkeypatch):
    real = pair_text.diff_tokens
    monkeypatch.setattr(pair_text, 'diff_tokens', lambda *args: real(*args, cap=1))
    one, two = [added(1), added(2)] * 2, [added(2), added(1)] * 2
    vm, source = publish(switch(OPEN, [*READ, *one], CLOSE), switch(OPEN, [*READ, *two], CLOSE))
    assert 'alignment capped (L-27): instructions beyond the cap are shown unmatched' in source(
        vm, row_named(vm, 'stay')).disassembly.notes


def cases(*values):
    """`cmp`, a branch over one `mov` and the target block, once for every value: many blocks, all of them alike."""
    items = []
    for k, value in enumerate(values):
        items += [('cmp_ri', 'ECX', k + 1), ('jcc', 'Z', f'l{k}'), ('mov_ri', 'EAX', value), ('label', f'l{k}')]
    return [*items, ('ret',)]


@pytest.fixture
def capped_facts(monkeypatch):
    """The facts of every function over three instructions come from the capped alignment (L-27), as over 20,000 ones."""
    real, limits = irchannels.align, dataclasses.replace(DEFAULT_LIMITS, l27_align_instructions=3)
    monkeypatch.setattr(irchannels, 'align', lambda old, new, **kw: real(old, new, **{**kw, 'limits': limits}))


def test_a_block_that_the_facts_could_not_pair_marks_no_line_that_has_a_partner(publish, monkeypatch, capped_facts):
    """Above L-27 the facts pair no block and list every one as added and removed; one constant is another one."""
    vm, source = publish(cases(1, 2, 3, 4), cases(1, 2, 3, 5))
    facts = facts_of(vm, 'stay')
    assert 'align-cap' in facts.limits_hit and {d.cls for d in facts.deltas} >= {'block-added', 'block-removed'}
    pair = source(vm, row_named(vm, 'stay')).disassembly.pair
    assert marked(pair) == [[('MOV EAX,0x4', 'MOV EAX,0x5')]]
    monkeypatch.setattr(pair_text, 'MAX_LINES', 9)                              # the constant lies below the cut
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert channel.pair.hunks == () and channel.unmarked == pair_text.NO_MARKS
    assert not any(note.startswith(pair_text.SAME_TEXT[:20]) for note in channel.notes)
    assert pair_text.FACTS_CAPPED in channel.notes


def test_equal_lines_are_not_marked_when_the_builds_split_them_into_other_blocks(publish):
    """The alignment pairs one block with the first of two; every instruction still reads the same line by line."""
    items = [('mov_ri', 'EAX', 1), ('push', 'RSI'), ('mov_ri', 'EDX', 1), ('pop', 'RSI'), ('ret',)]
    one = function(0x1a00, items, name='split')
    size = one['ranges'][0][1]
    two = function(0x1a00, items, name='split', blocks=[[0x1a00, 6, 2, [0x1a06], ['fall']], [0x1a06, size - 6, 3, [], []]])
    vm, source = publish([('ret',)], [('ret',)], old_more=(one,), new_more=(two,))
    assert {d.cls for d in facts_of(vm, 'split').deltas} == {'block-added', 'cfg', 'unknown'}
    channel = source(vm, row_named(vm, 'split')).disassembly
    assert channel.pair.hunks == () and channel.unmarked == pair_text.NO_MARKS
    assert channel.notes == (pair_text.NOT_SHOWN_EQUAL,)


def test_a_change_that_the_facts_pair_with_another_line_marks_no_equal_pair(publish, monkeypatch):
    """In a cut function the pane pairs by position. A delta between two other lines is about neither of its rows."""
    same = [('mov_ri', 'EAX', 1), ('push', 'RSI'), ('mov_ri', 'EAX', 2), ('pop', 'RSI'), ('ret',)]
    monkeypatch.setattr(pair_text, 'MAX_LINES', 4)
    vm, source = publish(same, [*same[:-1], ('nop',), ('ret',)])
    row = row_named(vm, 'stay')
    record = records_for(vm, [row])[row.row_id]
    delta = Delta(cls='constant', channel='C2', older_rva=0x1900, newer_rva=0x1906, old='MOV EAX,0x1', new='MOV EAX,0x2')
    other = SimpleNamespace(match=record.match, facts=record.facts.model_copy(update={'verdict': 'review', 'deltas': (delta,)}))
    monkeypatch.setattr(pair_text, 'records_for', lambda _vm, _rows: {row.row_id: other})
    assert [h for h in marked(source(vm, row).disassembly.pair) if any('MOV' in line for pair in h for line in pair)] == []


@pytest.mark.parametrize('lines', [3, 4000])
def test_the_instructions_of_a_side_are_decoded_once_and_only_the_shown_ones(publish, monkeypatch, lines):
    """Decoding is what opening a long function costs."""
    vm, source = publish(*text_change('old text', 'new text'))
    monkeypatch.setattr(pair_text, 'MAX_LINES', lines)
    built = {'decode_instructions': [], 'decode_text': []}
    for name, sizes in built.items():
        real = getattr(ir_reader, name)
        monkeypatch.setattr(ir_reader, name, lambda *args, real=real, sizes=sizes, **kw: sizes.append(
            len(found := real(*args, **kw))) or found)
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert len(channel.pair.hunks) == 1
    assert built == {'decode_instructions': [min(lines, 4)] * 2, 'decode_text': [4, 4]}


def test_a_long_function_marks_the_changed_line_and_not_the_whole_text(publish, monkeypatch):
    monkeypatch.setattr(pair_text, 'MAX_LINES', 9)
    vm, source = publish(cases(1, 2, 3, 4), cases(1, 7, 3, 4))
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[('MOV EAX,0x2', 'MOV EAX,0x7')]] and channel.notes == (pair_text.NOT_ALIGNED,)
    assert rows_of(channel.pair.older)[-1] == rows_of(channel.pair.newer)[-1] == '... 4 more instructions not shown'


def test_a_long_function_pairs_the_equal_start_before_an_insertion_and_nothing_behind_it(publish, monkeypatch):
    """Without an alignment nothing says which later line belongs to which, also when a text occurs on both sides."""
    monkeypatch.setattr(pair_text, 'MAX_LINES', 9)
    old = cases(1, 2, 3, 4)
    vm, source = publish(old, [*old[:5], ('push', 'RSI'), *old[5:]])
    (hunk,) = source(vm, row_named(vm, 'stay')).disassembly.pair.hunks
    assert (hunk.start, hunk.operation) == (4, 'replace')               # `PUSH RSI` moved the branch in front of it too


def test_a_listed_callee_of_a_site_with_several_callees_is_counted_and_not_named(publish):
    """Which of its callees the facts mean at this line is not known."""
    old, new = (two_callees([('call', 0x1a00), ('mov_ri', 'EAX', value), ('ret',)]) for value in (1, 2))
    keep = function(0x1a00, [('mov_ri', 'EDX', 0x77), ('ret',)], name='log_it')
    vm, source = publish([('ret',)], [('ret',)], old_more=(keep, legacy(0x1a10), old),
                         new_more=(keep, signed(0x1a10), only_newer(0x1a60), new))
    assert callees_of(vm, 'twice') == [('0x1a10 ; check_legacy', '0x1a10 ; check_signature')]
    channel = source(vm, row_named(vm, 'twice')).disassembly
    assert marked(channel.pair) == [[('MOV EAX,0x1', 'MOV EAX,0x2')]]
    assert channel.notes == (pair_text.NOT_AT_A_LINE.format(classes='1 callee'),)


# ---- listed changes that no line shows ------------------------------------------------------------------------------


def test_a_listed_callee_without_a_marked_call_is_counted_beside_other_changes(publish):
    """The call reads the same and no matched row says what it reaches now, but another line is marked."""
    lone = function(0x1a00, [('mov_ri', 'EDX', 0x52), ('ret',)], name='FUN_180001a00', name_src='DEFAULT')
    other = function(0x1a00, [('xor_rr', 'ESI', 'ESI'), ('push', 'RSI'), ('pop', 'RDI'), ('ret',)], name='FUN_180001a00',
                     name_src='DEFAULT')
    vm, source = publish([('mov_ri', 'EAX', 1), ('call', 0x1a00), ('ret',)], [('mov_ri', 'EAX', 2), ('call', 0x1a00), ('ret',)],
                         old_more=(lone,), new_more=(other,))
    assert [(d.cls, d.channel) for d in facts_of(vm, 'stay').deltas] == [('callee', 'C4'), ('constant', 'C2')]
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[('MOV EAX,0x1', 'MOV EAX,0x2')]]
    assert channel.notes == (pair_text.NOT_AT_A_LINE.format(classes='1 callee'),)


@pytest.mark.parametrize('callers', ['twice', 'crossed'])
def test_a_listed_callee_is_counted_when_only_another_call_of_that_address_is_marked(publish, callers):
    """Nothing tells the two functions at one address apart, so their call is not marked, and the marked line of the
    other call shows the same address."""
    if callers == 'crossed':
        code, more = crossed(nameless(legacy, 0x1a10), nameless(signed, 0x1a10))
        rows = [MOVED_CALL]
    else:
        log = function(0x1a20, [('mov_ri', 'EDX', 0x77), ('ret',)], name='log_it')
        old = [('call', 0x1a00), ('push', 'RSI'), ('call', 0x1a00), ('pop', 'RSI'), ('ret',)]
        code, rows = (old, [*old[:2], ('call', 0x1a20), *old[3:]]), [MOVED_CALL]
        more = {'old_more': (nameless(legacy), log), 'new_more': (nameless(signed), only_newer(0x1a10), log)}
    channel = pane_of(publish, *code, **more)
    assert marked(channel.pair) == rows
    assert channel.notes == (pair_text.NOT_AT_A_LINE.format(classes='1 callee'),)


def test_one_unmarked_call_is_counted_as_one_listed_change(publish):
    """The facts list the older callee of the unmarked call beside the function that the inserted call reaches, and the
    newer one alone. The marked line shows the first of these changes."""
    head, end = [('call', 0x1a10), ('cmp_ri', 'EAX', 5)], [('pop', 'RSI'), ('pop', 'RDI'), ('ret',)]
    block = [('jcc', 'Z', 'end'), ('call', 0x1a00), ('push', 'RSI'), ('label', 'end')]
    fresh = function(0x1a00, [('mov_ri', 'EDX', 0x77), ('ret',)], name='FUN_180001a00', name_src='DEFAULT')
    vm, source = publish([*head, *end], [*head, *block, *end],
                         old_more=(nameless(legacy, 0x1a10),), new_more=(nameless(signed, 0x1a10), fresh))
    assert callees_of(vm) == [('0x1a10', '0x1a00'), (None, '0x1a10')]
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[('', 'JZ 0x180001910'), ('', 'CALL 0x180001a00'), ('', 'PUSH RSI')]]
    assert channel.notes[-1] == pair_text.NOT_AT_A_LINE.format(classes='1 call-added')


@pytest.mark.parametrize(('old', 'new'), [
    # the value stands at an unmarked line first, where the C5 delta lies, and at the inserted one
    ([('mov_ri', 'EAX', 7), ('ret',)], [('mov_ri', 'EAX', 7), ('push', 'RSI'), ('mov_ri', 'EDX', 7), ('ret',)]),
    ([('lea_g', 'RCX', 0xf00, 'text'), ('ret',)],
     [('lea_g', 'RCX', 0xf00, 'text'), ('push', 'RSI'), ('lea_g', 'RDX', 0xf00, 'text'), ('ret',)]),
    # a call to a function that no row pairs, at another address: the text of the call differs
    ([('call', 0x1a00), ('ret',)], [('call', 0x1b00), ('ret',)]),
], ids=['constant', 'string', 'callee'])
def test_a_listed_change_that_a_marked_line_shows_is_not_counted(publish, old, new):
    lone = function(0x1a00, [('mov_ri', 'EDX', 0x52), ('ret',)], name='FUN_180001a00', name_src='DEFAULT')
    other = function(0x1b00, [('xor_rr', 'ESI', 'ESI'), ('push', 'RSI'), ('pop', 'RDI'), ('ret',)], name='FUN_180001b00',
                     name_src='DEFAULT')
    vm, source = publish(old, new, old_more=(lone,), new_more=(other,))
    assert any(d.channel in ('C4', 'C5') for d in facts_of(vm, 'stay').deltas)
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert len(channel.pair.hunks) == 1 and channel.notes == ()


@pytest.mark.parametrize('start', [[], [('nop',)]], ids=['plain', 'padding'])
def test_a_block_that_goes_elsewhere_is_not_counted_when_the_line_that_stands_for_it_is_marked(publish, start):
    """Neither block ends with a branch, so the facts quote the first instruction of both, behind any padding."""
    def split(value, parts):
        items = [*start, ('mov_ri', 'EAX', value), ('push', 'RSI'), ('mov_ri', 'EDX', 1), ('pop', 'RSI'), ('ret',)]
        size = function(0x1a00, items)['ranges'][0][1]
        first = 6 + len(start)
        blocks = [[0x1a00, first, 2 + len(start), [0x1a00 + first], ['fall']], [0x1a00 + first, size - first, 3, [], []]]
        return function(0x1a00, items, name='split', **({'blocks': blocks} if parts == 2 else {}))
    vm, source = publish([('ret',)], [('ret',)], old_more=(split(1, 1),), new_more=(split(2, 2),))
    assert ('cfg', 'MOV EAX,0x1', 'MOV EAX,0x2') in {(d.cls, d.old, d.new) for d in facts_of(vm, 'split').deltas}
    channel = source(vm, row_named(vm, 'split')).disassembly
    assert ('MOV EAX,0x1', 'MOV EAX,0x2') in marked(channel.pair)[0] and not any('cfg' in note for note in channel.notes)


def test_a_block_that_the_facts_did_not_pair_and_that_reads_the_same_is_counted_apart(publish):
    """Three cases read the same on both sides, and in the fourth one the changed constant is marked."""
    old, new = (switch(OPEN, READ, said(2, 'write', added(value)), CLOSE) for value in (1, 2))
    vm, source = publish(old, new)
    assert [d.cls for d in facts_of(vm, 'stay').deltas if d.channel == 'C2'] == ['block-added'] * 4 + ['block-removed'] * 4 + ['cfg']
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert channel.notes == (pair_text.READS_THE_SAME.format(classes='3 block-added, 3 block-removed'),
                             pair_text.NOT_AT_A_LINE.format(classes='1 cfg'))


@pytest.mark.parametrize('start', [[], [('nop',)]], ids=['plain', 'padding'])
def test_a_listed_block_with_a_marked_line_is_not_counted(publish, start):
    """The delta lies at the start of the block, also when that is padding, and quotes the first instruction."""
    old, new = (switch(*([*start, ('mov_ri', 'EAX', value), ('mov_ri', 'ECX', 7)] for value in values))
                for values in ((1, 2), (3, 4)))
    vm, source = publish(old, new)
    assert ('block-added', 'MOV EAX,0x3') in {(d.cls, d.new) for d in facts_of(vm, 'stay').deltas}
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[('MOV EAX,0x1', 'MOV EAX,0x3')], [('MOV EAX,0x2', 'MOV EAX,0x4')]]
    assert not any('block' in note for note in channel.notes)


def test_a_listed_change_below_the_cut_is_counted(publish, monkeypatch):
    monkeypatch.setattr(pair_text, 'MAX_LINES', 9)
    vm, source = publish(cases(1, 2, 3, 4), cases(1, 7, 3, 5))
    channel = source(vm, row_named(vm, 'stay')).disassembly
    assert marked(channel.pair) == [[('MOV EAX,0x2', 'MOV EAX,0x7')]]
    assert channel.notes == (pair_text.NOT_ALIGNED, pair_text.NOT_AT_A_LINE.format(classes='1 constant'))


def test_a_one_sided_row_shows_its_code_against_an_honest_message(world):
    vm, source = world
    only_old = source(vm, row_named(vm, 'debug_dump')).disassembly
    assert only_old.pair.newer.startswith(pair_text.NO_FUNCTION) and 'MOV' in only_old.pair.older
    assert [(h.operation, h.length) for h in only_old.pair.hunks] == [('delete', 6)]
    assert only_old.pair.newer_map == () and only_old.provenance[1].startswith('Newer: no function')
    only_new = source(vm, row_named(vm, 'report_invalid_index')).disassembly
    assert only_new.pair.older.startswith(pair_text.NO_FUNCTION) and [h.operation for h in only_new.pair.hunks] == ['insert']


def test_each_side_has_a_provenance_line_with_function_source_and_digests(world):
    vm, source = world
    old, new = source(vm, row_named(vm, 'get_version')).disassembly.provenance
    assert old.startswith('Older: get_version at 0x1600 | Disassembly from ProgramIR (Ghidra 12.0.4) | ir ')
    assert new.startswith('Newer: get_version at 0x1700 |')
    for line, digest in ((old, vm.manifest.older_sha256), (new, vm.manifest.newer_sha256)):
        assert f'artifact {digest[:12]}' in line and f'result {vm.result_id[:12]}' in line and len(line) <= 400


def test_without_a_placed_programir_disassembly_is_unavailable_with_the_reason(world):
    vm, source = world
    bare = dataclasses.replace(vm, manifest=vm.manifest.model_copy(update={'ir_older': None, 'ir_newer': None}))
    channel = source(bare, bare.rows[0]).disassembly
    assert channel.pair is None and channel.reason == pair_text.NO_IR
    gone = source(dataclasses.replace(vm, result_dir=None), vm.rows[0])
    assert gone.disassembly.reason == gone.decompiled.reason == pair_text.NO_RESULT


def test_text_missing_from_the_ir_is_unavailable_never_invented(world, monkeypatch):
    vm, source = world
    monkeypatch.setattr(pair_text.IrReader, 'texts', lambda self, fid: [])
    channel = source(vm, row_named(vm, 'get_version')).disassembly
    assert channel.pair is None and channel.reason == pair_text.NOT_STORED


def test_a_function_missing_from_the_ir_is_named_as_such(world, monkeypatch):
    vm, source = world
    row = row_named(vm, 'get_version')
    ref = SideRef(rva=0x7777, kind='function')
    record = SimpleNamespace(match=SimpleNamespace(older=(ref,), newer=(ref,)))
    monkeypatch.setattr(pair_text, 'records_for', lambda _vm, _rows: {row.row_id: record})
    channel = source(vm, row).disassembly
    assert channel.pair is None and channel.reason == pair_text.NOT_IN_IR


def test_a_long_function_is_cut_and_the_pair_is_not_aligned(world, monkeypatch):
    vm, source = world
    monkeypatch.setattr(pair_text, 'MAX_LINES', 3)
    channel = source(vm, row_named(vm, 'get_version')).disassembly
    older = rows_of(channel.pair.older)
    assert older[-1].startswith('... ') and len(older) == 4
    assert channel.notes == (pair_text.NOT_ALIGNED,) and [h.length for h in channel.pair.hunks] == [1]


def test_readers_are_cached_per_ir_key_and_closed(world):
    vm, source = world
    source(vm, row_named(vm, 'get_version'))
    source(vm, row_named(vm, 'keep_same'))
    assert len(source._readers) == 2
    source.close()
    assert not source._readers and not source._decomp


# ---- decompiled C from the stored part ------------------------------------------------------------------------------


def c_records(vm, row, older, newer, status=('ok', 'ok')):
    o, n = rvas(vm, row)
    return [('older', o, status[0], older), ('newer', n, status[1], newer)]


def test_a_result_without_decompiled_text_says_so_and_never_fabricates(world):
    vm, source = world
    channel = source(vm, row_named(vm, 'get_version')).decompiled
    assert channel.pair is None and channel.reason == pair_text.NO_DECOMP and channel.label.startswith(
        'Decompiled on demand by Ghidra 12.0.4')


def test_stored_c_text_is_aligned_side_by_side_with_gaps(world):
    vm, source = world
    row = row_named(vm, 'get_version')
    older = 'int f(int a) {\n  int b = a + 1;\n\n  return b;\n}'
    newer = 'int f(int a) {\n  int b = a + 1;\n  if (a > 9) {\n    return 0;\n  }\n\n  return b;\n}'
    stored = with_decomp(vm, c_records(vm, row, older, newer))
    channel = source(stored, row).decompiled
    pair = channel.pair
    assert len(rows_of(pair.older)) == len(rows_of(pair.newer)) == 8
    assert [(h.start, h.length, h.operation) for h in pair.hunks] == [(2, 3, 'insert')]
    assert rows_of(pair.older)[2:5] == ['', '', ''] and 'return 0;' in rows_of(pair.newer)[3]
    assert pair.older_map == (0, 1, 5, 6, 7) and pair.newer_map == tuple(range(8))
    assert channel.label == 'Decompiled on demand by Ghidra 12.0.4' and source(stored, row).channel(DECOMPILED) == channel
    assert source(stored, row).channel(DISASSEMBLY).channel == DISASSEMBLY
    assert channel.provenance[0].startswith('Older: get_version at 0x1600 | Decompiled on demand by Ghidra 12.0.4')


def test_empty_lines_do_not_shift_the_alignment(world):
    vm, source = world
    row = row_named(vm, 'get_version')
    stored = with_decomp(vm, c_records(vm, row, 'a\n\n\nb\n\n', 'a\n\n\nc\n\n'))
    pair = source(stored, row).decompiled.pair
    assert [(h.start, h.length) for h in pair.hunks] == [(3, 1)] and len(rows_of(pair.older)) == 5


@pytest.mark.parametrize(('status', 'reason'), [
    (('timeout', 'ok'), pair_text.DECOMP_STATUS['timeout']),
    (('ok', 'failed'), pair_text.DECOMP_STATUS['failed'])], ids=['timeout', 'failed'])
def test_a_failed_side_is_named_and_the_other_side_still_shows(world, status, reason):
    vm, source = world
    row = row_named(vm, 'get_version')
    stored = with_decomp(vm, c_records(vm, row, None if status[0] != 'ok' else 'int x;', None if status[1] != 'ok'
                                       else 'int y;', status))
    pair = source(stored, row).decompiled.pair
    shown = pair.older if status[0] == 'ok' else pair.newer
    other = pair.newer if status[0] == 'ok' else pair.older
    assert shown.startswith('int') and other.startswith(reason)


def test_both_sides_failed_is_unavailable_with_both_reasons(world):
    vm, source = world
    row = row_named(vm, 'get_version')
    stored = with_decomp(vm, c_records(vm, row, None, None, ('timeout', 'failed')))
    channel = source(stored, row).decompiled
    assert channel.pair is None and pair_text.DECOMP_STATUS['timeout'] in channel.reason
    assert pair_text.DECOMP_STATUS['failed'] in channel.reason


def test_a_function_the_decompile_skipped_is_named(world):
    vm, source = world
    row = row_named(vm, 'get_version')
    stored = with_decomp(vm, [('older', 0x7777, 'ok', 'int x;')])
    assert source(stored, row).decompiled.reason == pair_text.DECOMP_MISSING


def test_a_one_sided_row_shows_its_c_against_no_function(world):
    vm, source = world
    row = row_named(vm, 'debug_dump')
    older_rva = rvas_side(vm, row)
    stored = with_decomp(vm, [('older', older_rva, 'ok', 'void g(void) {\n}')])
    pair = source(stored, row).decompiled.pair
    assert pair.older.startswith('void g') and pair.newer.startswith(pair_text.NO_FUNCTION)


def rvas_side(vm, row):
    return records_for(vm, [row])[row.row_id].match.older[0].rva


def test_a_part_that_disagrees_with_its_manifest_is_not_shown(world):
    vm, source = world
    row = row_named(vm, 'get_version')
    stored = with_decomp(vm, c_records(vm, row, 'int a;', 'int b;'))
    part = next(p for p in stored.manifest.parts if p.name == pair_text.DECOMP_PART)
    forged = stored.manifest.model_copy(update={'parts': tuple(
        part.model_copy(update={'sha256': '0' * 64}) if p is part else p for p in stored.manifest.parts)})
    channel = source(dataclasses.replace(stored, manifest=forged), row).decompiled
    assert channel.pair is None and channel.reason == pair_text.DECOMP_UNREADABLE


@pytest.mark.parametrize('line', [b'not json\n', b'{"side":"older"}\n', b'{"side":"sideways","rva":1,"status":"ok","code":"x"}\n',
                                  b'{"side":"older","rva":1,"status":"ok","code":null}\n',
                                  b'{"side":"older","rva":1,"status":"failed","code":"x"}\n'],
                         ids=['text', 'keys', 'side', 'null-code', 'code-on-failure'])
def test_a_malformed_decompile_line_makes_the_part_unreadable(world, line):
    vm, source = world
    row = row_named(vm, 'get_version')
    stored = with_decomp(vm, [('older', 1, 'ok', 'x')])
    (stored.result_dir / pair_text.DECOMP_PART).write_bytes(gzip.compress(line))
    assert source(stored, row).decompiled.reason == pair_text.DECOMP_UNREADABLE


HOSTILE_C = ['<b>pwn</b>\n{0} %s', '\x1b[31mred\x00‮rev', 'l1 l2\rl3', '&lt;script&gt;']


@pytest.mark.parametrize('text', HOSTILE_C, ids=['markup', 'controls', 'separators', 'entities'])
def test_hostile_c_text_is_data_and_keeps_the_row_count_consistent(world, text):
    vm, source = world
    row = row_named(vm, 'get_version')
    stored = with_decomp(vm, c_records(vm, row, text, 'int x;'))
    pair = source(stored, row).decompiled.pair
    assert len(rows_of(pair.older)) == len(rows_of(pair.newer))
    assert len(pair.older_map) == len(text.splitlines())


# ---- pure alignment helpers -----------------------------------------------------------------------------------------


@given(st.lists(st.tuples(st.integers(0, 40), st.integers(0, 40)), unique_by=lambda p: p[0], max_size=25))
def test_the_chain_is_increasing_and_never_longer_than_the_input(pairs):
    pairs = sorted(pairs)
    chain = pair_text.increasing_chain(pairs)
    assert set(chain) <= set(pairs) and len(chain) <= len(pairs)
    assert all(a[0] < b[0] and a[1] < b[1] for a, b in zip(chain, chain[1:], strict=False))


def test_the_chain_drops_a_block_that_moved_against_the_address_order():
    assert pair_text.increasing_chain([(0, 0), (1, 5), (2, 1), (3, 2)]) == [(0, 0), (2, 1), (3, 2)]
    assert pair_text.increasing_chain([]) == []


def tokens(texts, strings=None):
    """One letter is one line; the case of the letter is its operand, and the letter itself its kind of instruction."""
    strings = strings or [None] * len(texts)
    named = [text if string is None else (text.lower(), string) for text, string in zip(texts, strings, strict=True)]
    return pair_text.LineTokens(list(texts), named, [text.lower() for text in texts], [text.lower() for text in texts])


@given(st.data())
def test_no_line_that_reads_the_same_is_left_alone_on_both_sides(data):
    lines = st.lists(st.sampled_from('aAbBn'), max_size=12)
    old, new = data.draw(lines), data.draw(lines)
    strings = [data.draw(st.lists(st.sampled_from([None, 'one', 'two']), min_size=len(side), max_size=len(side)))
               for side in (old, new)]
    pairs = data.draw(st.lists(st.tuples(st.integers(0, 11), st.integers(0, 11)), unique_by=(lambda p: p[0], lambda p: p[1])))
    aligned = [(i, j) for i, j in pairs if i < len(old) and j < len(new)]
    found = pair_text.LinePairs(tokens(old, strings[0]), tokens(new, strings[1]), aligned)
    assert pair_text.increasing_chain(found.pairs) == found.pairs and not found.capped
    i = j = 0
    for ai, aj in [*found.pairs, (len(old), len(new))]:
        assert not set(old[i:ai]) & set(new[j:aj])
        i, j = ai + 1, aj + 1
    chain = pair_text.increasing_chain(sorted(aligned))
    assert {(i, j) for i, j in chain if old[i] == new[j]} <= set(found.pairs)       # the alignment decides which one
    equal = dict((i, j) for i, j in found.pairs if old[i] == new[j]), {j: i for i, j in found.pairs if old[i] == new[j]}
    # a pair of two different lines may give way, but one of its lines stays marked for the change that the facts list
    named = tokens(old, strings[0]).named, tokens(new, strings[1]).named
    for i, j in set(chain) - set(found.pairs):
        assert not (i in equal[0] and named[0][i] == named[1][equal[0][i]]
                    and j in equal[1] and named[0][equal[1][j]] == named[1][j])


def test_a_pair_of_two_different_lines_gives_way_only_to_lines_that_were_left_alone():
    # `b` is the check at the end of a block, `B` the new check at the end of its first half
    old, new = tokens('acadb'), tokens('Bacadb')
    assert pair_text.LinePairs(old, new, [(4, 0)]).pairs == [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)]
    # every operand is another one: the shifted reading has more equal lines, and the alignment has the right ones
    same_kind = pair_text.LineTokens([1, 2, 3], [1, 2, 3], 'aaa', 'aaa'), pair_text.LineTokens([2, 3, 4], [2, 3, 4], 'aaa', 'aaa')
    assert pair_text.LinePairs(*same_kind, [(0, 0), (1, 1), (2, 2)]).pairs == [(0, 0), (1, 1), (2, 2)]


def test_opcodes_cover_both_sides_exactly_once():
    old, new = ['a', 'b', 'x', 'c'], ['a', 'b', 'y', 'z', 'c']
    ops = pair_text.ir_opcodes(old, new, [(0, 0), (1, 1), (3, 4)])
    assert ops == [('equal', 0, 1, 0, 1), ('equal', 1, 2, 1, 2), ('replace', 2, 3, 2, 4), ('equal', 3, 4, 4, 5)]
    assert pair_text.ir_opcodes(['a'], [], []) == [('delete', 0, 1, 0, 0)]
    assert pair_text.ir_opcodes([], ['a'], []) == [('insert', 0, 0, 0, 1)]
    # an equal text on both sides of a real insertion is no pair here: `LinePairs` has to find it
    assert pair_text.ir_opcodes(['x'], ['y', 'x'], []) == [('replace', 0, 1, 0, 2)]
    found = pair_text.LinePairs(tokens('x'), tokens('yx'), []).pairs
    assert pair_text.ir_opcodes(['x'], ['y', 'x'], found) == [('insert', 0, 0, 0, 1), ('equal', 0, 1, 1, 2)]


@given(st.data())
def test_every_line_is_in_one_opcode_and_only_equal_lines_are_unmarked(data):
    lines = st.lists(st.sampled_from('abn'), max_size=12)
    old, new = data.draw(lines), data.draw(lines)
    pairs = data.draw(st.lists(st.tuples(st.integers(0, 11), st.integers(0, 11)), unique_by=lambda p: p[0], max_size=8))
    anchors = pair_text.increasing_chain(sorted((i, j) for i, j in pairs if i < len(old) and j < len(new)))
    changed = data.draw(st.sets(st.integers(0, 11))), data.draw(st.sets(st.integers(0, 11)))
    ops = pair_text.ir_opcodes(old, new, anchors, changed)
    assert [k for _, a, b, _, _ in ops for k in range(a, b)] == list(range(len(old)))
    assert [k for _, _, _, c, d in ops for k in range(c, d)] == list(range(len(new)))
    kept = {(a + k, c + k) for name, a, b, c, _ in ops if name == 'equal' for k in range(b - a)}
    assert all(old[i] == new[j] for i, j in kept)
    assert kept >= {(i, j) for i, j in anchors if old[i] == new[j] and i not in changed[0] and j not in changed[1]}
    assert not {(i, j) for i, j in kept & set(anchors) if i in changed[0] or j in changed[1]}


@given(st.data())
def test_both_lines_of_a_pair_stand_on_one_row_and_changes_that_touch_are_one(data):
    lines = st.lists(st.sampled_from('abn'), max_size=12)
    old, new = data.draw(lines), data.draw(lines)
    pairs = data.draw(st.lists(st.tuples(st.integers(0, 11), st.integers(0, 11)), unique_by=lambda p: p[0], max_size=8))
    anchors = pair_text.increasing_chain(sorted((i, j) for i, j in pairs if i < len(old) and j < len(new)))
    changed = data.draw(st.sets(st.integers(0, 11))), data.draw(st.sets(st.integers(0, 11)))
    pair = pair_text.joined(align_pair(old, new, pair_text.ir_opcodes(old, new, anchors, changed)))
    assert len(pair.older_map) == len(old) and len(pair.newer_map) == len(new)
    assert [pair.older_map[i] for i, _ in anchors] == [pair.newer_map[j] for _, j in anchors]
    in_hunk = {k for h in pair.hunks for k in range(h.start, h.start + h.length)}
    assert all(a.start + a.length < b.start for a, b in zip(pair.hunks, pair.hunks[1:], strict=False))
    assert in_hunk >= {pair.older_map[i] for i, j in anchors if old[i] != new[j] or i in changed[0] or j in changed[1]}
    assert not in_hunk & {pair.older_map[i] for i, j in anchors
                          if old[i] == new[j] and i not in changed[0] and j not in changed[1]}
    for hunk in pair.hunks:         # the operation says which sides have lines in it
        rows = range(hunk.start, hunk.start + hunk.length)
        sides = bool(set(rows) & set(pair.older_map)), bool(set(rows) & set(pair.newer_map))
        assert hunk.operation == {(True, True): 'replace', (True, False): 'delete', (False, True): 'insert'}[sides]


def test_code_source_cache_reloads_after_same_result_id_gains_a_decompile_part(world):
    vm, source = world
    row = row_named(vm, 'get_version')
    assert source(vm, row).decompiled.reason == pair_text.NO_DECOMP
    changed = with_decomp(vm, c_records(vm, row, 'int x = 3;', 'int x = 4;'))
    rendered = source(changed, row).decompiled
    assert rendered.pair is not None
    assert 'int x = 3;' in str(rendered.pair.older)
    assert 'int x = 4;' in str(rendered.pair.newer)


def test_code_source_cache_reloads_when_verified_c_part_digest_changes(world):
    vm, source = world
    row = row_named(vm, 'get_version')
    first = with_decomp(vm, c_records(vm, row, 'int first = 1;', 'int first = 2;'))
    assert 'int first = 1;' in str(source(first, row).decompiled.pair.older)
    second = with_decomp(vm, c_records(vm, row, 'int second = 1;', 'int second = 2;'))
    pane = source(second, row).decompiled.pair
    assert 'int second = 1;' in str(pane.older) and 'int first = 1;' not in str(pane.older)


def test_a_decompile_part_that_could_not_be_read_is_read_again(world, monkeypatch):
    """The part is what the manifest names, so the panel has to say `unreadable` for that one read only."""
    vm, source = world
    row = row_named(vm, 'get_version')
    stored = with_decomp(vm, c_records(vm, row, 'int a = 1;', 'int a = 2;'))
    reads, real = [], pair_text.store.part_lines

    def once(path, *limits):
        if path.name == 'decomp.jsonl.gz':
            reads.append(path)
            if len(reads) == 1:
                raise pair_text.UnifiedError('PT-UNIFIED-STORE', 'authored', reason='part-unreadable')
        return real(path, *limits)
    monkeypatch.setattr(pair_text.store, 'part_lines', once)
    assert source(stored, row).decompiled.reason == pair_text.DECOMP_UNREADABLE
    assert 'int a = 1;' in str(source(stored, row).decompiled.pair.older)
    assert source(stored, row).decompiled.pair is not None and len(reads) == 2
