"""Handlers and destructors that look alike (SPEC-31 05 s2.5, EH-EQ).

The matcher leaves them unpaired or pairs them crosswise, above all in an image without a symbol table. EH-EQ
then compares what they do: their code, and what the functions that they call do. No other row shows a change
behind such a pair, so every kind of change must block the proof, at every depth. The images are hand-built
(`unified_cxx_builder`)."""
from __future__ import annotations

import gc
import json
import struct
import tracemalloc
from itertools import product

import pytest
from test_unified_cxx_tables import assert_changed, assert_open, assert_proved, guarded, pair, word
from test_unified_uncovered_code import compare
from unified_cxx_builder import AFTER_RISKY, AFTER_SAFE, FRAME, SLOTS, Image
from unified_facts_builder import (
    ENCODERS,
    NEW_SHA,
    OLD_SHA,
    _blocks,
    assemble,
    build_reader,
    eh_json,
    function,
)

from patchtrace.unified.facts import samecode
from patchtrace.unified.facts.datamap import CONFLICT, MAPPED, UNMAPPED, TargetMap
from patchtrace.unified.facts.eh import _Cxx, _names, _same_code
from patchtrace.unified.facts.fnview import Places
from patchtrace.unified.facts.samecode import MAX_NESTED, SameCode, Side, Unwinding, inside_both
from patchtrace.unified.ir.pe_tables import MAX_EH_BYTES
from patchtrace.unified.ir.reader import IrReader
from patchtrace.unified.ir.switches import JUMP_FLOWS

FREE = [('mov_ri', 'EAX', 5), ('mov_ri', 'ECX', 5), ('ret',)]


OTHER = [('mov_ri', 'EAX', 5), ('mov_ri', 'ECX', 6), ('ret',)]


def calls(*names) -> list:
    return [('sub_rsp', 0x28), *[('call', name) for name in names], ('add_rsp', 0x28), ('ret',)]


def chain(length: int, last: list) -> dict:
    """Two equal cleanups. Each calls its own destructor, and so on: `length` functions behind each of them,
    of which `last` is the code of the last one."""
    out = {}
    for side in 'ab':
        for number in range(length + 1):
            out[f'{side}{number}'] = calls(f'{side}{number + 1}') if number < length else last
    return out


def cleanups(first: str, second: str, **changes):
    return lambda at: {'parse': guarded(at, actions=[(-1, at[first]), (0, at[second]), (0, 0)], **changes)}


def scopes(entry: int, *filters: int, first: int = AFTER_SAFE, end: int = AFTER_RISKY) -> bytes:
    """A C scope table: one instruction in a `__try` block for each filter function, in `parse` the call of
    `risky`."""
    return struct.pack('<I', len(filters)) + b''.join(struct.pack(
        '<4I', entry + first, entry + end, code, entry + end) for code in filters)


def behind(tmp_path, old: dict, new: dict, *, crosswise: bool = True, named: bool = True, newer: dict | None = None,
           older: dict | None = None, form=3, **both):
    """The pair of a function whose two cleanups `a0` and `b0` head the chains `old` and `new`. They look
    alike, so the build may have them in another order. With `form` 'scopes' they are its filter functions."""
    def tables(*names):
        return cleanups(*names) if form != 'scopes' else (
            lambda at: {'parse': scopes(at['parse'], *(at[name] for name in names))})
    both['form'] = 3 if form == 'scopes' else form
    sides = [Image(tmp_path, 'old', tables('a0', 'b0'), extra=old, unnamed=() if named else (*old,),
                   **both, **(older or {})),
             Image(tmp_path, 'new', tables(*('b0', 'a0') if crosswise else ('a0', 'b0')), extra=new,
                   unnamed=() if named else (*new,), **both, **{'stamp': 1, 'shift': 0x40, **(newer or {})})]
    r = compare(tmp_path, *sides)
    r.names = {rva: name for name, rva in sides[0].at.items()}
    return r


# --- the same behaviour -------------------------------------------------------------------------------------

STILL = {'crosswise': False, 'newer': {'shift': 0}}
MOVED = pytest.mark.parametrize('moved', [{}, STILL], ids=['moved', 'still'])


@MOVED
@pytest.mark.parametrize('form', [3, 4, 'scopes'])
@pytest.mark.parametrize('named', [True, False], ids=['crosswise', 'unpaired'])
@pytest.mark.parametrize('length', range(MAX_NESTED + 1))
def test_equal_destructors_behind_equal_cleanups_keep_the_proof(tmp_path, form, named, length, moved):
    """At most the addresses moved. Without names nothing tells which of the equal functions is which."""
    code = chain(length, FREE)
    assert_proved(behind(tmp_path, code, code, form=form, named=named, **moved))


# --- another behaviour, at every depth ----------------------------------------------------------------------

def switch(table: str, targets: tuple[str, ...]) -> list:
    """`switch (n)` with four cases as clang and GCC write it, and nothing for a larger number."""
    return [('cmp_ri', 'ECX', 3), ('jcc', 'A', 'two'), ('lea_g', 'RDX', table), ('load_rel', 'RAX', 'RDX', 'RCX'),
            ('add_rr64', 'RAX', 'RDX'), ('switch_jmp', 'RAX', targets), ('label', 'one'), ('mov_ri', 'EAX', 1),
            ('ret',), ('label', 'two'), ('mov_ri', 'EAX', 2), ('ret',)]


def users(first: int, datum: str) -> dict:
    """Three functions that say where the datum lies in both builds."""
    return {f'user_{number}': [('mov_ri', 'ECX', number), ('load_g', 'EAX', datum), ('add_ri', 'EAX', number),
                               ('ret',)] for number in range(first, first + 3)}


USERS = users(101, 'cookie')
CASES = {'targets': (('one', 'two', 'one', 'two'), ('two',) * 4),
         'order': (('one', 'two', 'one', 'two'), ('two', 'one', 'one', 'two'))}
SWAPS = {
    'code': (FREE, OTHER),
    'import': ([('call_iat', SLOTS, 'a.dll!close'), ('ret',)], [('call_iat', SLOTS, 'a.dll!abort'), ('ret',)]),
    'string': ([('lea_g', 'RAX', 'cookie', 'one'), ('ret',)], [('lea_g', 'RAX', 'cookie', 'two'), ('ret',)]),
    **CASES,
}
DEPTHS = pytest.mark.parametrize('length', range(MAX_NESTED + 1))


def build(kind: str, number: int, length: int, order_of: str = 'ab') -> dict:
    """What the `Image` of the older or newer build (`number`) needs for `SWAPS[kind]` at the end of both chains.
    The first of `order_of` uses the first jump table: `ba` where the build has the functions crosswise."""
    if kind not in CASES:
        return {'extra': {**chain(length, SWAPS[kind][number]), **USERS}, 'cases': {}}
    order = CASES[kind][number]
    owners = dict(zip(('cases_a', 'cases_b'), order_of, strict=True))
    ends = {f'{side}{length}': switch(table, tuple(sorted(set(order)))) for table, side in owners.items()}
    return {'extra': {**chain(length, FREE), **ends, **users(111, 'cases_a'), **users(121, 'cases_b')},
            'cases': {table: (f'{side}{length}', order) for table, side in owners.items()}}


def assert_seen(r, begins: set[int]) -> bool:
    """No proof, unless the rows pair the changed functions, whose own rows then show the change. The addresses
    are those of the changed functions in the older image."""
    shown = [facts for (old, _new), (row, facts) in r.pairs.items() if old in begins]
    if r.facts.proof and shown:
        assert not any(facts.proof for facts in shown)
        return False
    (assert_changed if r.facts.eh == 'differs' else assert_open)(r)
    return True


@DEPTHS
@pytest.mark.parametrize('kind', SWAPS)
def test_a_string_an_import_and_a_switch_that_did_not_change_keep_the_proof(tmp_path, kind, length):
    old, new = build(kind, 0, length), build(kind, 0, length, 'ba')
    assert_proved(behind(tmp_path, old['extra'], new['extra'], older={'cases': old['cases']},
                         newer={'cases': new['cases']}))


@DEPTHS
@MOVED
@pytest.mark.parametrize('form', [3, 'scopes'], ids=['cleanup', 'filter'])
@pytest.mark.parametrize('named', [True, False], ids=['crosswise', 'unpaired'])
@pytest.mark.parametrize('kind', SWAPS)
def test_another_function_at_the_end_of_the_chain_is_seen(tmp_path, kind, named, form, moved, length):
    """Everything in front of the last function is equal but for addresses, or, in place, to the last byte."""
    old, new = build(kind, 0, length), build(kind, 1, length, 'ab' if moved is STILL else 'ba')
    r = behind(tmp_path, old['extra'], new['extra'], named=named, form=form, older={'cases': old['cases']},
               **moved | {'newer': {**moved.get('newer', {}), 'cases': new['cases']}})
    begins = {rva for rva, name in r.names.items() if name in (f'a{length}', f'b{length}')}
    if assert_seen(r, begins) and kind in ('import', 'string'):     # what the equal code uses is known
        assert_changed(r)


NEXT, LAST = 0x40, 0x80                         # where the two functions behind a function of `tabled` lie


def tabled(tmp_path, monkeypatch, old, new, *, flow: str = 'COMPUTED_JUMP',
           first=lambda at, build: [], then=lambda at, build: (FREE, OTHER), **sections) -> SameCode:
    """Two functions with the same edges that end in a computed jump, with the tables that ingest would have read
    (`BlockRow.tables`), each followed by the two functions `then`. They begin with the operations `first`; `at`
    is the address of the function, and `build` 0 or 1."""
    def image(at, build):
        code = [('lea_g', 'RAX', 0x200), *first(at, build), ('switch_jmp', 'RAX', ['one', 'two']), ('label', 'one'),
                ('mov_ri', 'EAX', 1), ('ret',), ('label', 'two'), ('mov_ri', 'EAX', 2), ('ret',)]
        out = function(at, code)
        next(insn for insn in out['insns'] if insn[2] == 'JMP')[5] = flow
        return [out, *(function(at + place, body)
                       for place, body in zip((NEXT, LAST), then(at, build), strict=True))]
    same = rule(tmp_path, *(image(at, build) for build, at in enumerate((0x1000, 0x1100))), **sections)
    for reader, tables in ((same.targets.older, old), (same.targets.newer, new)):
        def blocks(fid, read=reader.blocks, tables=tables):
            return [block._replace(tables=tables) if block.ord == fid == 0 else block for block in read(fid)]
        monkeypatch.setattr(reader, 'blocks', blocks)
    return same


def labelled(monkeypatch, same: SameCode, old: tuple, new: tuple) -> None:
    """Gives the first function of each build arrays of labels."""
    for reader, labels in ((same.targets.older, old), (same.targets.newer, new)):
        def blocks(fid, read=reader.blocks, labels=labels):
            return [block._replace(labels=labels) if block.ord == fid == 0 else block for block in read(fid)]
        monkeypatch.setattr(reader, 'blocks', blocks)


@pytest.mark.parametrize('new,state', [
    (((1, 2, 1),), MAPPED), (((2, 1, 1),), UNMAPPED), (((1, 2),), UNMAPPED), (((1, 2, None),), UNMAPPED),
    (((1, 2), (1,)), UNMAPPED), ((), UNMAPPED), (None, UNMAPPED)],
    ids=['same', 'swapped', 'shorter', 'gap', 'two-tables', 'unread', 'nothing'])
@pytest.mark.parametrize('flow', JUMP_FLOWS)
def test_every_entry_of_a_jump_table_counts(tmp_path, monkeypatch, new, state, flow):
    """For the exception tables, and for a call that went from one of two look-alikes to the other (05 s2.7)."""
    same = tabled(tmp_path, monkeypatch, ((1, 2, 1),), new, flow=flow)
    assert ask(same, 0x1000, 0x1100) == state
    assert same.targets._same_code(0x1000, 0x1100) is (state == MAPPED)


def test_an_entry_without_code_is_the_same_in_both(tmp_path, monkeypatch):
    same = tabled(tmp_path, monkeypatch, ((1, None, 2),), ((1, None, 2),))
    assert ask(same, 0x1000, 0x1100) == MAPPED and same.targets._same_code(0x1000, 0x1100)


@pytest.mark.parametrize('new,state', [
    (((1, 2, 1),), MAPPED), (((2, 1, 1),), UNMAPPED), (((1, 2),), UNMAPPED), (((1, 2, None),), UNMAPPED),
    (((1, 2, 1), (1,)), UNMAPPED), (((1, 2, -0x1140),), UNMAPPED), (((),), UNMAPPED), ((), UNMAPPED)],
    ids=['same', 'swapped', 'shorter', 'gap', 'two-arrays', 'outside', 'unread', 'nothing'])
def test_every_entry_of_an_array_of_labels_counts(tmp_path, monkeypatch, new, state):
    """The array that the code names and that no known jump reads (`BlockRow.labels`)."""
    code = [('lea_g', 'RAX', 0x200), ('jcc', 'Z', 'two'), ('mov_ri', 'EAX', 1), ('ret',), ('label', 'two'),
            ('mov_ri', 'EAX', 2), ('ret',)]
    same = rule(tmp_path, [function(0x1000, code)], [function(0x1100, code)])
    labelled(monkeypatch, same, ((1, 2, 1),), new)
    assert ask(same, 0x1000, 0x1100) == state


def test_an_array_of_labels_that_was_read_in_neither_build_is_no_proof(tmp_path, monkeypatch):
    same = rule(tmp_path, [function(0x1000, FREE)], [function(0x1100, FREE)])
    labelled(monkeypatch, same, ((),), ((),))
    assert ask(same, 0x1000, 0x1100) == UNMAPPED


@pytest.mark.parametrize('to,state', [(0x1140, MAPPED), (0x1180, UNMAPPED)], ids=['same', 'other'])
def test_a_label_in_another_function_leads_to_the_counterpart(tmp_path, monkeypatch, to, state):
    old, new = ([function(at + place, code) for place, code in ((0, FREE), (NEXT, FREE), (LAST, OTHER))]
                for at in (0x1000, 0x1100))
    same = rule(tmp_path, old, new, pairs=[(0x1040, 0x1140), (0x1080, 0x1180)])
    labelled(monkeypatch, same, ((0, -0x1040),), ((0, -to),))
    assert ask(same, 0x1000, 0x1100) == state


@pytest.mark.parametrize('order', CASES['order'], ids=['same', 'other'])
def test_a_filter_with_other_labels_is_seen(tmp_path, order):
    """`goto *labels[n]` whose jump stands in the cold part. The two filters have equal bytes and no row, and only the
    order in their arrays changes."""
    cold = [('inc', 'ECX'), ('switch_jmp', 'RAX', ())]
    code = {f'{side}0': [('cmp_ri', 'ECX', 9), ('jcc', 'Z', 'one'), ('cmp_ri', 'ECX', 3), ('jcc', 'A', 'two'),
                         ('lea_g', 'RDX', f'cases_{side}'), ('load_x64', 'RAX', 'RDX', 'RCX'),
                         ('tail_call', f'cold_{side}'), ('label', 'one'), ('mov_ri', 'EAX', 1), ('ret',),
                         ('label', 'two'), ('mov_ri', 'EAX', 2), ('ret',)] for side in 'ab'}
    code |= {'cold_a': cold, 'cold_b': cold, **users(111, 'cases_a'), **users(121, 'cases_b')}
    old, new = (Image(tmp_path, name, lambda at: {'parse': scopes(at['parse'], at['a0'], at['b0'])}, extra=code,
                      stamp=stamp, shift=shift, unnamed=('a0', 'b0', 'cold_a', 'cold_b'),
                      pointers=True, cases={f'cases_{side}': (f'{side}0', cases) for side in 'ab'},
                      frames={f'cold_{side}': bytes.fromhex('0001000042') for side in 'ab'})
                for name, stamp, shift, cases in (('old', 0, 0, CASES['order'][0]), ('new', 1, 0x40, order)))
    r = compare(tmp_path, old, new)
    assert not {old.at['a0'], old.at['b0']} & {begin for begin, _ in r.pairs}       # no row shows a change
    (assert_proved if order == CASES['order'][0] else assert_open)(r)


@pytest.mark.parametrize('to,state', [(0x1140, MAPPED), (0x1180, UNMAPPED)], ids=['same', 'other'])
def test_a_case_that_leaves_the_function_leads_to_the_counterpart(tmp_path, monkeypatch, to, state):
    """The rows pair the two functions behind it crosswise with `other`: no proof, but no claim either, because
    the end of a table can be other data."""
    same = tabled(tmp_path, monkeypatch, ((1, 2, -0x1040),), ((1, 2, -to),),
                  pairs=[(0x1040, 0x1140), (0x1080, 0x1180)])
    assert ask(same, 0x1000, 0x1100) == state


def imports(at: int, build: int) -> list:
    """The first function calls the second one, and that calls another import in each build."""
    return [[('call', at + LAST), ('ret',)], [('call_iat', SLOTS, f'a.dll!{("close", "abort")[build]}'), ('ret',)]]


@pytest.mark.parametrize('place', [NEXT, LAST])
@pytest.mark.parametrize('called,state', [(False, UNMAPPED), (True, CONFLICT)], ids=['entry', 'entry-and-call'])
def test_a_look_alike_behind_an_entry_is_no_known_change(tmp_path, monkeypatch, place, called, state):
    """The entry can be other data behind the table, at whatever depth the difference lies. A call is certain."""
    same = tabled(tmp_path, monkeypatch, ((1, 2, -0x1000 - place),), ((1, 2, -0x1100 - place),), then=imports,
                  first=lambda at, build: [('call', at + place)] if called else [])
    assert ask(same, 0x1000, 0x1100) == state


@pytest.mark.parametrize('new', [(), ((1, 2),), ((1, 2, None),), ((2, 1, 1),), ((1, 2, 1), (1,))],
                         ids=['unread', 'shorter', 'gap', 'swapped', 'two-tables'])
@pytest.mark.parametrize('use', ['import', 'string', 'callee', 'below-the-callee', 'nothing'])
def test_unknown_cases_do_not_hide_a_known_change(tmp_path, monkeypatch, new, use):
    """What else the two functions use is compared all the same."""
    def first(at, build):
        return {'import': [('call_iat', SLOTS, f'a.dll!{("close", "abort")[build]}')],
                'string': [('lea_g', 'RCX', 0x240, ('one', 'two')[build])], 'nothing': [],
                'callee': [('call', at + LAST)], 'below-the-callee': [('call', at + NEXT)]}[use]
    same = tabled(tmp_path, monkeypatch, ((1, 2, 1),), new, first=first, then=imports)
    assert ask(same, 0x1000, 0x1100) == (UNMAPPED if use == 'nothing' else CONFLICT)
    assert not same.targets._same_code(0x1000, 0x1100)


def test_a_function_with_unknown_cases_costs_as_much_work_as_any_other(tmp_path, monkeypatch):
    """Otherwise the limit of a run does not hold for functions with a `switch` that nothing read."""
    work = {}
    for length in (10, 200):
        for tables in (((1, 2),), ()):
            (tmp_path / f'{length}{tables}').mkdir()
            same = rule(tmp_path / f'{length}{tables}', *([function(at, [('add_ri', 'EAX', 1)] * length + [
                ('switch_jmp', 'RAX', ['one', 'two']), ('label', 'one'), ('mov_ri', 'EAX', 1), ('ret',),
                ('label', 'two'), ('mov_ri', 'EAX', 2), ('ret',)])] for at in (0x1000, 0x1800)))
            for reader in (same.targets.older, same.targets.newer):
                monkeypatch.setattr(reader, 'blocks', lambda fid, read=reader.blocks, tables=tables: [
                    block._replace(tables=tables if block.ord == 0 else None) for block in read(fid)])
            assert ask(same, 0x1000, 0x1800) == (MAPPED if tables else UNMAPPED)
            work[length, bool(tables)] = same._work
    assert work[200, False] - work[10, False] >= 2 * 190
    assert work[200, True] - work[200, False] <= 100        # the entries, and what is kept of a proof


@pytest.mark.parametrize('place', [0x1000, 0x1100, 0x1200], ids=['itself', 'wrapper', 'wrapper-of-it'])
@pytest.mark.parametrize('new,state', [
    (((1, 2, 1, -0x1300, -0x1340),), MAPPED), (((2, 1, 1, -0x1300, -0x1340),), UNMAPPED),
    (((1, 2, 1, -0x1340, -0x1300),), UNMAPPED), (((1, 2, 1, -0x1300),), UNMAPPED), ((), UNMAPPED)],
    ids=['same', 'other-order', 'other-functions', 'shorter', 'unread'])
def test_equal_bytes_at_one_address_with_other_cases_are_not_known_to_be_one_function(tmp_path, monkeypatch, new,
                                                                                     state, place):
    """Rule 5(iv), for functions that nothing pairs. It is not said either that a caller now calls another one."""
    body = [('lea_g', 'RAX', 0x200), ('switch_jmp', 'RAX', ['one', 'two']), ('label', 'one'), ('mov_ri', 'EAX', 1),
            ('ret',), ('label', 'two'), ('mov_ri', 'EAX', 2), ('ret',)]
    build = [function(0x1000, body), *(function(at + 0x100, [('call', at), ('ret',)]) for at in (0x1000, 0x1100)),
             function(0x1300, FREE), function(0x1340, OTHER)]
    targets = rule(tmp_path, build, build).targets
    for reader, tables in ((targets.older, ((1, 2, 1, -0x1300, -0x1340),)), (targets.newer, new)):
        monkeypatch.setattr(reader, 'blocks', lambda fid, read=reader.blocks, tables=tables: [
            block._replace(tables=tables if fid == block.ord == 0 else None) for block in read(fid)])
    assert targets.function_state(place, place) == state
    assert targets.undecided(place, place, None) is targets.any_undecided({place}, {place}, None) is (
        state == UNMAPPED)


@DEPTHS
def test_other_data_behind_a_jump_table_is_no_change(tmp_path, length):
    """The check allows four cases, but the table has two. What follows leads to a function, in the newer build
    to one that looks alike and calls another import: not known, but nothing says that this cleanup changed."""
    def build(tail):
        ends = {f'{side}{length}': switch(table, ('one', 'two')) for table, side in (('cases_a', 'a'), ('cases_b', 'b'))}
        code = {**chain(length, FREE), **ends, **users(111, 'cases_a'), **users(121, 'cases_b'),
                **{name: [('call_iat', SLOTS, f'a.dll!{name}'), ('ret',)] for name in ('close', 'abort')}}
        return code, {'cases_a': (f'a{length}', ('one', 'two', tail, 'one')),
                      'cases_b': (f'b{length}', ('one', 'two', 'two', 'one'))}
    (old, older), (same, equal), (new, newer) = build('close'), build('close'), build('abort')
    for label, code, cases, check in (('same', same, equal, assert_proved), ('other', new, newer, assert_open)):
        (tmp_path / label).mkdir()
        check(behind(tmp_path / label, old, code, crosswise=False, older={'cases': older}, newer={'cases': cases}))


# Two functions that the matcher pairs by their code.
LONG = [[*[('mov_ri', register, number) for register in ('EAX', 'ECX', 'EDX')], ('add_ri', 'EAX', number),
         ('sub_ri', 'ECX', number), ('add_ri', 'EDX', number), ('xor_rr', 'EAX', 'EAX'), ('ret',)]
        for number in (3, 4)]


@MOVED
@pytest.mark.parametrize('form', [3, 4, 'scopes'])
@pytest.mark.parametrize('length', range(1, MAX_NESTED + 1))
def test_two_destructors_that_trade_places_are_a_change(tmp_path, form, length, moved):
    """Nothing in front of them changed, and each of them has an `unchanged` row in its new place. The short
    functions in between have no row that could show it."""
    old, new = (chain(length, first) | {f'b{length}': second} for first, second in (LONG, LONG[::-1]))
    assert_changed(behind(tmp_path, old, new, form=form, named=False, **moved | {'crosswise': False}))


@MOVED
@pytest.mark.parametrize('last', [LONG[::-1], [LONG[0], LONG[1]]], ids=['other', 'same'])
def test_a_filter_behind_a_cleanup_is_compared_too(tmp_path, last, moved):
    """Nothing but the scope table of the cleanup names it."""
    def code(first, second):
        return {'a0': FREE, 'b0': FREE, 'a1': calls('a2'), 'b1': calls('b2'), 'a2': first, 'b2': second}

    def tables(at):
        return cleanups('a0', 'b0')(at) | {f'{side}0': scopes(at[f'{side}0'], at[f'{side}1'], first=5, end=10)
                                           for side in 'ab'}
    r = pair(tmp_path, tables, tables, unnamed=(*code([], []),), older={'extra': code(*LONG)},
             newer={'extra': code(*last), 'shift': 0x40, **moved.get('newer', {})})
    (assert_proved if last[0] is LONG[0] else assert_changed)(r)


@pytest.mark.parametrize('form', [3, 4])
@pytest.mark.parametrize('shift,callers', [(0, 0), (0x40, 0), (0x40, 3)],
                         ids=['still', 'moved', 'moved-with-callers'])
@pytest.mark.parametrize('last', [LONG[::-1], [LONG[0], LONG[1]]], ids=['other', 'same'])
def test_a_short_cleanup_that_jumps_is_no_evidence_about_its_destructor(tmp_path, form, shift, callers, last):
    """`LEA RCX,[RDX+30h]; JMP D` as MSVC writes it. Three functions that call D too say where it went, but
    not what the function that D calls became."""
    def jump(name, to):
        return lambda at: b'\x48\x8d\x4a\x30\xe9' + struct.pack('<i', at[to] - at[name] - 9)
    users = {f'user_{number}': [('sub_rsp', 0x28), ('mov_ri', 'ECX', number), ('call', 'a0'),
                                ('mov_ri', 'EDX', number), ('call', 'b0'), ('add_rsp', 0x28), ('ret',)]
             for number in range(101, 101 + callers)}
    code = {'jump_a': jump('jump_a', 'a0'), 'jump_b': jump('jump_b', 'b0')}
    sides = []
    for number, (first, second) in enumerate((LONG, last)):
        extra = {'a0': calls('a1'), 'b0': calls('b1'), 'a1': first, 'b1': second, **users}
        sides.append(Image(tmp_path, str(number), cleanups('jump_a', 'jump_b'), extra=extra,
                           unnamed=(*extra,), code=code, form=form, stamp=number, shift=shift * number))
    (assert_proved if last[0] is LONG[0] else assert_changed)(compare(tmp_path, *sides))


@pytest.mark.parametrize('length', range(1, MAX_NESTED))
@pytest.mark.parametrize('kind', ['frame', 'data', 'table', 'no-record', 'uncovered'])
def test_the_last_function_is_unwound_in_another_way(tmp_path, kind, length):
    """Its code is the same. What happens when it raises an exception is not. What its table names lies one
    step deeper."""
    ends = [f'{side}{length}' for side in 'ab']
    code = chain(length, FREE)

    def tables(names, content):
        return lambda at: cleanups(*names)(at) | {name: content(at) for name in ends}
    old, new = {}, {}
    if kind == 'frame':
        new['frames'] = dict.fromkeys(ends, FRAME[:-1] + bytes([0x62]))
    elif kind == 'no-record':
        new['bare'] = tuple(ends)
    elif kind == 'uncovered':                   # code that the analysis did not see, which nothing compares here
        old['after'] = new['after'] = dict.fromkeys(ends, b'\x31\xc0\xc3')
    contents = {'data': (lambda at: word(0x40), lambda at: word(0x48)),
                'table': tuple(lambda at, name=name: guarded(at, clean=name) for name in ('clean', 'clean_2'))}
    if kind not in contents:
        assert_open(behind(tmp_path, code, code, named=False, older=old, newer=new))
    else:
        for label, second, check in (('same', 0, assert_proved),
                                     ('other', 1, assert_open if kind == 'data' else assert_changed)):
            (tmp_path / label).mkdir()
            check(pair(tmp_path / label, tables(('a0', 'b0'), contents[kind][0]),
                       tables(('b0', 'a0'), contents[kind][second]), extra=code, unnamed=(*code,),
                       newer={'shift': 0x40}))


@DEPTHS
@pytest.mark.parametrize('named', [True, False], ids=['crosswise', 'unpaired'])
def test_a_datum_without_a_reference_is_no_proof(tmp_path, named, length):
    """The masked body leaves its address out, and the references say nothing about it."""
    old, new = ({**chain(length, [('load_g_bare', 'EAX', name), ('ret',)]), **USERS} for name in ('cookie', 'int'))
    assert_open(behind(tmp_path, old, new, named=named))


def test_functions_that_call_each_other_are_no_proof(tmp_path):
    code = {'a0': calls('a1'), 'a1': calls('a2'), 'a2': calls('a1'), 'b0': calls('b1'), 'b1': calls('b2'),
            'b2': calls('b1')}
    assert_open(behind(tmp_path, code, code, named=False))


def test_a_function_that_calls_itself_is_the_same_place_in_both(tmp_path):
    code = {'a0': calls('a1'), 'a1': calls('a1'), 'b0': calls('b1'), 'b1': calls('b1')}
    assert_proved(behind(tmp_path, code, code, named=False))


def test_a_chain_beyond_the_limit_is_no_proof(tmp_path):
    code = chain(MAX_NESTED + 1, FREE)
    assert_open(behind(tmp_path, code, code, named=False))


def test_the_work_has_a_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(samecode, 'MAX_WORK', 100)
    code = chain(MAX_NESTED, FREE)
    assert_open(behind(tmp_path, code, code, named=False))


def test_destructors_that_the_rows_pair_crosswise_are_no_change(tmp_path):
    """Two unknown data behind equal code: nothing shows a change, and nothing shows that there is none."""
    code = {'a0': calls('a1'), 'b0': calls('b1'), 'a1': [('load_g', 'EAX', 'cookie'), ('ret',)],
            'b1': [('load_g', 'EAX', 'int'), ('ret',)]}
    assert_open(behind(tmp_path, code, code))


# --- the rule itself ----------------------------------------------------------------------------------------

def test_one_place_in_both_functions_lies_inside_both():
    old, new = (Side(entry, None, Places(entry, [(0, size)], None)) for entry, size in ((0x1000, 8), (0x2000, 6)))
    places = {(5, 5): True, (5, 4): False, (6, 6): False, (8, 8): False, (-1, -1): False}
    for (a, b), expected in places.items():
        assert inside_both(old, new, 0x1000 + a, 0x2000 + b) is inside_both(new, old, 0x2000 + b, 0x1000 + a) is expected


LOOP = [('label', 'again'), ('sub_ri', 'ECX', 1), ('cmp_ri', 'ECX', 0), ('jcc', 'GE', 'again'), ('ret',)]


def rule(tmp_path, old: list[dict], new: list[dict], pairs=(), unwinding=lambda old, new: Unwinding(),
         eh=(None, None), identical: bool = False) -> SameCode:
    """The only section begins at 1000h, so the addresses below it are the PE header, which does not move."""
    readers = [build_reader(tmp_path, label, records, sha=sha, eh=documents)
               for label, records, sha, documents in zip(('old', 'new'), (old, new), (OLD_SHA, NEW_SHA), eh,
                                                         strict=True)]
    sections = {'older_sections': ((0x1000, 0x2000),), 'newer_sections': ((0x1000, 0x2000),)}
    return SameCode(TargetMap(*readers, pairs, identical=identical, **sections), unwinding)


def ask(same: SameCode, t: int, u: int, names: str = '') -> str:
    judged, nowhere = same.judge(t, u, None), Side(0, None, Places(0, [], None))
    return judged if isinstance(judged, str) else same.compare(judged, nowhere, nowhere, names)


def judged(tmp_path, old: list, new: list) -> str:
    """Two functions that nothing pairs."""
    return ask(rule(tmp_path, [function(0x1000, old)], [function(0x1100, new)]), 0x1000, 0x1100)


@pytest.mark.parametrize('items', [LOOP, [('add_ri', 'EAX', 1), ('add_ri', 'EAX', 1), ('ret',)]], ids=['loop', 'line'])
@pytest.mark.parametrize('entry,state', [(0, MAPPED), (1, UNMAPPED)], ids=['same', 'other'])
def test_the_same_code_entered_elsewhere_is_another_function(tmp_path, items, entry, state):
    """`do { } while` became `while`: the bytes, the blocks and the edges are equal."""
    old, new = function(0x1000, items), function(0x1100, items)
    new['rva'] += new['insns'][entry][0]
    assert ask(rule(tmp_path, [old], [new]), old['rva'], new['rva']) == state


def test_a_block_that_begins_at_another_instruction_is_other_code(tmp_path):
    """The padding moved in front of the last PUSH, so the jump that ran it now skips it."""
    def code(*rest):
        return [('cmp_ri', 'ECX', 1), ('jcc', 'Z', 'out'), ('add_ri', 'EAX', 1), *rest, ('ret',)]
    old, new = code(('nop',), ('label', 'out'), ('push', 'RAX')), code(('push', 'RAX'), ('label', 'out'), ('nop',))
    assert [block[1:] for block in function(0x1000, old)['blocks']] == [
        [size, count, [place - 0x100 for place in after], kinds]
        for _, size, count, after, kinds in function(0x1100, new)['blocks']]
    assert judged(tmp_path, old, new) == UNMAPPED
    (tmp_path / 'same').mkdir()
    assert judged(tmp_path / 'same', old, old) == MAPPED


@pytest.mark.parametrize('jump,same', [
    ([('jcc', 'Z', 'out')], MAPPED),
    ([('lea_g', 'RAX', 0x200), ('switch_jmp', 'RAX', ['out'])], MAPPED),
    ([('lea_g', 'RAX', 0x200), ('switch_jmp', 'RAX', ['in', 'out']), ('label', 'in')], UNMAPPED)],
    ids=['branch', 'computed', 'switch'])
def test_a_jump_to_another_of_two_equal_instructions_is_other_code(tmp_path, jump, same):
    """The code key leaves out where the jump goes. Nothing says which case of this `switch` leads where, so even
    two equal ones are no proof."""
    def code(first, second):
        return [('cmp_ri', 'ECX', 1), *jump, ('add_ri', 'EAX', 1), *first, ('add_ri', 'EAX', 1), *second,
                ('add_ri', 'EAX', 1), ('ret',)]
    label = [('label', 'out')]
    old, new = code(label, []), code([], label)
    readers = [build_reader(tmp_path, str(k), [function(0x1000, items)], sha=OLD_SHA) for k, items in enumerate((old, new))]
    assert readers[0].functions.get('h1', 0) == readers[1].functions.get('h1', 0)
    assert judged(tmp_path, old, new) == UNMAPPED and judged(tmp_path, old, old) == same


def test_padding_of_another_length_is_other_code(tmp_path, monkeypatch):
    """The offsets in the exception data would no longer say the same."""
    monkeypatch.setitem(ENCODERS, 'nop_3', lambda rva, resolve: ENCODERS['nop'](rva, resolve) | {
        'raw': b'\x0f\x1f\x00', 'imask': 'ffffff'})
    old, new = ([('mov_ri', 'EAX', 5), (nop,), ('mov_ri', 'ECX', 6), ('ret',)] for nop in ('nop', 'nop_3'))
    assert judged(tmp_path, old, new) == UNMAPPED and judged(tmp_path, new, new) == MAPPED


@pytest.mark.parametrize('place,state', [(5, MAPPED), (10, UNMAPPED)], ids=['same', 'other'])
def test_an_address_in_the_function_itself_counts_with_its_place(tmp_path, place, state):
    old, new = ([('mov_ri', 'EAX', 5), ('mov_ri', 'ECX', 5), ('lea_g', 'RAX', at), ('ret',)]
                for at in (0x1005, 0x1100 + place))
    assert judged(tmp_path, old, new) == state


@pytest.mark.parametrize('second,state', [(('one', None), MAPPED), ((None, 'one'), UNMAPPED), (('two', None), CONFLICT)],
                         ids=['same', 'elsewhere', 'other'])
def test_a_string_counts_with_its_place(tmp_path, second, state):
    old, new = ([('lea_g', 'RAX', 0x200, text) for text in texts] + [('ret',)] for texts in (('one', None), second))
    assert judged(tmp_path, old, new) == state


def test_a_function_without_code_in_the_ir_is_no_proof(tmp_path):
    """The extractor cut both, so their keys are missing on both sides."""
    old, new = ([function(at, [('ret',)]) | dict(truncated=True, raw=None, insns=[], blocks=[], text=[])] for at in (0x1000, 0x1100))
    assert ask(rule(tmp_path, old, new), 0x1000, 0x1100) == UNMAPPED


@pytest.mark.parametrize('located,state', [(True, MAPPED), (False, UNMAPPED)], ids=['located', 'not-located'])
def test_an_address_that_no_byte_holds_is_no_proof(tmp_path, located, state):
    """The ingest did not find the address in the bytes, so the code key does not leave it out."""
    old, new = (function(at, [('lea_g', 'RAX', 0x200), ('ret',)]) for at in (0x1000, 0x1100))
    for side in (old, new):
        side['raw'] = side['raw'] if located else side['raw'][:6] + '00000000' + side['raw'][14:]
    same = rule(tmp_path, [old], [new])
    assert ask(same, 0x1000, 0x1100) == state


def in_order(records: list[dict]) -> list[dict]:
    return sorted(records, key=lambda record: record['rva'])


@pytest.mark.parametrize('place,state', [(0x1080, MAPPED), (0x1180, MAPPED), (0x1190, CONFLICT), (0x11a0, UNMAPPED),
                                         (0x1100, CONFLICT), (0x1105, UNMAPPED)],
                         ids=['paired', 'same-code', 'other-code', 'nothing', 'itself', 'middle'])
def test_a_function_without_a_reference_is_judged_like_one_with_it(tmp_path, place, state):
    """`MOV RAX,function` with a relocation, for example. Nothing but its operand says where it leads."""
    others = [function(at, FREE) for at in (0x1080, 0x1180)] + [function(0x1190, OTHER)]
    images = [[function(at, [('call_bare', to), ('ret',)]), *others] for at, to in ((0x1000, 0x1080), (0x1100, place))]
    same = rule(tmp_path, *map(in_order, images), pairs=[(0x1190, 0x1190)] + [(0x1080, 0x1080)] * (place != 0x1180))
    assert ask(same, 0x1000, 0x1100) == state


@pytest.mark.parametrize('callee,state', [(0x1080, MAPPED), (0x1190, CONFLICT), (None, UNMAPPED)],
                         ids=['same', 'other', 'unknown'])
def test_a_callee_that_only_the_call_row_names_is_judged(tmp_path, callee, state):
    """Ghidra can find out where `CALL RAX` goes, and then no operand has the reference."""
    others = [function(0x1080, FREE), function(0x1190, OTHER)]
    images = [[function(at, [('call_reg', 'RAX'), ('ret',)]), *others] for at in (0x1000, 0x1100)]
    for (first, *_), to in zip(images, (0x1080, callee), strict=True):
        first['calls'][0][1] = to
    same = rule(tmp_path, *map(in_order, images), pairs=[(at, at) for at in (0x1080, 0x1190)])
    assert ask(same, 0x1000, 0x1100) == state


def around(base: int, enclosed: list, into: int = 0) -> list[dict]:
    """A function whose body has two ranges, and between them another function, to which it jumps. Neither has a
    .pdata entry."""
    head = [('test_rr', 'ECX', 'ECX'), ('jcc', 'Z', base + 0x18), ('tail_call', base + 0x10 + into)]
    tail = [('mov_ri', 'EAX', 1), ('mov_ri', 'ECX', 2), ('mov_ri', 'EDX', 3), ('ret',)]
    first, second = function(base, head), function(base + 0x18, tail)
    size = len(first['raw']) // 2
    whole = first | {key: first[key] + second[key] for key in ('ranges', 'raw', 'text', 'calls')}
    whole['insns'] = first['insns'] + [[size + insn[0], *insn[1:]] for insn in second['insns']]
    whole['blocks'] = _blocks(base, [*assemble(base, head, {})[0], *assemble(base + 0x18, tail, {})[0]])
    return [whole, function(base + 0x10, enclosed)]


@pytest.mark.parametrize('into,state', [(0, MAPPED), (5, UNMAPPED)], ids=['entry', 'middle'])
def test_a_function_in_the_gap_of_another_one_is_no_part_of_it(tmp_path, into, state):
    """It lies at the same place in both builds, and nothing else compares its code."""
    old, same, changed = (around(base, code, into) for base, code in ((0x1000, FREE), (0x1100, FREE), (0x1100, OTHER)))
    assert ask(rule(tmp_path, old, same), 0x1000, 0x1100) == state
    assert ask(rule(tmp_path, old, changed), 0x1000, 0x1100) == UNMAPPED


def test_a_function_in_the_pdata_range_of_another_one_is_no_part_of_it(tmp_path):
    """The one .pdata entry covers the gap as well."""
    old, same, changed = (around(*each) for each in ((0x1000, FREE), (0x1100, FREE), (0x1100, OTHER)))
    document = json.dumps(json.loads(eh_json()) | {'v': 2, 'parts': [[0, 0x28]]})
    eh = {0x1000: document}, {0x1100: document}
    assert ask(rule(tmp_path, old, same, eh=eh), 0x1000, 0x1100) == MAPPED
    assert ask(rule(tmp_path, old, changed, eh=eh), 0x1000, 0x1100) == UNMAPPED


@pytest.mark.parametrize('enclosed,state', [(FREE, MAPPED), (OTHER, UNMAPPED)], ids=['same', 'other'])
def test_the_target_map_too_compares_a_function_in_the_gap(tmp_path, enclosed, state):
    """The rows pair the two outer functions only because of the call that is judged (05 s2.7 rule 5(i))."""
    images = [in_order([*around(base, FREE), *around(base + 0x40, OTHER),
                        function(0x1200, [('call', base + 0x40 * (code is OTHER)), ('ret',)])])
              for base, code in ((0x1000, FREE), (0x1100, enclosed))]
    readers = [build_reader(tmp_path, label, image, sha=sha)
               for label, image, sha in zip(('old', 'new'), images, (OLD_SHA, NEW_SHA), strict=True)]
    pair, caller = (0x1000, images[1][-1]['calls'][0][1]), (0x1200, 0x1200)
    targets = TargetMap(*readers, [pair, caller, (0x1010, 0x1110), (0x1050, 0x1150)], call_pairs={pair: caller})
    assert targets.function_state(*pair, caller) == state


def test_a_jump_to_a_function_stands_for_it(tmp_path):
    """One linker put a jump in front of the destructor. The rows pair the two copies crosswise, so they alone do
    not say that it is the same function (05 s2.7: two copies of the same code are `unmapped`)."""
    def copies(base):
        return [function(base + 0x40 * number, FREE) for number in range(2)]
    old = [*copies(0x1000), function(0x1200, [('jmp', 0x1000)], kind='thunk', thunk_target=0x1000)]
    same = rule(tmp_path, old, copies(0x1100), pairs=[(0x1000, 0x1140), (0x1040, 0x1100), (0x1200, 0x1140)])
    assert same.targets.function_state(0x1200, 0x1100) == UNMAPPED and ask(same, 0x1200, 0x1100) == MAPPED


def test_an_import_against_a_function_says_nothing(tmp_path):
    """Another way to link the runtime. The rows pair both with something else."""
    stub = function(0x1000, [('jmp_iat', SLOTS, 'a.dll!free')], kind='thunk',
                    imp={'dll': 'a.dll', 'name': 'free', 'ordinal': None})
    old, new = [stub, function(0x1040, FREE)], [function(0x1100, FREE), function(0x1140, FREE)]
    same = rule(tmp_path, old, new, pairs=[(0x1000, 0x1140), (0x1040, 0x1100)])
    assert same.targets.function_state(0x1000, 0x1100) == CONFLICT and ask(same, 0x1000, 0x1100) == UNMAPPED


def test_two_imports_with_one_name_are_the_same_function(tmp_path):
    """Whatever the stubs look like, and without a row."""
    jump, imported = ('jmp_iat', SLOTS, 'a.dll!free'), {'dll': 'a.dll', 'name': 'free', 'ordinal': None}
    old, new = (function(at, code, kind='thunk', imp=imported)
                for at, code in ((0x1000, [jump]), (0x1100, [('nop',), jump])))
    assert rule(tmp_path, [old], [new]).judge(0x1000, 0x1100, None) == MAPPED


def test_a_row_of_the_two_functions_shows_what_changed_in_them(tmp_path):
    """The one that names them is then no place to say it, also when a jump lies in between."""
    old = [function(0x1000, FREE), function(0x1040, [('jmp', 0x1000)], kind='thunk', thunk_target=0x1000)]
    same = rule(tmp_path, old, [function(0x1100, OTHER)], pairs=[(0x1000, 0x1100)])
    assert same.judge(0x1000, 0x1100, None) == same.judge(0x1040, 0x1100, None) == MAPPED


def test_equal_bytes_without_a_row_are_no_evidence(tmp_path):
    """They stand at the same address, and only what they lead to can have changed: the target map sees a
    function with other bytes there, and another import (05 s2.7 rule 5(iv), corrected 2026-12-31), but claims
    nothing. A row of two jumps to them says nothing about that either. In one run of the same file nothing
    can have changed."""
    def image(last):
        return [function(0x1000, calls(0x1040)), function(0x1040, last),
                function(0x1080, [('jmp', 0x1000)], kind='thunk', thunk_target=0x1000)]
    close, abort = (['call_iat', SLOTS, f'a.dll!{name}'] for name in ('close', 'abort'))
    for label, first, last, identical, known, state in (
            ('same', FREE, FREE, False, MAPPED, MAPPED), ('other', FREE, OTHER, False, UNMAPPED, UNMAPPED),
            ('import', [close, ('ret',)], [abort, ('ret',)], False, UNMAPPED, CONFLICT),
            ('one-file', FREE, FREE, True, MAPPED, MAPPED)):
        (tmp_path / label).mkdir()
        same = rule(tmp_path / label, image(first), image(last), pairs=[(0x1080, 0x1080)], identical=identical)
        for at in (0x1000, 0x1080):
            row = MAPPED if at == 0x1080 else known
            assert (same.targets.function_state(at, at), ask(same, at, at)) == (row, state), (label, at)
            assert same.judge(at, at, None) == (MAPPED if identical else (0x1000, 0x1000))


def test_equal_bytes_that_mean_something_else_are_other_code(tmp_path):
    """Only one build says that the operand is an address, so there is nothing to compare it with."""
    old, new = (function(0x1000, [('lea_g', 'RAX', 0x200), ('ret',)]) for _ in range(2))
    new['insns'][0][3] = 'f8ffc7ffffffff'
    new['insns'][0][4][1] = [0x4000, '000000ffffffff', [['scalar', 5]], []]
    same = rule(tmp_path, [old], [new])
    assert same.targets.function_state(0x1000, 0x1000) == MAPPED and ask(same, 0x1000, 0x1000) == UNMAPPED


def test_every_function_of_the_chain_is_judged_with_its_own_tables(tmp_path):
    """`x` are the tables of the function that is asked for. What others name is compared as well, but not
    twice for the function that they belong to."""
    images = [[function(base, [('call', base + 0x40), ('call', base + 0x80), ('ret',)]), function(base + 0x40, FREE),
               function(base + 0x80, FREE), *(function(base + 0xc0 + 0x20 * k, [('mov_ri', 'EAX', 5), ('ret',)])
                                              for k in range(2))] for base in (0x1000, 0x1200)]

    def tables(names, *found):
        return Unwinding(names, lambda: found)
    funclet = (0x10c0, 0x12c0)
    for label, found, state in (
            ('none', {}, MAPPED), ('own', {0: tables('x', CONFLICT)}, MAPPED),
            ('unknown', {0x80: None}, UNMAPPED), ('nested', {0x40: tables('y', MAPPED)}, MAPPED),
            ('other', {0x40: tables('y', MAPPED, CONFLICT, UNMAPPED)}, CONFLICT),
            ('open', {0x40: tables('y', MAPPED, UNMAPPED)}, UNMAPPED),
            ('asker', {0x40: tables('x', CONFLICT)}, CONFLICT),
            ('of-the-caller', {0: tables('y', MAPPED), 0x40: tables('y', CONFLICT)}, MAPPED),
            ('funclet', {0x40: tables('y', funclet), 0xc0: tables('y', funclet)}, MAPPED),
            ('foreign', {0x40: tables('y', funclet), 0xc0: tables('z', CONFLICT)}, CONFLICT),
            ('cycle', {0x40: tables('y', funclet), 0xc0: tables('z', (0x1040, 0x1240))}, UNMAPPED)):
        (tmp_path / label).mkdir()
        same = rule(tmp_path / label, *images,
                    unwinding=lambda old, new, found=found: found.get(old.rva - 0x1000, Unwinding()))
        assert ask(same, 0x1000, 0x1200, 'x') == state, label


def test_an_answer_holds_for_its_depth_and_its_tables_only(tmp_path):
    """The same two functions are asked about from other places, with other tables."""
    images = [[function(base + 0x20 * k, [('call', base + 0x20 * (k + 1)), ('ret',)]) for k in range(MAX_NESTED + 1)]
              + [function(base + 0x20 * (MAX_NESTED + 1), FREE)] for base in (0x1000, 0x1200)]
    same = rule(tmp_path, *images, unwinding=lambda old, new: Unwinding('x', lambda: (CONFLICT,))
                if old.rva == images[0][-1]['rva'] else Unwinding())
    first, second, *_, last = zip(*([record['rva'] for record in image] for image in images), strict=True)
    assert [ask(same, *each, 'x') for each in (first, second, last)] == [UNMAPPED, CONFLICT, MAPPED]
    assert ask(same, *last, 'z') == CONFLICT


@pytest.mark.parametrize('order', ['xz', 'zx'])
def test_an_answer_does_not_depend_on_the_questions_before_it(tmp_path, order):
    """A handler that shares the tables of the function that leads to it (form 3) is asked about without them,
    and the same handler with its own tables is another question."""
    images = [[function(base, [('call', base + 0x40), ('ret',)]), function(base + 0x40, FREE)]
              for base in (0x1000, 0x1200)]
    same = rule(tmp_path, *images, unwinding=lambda old, new: Unwinding('x', lambda: (CONFLICT,))
                if old.rva == 0x1000 else Unwinding())
    assert {names: ask(same, 0x1000, 0x1200, names) for names in order} == {'x': MAPPED, 'z': CONFLICT}


def test_two_tables_are_one_when_they_name_the_same_addresses():
    """Then what they name is compared once. An object that they destroy belongs to it."""
    def tables(targets, data):
        return _Cxx(3, 'aa', 'bb', targets, [], data)
    one, moved = tables([0x1000], [0x4000]), tables([0x1100], [0x4100])
    assert _names(one, moved) == _names(tables([0x1000], [0x4000]), moved) != ''
    assert _names(tables([], []), tables([], [])) == _names(None, None) == ''
    assert len({_names(one, moved), _names(tables([0x1000], [0x4010]), moved), _names(one, tables([0x1100], [])),
                _names(tables([0x1010], [0x4000]), moved), _names(one, tables([0x1110], [0x4100]))}) == 5


WIDE = {'parts': {'parts': [[0, 0x10], *([0x10000 + 16 * number, 8] for number in range(1500))]},
        'types': {'cxx': {'form': 3, 'tables': 'a' * 32, 'places': 'b' * 32, 'targets': [], 'data': [],
                          'types': ['t' + 'c' * 32] * 400}}}


def wide(tmp_path, kind: str, count: int) -> tuple[SameCode, list[tuple[int, int]]]:
    """Leaf functions that all look alike, each with an `eh` document that is almost as long as it may be."""
    document = json.dumps(json.loads(eh_json()) | {'v': 2} | WIDE[kind], separators=(',', ':'))
    assert MAX_EH_BYTES - 0x1000 < len(document) <= MAX_EH_BYTES
    places = [[base + 0x10 * number for number in range(count)] for base in (0x1000, 0x1004)]
    readers = [build_reader(tmp_path, label, [function(at, [('mov_ri', 'EAX', 5), ('ret',)]) for at in image],
                            sha=sha, eh=dict.fromkeys(image, document))
               for label, image, sha in zip(('old', 'new'), places, (OLD_SHA, NEW_SHA), strict=True)]
    return _same_code(TargetMap(*readers, ())), list(product(*places))


@pytest.mark.parametrize('kind', WIDE)
def test_what_is_kept_of_a_pair_does_not_grow_with_its_exception_data(tmp_path, kind):
    """2.3 MB of an image that was made for it took more than 4 GB."""
    same, pairs = wide(tmp_path, kind, 12)
    same.targets.function_state(*pairs[0])
    tracemalloc.start()
    try:
        assert {ask(same, *pair) for pair in pairs} == {MAPPED}
        gc.collect()
        kept = tracemalloc.get_traced_memory()[0]
    finally:
        tracemalloc.stop()
    assert kept < 24 * 300_000 + len(pairs) * 2000       # the parts of 24 functions, and the answers


@pytest.mark.parametrize('kind', WIDE)
def test_the_exception_data_count_as_work(tmp_path, monkeypatch, kind):
    """Behind the limit nothing is read and nothing is kept."""
    monkeypatch.setattr(samecode, 'MAX_WORK', 5000)
    same, pairs = wide(tmp_path, kind, 12)
    found = [ask(same, *pair) for pair in pairs]
    assert found == sorted(found) and 0 < found.count(MAPPED) < 20
    kept, read = len(same._functions), []
    monkeypatch.setattr(IrReader, 'instructions', lambda self, fid: read.append(fid) or [])
    assert ask(same, *pairs[0]) == MAPPED and ask(same, *pairs[-1]) == UNMAPPED
    assert not read and len(same._functions) == kept < 20


def test_each_pair_is_compared_once_at_every_depth(tmp_path, monkeypatch):
    """Every function calls all functions of the next depth, so there are 6 ** 4 ways through them."""
    width, base = 6, {}

    def place(side, depth, number):
        return base[side] + 0x40 * (width * depth + number)
    base |= {0: 0x1000, 1: 0x1100}
    images = [[function(place(side, depth, number), [
        *[('call', place(side, depth + 1, k)) for k in range(width) if depth < MAX_NESTED], ('ret',)])
        for depth in range(MAX_NESTED + 1) for number in range(width)] for side in (0, 1)]
    same = rule(tmp_path, *images)
    read, plain = [], IrReader.refs
    monkeypatch.setattr(IrReader, 'refs', lambda self, fid: read.append(fid) or plain(self, fid))
    assert {ask(same, place(0, 0, a), place(1, 0, b)) for a in range(width)
            for b in range(width)} == {MAPPED}
    # every pair of the first depth, and behind it the functions with the same number
    assert len(read) == 2 * (width * width + MAX_NESTED * width)
