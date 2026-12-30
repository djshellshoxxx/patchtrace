"""The exception tables of Microsoft C++ functions take part in EH-EQ (SPEC-31 03 s12.6, 05 s2.5).

`__CxxFrameHandler3` and `__CxxFrameHandler4` get the address of a FuncInfo. EH-EQ compared only the handler,
so another `catch` type, another `try` range or another destructor in an unwind map was proved `unchanged`:
clang 18 (x86_64-pc-windows-msvc, -O2) made such pairs of the first two kinds. The images here are hand-built
(`unified_cxx_builder`)."""
from __future__ import annotations

import dataclasses
import json
import random
import struct
from collections import Counter

import pytest
from test_unified_catch_types import table as lsda
from test_unified_catch_types import uleb
from test_unified_uncovered_code import compare
from unified_cxx_builder import (
    AFTER_RISKY,
    AFTER_SAFE,
    BODIES,
    DATA_RVA,
    END,
    FRAME,
    MAGIC,
    XDATA,
    Catch,
    Image,
    Table,
    form3,
    form4,
)
from unified_facts_builder import assemble

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.unified.facts.datamap import TargetMap
from patchtrace.unified.facts.eh import eh_state
from patchtrace.unified.facts.fnview import load_view
from patchtrace.unified.ir.cxxeh import Unread
from patchtrace.unified.ir.pe_tables import read_pe_tables
from patchtrace.unified.limits import UnifiedError
from patchtrace.unified.read_model import is_collapsed
from patchtrace.unified.read_text import EH_REASON_TEXT

FORMS = pytest.mark.parametrize('form', [3, 4])


def guarded(at, *, code: str = 'catch', kind: str | None = 'int', clean: str = 'clean',
            first: int = AFTER_SAFE, **changes) -> Table:
    """`A a; safe(); try { risky(); } catch (int) { return -5; } return 1;`: state 0 has the object, 1 is the
    `try` block and 2 its handler."""
    handler = Catch(at[code], at[kind] if kind else 0, 0 if kind else 0x40)
    begin = at['parse']
    return Table(**{'actions': [(-1, at[clean]), (0, 0), (0, 0)], 'tries': [(1, 1, 2, [handler])],
                    'ranges': [(begin, -1), (begin + first, 1), (begin + AFTER_RISKY, 0)], **changes})


def parse_with(**changes):
    return lambda at: {'parse': guarded(at, **changes)}


def assert_proved(r) -> None:
    assert (r.facts.eh, r.facts.verdict, r.facts.proof) in (('equal', 'unchanged', 'UNCH/1'),
                                                            ('equal', 'cosmetic', 'COS-ADDR/1'))


def assert_changed(r) -> None:
    assert (r.facts.eh, r.facts.verdict, r.facts.proof) == ('differs', 'review', None)
    assert 'eh' in r.row.change_classes
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)


def assert_open(r) -> None:
    """No proof, and no claim that the exception data changed. The row says why."""
    assert (r.facts.eh, r.facts.proof) == ('unavailable', None) and 'eh' not in r.row.change_classes
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)
    reasons = [text for slug, text in EH_REASON_TEXT.items() if slug in r.facts.limits_hit]
    assert reasons and all(text in r.limits for text in ('It is not known whether the exception', *reasons))


def pair(tmp_path, old, new, *, older: dict | None = None, newer: dict | None = None, **both):
    return compare(tmp_path, Image(tmp_path, 'old', old, **both, **(older or {})),
                   Image(tmp_path, 'new', new, stamp=1, **both, **(newer or {})))


def raw(data: bytes):
    return lambda at: {'parse': data}


@FORMS
@pytest.mark.parametrize('moved', [{}, {'shift': 0x100}, {'data_shift': 0x40},
                                   {'shift': 0x80, 'data_shift': 0x60}], ids=['same', 'code', 'data', 'both'])
def test_an_equal_table_that_moved_keeps_the_proof(tmp_path, form, moved):
    assert_proved(pair(tmp_path, parse_with(), parse_with(), form=form, newer=moved))


@FORMS
def test_another_catch_type_is_a_change(tmp_path, form):
    """`catch (int)` became `catch (unsigned)`. The descriptor lies at the same address."""
    assert_changed(pair(tmp_path, parse_with(), parse_with(), form=form, newer={'types': {'int': b'.I'}}))


@FORMS
def test_a_try_block_that_covers_another_call_is_a_change(tmp_path, form):
    """`safe(); try { risky(); } ..` became `try { safe(); risky(); } ..`. The code is the same."""
    assert_changed(pair(tmp_path, parse_with(), parse_with(first=4), form=form))


@FORMS
def test_another_cleanup_is_a_change(tmp_path, form):
    """The object on the stack got another destructor, which the function itself never calls."""
    assert_changed(pair(tmp_path, parse_with(), parse_with(clean='clean_2'), form=form))


@FORMS
def test_another_handler_block_is_a_change(tmp_path, form):
    assert_changed(pair(tmp_path, parse_with(), parse_with(code='catch_2'), form=form))


# --- every field --------------------------------------------------------------------------------------------

def two_types(at, *kinds: str, **changes) -> Table:
    """One `try` block with a handler per type."""
    return guarded(at, tries=[(1, 1, 2, [Catch(at[code], at[kind]) for code, kind in
                                         zip(('catch', 'catch_2'), kinds, strict=True)])], **changes)


CHANGES = {
    'noexcept': lambda at, form: guarded(at, flags=5, header=0x60),
    'by-reference': lambda at, form: guarded(at, tries=[(1, 1, 2, [Catch(at['catch'], at['int'], 8)])]),
    'catch-all': lambda at, form: guarded(at, kind=None),
    'two-handlers': lambda at, form: two_types(at, 'int', 'long'),
    'place-of-the-object': lambda at, form: guarded(
        at, tries=[(1, 1, 2, [Catch(at['catch'], at['int'], place=0x24)])]),
    'no-cleanup': lambda at, form: guarded(at, actions=[(-1, 0), (0, 0), (0, 0)]),
    'order-of-states': lambda at, form: guarded(at, actions=[(-1, at['clean']), (-1, 0), (0, 0)]),
    'states-in-the-try-block': lambda at, form: guarded(
        at, tries=[(0, 1, 2, [Catch(at['catch'], at['int'])])]),
    'a-range-more': lambda at, form: guarded(at, ranges=[
        (at['parse'] + offset, state)
        for offset, state in ((0, -1), (4, 0), (AFTER_SAFE, 1), (AFTER_RISKY, 0))]),
    'frame': lambda at, form: guarded(at, frame=0x28, header=0x21 if form == 4 else 0x20),
    'where-to-go-on': lambda at, form: guarded(at, tries=[(1, 1, 2, [Catch(
        at['catch'], at['int'], resumes=(0x13,), frame=0x38 if form == 4 else 0x40)])]),
    'a-destructor-with-its-object': lambda at, form: guarded(
        at, actions=[(-1, at['clean'], 1, 0x20) if form == 4 else (0, at['clean']), (0, 0), (0, 0)]),
}


@FORMS
@pytest.mark.parametrize('name', CHANGES)
def test_every_field_of_the_tables_takes_part(tmp_path, form, name):
    types = {'int': b'.H', 'long': b'.J'}
    assert_changed(pair(tmp_path, parse_with(), lambda at: {'parse': CHANGES[name](at, form)}, form=form,
                        types=types))


@FORMS
def test_the_order_of_two_handlers_is_part_of_the_table(tmp_path, form):
    """The first handler that fits runs. Both images name the same types and handlers."""
    types = {'int': b'.H', 'base': b'.?AVBase@@'}
    assert_changed(pair(tmp_path, lambda at: {'parse': two_types(at, 'int', 'base')},
                        lambda at: {'parse': two_types(at, 'base', 'int')}, form=form, types=types))


@FORMS
def test_a_type_that_nothing_names_blocks_the_proof(tmp_path, form):
    """No descriptor lies there, so nothing shows that both builds mean the same type."""
    assert_open(pair(tmp_path, parse_with(kind='nowhere'), parse_with(kind='nowhere'), form=form))


@FORMS
def test_the_number_of_an_unnamed_namespace_is_no_change_and_no_proof(tmp_path, form):
    old, new, other = b'.?AVErr@?A0x1cfc6c1c@@', b'.?AVErr@?A0x2b00aa01@@', b'.?AVBad@?A0x1cfc6c1c@@'
    for label, name, check in (('same', old, assert_proved), ('number', new, assert_open),
                               ('name', other, assert_changed)):
        (tmp_path / label).mkdir()
        check(pair(tmp_path / label, parse_with(), parse_with(), form=form, older={'types': {'int': old}},
                   newer={'types': {'int': name}}))


@FORMS
def test_a_handler_that_is_in_no_ir_blocks_the_proof(tmp_path, form):
    """A small destructor has no .pdata entry, so the analysis can miss it. Nothing compared its code."""
    table = parse_with(clean='free_a')
    assert_open(pair(tmp_path, table, table, form=form, hidden=('free_a',)))


# --- cleanups that are only a jump --------------------------------------------------------------------------

def stub(at, place: bytes, target: str, *, extra: str = 'stub') -> bytes:
    return place + b'\xe9' + (at[target] - at[extra] - len(place) - 5).to_bytes(4, 'little', signed=True)


STUB = b'\x48\x8b\x8a\x40\x00\x00\x00\x48\x83\xc1\x10'          # mov rcx,[rdx+40h]; add rcx,10h


def with_stub(place: bytes = STUB, target: str = 'free_a', **options) -> dict:
    return {'code': {'stub': lambda at: stub(at, place, target)}, **options}


@FORMS
@pytest.mark.parametrize('change,check', [
    ({}, assert_proved), ({'shift': 0x100}, assert_proved), ({'target': 'free_b'}, assert_changed),
    ({'place': STUB[:-1] + b'\x18'}, assert_changed)],
    ids=['same', 'moved', 'other-destructor', 'other-object'])
def test_a_cleanup_that_jumps_to_the_destructor_stands_for_it(tmp_path, form, change, check):
    """MSVC makes such code without a .pdata entry: it computes the address of the object and jumps."""
    check(pair(tmp_path, parse_with(clean='stub'), parse_with(clean='stub'), form=form, older=with_stub(),
               newer=with_stub(**change)))


@FORMS
def test_the_destructor_of_a_static_object(tmp_path, form):
    """`lea rcx,[object]; jmp destructor`. Nothing else refers to the object, so nothing shows what it is."""
    def static(at):
        return b'\x48\x8d\x0d' + (at['cookie'] - at['stub'] - 7).to_bytes(4, 'little', signed=True)
    code = {'code': {'stub': lambda at: stub(at, static(at), 'free_a')}}
    r = pair(tmp_path, parse_with(clean='stub'), parse_with(clean='stub'), form=form, older=code,
             newer={**code, 'data_shift': 0x40})
    assert_open(r)


# --- code that changed, handlers that look alike ------------------------------------------------------------

@FORMS
def test_the_places_of_another_body_say_nothing(tmp_path, form):
    """The offsets in the tables follow the code. A row with changed code claims no changed exception data."""
    items = [*BODIES['parse'][:3], ('mov_ri', 'EAX', 2), *BODIES['parse'][4:]]
    r = pair(tmp_path, parse_with(), parse_with(), form=form, newer={'extra': {'parse': items}})
    assert (r.facts.eh, r.facts.proof) == ('unavailable', None) and 'eh' not in r.row.change_classes
    assert 'constant' in r.row.change_classes


TWINS = {'clean': BODIES['clean'], 'twin': BODIES['clean'],
         'late': BODIES['clean_2'], 'later': BODIES['clean_2']}


@FORMS
@pytest.mark.parametrize('second,check', [('twin', assert_proved), ('late', assert_changed)],
                         ids=['twin', 'other'])
def test_cleanups_that_look_alike_are_judged_by_their_code(tmp_path, form, second, check):
    """Nothing tells which of two equal cleanups is which. Running the one or the other is the same."""
    def table(name):
        return lambda at: {'parse': guarded(at, actions=[(-1, at['clean']), (0, at[name]), (0, 0)])}
    check(pair(tmp_path, table('twin'), table(second), form=form, extra=TWINS, newer={'shift': 0x40}))


def test_each_pair_of_handlers_is_compared_once(tmp_path, monkeypatch):
    """The handlers of a function have documents with the same tables, so a function with 1,000 of them asked
    1,000 times about each. The work counts for the deadline of the run."""
    from patchtrace.unified.facts import eh
    image = Image(tmp_path, 'k', lambda at: {'parse': guarded(at, actions=[(-1, at['clean']), (0, at['twin']),
                                                                           (0, 0)])}, extra=TWINS)
    other = Image(tmp_path, 'm', lambda at: {'parse': guarded(at, actions=[(-1, at['twin']), (0, at['clean']),
                                                                           (0, 0)])}, extra=TWINS, stamp=1)
    views = [load_view(side.reader, name, side.reader.functions.rva_to_fid[side.at['parse']])
             for side, name in ((image, 'older'), (other, 'newer'))]
    targets = TargetMap(image.reader, other.reader, [(rva, rva) for rva in image.reader.functions.rva])
    parsed, plain = [], eh._parse
    monkeypatch.setattr(eh, '_parse', lambda text: parsed.append(text) or plain(text))
    used = targets.budget.used
    assert [eh_state(*views, targets) for _ in range(50)] == ['equal'] * 50
    assert len(parsed) == 2 * 50 + 2 * 2 and targets.budget.used - used >= 50 * 3


# --- functions in several parts ------------------------------------------------------------------------------

HOT = [('sub_rsp', 0x28), ('cmp_ri', 'ECX', 1), ('far_jcc', 'Z', 'cold'), ('call', 'risky'),
       ('mov_ri', 'EAX', 1), ('add_rsp', 0x28), ('ret',)]
COLD = [('mov_ri', 'ECX', 99), ('call', 'safe'), ('mov_ri', 'ECX', 98), ('call', 'risky'),
        *[('mov_ri', 'EDX', number) for number in range(12)], ('far_jmp', 'goes_on')]
TRY, BACK = 13, 18                              # offsets in `HOT`: the call, and what follows it
SPLIT = {'extra': {'parse': HOT, 'cold': COLD}, 'parts': {'cold': 'parse'}, 'goes_on': BACK}
APART = pytest.mark.parametrize('moved,apart', [({'ahead': {'cold': 0x40}}, 0x40), ({'shift': 0x40}, 0), (
    {'shift': 0x30, 'ahead': {'cold': 0x80}}, 0x80)], ids=['only-the-distance', 'as-a-whole', 'both'])


def split_table(form, *, first: int = 0, end: int = 20, resumes: tuple = (), filter_name: str | None = None):
    """The `try` block holds the call in the first part and the bytes from `first` to `end` of the other one."""
    def table(at):
        begin, cold = at['parse'], at['cold']
        if form == 'scopes':
            code = at[filter_name] if filter_name else 1
            return {'parse': struct.pack('<9I', 2, begin + TRY, begin + BACK, code, cold + 5,
                                         cold + first, cold + end, 1, begin + BACK)}
        handler = Catch(at['catch'], at['int'], resumes=tuple(at[name] + offset - begin
                                                              for name, offset in resumes))
        return {'parse': guarded(at, tries=[(1, 1, 2, [handler])], ranges=sorted([
            (begin, -1), (begin + TRY, 1), (begin + BACK, 0), (at['clean'], -1), (cold, 0), (cold + first, 1),
            (cold + end, 0)] if form == 3 else [
            (begin, -1), (begin + TRY, 1), (begin + BACK, 0), (cold + first + 1, 1), (cold + end, 0)]))}
    return table


EVERY_FORM = pytest.mark.parametrize('form', [3, 4, 'scopes'])


def split_pair(tmp_path, form, old, new, **options):
    return pair(tmp_path, old, new, form=3 if form == 'scopes' else form, **{**SPLIT, **options})


@EVERY_FORM
@APART
def test_a_part_that_moved_away_from_the_entry_keeps_the_proof(tmp_path, form, moved, apart):
    """Hot and cold code of a function lie apart, with chained .pdata entries. When a function between them
    grows, only the distance changes."""
    table = split_table(form, first=5, resumes=(('cold', 10),) if form == 4 else ())
    old, new = Image(tmp_path, 'k', table, **SPLIT), Image(tmp_path, 'm', table, **SPLIT, **moved)
    assert (new.at['cold'] - new.at['parse']) - (old.at['cold'] - old.at['parse']) == apart
    r = split_pair(tmp_path, form, table, table, newer=moved)
    assert_proved(r)
    assert r.facts.targets[1:] == (0, 0)


@EVERY_FORM
@APART
@pytest.mark.parametrize('change', [{'end': 10}, {'first': 10}], ids=['end', 'begin'])
def test_another_range_inside_the_moved_part_is_a_change(tmp_path, form, moved, apart, change):
    """The `try` block of the cold part covers other calls. The code is the same."""
    assert_changed(split_pair(tmp_path, form, split_table(form, first=5), split_table(form, **{'first': 5, **change}),
                              newer=moved))


@APART
def test_another_place_to_go_on_in_the_moved_part_is_a_change(tmp_path, moved, apart):
    old, new = (split_table(4, resumes=(('cold', place),)) for place in (10, 15))
    assert_changed(split_pair(tmp_path, 4, old, new, newer=moved))


def test_a_filter_between_the_parts_is_no_part_of_the_function(tmp_path):
    """All parts together are longer than the way to the filter, which is a function of its own. It moved."""
    table = split_table('scopes', filter_name='catch')
    assert_proved(split_pair(tmp_path, 'scopes', table, table, newer={'ahead': {'catch': 0x10}}))
    (tmp_path / 'other').mkdir()
    assert_changed(split_pair(tmp_path / 'other', 'scopes', table, split_table('scopes', filter_name='catch_2'),
                              newer={'ahead': {'catch': 0x10}}))


@pytest.mark.parametrize('target,check', [('cold', assert_proved), ('goes_on', assert_open)],
                         ids=['same', 'other'])
@APART
def test_handlers_that_look_alike_go_on_in_the_moved_part(tmp_path, moved, apart, target, check):
    """Nothing tells which of two equal handlers is which, so their code decides. Both return a place in the
    cold part of the function under judgment."""
    def table(*names):
        return lambda at: {'parse': guarded(at, tries=[(1, 1, 2, [Catch(at[name]) for name in names])])}

    def code(place):
        items = [('sub_rsp', 0x28), ('lea_g', 'RAX', place), ('add_rsp', 0x28), ('ret',)]
        return {'extra': {'catch': items, 'twin': items, **SPLIT['extra']}}
    check(pair(tmp_path, table('catch', 'twin'), table('twin', 'catch'), parts=SPLIT['parts'], goes_on=BACK,
               older=code('cold'), newer={**moved, **code(target)}))


@FORMS
@pytest.mark.parametrize('goes_on,other,check', [
    (AFTER_RISKY, AFTER_RISKY, assert_proved), (END, END, assert_proved), (END, END + 2, assert_open),
    (END + 3, END + 3, assert_open)], ids=['in-the-body', 'behind-the-body', 'other-place', 'outside'])
def test_a_handler_goes_on_in_code_that_only_a_handler_reaches(tmp_path, form, goes_on, other, check):
    """The analysis does not see that code, so it lies behind the analysed body, but inside the .pdata range
    of the function. Nothing tells which of the two equal handlers is which."""
    def table(*names):
        return lambda at: {'parse': guarded(at, tries=[(1, 1, 2, [Catch(at[name]) for name in names])])}
    items = [('sub_rsp', 0x28), ('lea_g', 'RAX', 'goes_on'), ('add_rsp', 0x28), ('ret',)]
    r = pair(tmp_path, table('catch', 'twin'), table('twin', 'catch'), form=form, after={'parse': b'\x31\xc0\xc3'},
             extra={'catch': items, 'twin': items}, older={'goes_on': goes_on},
             newer={'goes_on': other, 'shift': 0x40})
    check(r)
    assert '3 bytes in this function' in r.limits


def test_the_extent_of_a_function_is_that_of_its_pdata_entry(tmp_path):
    """Not that of the analysed body, which stands in only where there is no entry."""
    image = Image(tmp_path, 'k', parse_with(), after={'parse': b'\x31\xc0\xc3'})
    functions = image.reader.functions
    places = {}
    for name in ('parse', 'free_a'):
        view = load_view(image.reader, 'older', functions.rva_to_fid[image.at[name]])
        places[name] = [view.places.inside(view.rva + view.size + more) for more in (-1, 0, 2, 3)]
        assert view.places.sizes == []
    assert places == {'parse': [True, True, True, False], 'free_a': [True, False, False, False]}
    assert json.loads(image.eh())['parts'] == [[0, END + 3]] and image.eh('free_a') is None


@pytest.mark.parametrize('called,check', [('free_b', assert_proved), ('free_a', assert_changed)],
                         ids=['same', 'other'])
def test_cleanups_that_look_alike_can_have_parts_too(tmp_path, called, check):
    """Each one jumps to its own cold part, which moved away from it."""
    def table(first, second):
        return lambda at: {'parse': guarded(at, actions=[(-1, at[first]), (0, at[second]), (0, 0)])}

    def code(name):
        hot = [('sub_rsp', 0x28), ('cmp_ri', 'ECX', 1), ('call', 'free_a'), ('add_rsp', 0x28), ('ret',)]
        cold = [('call', name), ('add_rsp', 0x28), ('ret',)]
        return {'extra': {body: [*hot[:2], ('far_jcc', 'Z', f'cold_{body}'), *hot[2:]] for body in ('clean', 'twin')}
                | {'cold_clean': cold, 'cold_twin': cold}}
    check(pair(tmp_path, table('clean', 'twin'), table('twin', 'clean'), older=code('free_b'),
               newer={'ahead': {'cold_clean': 0x40}, **code(called)},
               parts={'cold_clean': 'clean', 'cold_twin': 'twin'}))


def test_a_place_in_a_part_says_nothing_when_the_code_was_divided_in_another_way(tmp_path):
    """Both builds of the cleanup hold the same instructions and jump to the start of its second part. The new
    linker put one more block there, so it now skips the call."""
    def table(first, second):
        return lambda at: {'parse': guarded(at, actions=[(-1, at[first]), (0, at[second]), (0, 0)])}

    def code(block: list, hot_has_it: bool):
        cold, out = [('call', 'free_b'), ('add_rsp', 0x28), ('ret',)], {}
        for body in ('clean', 'twin'):
            hot = [('sub_rsp', 0x28), ('cmp_ri', 'ECX', 1), ('far_jcc', 'Z', f'cold_{body}'), ('add_rsp', 0x28), ('ret',)]
            out |= {body: [*hot, *block] if hot_has_it else hot, f'cold_{body}': cold if hot_has_it else [*block, *cold]}
        return {'extra': out}
    block = [('mov_ri', 'EAX', 7), ('add_rsp', 0x28), ('ret',)]
    parts = {'cold_clean': 'clean', 'cold_twin': 'twin'}
    assert_open(pair(tmp_path, table('clean', 'twin'), table('twin', 'clean'), older=code(block, True),
                     newer=code(block, False), parts=parts))


@pytest.mark.parametrize('moved,reach,check', [
    ({'shift': 0x40}, True, assert_proved), ({'shift': 0x40}, False, assert_proved),
    ({'ahead': {'cold': 0x40}}, False, assert_proved), ({'ahead': {'cold': 0x40}}, True, assert_open)],
    ids=['as-a-whole', 'as-a-whole-entry-part', 'entry-part', 'apart'])
def test_a_gcc_table_counts_from_the_entry(tmp_path, moved, reach, check):
    """Its call sites are offsets from the entry. Equal ones name other code when they lie behind the first
    part and the rest moved."""
    sites = bytes([TRY, 5, BACK, 1]) + (uleb(0x240) + bytes([5, BACK, 1]) if reach else b'')
    table = raw(lsda(None, sites=sites))
    image = Image(tmp_path, 'k', table, **SPLIT)
    assert image.at['cold'] - image.at['parse'] == 0x240 and 'lsda' in json.loads(image.eh())
    check(split_pair(tmp_path, 3, table, table, newer=moved))


@APART
def test_code_outside_the_body_can_lead_into_another_part(tmp_path, moved, apart):
    """Equal bytes that jump from one part to another one lead elsewhere when the distance changes. They are
    not decoded, so there is no proof then, and the row says why."""
    r = split_pair(tmp_path, 3, split_table(3), split_table(3), after={'parse': b'\x31\xc0\xc3'}, newer=moved)
    assert r.facts.eh == 'equal' and (r.facts.proof is None) is bool(apart)
    assert ('uncovered-targets' if apart else 'uncovered-equal') in r.facts.limits_hit
    assert '3 bytes in this function' in r.limits


# --- the data of other handlers -----------------------------------------------------------------------------

COOKIE = [('sub_rsp', 0x28), ('load_cookie', 'cookie'), ('xor_cookie',), *BODIES['parse'][1:]]
GS = {'extra': {'parse': COOKIE}}


def word(value: int, size: int = 4) -> bytes:
    return value.to_bytes(4, 'little').ljust(size, b'\0')


def test_the_place_of_the_stack_cookie_is_read(tmp_path):
    """`__GSHandlerCheck`: the data are one dword."""
    image = Image(tmp_path, 'k', raw(word(0x20)), **GS)
    assert json.loads(image.eh())['word'] == 0x20
    r = pair(tmp_path, raw(word(0x20)), raw(word(0x20)), newer={'shift': 0x40}, **GS)
    assert r.facts.eh == 'equal'            # no proof: one function alone uses the cookie, which nothing maps


@FORMS
@pytest.mark.parametrize('tail,held', [
    (word(0x23), 0x23), (word(0x21), 0x21), (word(0x20), None), (word(0x101), None)],
    ids=['both', 'exceptions', 'no-flag', 'outside-the-frame'])
def test_the_cookie_behind_the_tables(tmp_path, form, tail, held):
    """`__GSHandlerCheck_EH` and `__GSHandlerCheck_EH4`: the address of the tables, then the cookie."""
    def table(at):
        begin = at['parse'] + 10                    # the code that sets up the cookie
        return {'parse': guarded(at, ranges=[(begin - 10, -1), (begin + AFTER_SAFE, 1),
                                             (begin + AFTER_RISKY, 0)])}
    image = Image(tmp_path, 'k', table, form=form, tail={'parse': tail}, **GS)
    found = json.loads(image.eh())
    assert found.get('word') == held and found['cxx']['form'] == (MAGIC if form == 3 else 4)
    assert found.get('data') == ('unknown' if held is None else None)
    same = pair(tmp_path, table, table, form=form, tail={'parse': tail}, **GS)
    assert same.facts.eh == ('unavailable' if held is None else 'equal')
    (tmp_path / 'other').mkdir()
    r = pair(tmp_path / 'other', table, table, form=form, older={'tail': {'parse': tail}},
             newer={'tail': {'parse': word(0x13)}}, **GS)
    assert_open(r)


WITH_RBP = bytes.fromhex('090225 09030442')     # sub rsp,28h; lea rbp,[rsp+20h]


@pytest.mark.parametrize('register,frame,held', [
    ('RSP', FRAME, 0x23), ('RBP', WITH_RBP, 0x23), ('RBP', FRAME, None),
    ('RBP', bytes.fromhex('090223 09030442'), None)],
    ids=['rsp', 'rbp', 'no-frame-register', 'rbx-is-the-frame-register'])
@pytest.mark.parametrize('form', [3, 4, 'scopes'])
def test_the_cookie_of_a_frame_with_a_register(tmp_path, form, register, frame, held):
    """A function with `_alloca` keeps its frame in RBP, and MSVC mixes that into the cookie."""
    body = [*COOKIE[:2], ('xor_cookie', register), *COOKIE[3:]]

    def table(at):
        begin = at['parse'] + 10
        if form == 'scopes':
            return {'parse': struct.pack('<5I', 1, begin + 4, begin + AFTER_RISKY, 1, begin + AFTER_RISKY)}
        return {'parse': guarded(at, ranges=[(begin - 10, -1), (begin + AFTER_SAFE, 1), (begin + AFTER_RISKY, 0)])}
    options = {'form': 4 if form == 4 else 3, 'extra': {'parse': body}, 'tail': {'parse': word(0x23)},
               'frames': {'parse': frame}}
    document = json.loads(Image(tmp_path, 'k', table, **options).eh())
    assert document.get('word') == held and document.get('data') == ('unknown' if held is None else None)
    r = pair(tmp_path, table, table, newer={'shift': 0x40}, **options)
    assert r.facts.eh == ('unavailable' if held is None else 'equal')


def scope_table(filter_name: str, count: int, odd) -> object:
    """`count` scope records of the function, of which `odd` changes the last one."""
    def data(at):
        begin = at['parse']
        records = [[begin + 10, begin + 15, at[filter_name], begin + END], *(
            [begin + 10, begin + 15, 1, begin + END] for _ in range(count - 1))]
        records[-1] = [value + begin if value else 0 for value in odd] if odd else records[-1]
        table = b''.join(struct.pack('<4I', *record) for record in records)
        return {'parse': word(count) + table + word(0x21)}
    return data


@pytest.mark.parametrize('count', [7, 8, 16])
@pytest.mark.parametrize('odd', [(12, 12, 0, END), (0x400, 0x410, 0, END), (10, 15, 0, 0x400)],
                         ids=['empty', 'elsewhere', 'target-elsewhere'])
def test_the_count_of_a_scope_table_is_no_cookie(tmp_path, count, odd):
    """`__GSHandlerCheck_SEH` with a record that does not fit the function. A count that is a multiple of 8
    reads like the place of a cookie, and another filter function was proved `unchanged`."""
    old, new = scope_table('catch', count, odd), scope_table('catch_2', count, odd)
    assert json.loads(Image(tmp_path, 'k', old, **GS).eh())['data'] == 'unknown'
    assert_open(pair(tmp_path, old, new, **GS))
    (tmp_path / 'read').mkdir()
    assert_changed(pair(tmp_path / 'read', scope_table('catch', count, None),
                        scope_table('catch_2', count, None), **GS))


def test_a_number_in_front_of_other_data_is_no_cookie(tmp_path):
    """The handler is unknown and the function has a stack cookie."""
    old, new = raw(word(8) + b'policy A: deny...'), raw(word(8) + b'policy B: allow..')
    assert json.loads(Image(tmp_path, 'k', old, **GS).eh())['data'] == 'unknown'
    assert_open(pair(tmp_path, old, new, **GS))


@pytest.mark.parametrize('form', [3, 4, 'scopes'])
@pytest.mark.parametrize('old,new', [
    (word(0x101), word(0x201)), (word(0x20), word(0x18)), (b'data of A...', b'data of B...'),
    (word(0x23) + b'data of A...', word(0x23) + b'data of B...'), (bytes(12) + word(5), bytes(12) + word(6)),
    (word(0x101), word(0x101))],
    ids=['outside-the-frame', 'no-flag', 'text', 'behind-a-cookie', 'behind-zeros', 'equal'])
def test_bytes_behind_the_tables_that_nothing_read_block_the_proof(tmp_path, form, old, new):
    """They are no stack cookie, and equal bytes are no evidence either."""
    def table(at):
        begin = at['parse']
        return {'parse': struct.pack('<5I', 1, begin + 10, begin + 15, 1, begin + END) if form == 'scopes'
                else guarded(at)}
    image = Image(tmp_path, 'k', table, form=form, tail={'parse': old}, **GS)
    document = json.loads(image.eh())
    assert document['data'] == 'unknown' and (document.get('cxx') or document['scopes'])
    assert_open(pair(tmp_path, table, table, form=form, older={'tail': {'parse': old}},
                     newer={'tail': {'parse': new}}, **GS))


@FORMS
def test_what_was_read_still_shows_a_change_in_front_of_unread_bytes(tmp_path, form):
    tail = {'tail': {'parse': word(0x101)}}
    assert_changed(pair(tmp_path, parse_with(), parse_with(), form=form, older=tail,
                        newer={**tail, 'types': {'int': b'.I'}}))


RECORD_END = XDATA + 16         # behind the unwind record of `parse`, its handler and one address


@pytest.mark.parametrize('gap', [0, 8, 20])
@pytest.mark.parametrize('order', ['form-4', 'info-first', 'map-first'])
def test_the_tables_themselves_can_lie_behind_the_handler_data(tmp_path, order, gap):
    """clang and MSVC put the FuncInfo there, or MSVC a part of it, and it is no more data of the handler."""
    def table(at):
        start, held = RECORD_END + gap, guarded(at)
        if order == 'form-4':
            address, content = start, form4(start, held, at['parse'])
        else:
            address, content = start, form3(start, held)
            if order == 'map-first':                            # the head of 40 bytes behind the other parts
                content = form3(start - 40, held)[40:]
                address, content = start + len(content), content + form3(start - 40, held)[:40]
        return {'parse': word(address) + bytes(gap) + content}
    document = json.loads(Image(tmp_path, 'k', table).eh())
    assert 'cxx' in document and 'word' not in document and ('data' in document) is (gap > 16)
    (assert_open if gap > 16 else assert_proved)(pair(tmp_path, table, table))


@pytest.mark.parametrize('index,known', [(None, False), (1, True), (4, False)],
                         ids=['nothing', 'imports', 'file-offset'])
def test_a_data_directory_behind_the_handler_data_is_no_more_of_them(tmp_path, index, known):
    """It follows the last unwind record of an image. The one of the signatures holds a file offset."""
    directories = {} if index is None else {index: (RECORD_END, 0x14)}
    image = Image(tmp_path, 'k', raw(word(0x40) + b'text of 16 bytes'), directories=directories)
    document = json.loads(image.eh())
    assert document.get('word') == (0x40 if known else None) and ('data' in document) is not known


def test_a_part_of_the_tables_is_no_cookie(tmp_path):
    """`1, 1, 2, ..` of a `try` block reads like the place of a cookie, with the bit for exceptions."""
    def table(at):
        begin = at['parse']
        handler = struct.pack('<5I', 0, at['int'], 0, at['catch'], 0x38)
        blocks = struct.pack('<3i2I', 1, 1, 2, 1, RECORD_END + 20)
        actions = struct.pack('<iIiIiI', -1, at['clean'], 0, 0, 0, 0)
        ranges = struct.pack('<IiIi', begin, -1, begin + 19, 1)
        head = struct.pack('<7IiII', MAGIC, 3, RECORD_END + 40, 1, RECORD_END, 2, RECORD_END + 64, 0x20, 0, 1)
        return {'parse': word(RECORD_END + 80) + blocks + handler + actions + ranges + head}
    document = json.loads(Image(tmp_path, 'k', table, **GS).eh())
    assert 'cxx' in document and not document.keys() & {'word', 'data'}


def test_a_cookie_of_an_aligned_frame_is_not_read(tmp_path):
    """More data follow then, in a form that no file at hand shows."""
    image = Image(tmp_path, 'k', raw(word(0x24, 12)), **GS)
    assert json.loads(image.eh())['data'] == 'unknown'
    assert_open(pair(tmp_path, raw(word(0x24, 12)), raw(word(0x24, 12)), **GS))


@pytest.mark.parametrize('data', [
    b'My own handler data', word(DATA_RVA + 0x900), word(1 << 30), word(0x40) + word(7)],
    ids=['text', 'address', 'outside', 'two-words'])
def test_data_of_an_unknown_handler_block_the_proof(tmp_path, data):
    """Equal bytes are no evidence: they can hold addresses, or lead to data that differ."""
    image = Image(tmp_path, 'k', raw(data))
    assert json.loads(image.eh())['data'] == 'unknown'
    assert_open(pair(tmp_path, raw(data), raw(data)))


def test_one_artifact_on_both_sides_needs_no_known_data(tmp_path):
    image = Image(tmp_path, 'k', raw(b'My own handler data'))
    assert compare(tmp_path, image, image).facts.proof == 'UNCH/1'


def test_a_handler_without_data_or_with_a_lone_number(tmp_path):
    for label, data, held in (('none', b'', None), ('zero', word(0), 0), ('number', word(0x40, 8), 0x40)):
        (tmp_path / label).mkdir()
        assert json.loads(Image(tmp_path / label, 'k', raw(data)).eh())['word'] == held
        assert_proved(pair(tmp_path / label, raw(data), raw(data), newer={'shift': 0x40}))


def test_a_document_of_revision_7_is_no_proof(tmp_path):
    """It held only the address of the handler, whatever the data were."""
    image = Image(tmp_path, 'k', parse_with())
    view = load_view(image.reader, 'older', image.reader.functions.rva_to_fid[image.at['parse']])
    old = {key: value for key, value in json.loads(image.eh()).items() if key != 'cxx'} | {'v': 1}
    view = dataclasses.replace(view, eh=json.dumps(old))
    targets = TargetMap(image.reader, image.reader, [(rva, rva) for rva in image.reader.functions.rva])
    assert eh_state(view, view, targets) == 'unavailable'


def test_the_versions_moved_so_that_stored_results_are_computed_again():
    from patchtrace.unified.extract import INGEST_REVISION
    from patchtrace.unified.registry import CHANNEL_VERSIONS, PROOF_VERSIONS
    assert INGEST_REVISION >= 10 and dict(CHANNEL_VERSIONS)['eh-eq'] == 3
    assert dict(PROOF_VERSIONS) == {'COS-ADDR/1': 4, 'COS-LAYOUT/1': 5, 'COS-PSEUDO/1': 5, 'UNCH/1': 4}


@pytest.mark.parametrize('header,readable', [(0x20, True), (0x22, False), (0x24, False), (0xa0, False)],
                         ids=['known', 'separated', 'blocks', 'reserved'])
def test_a_form_4_header_that_was_never_seen_is_unknown(tmp_path, header, readable):
    """No compiler output at hand has these bits, so nothing says how the rest of such a table reads."""
    table = parse_with(header=header)
    image = Image(tmp_path, 'k', table, form=4)
    assert ('cxx' in json.loads(image.eh())) is readable
    (assert_proved if readable else assert_open)(pair(tmp_path, table, table, form=4))


@pytest.mark.parametrize('changes', [
    {'magic': MAGIC | 1 << 29}, {'specification': DATA_RVA}, {'magic': MAGIC + 1}],
    ids=['flags-in-the-magic', 'exception-specification', 'later-magic'])
def test_a_form_3_table_that_was_never_seen_is_unknown(tmp_path, changes):
    table = parse_with(**changes)
    assert json.loads(Image(tmp_path, 'k', table).eh())['data'] == 'unknown'
    assert_open(pair(tmp_path, table, table))


@pytest.mark.parametrize('magic,size', [(MAGIC - 2, 0), (MAGIC - 1, 4), (MAGIC, 8)], ids=['20', '21', '22'])
def test_what_an_older_form_3_table_does_not_hold(tmp_path, magic, size):
    """Only the later ones have a list of exception types and flags. Other data can follow a short one."""
    image = Image(tmp_path, 'k', parse_with(magic=magic, flags=5 if size == 8 else 0x7777,
                                            specification=0 if size else 0x7777))
    assert json.loads(image.eh())['cxx']['form'] == magic


# --- how handlers go on, and blocks that trade places -------------------------------------------------------

SAFE, RISKY = [('mov_ri', 'ECX', 2), ('call', 'safe')], [('mov_ri', 'ECX', 3), ('call', 'risky')]


def branches(condition: str, first: list, second: list) -> list:
    return [('sub_rsp', 0x28), ('cmp_ri', 'ECX', 1), ('jcc', condition, 'second'), *first, ('jmp', 'end'),
            ('label', 'second'), *second, ('label', 'end'), ('add_rsp', 0x28), ('ret',)]


def labels(items: list) -> list[tuple[str, int]]:
    return sorted(assemble(0, items, {'safe': 0, 'risky': 0})[1].items())


@pytest.mark.parametrize('form', [3, 4, 'scopes'])
def test_blocks_that_trade_places_under_the_same_table(tmp_path, form):
    """`safe()` lay outside the `try` block and `risky()` in it. Now it is the other way round: the same
    offsets."""
    old, new = branches('Z', SAFE, RISKY), branches('NZ', RISKY, SAFE)
    second = dict(labels(old))['second']
    end = second + 10

    def table(at):
        begin = at['parse']
        if form == 'scopes':
            return {'parse': struct.pack('<5I', 1, begin + second, begin + end, 1, begin + end)}
        return {'parse': guarded(at, ranges=[(begin, 0), (begin + second, 1), (begin + end, 0)])}
    r = pair(tmp_path, table, table, form=3 if form == 'scopes' else form, older={'extra': {'parse': old}},
             newer={'extra': {'parse': new}})
    assert labels(old) == labels(new) and r.facts.deltas == () and dict(r.facts.channels)['C1'] == 'differs'
    assert_open(r)


def test_a_trap_to_which_a_form_4_handler_returns_is_code(tmp_path):
    """`catch (int) { }` in front of a `__debugbreak()` that became a NOP. Nothing else leads there."""
    def table(at):
        return {'parse': guarded(at, tries=[(1, 1, 2, [Catch(at['catch'], at['int'], resumes=(END,))])])}
    r = pair(tmp_path, table, table, form=4, older={'after': {'parse': b'\xcc'}},
             newer={'after': {'parse': b'\x90'}})
    assert r.facts.proof is None and any(slug.startswith('uncovered') for slug in r.facts.limits_hit)


def test_a_trap_to_which_a_form_3_handler_returns_is_code(tmp_path):
    """Form 3 does not list these places: the handler returns the address."""
    r = pair(tmp_path, parse_with(), parse_with(), extra={'catch': GOES_ON},
             older={'after': {'parse': b'\xcc'}}, newer={'after': {'parse': b'\x90'}})
    assert r.facts.proof is None and any(slug.startswith('uncovered') for slug in r.facts.limits_hit)


GOES_ON = [('sub_rsp', 0x28), ('lea_g', 'RAX', 'goes_on'), ('add_rsp', 0x28), ('ret',)]


@pytest.fixture
def with_handler(tmp_path):
    """The tables of an image with a trap behind `parse` to which its form 3 handler returns, and what reads
    the handlers."""
    image = Image(tmp_path, 'k', parse_with(), extra={'catch': GOES_ON}, after={'parse': b'\xcc'})
    with VerifiedArtifactReader.open_path(image.path) as reader:
        tables = read_pe_tables(reader)
        yield image.at, tables, tables.handler_loader.__self__


@pytest.mark.parametrize('cut', [0, 4, 8], ids=['one-part', 'address-behind', 'inside-the-address'])
def test_every_part_of_a_handler_is_searched(with_handler, cut):
    """The code that returns the address can lie in a chained part of the handler."""
    at, tables, _handlers = with_handler
    handler, body = tables.primaries[at['catch']], [(at['parse'], END)]
    if cut:
        handler.chunks.append((handler.begin + cut, handler.end))
        handler.end = handler.begin + cut
    assert tables.uncovered(at['parse'], body).size == 1
    if cut == 4:
        handler.chunks.clear()                                  # that part of the file is of nobody
        assert tables.uncovered(at['parse'], body) is None


def test_handlers_that_are_not_searched_make_every_trap_code(with_handler, monkeypatch):
    at, tables, handlers = with_handler
    primary, read = tables.primaries[at['parse']], []
    assert handlers.returning_code(primary) == [(at['catch'], tables.code_loader(at['catch'], 16))]
    left, load = handlers._left, handlers._read
    monkeypatch.setattr('patchtrace.unified.ir.pe_tables.MAX_HANDLER_CODE', 15)
    monkeypatch.setattr(handlers, '_read', lambda rva, length: read.append(rva) or load(rva, length))
    assert handlers.returning_code(primary) is None
    assert at['catch'] not in read and handlers._left < left    # nothing is read for it, and it counts
    monkeypatch.undo()
    handlers._left = 15
    assert handlers.returning_code(primary) is None


@pytest.mark.parametrize('reason,known', [('limit', False), ('damaged', False), ('unknown', True)])
def test_a_table_that_could_not_be_read_again_makes_every_trap_code(with_handler, monkeypatch, reason, known):
    """The limit of the image can end between the document and the search. Data of another form name no
    handler."""
    at, tables, handlers = with_handler

    def fail(*_args):
        raise Unread(reason)
    assert tables.eh_for(at['parse']) and tables.uncovered(at['parse'], [(at['parse'], END)]).size == 1
    monkeypatch.setattr(handlers._cxx, 'catches', fail)
    assert (handlers.returning_code(tables.primaries[at['parse']]) is None) is not known


# --- hostile input ------------------------------------------------------------------------------------------

CORRUPT = {'cxx': 5, 'form': '3', 'tables': 7, 'places': None, 'targets': [None], 'types': 't', 'data': ['0']}


@pytest.mark.parametrize('field', [*CORRUPT, 'missing', 'more'])
def test_a_damaged_document_is_a_named_error(tmp_path, field):
    image = Image(tmp_path, 'k', parse_with())
    view = load_view(image.reader, 'older', image.reader.functions.rva_to_fid[image.at['parse']])
    document = json.loads(image.eh())
    if field == 'cxx':
        document['cxx'] = CORRUPT[field]
    elif field == 'missing':
        del document['cxx']['places']
    else:
        document['cxx'][field] = CORRUPT.get(field, 0)
    targets = TargetMap(image.reader, image.reader, [(rva, rva) for rva in image.reader.functions.rva])
    assert eh_state(view, view, targets) == 'equal'
    with pytest.raises(UnifiedError) as error:
        eh_state(dataclasses.replace(view, eh=json.dumps(document)), view, targets)
    assert (error.value.code, error.value.reason) == ('PT-UNIFIED-STORE', 'ir-corrupt')


def test_damaged_unwind_records_never_stop_the_ingest(tmp_path):
    """The records, the handler data and the tables of a whole file, one to three bytes changed in each."""
    image = Image(tmp_path, 'k', lambda at: {'parse': guarded(at), 'catch': guarded(at),
                                             'catch_2': word(0x23)}, tail={'parse': word(0x23)}, **GS)
    good, picks, target = image.path.read_bytes(), random.Random(5), tmp_path / 'damaged.dll'
    parts = [(good.index(b'\x19\x04\x01\x00'), 0x90), (good.index(struct.pack('<I', MAGIC)), 0xa0)]
    seen = Counter()
    for _ in range(300):
        data = bytearray(good)
        for _ in range(picks.randrange(1, 4)):
            at, size = picks.choice(parts)
            data[at + picks.randrange(size)] = picks.choice((0, 1, 0x20, 0x7f, 0xff, picks.randrange(256)))
        target.write_bytes(data)
        with VerifiedArtifactReader.open_path(target) as reader:
            tables = read_pe_tables(reader)
            for entry in tables.primaries:
                document = json.loads(tables.eh_for(entry))
                seen.update(document.keys() & {'cxx', 'word', 'data', 'trunc'})
                tables.uncovered(entry, [(entry, 4)])
    assert min(seen[key] for key in ('cxx', 'word', 'data')) > 20
