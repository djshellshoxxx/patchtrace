"""SPEC-31 04 s5 and 05 s2.7: a table of look-alike accessors at equal distances, each writing the next object
of an array. When code and data move by different amounts, one accessor gets the exact bytes that another one
had, so equal bytes do not say which accessor it is. Also who may judge a pair of look-alikes, and what they
call or print by name. Through the real pipeline over hand-assembled x86-64, so the exact-bytes keys are those
of real operands. Synthetic: never live evidence."""
from __future__ import annotations

import sys
from pathlib import Path
from zlib import crc32

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import unified_wire_support as wire  # noqa: E402
from unified_facts_builder import BASE, function  # noqa: E402
from unified_s0_fixtures import make_project  # noqa: E402

from patchtrace.unified import pipeline, store  # noqa: E402
from patchtrace.unified.ir.pe_tables import PeTables, Section  # noqa: E402
from patchtrace.unified.pipeline import UnifiedOptions  # noqa: E402
from patchtrace.unified.read_model import is_collapsed  # noqa: E402

DATA = 0x1c00
SLOT, OBJECT = 0x40, 0x10                          # distance of two functions and of two objects
TABLE = 'ABCDEF'
KINDS = {'set': 3, 'get': 4, 'both': 14, 'log': 15, 'imp': 16, 'wrap': 17}    # look-alikes `<kind>_<object>`


def call(obj, kind='set'):
    return ('call', f'{kind}_{obj}')


def write(obj):
    return ('store_g', f'g_{obj}', 'EDI')


def read(obj):
    return ('load_g', 'ESI', f'g_{obj}')


def image(callers, *, table=TABLE, code=0, data=0, step=OBJECT, order=None):
    """`callers`: name -> operations. The unnamed accessors `set_<object>` of `table` stand first, then the
    callers, unless `order` lists all names; everything moves by `code`, the objects (one every `step`) by
    `data`. `s_<object>` is a string and `i_<object>` an import slot. An accessor and a caller `fun_<x>` have
    no name in the images. Returns the functions and what stands at each address."""
    bodies = {**{f'set_{obj}': [write(obj)] for obj in table}, **callers}
    sym = {name: 0x1000 + code + SLOT * i for i, name in enumerate(order or bodies)}
    for kind, start in (('g', DATA), ('s', DATA + 0x130), ('i', DATA + 0x260)):
        sym |= {f'{kind}_{obj}': start + data + step * i for i, obj in enumerate(table)}
    out = []
    for name in order or bodies:
        rva, kind = sym[name], name.split('_')[0]
        high, low = (0, KINDS[kind]) if kind in KINDS else divmod(crc32(name.encode()) % (90 * 90), 90)
        pad = [('xor_rr', 'EBX', 'EBX'), ('test_rr', 'EBX', 'EBX'), ('mov_rr', 'EAX', 'EBX'),
               ('add_ri', 'EAX', 3 + low), ('sub_ri', 'EBX', 3 + high)]      # a caller has a body of its own
        unnamed = {'name': f'FUN_{BASE + rva:x}', 'name_src': 'DEFAULT'}
        shown = unnamed if kind in (*KINDS, 'fun') else {'name': name}
        out.append(function(rva, [*pad, *bodies[name], ('ret',)], sym=sym, **shown))
    return out, {sym[name]: name for name in order or bodies}


@pytest.fixture
def judged(tmp_path, monkeypatch):
    """`judged(old, new)` of two `image` results -> {older name: (newer name, row, facts)} of the paired
    rows."""
    sections = (Section('.text', 0x1000, DATA, True), Section('.data', DATA, wire.SIZE, False))
    tables = PeTables(image_base=BASE, size_of_image=wire.SIZE, sections=sections)
    monkeypatch.setattr(wire, 'pe_tables', lambda: tables)

    def run(old, new):
        service = make_project(tmp_path / 'project')
        try:
            wire.place(service, 'older', old[0], scratch=tmp_path)
            wire.place(service, 'newer', new[0], scratch=tmp_path)
            pipeline.run_unified(service, UnifiedOptions(isolate=False, sources=('manual',)))
            loaded = pipeline.load_current(service, pipeline.make_plan(service, ('manual',)))
            facts = {f.row_id: f for f in store.read_facts(loaded.directory, loaded.manifest)}
            rows = list(store.read_rows(loaded.directory, loaded.manifest))
        finally:
            service.close()
        return {old[1][row.older[0].rva]: (new[1][row.newer[0].rva], row, facts[row.row_id])
                for row in rows if row.older and row.newer}
    return run


def hidden(judgement) -> bool:
    _name, row, facts = judgement
    return is_collapsed(row.decision, facts.verdict, facts.proof)


def callers(count, table=TABLE, **more):
    """`count` named callers per accessor, plus the named functions of `more`."""
    return {**{f'uses_{obj}{i}': [call(obj)] for obj in table for i in range(count)}, **more}


# (code + 0x30, data + 0): accessor i gets the bytes of accessor i + 1; the other way round; by two entries;
# by a whole entry, where the bytes of the next accessor also stand at the address of the old one.
SHIFTS = [(0x30, 0), (0, 0x30), (0x60, 0), (SLOT, OBJECT)]


@pytest.mark.parametrize(('code', 'data'), SHIFTS)
@pytest.mark.parametrize('count', [1, 2])
def test_a_table_that_only_moved_is_paired_by_its_callers(judged, count, code, data):
    users = callers(count)
    rows = judged(image(users), image(users, code=code, data=data))
    assert {name: found[0] for name, found in rows.items()} == {name: name for name in rows}
    assert len(rows) == len(TABLE) * (1 + count)
    assert not [name for name, found in rows.items() if found[2].verdict == 'material' or found[2].deltas]


@pytest.mark.parametrize(('code', 'data'), SHIFTS)
@pytest.mark.parametrize('count', [1, 2])
def test_a_changed_store_beside_a_moved_table_is_shown(judged, count, code, data):
    """`victim` writes object A instead of B. The wrong pair `set_B` -> `set_A` would prove that A is B."""
    rows = judged(image(callers(count, victim=[write('B')])),
                  image(callers(count, victim=[write('A')]), code=code, data=data))
    assert not hidden(rows['victim'])
    assert all(found[0] == name for name, found in rows.items())
    assert not [name for name, found in rows.items() if name != 'victim' and found[2].verdict == 'material']


@pytest.mark.parametrize('at', [0, 3])
def test_an_accessor_inserted_into_the_table_moves_the_others(judged, at):
    """The entries from `at` on move by one slot with their objects: each stands where the next one stood,
    byte for byte. Its callers followed."""
    users = callers(2)
    table = f'{TABLE[:at]}Z{TABLE[at:]}'
    rows = judged(image(users), image({**users, 'new_user': [call('Z')]}, table=table))
    assert {name: found[0] for name, found in rows.items()} == {name: name for name in rows}
    assert not [name for name, found in rows.items() if found[2].verdict == 'material']


@pytest.mark.parametrize('target', ['A', 'Z'])       # an old look-alike, or the one that the update added
@pytest.mark.parametrize('count', [1, 2])
def test_calls_that_switch_beside_an_added_look_alike_stay_changed_calls(judged, count, target):
    """The table grew at its end, nothing moved: all callers of `set_B` now call another accessor."""
    users = callers(2, 'CDEF')
    rows = judged(image({**users, **{f'victim{i}': [call('B')] for i in range(count)}}),
                  image({**users, **{f'victim{i}': [call(target)] for i in range(count)}}, table=TABLE + 'Z'))
    assert rows['set_B'][0] == 'set_B'
    for i in range(count):
        _name, _row, facts = found = rows[f'victim{i}']
        assert not hidden(found)
        assert [d.cls for d in facts.deltas] == (['callee'] if target == 'A' else [])  # `set_Z` has no partner


def test_a_function_and_the_look_alikes_that_it_alone_calls_are_no_judges_of_each_other(judged):
    """`fun_job` works on object B instead of A: its own load, `set` and `both`. The ladder pairs all
    accessors crosswise after these calls; `both_A` -> `both_B` then reads like a second function that says
    the same as `fun_job`."""
    accessors = {**{f'get_{obj}': [read(obj)] for obj in 'AB'},
                 **{f'both_{obj}': [call(obj, 'get'), call(obj)] for obj in 'AB'}}
    order = ['get_A', 'get_B', 'set_A', 'set_B', 'both_A', 'both_B', 'fun_job']
    moved = ['both_A', 'get_B', 'set_A', 'set_B', 'get_A', 'both_B', 'fun_job']
    old, new = ({**accessors, 'fun_job': [read(obj), call(obj), call(obj, 'both')]} for obj in 'AB')
    rows = judged(image(old, table='AB', step=0x30, order=order),
                  image(new, table='AB', step=0x30, order=moved, code=0x10))
    assert not hidden(rows['fun_job'])


def test_one_judge_does_not_prove_a_pair_that_its_callers_contradict(judged):
    """`main` and `store` both work on object A instead of B. The ladder pairs `set_B` with `set_A` after the
    call of `main`; two other callers say otherwise, and `store` alone says that A is B."""
    users = {f'fun_{obj}{i}': [call(obj)] for obj in 'AB' for i in range(2)}
    old, new = ({'main': [call(obj)], 'store': [write(obj)], **users} for obj in 'BA')
    rows = judged(image(old, table='AB', step=0x30), image(new, table='AB', step=0x30, data=0x24))
    assert rows['set_B'][0] == 'set_A'
    assert not hidden(rows['main']) and not hidden(rows['store'])


@pytest.mark.parametrize('kind', ['log', 'imp'])
@pytest.mark.parametrize('data', [0, 0x24])
@pytest.mark.parametrize('count', [1, 2, 3])
def test_look_alikes_that_print_or_call_something_else_are_two_functions(judged, count, data, kind):
    """All callers of `log_B` switch to `log_A`: they agree, but the texts say that these are two
    functions."""
    use = {'log': lambda obj: ('lea_g', 'RCX', f's_{obj}', f'message {obj}'),
           'imp': lambda obj: ('call_iat', f'i_{obj}', f'kernel32.dll!Fn{obj}')}[kind]
    wrappers = {f'{kind}_{obj}': [use(obj)] for obj in 'AB'}
    old, new = ({**wrappers, **{f'user{i}': [call(obj, kind)] for i in range(count)}} for obj in 'BA')
    rows = judged(image(old, table='AB', step=0x30), image(new, table='AB', step=0x30, data=data))
    assert not [name for name, found in rows.items() if name.startswith('user') and hidden(found)]


def test_a_look_alike_whose_text_was_edited_stays_the_function_that_its_callers_call(judged):
    """No look-alike of the newer image prints the old text of `log_B`: the text changed, not the callee."""
    def world(text):
        logs = {f'log_{obj}': [('lea_g', 'RCX', f's_{obj}', words)] for obj, words in (('A', 'one'), ('B', text))}
        return {**logs, **{f'user_{obj}{i}': [call(obj, 'log')] for obj in 'AB' for i in range(2)}}
    rows = judged(image(world('two'), table='AB', step=0x30),
                  image(world('three'), table='AB', step=0x30, data=0x24))
    assert rows['log_B'][0] == 'log_B' and not hidden(rows['log_B'])
    assert all(found[2].verdict != 'material' for name, found in rows.items() if name.startswith('user'))


@pytest.mark.parametrize('layout', [{'code': 0x10}, {'data': 0x24}, {'code': 0x10, 'step': 0x40}])
@pytest.mark.parametrize('names', [('', ''), ('', 'fun_'), ('fun_', 'fun_')])
@pytest.mark.parametrize('count', [1, 2, 3])
def test_as_many_callers_that_stay_as_callers_that_switch_leave_the_switch_shown(judged, count, names, layout):
    """The ladder pairs `set_B` with `set_A` after the callers that it saw first. The others contradict them
    one for one, so the pair must not turn the changed calls into equal ones."""
    step = layout.get('step', 0x30)
    switch, stay = ([f'{prefix}{name}{i}' for i in range(count)]
                    for prefix, name in zip(names, ('victim', 'keeper'), strict=True))
    kept = {name: [call('B')] for name in stay}
    old, new = ({**{name: [call(obj)] for name in switch}, **kept} for obj in 'BA')
    rows = judged(image(old, table='ABC', step=step), image(new, table='ABC', **{'step': step, **layout}))
    assert not [name for name in switch if hidden(rows[name])]


# --- a pair that somebody contradicts proves nothing --------------------------------------------------------


def right_pairs(rows):
    return {name: found[0] for name, found in rows.items()} == {name: name for name in rows}


def claims(rows, names):
    """The unchanged functions `names` that are said to have changed."""
    return [name for name in names if rows[name][2].verdict == 'material' or rows[name][2].deltas]


@pytest.mark.parametrize('switch', ['CB', 'BA', 'DC'])
@pytest.mark.parametrize('data', [0, 0x24])
def test_one_changed_call_is_not_proven_by_the_bytes_of_the_next_wrapper(judged, data, switch):
    """A new function in front moves everything by one slot. The wrappers are equal byte for byte, so `victim`
    calls the same address with the same bytes before and after: another wrapper. The others followed."""
    wrappers = {f'wrap_{obj}': [call(obj)] for obj in 'ABCD'}
    users = {f'uses_{obj}{i}': [call(obj, 'wrap')] for obj in 'ABCD' for i in range(3)}
    direct = {f'sets_{obj}': [call(obj)] for obj in 'ABCD'}
    old, new = ({**wrappers, **users, **direct, 'victim': [call(obj, 'wrap')]} for obj in switch)
    order = [f'set_{obj}' for obj in 'ABCD'] + list(old)
    rows = judged(image(old, table='ABCD', order=order),
                  image({**new, 'added': [read('A')]}, table='ABCD', order=['added', *order], data=data))
    assert right_pairs(rows)
    assert [d.cls for d in rows['victim'][2].deltas] == ['callee'] and not hidden(rows['victim'])
    assert not claims(rows, users)
    assert all(hidden(rows[name]) for name in users if name[5] not in switch)


@pytest.mark.parametrize('readers', [0, 1])
@pytest.mark.parametrize('stay', [0, 2])
@pytest.mark.parametrize('switch', [(2, 2), (3, 2), (2, 1)])
def test_two_groups_of_switched_calls_do_not_overrule_functions_that_stayed(judged, switch, stay, readers):
    """Nothing moved, the update appends one accessor. The callers of `set_A` now call `set_C` and those of
    `set_B` call `set_D`: the same distance, but both functions still stand there, byte for byte."""
    kept = {f'uses_{obj}{i}': [call(obj)] for obj in 'EFGH' for i in range(stay)}
    kept |= {f'reads_{obj}{i}': [read(obj)] for obj in 'ABCD' for i in range(readers)}
    old, new = ({f'victim_{x}{i}': [call(target)]
                 for x, target, count in zip('AB', targets, switch, strict=True) for i in range(count)}
                for targets in ('AB', 'CD'))
    order = [f'set_{obj}' for obj in 'ABCDEFGH'] + [*old, *kept]
    rows = judged(image({**old, **kept}, table='ABCDEFGH', order=order),
                  image({**new, **kept, 'new_user': [call('Z')]}, table='ABCDEFGHZ',
                        order=[*order, 'set_Z', 'new_user']))
    assert not [name for name in old if hidden(rows[name])]
    assert not claims(rows, kept)
    assert all(hidden(rows[name]) for name in kept if name.startswith('uses'))


@pytest.mark.parametrize('kind', ['set', 'wrap'])
@pytest.mark.parametrize('readers', [0, 1])
@pytest.mark.parametrize('count', [1, 3])
def test_one_changed_call_beside_an_inserted_accessor_is_shown(judged, count, readers, kind):
    """`set_Z` stands in front of the table, everything else moved by one slot. `victim` calls `set_B`, then
    `set_A`: the same address with the same bytes. The callers that did not change followed the move."""
    others = {f'uses_{obj}{i}': [call(obj, kind)] for obj in 'ABCDE' for i in range(count)}
    others |= {f'reads_{obj}{i}': [read(obj)] for obj in 'ABCDE' for i in range(readers)}
    bodies = {**({f'wrap_{obj}': [call(obj)] for obj in 'ABCDE'} if kind == 'wrap' else {}), **others}
    rows = judged(image({**bodies, 'victim': [call('B', kind)]}, table='ABCDE'),
                  image({**bodies, 'victim': [call('A', kind)], 'new_user': [call('Z')]}, table='ZABCDE'))
    assert not hidden(rows['victim'])
    assert not claims(rows, others)


@pytest.mark.parametrize('count', [1, 2, 3])
@pytest.mark.parametrize('switch', [['ED'], ['DC'], ['CE', 'ED'], ['CB', 'ED']])
def test_one_changed_call_behind_an_inserted_accessor_is_shown(judged, switch, count):
    """`set_Z` stands behind `set_A`, so `set_B` to `set_E` moved by one slot, and the callers of `set_B`
    followed. The only caller of `set_E` calls the same address with the same bytes as before. So it says that
    `set_E` stayed, but the functions in front of it and behind it moved. It does not say either that the
    callers of `set_B` changed."""
    kept = {f'uses_{obj}{i}': [call(obj)] for obj, users in (('A', 2), ('B', count)) for i in range(users)}
    old, new = ({**kept, **{f'victim{i}': [call(pair[side])] for i, pair in enumerate(switch)}}
                for side in (0, 1))
    rows = judged(image(old, table='ABCDE'), image({**new, 'new_user': [call('Z')]}, table='AZBCDE'))
    assert not [name for name in old if name.startswith('victim') and hidden(rows[name])]
    assert not claims(rows, kept)


@pytest.mark.parametrize('count', [1, 2, 3])
def test_an_accessor_that_changed_with_its_callers_is_shown(judged, count):
    """`get_B` now reads object A. The functions that wrote B through `set_B` and directly now write A. They
    all agree that B is A now, but `set_B` still stands there, byte for byte, and writes B."""
    kept = {'uses_A': [call('A')], 'uses_C': [call('C')]}
    kept |= {f'gets_{obj}': [call(obj, 'get')] for obj in 'ABC'}
    old, new = ({'get_A': [read('A')], 'get_B': [read(obj)], 'get_C': [read('C')], **kept,
                 **{f'victim{i}': [call(obj), write(obj)] for i in range(count)}} for obj in 'BA')
    rows = judged(image(old, table='ABC'), image(new, table='ABC'))
    assert right_pairs(rows)
    assert not [name for name in old if name.startswith('victim') and hidden(rows[name])]
    assert not hidden(rows['get_B'])
    assert not claims(rows, [*kept, 'set_A', 'set_B', 'set_C', 'get_A', 'get_C'])


def test_a_changed_reader_is_not_proven_by_the_pair_that_it_proved(judged):
    """The code moved, the objects did not: `set_A` now has the bytes that `set_B` had, and nobody calls them.
    That pair and `victim`, which reads object A instead of B, say the same. `both_A` and `both_B` moved like
    their callers and still read their own objects."""
    kept = {**{f'both_{obj}': [read(obj), write(obj)] for obj in 'ABC'},
            'uses_C': [call('C', 'both')], 'uses_B': [write('C'), call('B', 'both')]}
    old, new = ({**kept, 'victim': [read(obj)]} for obj in 'BA')
    rows = judged(image(old, table='ABC', step=0x30), image(new, table='ABC', step=0x30, code=0x10))
    assert rows['set_B'][0] == 'set_A' and rows['set_B'][1].atoms[0].step == 'P04-bytes-exact'
    assert not hidden(rows['victim'])
    assert not claims(rows, kept)


def test_a_pair_that_most_callers_support_still_contradicts_two_changed_readers(judged):
    """The two objects changed places and all functions were put in another order. `get_A` and `victim` now
    read object B: the address that object A had. So they agree that A stayed there. `victim` also calls
    `set_B` instead of `set_A`, but the other callers support `set_B`, and that one says where B went."""
    kept = {'set_A': [write('A')], 'set_B': [write('B')], 'get_B': [read('B')],
            'wrap_A': [call('A', 'get')], 'wrap_B': [call('B', 'get')],
            'uses_A': [call('A')], 'uses_B0': [call('B')], 'uses_B1': [call('B')],
            'uses_wrap': [call('A', 'wrap'), call('A', 'wrap')],
            'uses_both': [call('B'), call('B', 'get'), call('B')]}
    old, new = ({**kept, 'get_A': [read(obj)], 'victim': [call(obj), write(obj), read(obj)]} for obj in 'AB')
    before = ['set_A', 'uses_wrap', 'victim', 'wrap_A', 'uses_B1', 'uses_both',
              'get_A', 'get_B', 'uses_B0', 'uses_A', 'wrap_B', 'set_B']
    after = ['get_B', 'uses_wrap', 'set_A', 'uses_B1', 'uses_A', 'wrap_B',
             'set_B', 'uses_both', 'victim', 'get_A', 'wrap_A', 'uses_B0']
    rows = judged(image(old, table='AB', step=0x30, order=before),
                  image(new, table='BA', step=0x30, order=after, code=0x10))
    assert right_pairs(rows)
    assert not hidden(rows['get_A']) and not hidden(rows['victim'])


@pytest.mark.parametrize('objects', ['B', 'BC', 'ABCDE'])
@pytest.mark.parametrize('switch', ['BA', 'CB'])
def test_one_reader_is_enough_to_doubt_the_equal_bytes_at_an_address(judged, switch, objects):
    """The table and its objects moved by one entry, the functions around them did not. `victim` calls the
    same address with the same bytes before and after: another accessor. One reader of the object followed
    it."""
    readers = {f'reads_{obj}': [read(obj)] for obj in objects}
    old, new = ({'victim': [call(obj)]} for obj in switch)
    rows = judged(*(image({**victim, **readers}, table=table,
                          order=['victim', *(f'set_{obj}' for obj in table), *readers])
                    for victim, table in ((old, 'ABCDE_'), (new, '_ABCDE'))))
    assert rows['set_B'][0] == 'set_A'                           # the wrong pair
    assert not hidden(rows['victim'])


@pytest.mark.parametrize('count', [1, 2])
def test_two_accessors_that_changed_places_are_not_known(judged, count):
    """`set_A` and `set_B` changed places, and so did their objects. The images are the same as if nothing had
    moved and all callers of the two had changed: neither is known."""
    users = callers(count, 'AB')
    rows = judged(image(users, table='AB'), image(users, table='BA'))
    assert not claims(rows, users) and not [name for name in users if hidden(rows[name])]


def test_a_call_of_another_copy_of_the_same_code_is_no_changed_call(judged):
    """`log_A` now prints the text of `log_B` and stands where `log_B` stood. The caller of `log_B` followed
    that one. Whichever of the two is meant, it prints the same text."""
    def world(first, second, text):
        logs = {'log_A': [('lea_g', 'RCX', f's_{text}', text)], 'log_B': [('lea_g', 'RCX', 's_B', 'B')]}
        others = {'user': [call('B', 'log')], 'plain': []}
        return image({**logs, **others}, table='AB', order=[first, second, *others])
    rows = judged(world('log_B', 'log_A', 'A'), world('log_A', 'log_B', 'B'))
    assert rows['log_B'][0] == 'log_A' and hidden(rows['log_B'])
    assert not claims(rows, ['user'])


@pytest.mark.parametrize('switch', [1, 2, 3])
def test_one_caller_that_stays_is_enough_against_the_callers_that_switched(judged, switch):
    """`switch` callers of `set_B` now call `set_A`, one stays: no majority proves that A is B, nor that the
    caller that stays changed. Nothing tells here who is right."""
    old, new = ({f'victim{i}': [call(obj)] for i in range(switch)} for obj in 'BA')
    keeper = {'fun_keeper': [call('B')]}
    rows = judged(image({**old, **keeper}, table='ABC', step=0x30),
                  image({**new, **keeper}, table='ABC', step=0x30, code=0x10, data=0x24))
    assert not [name for name in old if hidden(rows[name])]
    assert not claims(rows, ['fun_keeper'])


FILL = {name: [('mov_ri', 'EDX', value)] for value, name in enumerate(('low', 'mid', 'high', 'added'), 5)}


def wrappers(table):
    return {f'wrap_{obj}': [call(obj)] for obj in table}


@pytest.mark.parametrize('kind', ['set', 'wrap'])
@pytest.mark.parametrize(('code', 'data'), [(0, 0x24), (SLOT, 0), (SLOT, 0x24), (0x30, 0x24)])
def test_callers_that_all_switched_do_not_overrule_the_functions_around_them(judged, kind, code, data):
    """Every caller of `B` now calls `C`, and the other way round. Both would have moved otherwise than all
    the functions below and above them did: that is no proof that nothing changed."""
    wraps = wrappers('ABCD') if kind == 'wrap' else {}
    kept = {**wraps, **{name: FILL[name] for name in ('low', 'mid', 'high')},
            **{f'uses_{obj}': [call(obj, kind)] for obj in 'AD'}}
    old, new = ({f'victim_{x}{i}': [call(target, kind)] for x, target in zip('BC', targets, strict=True)
                 for i in range(2)} for targets in ('BC', 'CB'))
    order = ['low', *(f'set_{obj}' for obj in 'ABCD'), 'mid', *wraps, 'high', 'uses_A', 'uses_D', *old]
    rows = judged(image({**kept, **old}, table='ABCD', step=0x24, order=order),
                  image({**kept, **new}, table='ABCD', step=0x24, order=order, code=code, data=data))
    assert not [name for name in old if hidden(rows[name])]
    assert not claims(rows, ['low', 'mid', 'high', 'uses_A', 'uses_D'])


@pytest.mark.parametrize('count', [1, 2, 3])
@pytest.mark.parametrize('switch', ['CA', 'AC', 'DA'])
def test_a_function_does_not_pass_the_ones_that_stayed(judged, switch, count):
    """The table stands at the start of the image, and every caller of one accessor calls another one now. For
    the accessor to have moved there it must have passed `set_B`, which its callers still call in place."""
    old, new = ({f'victim{i}': [call(obj)] for i in range(count)} for obj in switch)
    kept = callers(2, table=[obj for obj in 'ABCDE' if obj not in switch])
    rows = judged(image({**old, **kept}, table='ABCDE'), image({**new, **kept}, table='ABCDE', data=0x24))
    assert not [name for name in old if hidden(rows[name])]
    assert not claims(rows, kept)


@pytest.mark.parametrize('users', [0, 1])
@pytest.mark.parametrize('count', [1, 2, 3])
def test_the_one_caller_that_stayed_is_not_said_to_have_changed(judged, count, users):
    """`last` moved to the front and everything else by one slot. All callers of `set_C` but one now call
    `set_A`. A majority is not enough for a pair that did not move like a function beside it: it is not known
    who changed."""
    kept = {'uses_C': [call('C')], **{f'uses_B{i}': [call('B')] for i in range(users)}}
    old, new = ({**kept, 'fun_victim': [call(obj)], **{f'victim{i}': [call(obj)] for i in range(count)},
                 'last': [write('B')]} for obj in 'CA')
    order = [*(f'set_{obj}' for obj in 'ABC'), *old][:-1]
    rows = judged(image(old, table='ABC', order=[*order, 'last']),
                  image(new, table='ABC', order=['last', *order]))
    assert not claims(rows, ['uses_C', 'last'])
    assert not [name for name in old if 'victim' in name and hidden(rows[name])]


@pytest.mark.parametrize('direct', [0, 1, 3])
def test_a_wrapper_pair_that_calls_two_other_functions_proves_nothing(judged, direct):
    """`wrap_A` is gone. Its callers call `wrap_B` now and those of `wrap_B` call `wrap_C`, so `wrap_A` pairs
    with `wrap_B`. The two call `set_A` and `set_B`, which did not move: their own calls contradict that."""
    old = {**wrappers('ABC'), **{f'victim_{x}{i}': [call(x, 'wrap')] for x in 'AB' for i in range(2)},
           **{f'direct{i}': [call('A')] for i in range(direct)}}
    new = {**wrappers('BC'), **{f'victim_{x}{i}': [call(y, 'wrap')] for x, y in ('AB', 'BC')
                                for i in range(2)}, **{f'direct{i}': [call('B')] for i in range(direct)}}
    rows = judged(image(old, table='ABC'), image(new, table='ABC'))
    assert not [name for name in old if name.startswith(('victim', 'direct')) and hidden(rows[name])]


@pytest.mark.parametrize('keeper', ['uses_C', 'fun_keeper'])
@pytest.mark.parametrize('switch', [1, 2, 3])
def test_a_function_that_switched_calls_does_not_say_how_far_the_code_moved(judged, switch, keeper):
    """A new function in front moves everything by one slot. `victim` calls the same address before and after,
    which is another wrapper now. That is no sign that this code did not move, nor that `keeper` changed."""
    old, new = ({'low': FILL['low'], **wrappers('ABCD'), **{f'victim{i}': [call(obj)] for i in range(switch)},
                 'victim': [call(obj, 'wrap')], keeper: [call('C')]} for obj in 'CB')
    order = ['low', *(f'set_{obj}' for obj in 'ABCD'), *list(old)[1:]]
    rows = judged(image(old, table='ABCD', order=order),
                  image({**new, 'added': FILL['added']}, table='ABCD', order=['added', *order]))
    assert not [name for name in old if name.startswith('victim') and hidden(rows[name])]
    assert not claims(rows, [keeper])


@pytest.mark.parametrize('switch', ['BA', 'DC'])
@pytest.mark.parametrize('accessors_first', [True, False])
def test_the_only_known_caller_of_a_pair_does_not_prove_itself(judged, accessors_first, switch):
    """`fun_victim` and `named` both switched. The accessor pair rests on the wrapper pair, which is not known
    to be right, and on `fun_victim` alone: what is left is its own call."""
    old, new = ({**wrappers('ABCD'), 'fun_victim': [call(obj)], 'named': [call(obj, 'wrap')]}
                for obj in switch)
    groups = [f'set_{obj}' for obj in 'ABCD'], wrappers('ABCD'), ['fun_victim', 'named']
    order = [name for group in (groups if accessors_first else groups[::-1]) for name in group]
    rows = judged(image(old, table='ABCD', order=order), image(new, table='ABCD', order=order, data=0x24))
    assert not hidden(rows['fun_victim']) and not hidden(rows['named'])
