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
KINDS = {'set': 3, 'get': 4, 'both': 14, 'log': 15, 'imp': 16, 'wrap': 17, 'outer': 18,
         'twice': 19}                              # look-alikes `<kind>_<object>`
SMALL = 'jump', 'hop', 'tiny', 'put'               # the first two only jump to it, `tiny` calls it, `put` is a leaf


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
    no name in the images, and a small one (`SMALL`) has nothing but its call or jump. Returns the functions
    and what stands at each address."""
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
        shown = unnamed if kind in (*KINDS, *SMALL, 'fun') else {'name': name}
        body = [*([] if kind in SMALL else pad), *bodies[name], ('ret',)]
        if kind in ('jump', 'hop'):
            target = bodies[name][0][1]
            body, shown = [('tail_call', target)], {**shown, 'kind': 'thunk', 'thunk_target': sym[target]}
        out.append(function(rva, body, sym=sym, **shown))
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


# --- what a pair says stays on record when the pair is not known to be right --------------------------------


@pytest.mark.parametrize('data', [0, 0x24])
@pytest.mark.parametrize('switched', [1, 2])
def test_an_accessor_that_a_switched_call_disputes_still_contradicts_changed_readers(judged, switched, data):
    """A new function in front moves the code by one slot. `victim0` and `victim1` read object B instead of A,
    and an unnamed function calls `set_B` instead of `set_A`. That call disputes both accessors, but they
    still write their own objects: nothing proves that A is B now."""
    kept = {**callers(1, 'AB'), 'uses_C0': [call('C')], 'uses_C1': [call('C')]}
    old, new = ({'low': FILL['low'], **{f'victim{i}': [read(obj)] for i in range(2)}, **kept,
                 **{f'fun_switch{i}': [call(obj)] for i in range(switched)}} for obj in 'AB')
    order = ['low', *(f'set_{obj}' for obj in 'ABC'), *list(old)[1:]]
    rows = judged(image(old, table='ABC', order=order),
                  image({**new, 'added': FILL['added']}, table='ABC', order=['added', *order], data=data))
    assert right_pairs(rows)
    assert not [name for name in old if name.startswith(('victim', 'fun')) and hidden(rows[name])]
    assert not claims(rows, kept)
    assert data or not claims(rows, ['set_A', 'set_B'])              # they use the same address as before


@pytest.mark.parametrize('reads', ['C', 'D', 'CD'])
@pytest.mark.parametrize('moved', [False, True])
def test_an_accessor_that_changed_readers_refute_still_contradicts_them(judged, moved, reads):
    """The data moved, no call changed. Three functions read object C instead of D: that refutes the pair of
    `set_D`, but its own reference is no proof for them. `set_D` and one other reader still use their
    objects."""
    kept = {**callers(1, 'ABCDE'), **{f'reads_{obj}': [read(obj)] for obj in f'ABE{reads}'}}
    old, new = ({**{f'victim{i}': [read(obj)] for i in range(3)}, **kept} for obj in 'DC')
    order = ['low', *(f'set_{obj}' for obj in 'ABCDE'), *old]
    low = {'low': FILL['low']}
    rows = judged(image({**old, **low}, table='ABCDE', order=order),
                  image({**new, **low, 'added': FILL['added']}, table='ABCDE', data=0x24,
                        order=['added', *order] if moved else order))
    assert right_pairs(rows)
    assert not [name for name in old if name.startswith('victim') and hidden(rows[name])]
    assert not claims(rows, [name for name in kept if name.startswith('uses')])
    assert not [name for name in kept if rows[name][2].verdict == 'material']


NEIGHBOURS = [('ABCDE', 0x10), ('ABDCE', 0)]       # all objects moved by one entry; those of the two swapped


@pytest.mark.parametrize(('objects', 'data'), NEIGHBOURS)
@pytest.mark.parametrize('users', [(1, 2), (2, 1), (3, 1)])
@pytest.mark.parametrize(('called', 'direct'), [(1, 0), (2, 0), (1, 1), (1, 2), (2, 2)])
def test_a_changed_call_beside_two_neighbours_that_changed_places_is_shown(judged, called, direct, users,
                                                                           objects, data):
    """`set_C` and `set_D` changed places, so `set_C` has the address and the bytes that `set_D` had. `victim`
    calls `set_C` instead of `set_D` and `direct` reads object C instead of D: both use the same address as
    before. The callers that did not change contradict that; it is not known who changed."""
    kept = {f'top_{obj}': [call(obj, 'fun')] for obj in 'CD'} | {f'fun_{obj}': [call(obj)] for obj in 'CD'}
    kept |= {f'uses_{obj}{i}': [call(obj)] for obj, count in zip('CD', users, strict=True)
             for i in range(count)}
    kept |= callers(2, 'ABE') | {f'reads_{obj}': [read(obj)] for obj in 'ABE'}
    old, new = ({**{f'victim{i}': [call(obj)] for i in range(called)},
                 **{f'direct{i}': [read(obj)] for i in range(direct)}, **kept} for obj in 'DC')
    rows = judged(*(image({'low': FILL['low'], **users_}, table=table, data=shift,
                          order=['low', *(f'set_{obj}' for obj in functions), *users_])
                    for users_, table, functions, shift in ((old, 'ABCDE', 'ABCDE', 0),
                                                            (new, objects, 'ABDCE', data))))
    assert not [name for name in old if name.startswith(('victim', 'direct')) and hidden(rows[name])]
    assert not claims(rows, kept)


@pytest.mark.parametrize('others', [0, 1])
def test_a_call_of_another_wrapper_is_shown_when_all_wrappers_stand_where_they_stood(judged, others):
    """Nothing moved. `log` prints a text, `wrap` calls `log` and `outer` calls `wrap`, once for A and once
    for B, so the wrappers of the two are equal byte for byte. The callers of the A versions call the B
    versions now. They agree, and so does a wrong pair of wrappers, but both versions still stand there."""
    texts = {f'log_{obj}': [('lea_g', 'RCX', f's_{obj}', f'message {obj}')] for obj in 'AB'}
    wraps = {f'wrap_{obj}': [call(obj, 'log')] for obj in 'AB'}
    outers = {f'outer_{obj}': [call(obj, 'wrap')] for obj in 'AB'}
    kept = {'uses_twice': [call('A', 'twice')], 'uses_outer': [call('B', 'outer')],
            **{f'uses_wrap{i}': [call('B', 'wrap')] for i in range(1 + others)}}
    old, new = ({'victim0': [call(obj, 'log')], 'victim1': [call('B', 'log'), call(obj, 'wrap')],
                 'victim2': [call(obj, 'wrap')], 'victim3': [call('B', 'get'), call(obj, 'outer')], **kept,
                 'get_B': [read('B')], **texts, **wraps, **outers,
                 'twice_A': [call('A', 'log')]} for obj in 'AB')
    order = [*[name for name in old if '_' not in name], *kept, 'get_B',
             *(f'{kind}_{obj}' for obj in 'AB' for kind in ('log', 'wrap', 'outer')), 'twice_A']
    rows = judged(*(image(users, table='AB', order=order) for users in (old, new)))
    assert not [name for name in old if name.startswith('victim') and hidden(rows[name])]


@pytest.mark.parametrize('stayed', [0, 1, 2])
def test_an_accessor_of_a_refuted_pair_that_uses_the_same_address_makes_no_data_claim(judged, stayed):
    """The objects moved by one entry and `main` calls `set_A` instead of `set_B`, so the ladder pairs `set_B`
    with `set_A`, which writes the address that `set_B` wrote. The readers know that another object stands
    there now, and `stayed` unnamed callers say that the pair is wrong: that refutes it, and it is no change
    of `set_B`."""
    kept = {**{f'reads_{obj}{i}': [read(obj)] for obj in 'AB' for i in range(2)},
            **{f'fun_stay{i}': [call('B')] for i in range(stayed)}}
    rows = judged(*(image({**kept, 'main': [call(obj)]}, table='AB', data=data)
                    for obj, data in (('B', 0), ('A', OBJECT))))
    assert rows['set_B'][0] == 'set_A' and not hidden(rows['main'])
    assert not claims(rows, ['set_B', *kept])


def swapped(order, old, new, *, stay=(), moved=0):
    """Two images in which the accessors `<kind>_A` and `<kind>_B` of `order` changed places with each other,
    except those of the kinds `stay`, and so did the objects A and B. Everything moved by `moved`."""
    kinds = {name.split('_')[0] for name in old if name.split('_')[0] in (*KINDS, *SMALL)} | {'set'}
    other = [name[:-1] + 'BA'['AB'.index(name[-1])] if name.split('_')[0] in kinds - {*stay} else name
             for name in order.split()]
    return (image(FILL | old, table='AB', order=order.split()),
            image(FILL | new, table='BA', order=other, code=moved, data=moved))


def test_an_accessor_that_nobody_calls_any_more_is_not_proven_by_two_changed_readers(judged):
    """`set_A` and `set_B` changed places with their objects, and `victim0` and `victim1` use object B instead
    of A, so both use the same address as before. The two would prove that the accessor at that address, which
    has the bytes of the other one, is the same function. But no caller confirms that, and `writes_A`
    contradicts it."""
    kept = {'uses_B': [call('B')], 'writes_A': [write('A')]}
    old, new = ({**kept, 'victim0': [write(obj)], 'victim1': [read(obj)]} for obj in 'AB')
    rows = judged(*swapped('low uses_B set_B set_A victim0 victim1 writes_A', old, new))
    assert not hidden(rows['victim0']) and not hidden(rows['victim1'])
    assert not [name for name in kept if rows[name][2].verdict == 'material']


@pytest.mark.parametrize('count', [1, 2])
def test_the_callers_of_a_wrapper_that_changed_places_are_not_called_changed(judged, count):
    """All functions for A changed places with those for B, and so did the objects. Nobody calls `wrap_A`, and
    the readers do not agree on what `get_A` and `get_B` refer to: that the unchanged callers of `wrap_B` call
    another address is then no proof of a change."""
    kept = {**{f'uses_wrap{i}': [call('B', 'wrap')] for i in range(count)}, 'reads_B': [read('B')],
            'uses_set': [call('A')], 'writes_B': [write('B')]}
    accessors = {f'{kind}_{obj}': ops for obj in 'AB'
                 for kind, ops in (('get', [read(obj)]), ('wrap', [call(obj, 'get')]))}
    old, new = ({**accessors, **kept, **{f'victim{i}': [read(obj)] for i in range(2)}} for obj in 'AB')
    order = 'get_A low wrap_B reads_B set_B uses_set victim0 victim1 writes_B set_A get_B wrap_A'
    rows = judged(*swapped(' '.join([f'uses_wrap{i}' for i in range(count)] + [order]), old, new))
    assert not hidden(rows['victim0']) and not hidden(rows['victim1'])
    assert not [name for name in kept if rows[name][2].verdict == 'material']


def test_two_look_alikes_that_call_an_accessor_that_changed_places_are_not_called_changed(judged):
    """`set_A` and `set_B` changed places with the objects, `get_A`, `get_B` and the functions that call a
    setter and a getter did not. The two that do so are look-alikes themselves, but one call left `set_A` for
    the place of `set_B` and the other one the reverse: nobody knows whether the calls or the setters changed
    places."""
    users = {**{f'get_{obj}': [read(obj)] for obj in 'AB'},
             **{f'both_{obj}': [call(obj), call(obj, 'get')] for obj in 'AB'},
             **{f'uses_{kind}{obj}': [call(obj, kind)] for obj in 'AB' for kind in ('get', 'both')}}
    order = 'low set_A set_B get_A get_B both_A both_B uses_getA uses_getB uses_bothA uses_bothB'
    rows = judged(*swapped(order, users, users, stay=('get', 'both')))
    assert not [name for name, found in rows.items() if found[2].verdict == 'material']


def test_a_wrapper_that_no_exact_row_pairs_is_not_proven_by_its_address_against_its_callers(judged):
    """The setters, the wrappers and the objects changed places. The callers disagree on which wrapper is
    which, so the ladder has only a tentative row for them. `victim` calls `wrap_B` instead of `wrap_A`, which
    is the same address as before, with equal bytes. But the unchanged callers of the two now call the other
    address."""
    kept = {'fun_A': [call('A', 'wrap')], 'uses_B': [call('B', 'wrap')],
            **{f'reads_{obj}{i}': [read(obj)] for obj in 'AB' for i in range(2)}}
    accessors = {f'wrap_{obj}': [call(obj)] for obj in 'AB'}
    old, new = ({**accessors, **kept, 'victim': [call(obj, 'wrap')]} for obj in 'AB')
    rows = judged(*swapped(' '.join(['low set_A set_B wrap_A wrap_B', *kept, 'victim']), old, new))
    assert not hidden(rows['victim'])
    assert not [name for name in kept if rows[name][2].verdict == 'material']


def test_what_changed_callers_say_does_not_explain_a_contradiction_away(judged):
    """Every caller of `both_A` calls `both_B` now and the reverse. Read off these calls, `set_A` is `set_B`
    and object A is object B. `victim0` and `victim1` read object A instead of B: what the setters themselves
    refer to contradicts them, and the wrong pairs are no explanation for that."""
    accessors = {**{f'log_{obj}': [('lea_g', 'RCX', f's_{obj}', f'message {obj}')] for obj in 'AB'},
                 **{f'both_{obj}': [call(obj), call(obj, 'log')] for obj in 'AB'}}
    kept = {'uses_A': [call('A')], 'uses_B0': [call('B')], 'uses_B1': [call('B')],
            **{f'logs_{obj}': [call(obj, 'log')] for obj in 'AB'}}
    old, new = ({**accessors, **kept, 'victim0': [call('B'), read(b)], 'victim1': [read(b)],
                 'switch_A0': [call(a, 'both'), read(a)], 'switch_A1': [call(a, 'both')],
                 'switch_B0': [call(b, 'both')], 'switch_B1': [call(b, 'both')]} for a, b in ('AB', 'BA'))
    order = ['low', 'set_A', 'set_B', *old]
    rows = judged(image(FILL | old, table='AB', order=order),
                  image(FILL | new, table='AB', order=order, data=0x24))
    assert right_pairs({name: rows[name] for name in ('set_A', 'set_B', 'log_A', 'log_B')})
    assert not hidden(rows['victim0']) and not hidden(rows['victim1'])
    assert not claims(rows, kept)


def test_what_two_different_functions_call_at_the_same_address_is_not_known_either(judged):
    """All functions for B changed places with those for C, and so did the objects. The texts tell the two
    `log` apart, and so the two `both`, which stand with each other's bytes. What these call at the same
    address is then no evidence that `get_B` still stands there: its unchanged caller did not change."""
    kinds = {'log': lambda obj: [('lea_g', 'RCX', f's_{obj}', f'message {obj}')],
             'get': lambda obj: [read(obj)], 'wrap': lambda obj: [call(obj, 'get')],
             'both': lambda obj: [call(obj, 'log'), call(obj, 'get')]}
    accessors = {f'{kind}_{obj}': ops(obj) for kind, ops in kinds.items() for obj in 'ABCD'}
    kept = {'uses_getA': [call('A', 'get')], 'fun_both': [call('B', 'both')], 'reads_A': [read('A')],
            'uses_getB': [call('B', 'get')], 'reads_D0': [read('D')], 'uses_logB': [call('B', 'log')],
            'reads_D1': [read('D')], 'uses_bothD': [call('D', 'both')], 'uses_wrapD': [call('D', 'wrap')]}
    rows = judged(*(image(FILL | accessors | kept, table=objects, order=[
                        'low', *(f'{kind}_{obj}' for kind in kinds for obj in objects), *kept, 'high'])
                    for objects in ('ABCD', 'ACBD')))
    assert not [name for name, found in rows.items() if found[2].verdict == 'material']


@pytest.mark.parametrize('switched', [2, 3])
def test_an_accessor_without_a_vote_does_not_save_a_pair_that_the_readers_refute(judged, switched):
    """`set_B` and `set_C` changed places, and so did the objects. Most callers of `set_B` call `set_C` now,
    so the ladder pairs the two. The readers of object C refute that, although `set_C` stands with the bytes
    of `set_B` and names the address that they left: `uses_C` did not change."""
    kept = {**{f'uses_{obj}': [call(obj)] for obj in 'ACD'}, **{f'reads_C{i}': [read('C')] for i in range(2)}}
    old, new = ({**kept, **{f'victim{i}': [call(obj), read(obj)][:2 if i < 2 else 1]
                            for i in range(switched)}} for obj in 'BC')
    rows = judged(*(image(FILL | users, table=objects,
                          order=['low', *(f'set_{obj}' for obj in objects), *users])
                    for users, objects in ((old, 'ABCD'), (new, 'ACBD'))))
    assert not [name for name in old if name.startswith('victim') and hidden(rows[name])]
    assert not [name for name in kept if rows[name][2].verdict == 'material']


# --- calls that reach a look-alike through a thunk or a wrapper ----------------------------------


def linked(objects, links, top='set'):
    """`<link>_<object>` for each of the `links`, the first one on `<top>_<object>` and each other one on the
    one before it, and the kind of the last one."""
    found = {}
    for link in links.split():
        found |= {f'{link}_{obj}': [call(obj, top)] for obj in objects}
        top = link
    return found, top


@pytest.mark.parametrize('links', ['jump', 'jump hop', 'tiny', 'jump tiny', 'wrap jump'])
@pytest.mark.parametrize('switch', [1, 2])
def test_calls_that_switched_to_another_thunk_do_not_prove_each_other(judged, switch, links):
    """The update removed `set_C` and what leads to it. The callers use the way to `set_D` now, which stands
    in the freed place and jumps or calls just as far as the removed one did. That the bytes are the same says
    nothing: `set_D` itself moved otherwise than the functions around it."""
    kept = {**{f'uses_D{i}': [call('D')] for i in range(2)}, **{f'reads_D{i}': [read('D')] for i in range(2)}}
    (old, top), (new, _top) = linked('CD', links), linked('D', links)
    victims = [{f'victim{i}': [call(obj, top)] for i in range(switch)} for obj in 'CD']
    steps, filled = links.split(), ['mid', 'added', 'fill']
    before = ['low', *(f'{kind}_{obj}' for obj in 'CD' for kind in ('set', *steps)), 'high', *kept,
              *victims[0]]
    after = ['low', *(f'{kind}_D' for kind in ('set', *steps)), *filled[:len(steps) + 1], 'high', *kept,
             *victims[1]]
    fill = FILL | {'fill': [('mov_ri', 'EDX', 40)]}
    rows = judged(image(fill | old | kept | victims[0], table='CD', order=before),
                  image(fill | new | kept | victims[1], table='CD', order=after))
    assert not [name for name in victims[0] if hidden(rows[name])]
    assert not claims(rows, kept)


@pytest.mark.parametrize('links', ['jump', 'wrap jump'])
@pytest.mark.parametrize(('switch', 'other'), [(1, 0), (2, 0), (2, 1), (3, 1)])
def test_calls_of_the_next_thunk_in_code_that_moved_by_one_are_shown(judged, links, switch, other):
    """All functions moved by one place, so the thunk for `B` now stands, with the same bytes, where the one
    for `C` stood. The callers of the latter switched to the former; every object has a reader that did
    not."""
    accessors, top = linked('ABCD', links)
    kept = {f'reads_{obj}{i}': [read(obj)] for obj in 'ABCD' for i in range(2)}
    old, new = ({**accessors, **kept, **{f'victim{i}': [call(obj, top)] for i in range(switch)},
                 **{f'other{i}': [call(first)] for i in range(other)}} for obj, first in ('CA', 'BB'))
    names = [f'set_{obj}' for obj in 'ABCD'] + list(old)
    rows = judged(image(FILL | old, table='ABCD', order=['low', *names]),
                  image(FILL | new, table='ABCD', order=['added', 'low', *names]))
    assert not [name for name in old if name.startswith(('victim', 'other')) and hidden(rows[name])]
    assert not claims(rows, kept)


def test_a_call_of_a_thunk_that_has_a_symbol_is_a_changed_call(judged):
    """The two thunks have names, so whether their targets are the same function does not matter."""
    names = {'to_C': ('jump_C', 'C'), 'to_D': ('jump_D', 'D')}
    kept = {**{f'uses_D{i}': [call('D')] for i in range(2)}, **{f'reads_D{i}': [read('D')] for i in range(2)}}
    sides = []
    for obj, table, order in (('C', 'CD', 'low set_C jump_C set_D jump_D high'),
                              ('D', 'CD', 'low set_D jump_D mid added high')):
        jumps = {jump: [call(at)] for jump, at in names.values() if jump in order}
        users = {**kept, **{f'victim{i}': [call(obj, 'jump')] for i in range(2)}}
        rows, names_at = image(FILL | jumps | users, table=table, order=[*order.split(), *users])
        for row in rows:
            if names_at[row['rva']].startswith('jump'):
                row |= {'name': f'to_{names_at[row["rva"]][-1]}', 'name_src': 'USER_DEFINED'}
        sides.append((rows, names_at))
    rows = judged(*sides)
    assert [rows[f'victim{i}'][2].verdict for i in range(2)] == ['material'] * 2


def test_a_call_of_a_thunk_to_another_copy_of_the_same_function_is_no_changed_call(judged):
    """`imp_A` and `imp_B` changed places, and `imp_B` calls the import of `imp_A` now. So the thunk that
    `uses_jump` calls at the same address as before leads to a function that does the same."""
    def imports(first, second):
        return {'imp_A': [('call_iat', f'i_{first}', f'kernel32.dll!Fn{first}')],
                'imp_B': [('call_iat', f'i_{second}', f'kernel32.dll!Fn{second}')]}
    users = {**{f'jump_{obj}': [call(obj, 'imp')] for obj in 'AB'},
             'uses_B': [call('B', 'imp')], 'uses_jump': [call('A', 'jump')]}
    order = 'low uses_B uses_jump high {} {} mid jump_A jump_B'
    old, new = order.format('imp_A', 'imp_B').split(), order.format('imp_B', 'imp_A').split()
    rows = judged(image(FILL | imports('A', 'B') | users, table='AB', order=old),
                  image(FILL | imports('A', 'A') | users, table='AB', order=new))
    assert not hidden(rows['imp_B']) and not claims(rows, ['uses_jump'])


@pytest.mark.parametrize('moved', [0, SLOT])
@pytest.mark.parametrize('links', ['wrap', 'wrap outer', 'jump', 'wrap jump'])
@pytest.mark.parametrize('switch', [1, 2, 3])
def test_a_wrapper_of_functions_that_changed_places_proves_no_call(judged, switch, links, moved):
    """`set_A`, `set_B` and all that leads to them changed places, and so did the objects. The victims call
    the last link for `A` instead of the one for `B`, which is the same address as before. Nobody else calls
    these links, but the unchanged callers and readers say that other functions stand there now."""
    accessors, top = linked('AB', links)
    kept = {**{f'uses_{obj}{i}': [call(obj)] for obj in 'AB' for i in range(2)},
            **{f'reads_{obj}': [read(obj)] for obj in 'AB'}}
    old, new = ({**accessors, **kept, **{f'fun_victim{i}': [call(obj, top)] for i in range(switch)}}
                for obj in 'BA')
    victims = [name for name in old if 'victim' in name]
    kinds = ['set', *links.split()]
    order = ['low', *(f'{kind}_A' for kind in kinds), 'mid', *(f'{kind}_B' for kind in kinds), 'high',
             *victims, *kept]
    rows = judged(*swapped(' '.join(order), old, new, moved=moved))
    assert not [name for name in victims if hidden(rows[name])]
    assert not claims(rows, kept)


@pytest.mark.parametrize('moved', [0, SLOT])
@pytest.mark.parametrize('links', ['wrap outer', 'wrap outer twice', 'tiny wrap', 'jump tiny wrap outer',
                                   'jump wrap hop outer'])
@pytest.mark.parametrize('stays', [False, True])
def test_a_wrapper_proves_no_call_when_the_ones_below_it_were_switched_too(judged, links, moved, stays):
    """As before, and two victims call each link below the last one, so no link is called by look-alikes
    only."""
    accessors, top = linked('AB', links)
    kinds = ['set', *links.split()]
    kept = {**{f'uses_{obj}{i}': [call(obj)] for obj in 'AB' for i in range(2)},
            **{f'reads_{obj}': [read(obj)] for obj in 'AB'}, **({'stays': [call('B', top)]} if stays else {})}
    old, new = ({**accessors, **kept, **{f'victim_{kind}{i}': [call(obj, kind)]
                                         for kind in kinds[1:] for i in range(2)}} for obj in 'BA')
    victims = [name for name in old if name.startswith('victim')]
    order = ['low', *(f'{kind}_A' for kind in kinds), 'mid', *(f'{kind}_B' for kind in kinds), 'high',
             *victims, *kept]
    rows = judged(*swapped(' '.join(order), old, new, moved=moved))
    assert not [name for name in victims if hidden(rows[name])]
    assert not claims(rows, kept)


@pytest.mark.parametrize('moved', [0, SLOT])
@pytest.mark.parametrize('links', ['tiny', 'wrap', 'tiny wrap', 'jump tiny wrap', 'tiny wrap outer'])
@pytest.mark.parametrize('switch', [1, 2])
def test_a_wrapper_of_two_functions_with_names_proves_no_call(judged, switch, links, moved):
    """The functions that changed places have symbols, so that they are two different ones is known. The
    functions in between may be too small for a matched row."""
    accessors, top = linked('AB', links)
    kept = {f'reads_{obj}': [read(obj)] for obj in 'AB'}
    old, new = ({**accessors, **kept, **{f'victim{i}': [call(obj, top)] for i in range(switch)}}
                for obj in 'BA')
    victims = [name for name in old if name.startswith('victim')]
    kinds = ['set', *links.split()]
    order = ['low', *(f'{kind}_A' for kind in kinds), 'mid', *(f'{kind}_B' for kind in kinds), 'high',
             *victims, *kept]
    sides = swapped(' '.join(order), old, new, moved=moved)
    for rows, names in sides:
        for row in rows:
            if names[row['rva']].startswith('set'):
                row |= {'name': f'store_{names[row["rva"]][-1]}', 'name_src': 'USER_DEFINED'}
    rows = judged(*sides)
    assert not [name for name in victims if hidden(rows[name])]
    assert not claims(rows, kept)


@pytest.mark.parametrize('links', ['tiny', 'tiny jump', 'tiny jump hop'])
@pytest.mark.parametrize('leaves', ['stores', 'constants'])
@pytest.mark.parametrize('users', [0, 1])
def test_a_wrapper_of_functions_that_are_too_small_for_a_row_proves_no_call(judged, users, leaves, links):
    """All functions moved by one place, so the way to `put_A` now stands, with the same bytes, where the one
    to `put_B` stood. No function on that way has a matched row, and another function stands at its end:
    another store, or a body of its own. Only `victim` changed."""
    accessors, top = linked('ABCD', links, 'put')
    accessors |= {f'put_{obj}': [write(obj)] if leaves == 'stores' else [('mov_ri', 'EAX', 50 + i)]
                  for i, obj in enumerate('ABCD')}
    kept = {**{f'reads_{obj}{i}': [read(obj)] for obj in 'ABCD' for i in range(2)},
            **{f'uses_{obj}{i}': [call(obj, 'put')] for obj in 'ABCD' for i in range(users)}}
    old, new = ({**accessors, **kept, 'victim': [call(obj, top)]} for obj in 'BA')
    order = ['low', *(f'{kind}_{obj}' for kind in ('put', *links.split()) for obj in 'ABCD'), 'victim', *kept]
    rows = judged(image(FILL | old, table='ABCD', order=order),
                  image(FILL | new, table='ABCD', order=['added', *order]))
    assert not hidden(rows['victim'])
    assert not [name for name in kept if rows[name][2].verdict == 'material']


@pytest.mark.parametrize('links', ['wrap', 'wrap outer'])
def test_the_caller_that_stayed_with_a_wrapper_that_changed_places_is_not_called_changed(judged, links):
    """As before, and `stays` did not switch: it calls another address now. The two that switched are more,
    but what the wrapper calls is not known, so they are no evidence against it."""
    accessors, top = linked('AB', links)
    kept = {**{f'uses_{obj}{i}': [call(obj)] for obj in 'AB' for i in range(2)}, 'stays': [call('B', top)]}
    old, new = ({**accessors, **kept, **{f'victim{i}': [call(obj, top)] for i in range(2)}} for obj in 'BA')
    kinds = ['set', *links.split()]
    order = ['low', *(f'{kind}_A' for kind in kinds), 'mid', *(f'{kind}_B' for kind in kinds), 'high',
             'victim0', 'victim1', *kept]
    rows = judged(*swapped(' '.join(order), old, new))
    assert not hidden(rows['victim0']) and not hidden(rows['victim1'])
    assert not claims(rows, kept)


@pytest.mark.parametrize('links', ['jump', 'jump hop'])
def test_callers_that_contradict_two_thunks_contradict_their_targets(judged, links):
    """`set_A` and `set_B`, their thunks and the objects changed places. Only the thunks have callers: one for
    each that stayed, so both call another address now, and one that switched and calls the same address."""
    accessors, top = linked('AB', links)
    kept = {f'uses_{obj}': [call(obj, top)] for obj in 'AB'}
    old, new = ({**accessors, **kept, 'victim': [call(obj, top)]} for obj in 'BA')
    kinds = ['set', *links.split()]
    order = ['low', *(f'{kind}_A' for kind in kinds), 'mid', *(f'{kind}_B' for kind in kinds), 'high',
             'victim', *kept]
    rows = judged(*swapped(' '.join(order), old, new))
    assert not hidden(rows['victim'])
    assert not claims(rows, kept)


@pytest.mark.parametrize('links', ['tiny', 'wrap jump'])
def test_a_pair_that_rests_on_one_call_claims_nothing_about_other_callers(judged, links):
    """`set_A`, `set_B`, what leads to them and the objects changed places. The victims switched on the way,
    in both directions, so they call the same addresses as before. `stays` calls `set_B` itself, at another
    address now, and nobody else calls the two but by what leads to them."""
    accessors, top = linked('AB', links)
    kept = {'stays': [call('B')]}
    old, new = ({**accessors, **kept, 'victim0': [call(x, top)], 'victim1': [call(x, top)],
                 'back': [call(y, top)]} for x, y in ('AB', 'BA'))
    kinds = ['set', *links.split()]
    order = ['low', *(f'{kind}_A' for kind in kinds), *(f'{kind}_B' for kind in kinds), 'high',
             'victim0', 'victim1', 'back', *kept]
    rows = judged(*swapped(' '.join(order), old, new))
    assert not claims(rows, kept)
