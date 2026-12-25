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
KINDS = {'set': 3, 'get': 4, 'both': 14, 'log': 15, 'imp': 16}      # look-alikes `<kind>_<object>`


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
