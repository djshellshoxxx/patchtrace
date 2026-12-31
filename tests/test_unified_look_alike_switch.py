"""SPEC-31 05 s2.7: two look-alike functions with a `switch`. That nothing says which case leads where, or that only
one of the two has a reference, is no proof that they are the same function. It must not hide either what tells
the two apart. Through the real pipeline over hand-assembled x86-64. Synthetic: never live evidence."""
from __future__ import annotations

import json
import struct
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_unified_look_alike_table as table  # noqa: E402
import unified_wire_support as wire  # noqa: E402
from test_unified_look_alike_table import DATA, call, hidden, read, write  # noqa: E402
from unified_facts_builder import (  # noqa: E402
    BASE,
    NEW_SHA,
    OLD_SHA,
    OPT_ADDR_DATA,
    build_reader,
    function,
)
from unified_s0_fixtures import make_project  # noqa: E402

from patchtrace.unified import pipeline, store  # noqa: E402
from patchtrace.unified.facts import irchannels  # noqa: E402
from patchtrace.unified.facts.datamap import CONFLICT, MAPPED, UNMAPPED, TargetMap  # noqa: E402
from patchtrace.unified.facts.fnview import load_view  # noqa: E402
from patchtrace.unified.ir.pe_tables import PeTables, Section  # noqa: E402
from patchtrace.unified.ir.reader import IrReader  # noqa: E402
from patchtrace.unified.limits import Budget  # noqa: E402
from patchtrace.unified.pipeline import UnifiedOptions  # noqa: E402

STEP = 0x30                                         # distance of two objects, strings, import slots or tables
USES = {'imp': lambda obj: [('call_iat', f'i_{obj}', f'kernel32.dll!Fn{obj}')],
        'log': lambda obj: [('lea_g', 'RCX', f's_{obj}', f'message {obj}')],
        'set': lambda obj: [write(obj)]}
KINDS = pytest.mark.parametrize('kind', USES)
COUNTS = pytest.mark.parametrize('count', [2, 3])    # callers that all agree with each other


def switch(obj):
    """`switch (n)` without a check of n, so that the length of the table is not in the code."""
    return [('lea_g', 'RDX', f'c_{obj}'), ('load_rel', 'RAX', 'RDX', 'RCX'), ('add_rr64', 'RAX', 'RDX'),
            ('switch_jmp', 'RAX', ['one', 'two']), ('label', 'one'), ('mov_ri', 'EAX', 1), ('ret',),
            ('label', 'two'), ('mov_ri', 'EAX', 2)]


def image(kind, called, orders=None, *, data=0, last=()):
    """Two look-alikes `<kind>_A` and `<kind>_B` that use their own import, string or object and end with the
    operations `last`, or, with `orders`, jump through their own table. That has these case numbers (no item: the
    file does not hold it). There is a caller of one of them for each letter of `called`. Returns functions,
    names, and what the image holds at each address."""
    bodies = {**{f'{kind}_{obj}': [*USES[kind](obj), *(last if orders is None else switch(obj))] for obj in 'AB'},
              **{f'reads_{obj}{i}': [read(obj)] for obj in 'AB' for i in range(2) if kind == 'set'},
              **{f'user{i}': [call(obj, kind)] for i, obj in enumerate(called)}}
    tables = {f'c_{obj}': DATA + 0x2e0 + 0x40 * 'AB'.index(obj) + data for obj in 'AB'}
    plain = table.function
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(table, 'SLOT', 0x60)
        patch.setattr(table, 'function', lambda rva, body, *, sym, **shown: plain(rva, body, sym=sym | tables,
                                                                                 **shown))
        functions, names = table.image(bodies, table='AB', step=STEP, data=data, order=list(bodies))
    memory = {}
    for made in functions:
        name, order = names[made['rva']], (orders or {}).get(names[made['rva']][-1])
        if name[:-2] == kind and order is not None:
            starts = sorted({to for block in made['blocks'] for to, edge in zip(block[3], block[4], strict=True)
                             if edge == 'switch'})
            at = tables[f'c_{name[-1]}']
            entries = struct.pack(f'<{len(order)}i', *(starts[case] - at for case in order))
            memory |= {at + place: byte for place, byte in enumerate(entries)}
    return functions, names, memory


@pytest.fixture
def judged(tmp_path, monkeypatch):
    """`judged(old, new)` of two `image` results -> {older name: (newer name, row, facts)} of the paired rows."""
    sections = (Section('.text', 0x1000, DATA, True), Section('.data', DATA, wire.SIZE, False))

    def run(old, new):
        service = make_project(tmp_path / 'project')
        try:
            for side, (functions, _names, memory) in (('older', old), ('newer', new)):
                def loader(rva, length, memory=memory):
                    return bytes(memory.get(rva + place, 0xcc) for place in range(min(length, wire.SIZE - rva)))
                monkeypatch.setattr(wire, 'pe_tables', lambda loader=loader: PeTables(
                    image_base=BASE, size_of_image=wire.SIZE, sections=sections, prefix_loader=loader))
                wire.place(service, side, functions, scratch=tmp_path)
            pipeline.run_unified(service, UnifiedOptions(isolate=False, sources=('manual',)))
            loaded = pipeline.load_current(service, pipeline.make_plan(service, ('manual',)))
            facts = {f.row_id: f for f in store.read_facts(loaded.directory, loaded.manifest)}
            rows = list(store.read_rows(loaded.directory, loaded.manifest))
        finally:
            service.close()
        return {old[1][row.older[0].rva]: (new[1][row.newer[0].rva], row, facts[row.row_id])
                for row in rows if row.older and row.newer}
    return run


def users(rows):
    return [found for name, found in rows.items() if name.startswith('user')]


def made_pair(kind):
    """What B became for the ladder when all its callers call A now: these calls make the pair (B, A), unless the
    imports that the two name say which of them is which (04 s5)."""
    return 'imp_B' if kind == 'imp' else f'{kind}_A'


CASES = {'unread': {}, 'one-unread': {'A': (0, 1, 0, 1)}, 'shorter': {'A': (0, 1, 0), 'B': (0, 1, 0, 1)},
         'other-order': {'A': (0, 1, 0, 1), 'B': (1, 0, 0, 1)}, 'equal': {'A': (0, 1, 0, 1), 'B': (0, 1, 0, 1)}}


@COUNTS
@KINDS
@pytest.mark.parametrize('orders', CASES.values(), ids=CASES)
def test_a_switch_does_not_hide_that_two_look_alikes_are_two_functions(judged, orders, kind, count):
    """All callers of B call A in the newer build. They agree with each other, and the data moved, so the bytes
    do not say that both functions stand where they stood. The import, the text or the readers of the object do."""
    rows = judged(image(kind, 'B' * count, orders), image(kind, 'A' * count, orders, data=0x24))
    assert rows[f'{kind}_B'][0] == made_pair(kind)
    assert len(users(rows)) == count and not any(map(hidden, users(rows)))


@COUNTS
@KINDS
@pytest.mark.parametrize('orders', CASES.values(), ids=CASES)
def test_an_unchanged_caller_of_a_function_with_a_switch_keeps_its_proof(judged, orders, kind, count):
    rows = judged(image(kind, 'AB' * count, orders), image(kind, 'AB' * count, orders, data=0x24))
    assert {name: found[0] for name, found in rows.items()} == {name: name for name in rows}
    assert len(users(rows)) == 2 * count and all(map(hidden, users(rows)))


@KINDS
@pytest.mark.parametrize('certain', [2, 3], ids=['behind-the-certain-cases', 'a-certain-case'])
def test_an_entry_that_may_be_other_data_does_not_tell_two_look_alikes_apart(judged, certain, kind):
    """The third entry behind the `switch` of A leads to another function in the newer build. Behind the
    certain cases (03 s12.10) that can be the table of somebody else, so it does not take the proofs of the
    callers of A. A certain case does: A is not the same function then."""
    def build(leads, data):
        functions, names, memory = image(kind, 'ABABAB', {'A': (0, 1, 1, 0), 'B': (0, 1, 0, 1)}, data=data)
        at = {name: rva for rva, name in names.items()}
        if certain == 3:                                       # Ghidra lists this target too
            for made in functions:
                if made['rva'] == at[f'{kind}_A']:
                    jump = [made['rva'] + insn[0] for insn in made['insns'] if insn[2] == 'JMP'][-1]
                    made['calls'].append([jump, at[leads], None, 'jump'])
                    made['calls'].sort(key=lambda row: row[0])
        entries = min(memory)
        return functions, names, memory | {
            entries + 8 + place: byte for place, byte in enumerate(struct.pack('<i', at[leads] - entries))}
    rows = judged(build('user0', 0), build('user1', 0x24))
    assert {name: found[0] for name, found in rows.items()} == {name: name for name in rows}
    others = [rows[f'user{i}'] for i in (1, 3, 5)]
    assert all(map(hidden, others))                            # they call B
    assert {hidden(rows[f'user{i}']) for i in (0, 2, 4)} == {certain == 2}


def resolved(functions):
    """Ghidra knew in this build which function `CALL RAX` calls."""
    for made in functions:
        for row in made['calls']:
            if row[1:3] == [None, None]:
                row[1] = functions[0]['rva']


def unlocated(functions):
    """The bytes of the instruction do not hold the address that Ghidra gives for its operand."""
    for made in functions:
        for insn in made['insns']:
            for operand in insn[4]:
                if operand[2] == [['scalar', 0x5000]]:
                    operand[0], operand[2] = OPT_ADDR_DATA, [['addr', 0x1f00]]


CALL_REG, NUMBER = [('call_reg', 'RAX')], [('mov_ri', 'EAX', 0x5000)]
ONE_SIDED = {'callee': (CALL_REG, None, CALL_REG, resolved),
             'reference': ([('load_g', 'EBX', 'g_A')], None, [('load_g_bare', 'EBX', 'g_A')], None),
             'address': (NUMBER, unlocated, NUMBER, unlocated)}


@KINDS
@pytest.mark.parametrize('unknown', ONE_SIDED)
def test_nor_does_anything_else_that_is_not_known(judged, unknown, kind):
    """A callee or a reference that Ghidra found in one build only, and an address that ingest did not find in the
    bytes. All of these are no proof that the two look-alikes are the same function."""
    last_old, change_old, last_new, change_new = ONE_SIDED[unknown]
    old, new = image(kind, 'BB', last=last_old), image(kind, 'AA', last=last_new, data=0x24)
    for built, change in ((old, change_old), (new, change_new)):
        if change is not None:
            change(built[0])
    rows = judged(old, new)
    assert rows[f'{kind}_B'][0] == made_pair(kind)
    assert len(users(rows)) == 2 and not any(map(hidden, users(rows)))


def listing(functions, listed):
    """Ghidra lists the first `listed` targets of each `switch` only. The cases in the image stay the same."""
    for made in functions:
        for block in made['blocks']:
            edges = list(zip(block[3], block[4], strict=True))
            left = [to for to, kind in edges if kind == 'switch'][:listed]
            edges = [(to, kind) for to, kind in edges if kind != 'switch' or to in left]
            block[3], block[4] = [to for to, _ in edges], [kind for _, kind in edges]


def dispatcher(order, *, moved=0, listed=2):
    """`JMP [table + n * 8]` in front of two cases, too small for a row of its own. `via` calls it, and `user` calls
    `via`. `order` are the cases in the table (None: the file does not hold it)."""
    small, at, via = 0x1000 + moved, DATA + moved, 0x1200 + moved          # equal bytes, also when all moved
    unnamed = [{'name': f'FUN_{BASE + rva:x}', 'name_src': 'DEFAULT'} for rva in (small, via)]
    functions = [
        function(small, [('lea_g', 'RDX', at), ('switch_mem', 'RDX', 'RCX', ['one', 'two']), ('label', 'one'),
                         ('mov_ri', 'EAX', 1), ('ret',), ('label', 'two'), ('ret',)], **unnamed[0]),
        function(via, [('call', small), ('ret',)], **unnamed[1]),
        function(0x1400, [('mov_ri', 'EAX', 100), ('add_ri', 'EAX', 5), ('mov_ri', 'ECX', 7), ('call', via),
                          ('xor_rr', 'EBX', 'EBX'), ('add_ri', 'EAX', 3), ('ret',)], name='user')]
    cases = sorted({to for block in functions[0]['blocks'] for to, edge in zip(block[3], block[4], strict=True)
                    if edge == 'switch'})
    listing(functions, listed)
    entries = struct.pack(f'<{len(order or ())}Q', *(BASE + cases[case] for case in order or ()))
    names = dict(zip((made['rva'] for made in functions), ('small', 'via', 'user'), strict=True))
    return functions, names, {at + place: byte for place, byte in enumerate(entries)}


@pytest.mark.parametrize('listed', [2, 1, 0])
@pytest.mark.parametrize('new,same', [((0, 1, 0, 1), True), ((1, 0, 0, 1), False), ((0, 1, 0), False), (None, False)],
                         ids=['same', 'other-order', 'shorter', 'unread'])
def test_equal_bytes_in_front_of_another_table_are_no_proof_for_a_caller(judged, new, same, listed):
    """Nothing pairs the two dispatchers, so no other row could show that the cases changed. That holds
    however many targets of the jump Ghidra lists: with one the table is read all the same, with none it
    counts as not read (03 s12.10)."""
    rows = judged(dispatcher((0, 1, 0, 1), listed=listed), dispatcher(new, listed=listed))
    assert rows.keys() == {'via', 'user'} and hidden(rows['via']) is (same and listed > 0)
    assert not rows['via'][2].deltas                                       # nor is it said that the callee changed


@pytest.mark.parametrize('new,known', [((1, 2, 1), True), ((2, 1, 1), False)], ids=['same', 'other-order'])
def test_callers_that_agree_do_not_hide_another_function_two_calls_away(tmp_path, monkeypatch, new, known):
    """Two callers switched together from one wrapper to another. The dispatchers behind these have no row, and the
    same cases lead to other places in them."""
    body = [('lea_g', 'RAX', 0x200), ('switch_jmp', 'RAX', ['one', 'two']), ('label', 'one'), ('mov_ri', 'EAX', 1),
            ('ret',), ('label', 'two'), ('mov_ri', 'EAX', 2), ('ret',)]
    wrappers, users = (0x1000, 0x1040), ((0x1300, 0x1340), (0x1380, 0x13c0))       # all moved equally far
    readers = [build_reader(tmp_path, label, [
        *(function(at, [('call', to), ('ret',)]) for at, to in zip(wrappers, (0x1100, 0x1180), strict=True)),
        function(0x1100, body), function(0x1180, body),
        *(function(user[side], [('mov_ri', 'EAX', user[0]), ('call', wrappers[side]), ('ret',)]) for user in users)],
        sha=sha) for side, (label, sha) in enumerate((('old', OLD_SHA), ('new', NEW_SHA)))]
    for reader, orders in zip(readers, ({2: (1, 2, 1)}, {2: (1, 2, 1), 3: new}), strict=True):
        monkeypatch.setattr(reader, 'blocks', lambda fid, read=reader.blocks, orders=orders: [
            block._replace(tables=(orders.get(fid, (1, 2, 1)),) if block.ord == 0 and fid in (2, 3) else None)
            for block in read(fid)])
    targets = TargetMap(*readers, [wrappers, *users], call_pairs={wrappers: None})
    assert targets.function_state(*wrappers, users[0]) == (MAPPED if known else UNMAPPED)


LEAVES = {'read': lambda at: [('load_g', 'EAX', at)], 'write': lambda at: [('store_g', at, 'ECX')],
          'address': lambda at: [('lea_g', 'RAX', at)]}


def leaving(order, leaf, *, moved=0, users=3):
    """`JMP [table + n * 8]` without a row. The cases in the table are its own block (`1`) and two functions,
    `A` and `B`, with the same bytes, because each of them uses the object that lies as far away as that of
    the other one. All of that `moved`, and so are the callers `user<n>`."""
    at = {name: rva + moved for name, rva in {'small': 0x1000, 'A': 0x1080, 'B': 0x10c0}.items()}
    unnamed = {name: {'name': f'FUN_{BASE + rva:x}', 'name_src': 'DEFAULT'} for name, rva in at.items()}
    known = ['one', *(at[case] for case in sorted({*order} - {'1'}))]
    functions = [
        function(at['small'], [('lea_g', 'RDX', DATA + moved), ('switch_mem', 'RDX', 'RCX', known),
                               ('label', 'one'), ('ret',)], **unnamed['small']),
        *(function(at[name], [*LEAVES[leaf](DATA + 0x100 + moved + at[name] - at['A']), ('ret',)],
                   **unnamed[name]) for name in 'AB')]
    for i in range(users):
        at[f'user{i}'] = 0x1200 + moved + 0x40 * i
        functions.append(function(at[f'user{i}'], [
            ('mov_ri', 'EAX', 100 + i), ('add_ri', 'EAX', 5), ('mov_ri', 'ECX', 7), ('call', at['small']),
            ('xor_rr', 'EBX', 'EBX'), ('add_ri', 'EAX', 3), ('ret',)], name=f'user{i}'))
    cases = {'1': functions[0]['blocks'][-1][0], 'A': at['A'], 'B': at['B']}
    entries = struct.pack(f'<{len(order)}Q', *(BASE + cases[case] for case in order))
    return (functions, {rva: name for name, rva in at.items()},
            {DATA + moved + place: byte for place, byte in enumerate(entries)})


@pytest.mark.parametrize('leaf', LEAVES)
@pytest.mark.parametrize('moved', [0, 0x40, 0x100])        # 0x40: B stands where A stood
@pytest.mark.parametrize('new,same', [('1AB1', True), ('1BA1', False), ('1AA1', False), ('1BB1', False)])
def test_cases_that_lead_to_functions_with_equal_bytes_are_told_apart(judged, new, same, moved, leaf):
    """The bytes of a call say how far away the callee stands, but those of a `switch` do not say where its
    cases lead, so equal bytes of the functions there are no sign that the same case leads to the same
    function."""
    rows = judged(leaving('1AB1', leaf), leaving(new, leaf, moved=moved))
    assert len(users(rows)) == 3
    for _name, _row, facts in users(rows):
        assert (facts.verdict in ('unchanged', 'cosmetic')) is same and not facts.deltas
        assert dict(facts.channels)['C4'] == ('equal' if same else 'unavailable')


@pytest.mark.parametrize('moved', [0, 0x200])
@pytest.mark.parametrize('second,known', [(0x1500, True), (0x1540, False)], ids=['same', 'other'])
def test_nor_do_they_hide_another_function_two_calls_away(tmp_path, monkeypatch, second, known, moved):
    """As in `test_callers_that_agree_do_not_hide_another_function_two_calls_away`, but one case of each
    dispatcher leaves it: that of the first one for the function at 0x1500, that of the other one for
    `second`, which has the same bytes. Two more functions call the one at 0x1500 and say where it went."""
    wrappers, dispatchers, users = (0x1000, 0x1040), (0x1100, 0x1180), ((0x1300, 0x1340), (0x1380, 0x13c0))
    others = 0x1600, 0x1640
    readers = []
    for side, (label, sha) in enumerate((('old', OLD_SHA), ('new', NEW_SHA))):
        by = moved * side
        reader = build_reader(tmp_path, label, [
            *(function(at + by, [('call', to + by), ('ret',)])
              for at, to in zip(wrappers, dispatchers, strict=True)),
            *(function(at + by, SWITCH) for at in dispatchers),
            *(function(user[side] + by, [('mov_ri', 'EAX', user[0]), ('call', wrappers[side] + by), ('ret',)])
              for user in users),
            *(function(at + by, [('load_g', 'EAX', at + by + 0x1e00), ('ret',)]) for at in (0x1500, 0x1540)),
            *(function(at + by, [('mov_ri', 'EAX', at), ('call', 0x1500 + by), ('ret',)]) for at in others)],
            sha=sha)
        orders = {2: (1, 2, -(0x1500 + by)), 3: (1, 2, -(second + by))}
        monkeypatch.setattr(reader, 'blocks', lambda fid, read=reader.blocks, orders=orders: [
            block._replace(tables=(orders[fid],) if block.ord == 0 and fid in orders else None)
            for block in read(fid)])
        readers.append(reader)
    pairs = [(old, new + moved) for old, new in (wrappers, *users, *zip(others, others, strict=True))]
    targets = TargetMap(*readers, pairs, call_pairs={pairs[0]: None})
    assert targets.function_state(*pairs[0], pairs[1]) == (MAPPED if known else UNMAPPED)


def callers(orders, called, *, moved=0, apart=0):
    """Dispatchers without a row (`A` in front of `B`) with equal bytes and their own tables with the cases
    `orders`, and a function for each item of `called`: name -> the dispatchers that it calls. All of them
    `moved`, tables too, and the callers by `apart` more, so that the bytes of their calls differ."""
    at = {name: 0x1000 + moved + 0x40 * i for i, name in enumerate('AB')}
    tables = {name: DATA + moved + 0x40 * i for i, name in enumerate('AB')}
    functions, memory = [], {}
    for name in orders:
        made = function(at[name], [
            ('lea_g', 'RDX', tables[name]), ('switch_mem', 'RDX', 'RCX', ['one', 'two']),
            ('label', 'one'), ('mov_ri', 'EAX', 1), ('label', 'two'), ('ret',)],
            name=f'FUN_{BASE + at[name]:x}', name_src='DEFAULT')
        cases = sorted({to for block in made['blocks'] for to, edge in zip(block[3], block[4], strict=True)
                        if edge == 'switch'})
        entries = struct.pack(f'<{len(orders[name])}Q', *(BASE + cases[case] for case in orders[name]))
        memory |= {tables[name] + place: byte for place, byte in enumerate(entries)}
        functions.append(made)
    names = {at[name]: name for name in orders}
    for i, (name, targets) in enumerate(called.items()):
        rva = 0x1200 + moved + apart + 0x40 * i
        names[rva] = name
        functions.append(function(rva, [
            ('mov_ri', 'EAX', 100 + i), ('add_ri', 'EAX', 5), ('mov_ri', 'ECX', 7),
            *(('call', at[target]) for target in targets),
            ('xor_rr', 'EBX', 'EBX'), ('add_ri', 'EAX', 3), ('ret',)], name=name))
    return functions, names, memory


def callee_deltas(found):
    return [(delta.old, delta.new) for delta in found[2].deltas if delta.cls == 'callee']


@pytest.mark.parametrize('swapped', ['A', 'B'])
@pytest.mark.parametrize('moved', [0, 0x100])
def test_a_call_that_went_to_another_dispatcher_is_shown_and_no_other_one(judged, swapped, moved):
    """Two cases changed places in one of the two dispatchers. `other` called A twice and now B once. `same`
    calls both of them in both builds, so it must not get that claim, least of all with the two crossed."""
    steady = {f'steady{i}': name for i, name in enumerate('AABB')}     # they say where the two went
    before, after = {'A': (0, 1), 'B': (0, 1)}, {'A': (0, 1), 'B': (0, 1)} | {swapped: (1, 0)}
    rows = judged(callers(before, {'other': 'AA', 'same': 'AB', **steady}),
                  callers(after, {'other': 'AB', 'same': 'AB', **steady}, moved=moved))
    a, b = (f'0x{0x1000 + moved * side + 0x40 * i:x}' for side, i in ((0, 0), (1, 1)))
    assert callee_deltas(rows['other']) == [(a, b)]
    assert not callee_deltas(rows['same']) and not hidden(rows['same'])


def test_two_dispatchers_that_stayed_are_not_paired_crosswise(judged):
    """The same without other callers: `other` alone says where A went, so `same` has no confirmed counterpart
    for the two. It gets no claim and no proof, as without a `switch` in them."""
    rows = judged(callers({'A': (0, 1), 'B': (0, 1)}, {'other': 'AA', 'same': 'AB'}),
                  callers({'A': (0, 1), 'B': (1, 0)}, {'other': 'AB', 'same': 'AB'}))
    assert callee_deltas(rows['other']) == [('0x1000', '0x1040')]
    assert not callee_deltas(rows['same']) and not hidden(rows['same'])


@pytest.mark.parametrize('second', [(0, 1), (1, 0)], ids=['equal', 'other'])
def test_nor_are_two_that_moved_and_that_nobody_else_calls(judged, second):
    """Whether A and B are the two that stand elsewhere now is not known, whatever their cases say, so the caller
    is neither unchanged nor listed with other callees."""
    orders = {'A': (0, 1), 'B': second}
    rows = judged(callers(orders, {'user': 'AB'}), callers(orders, {'user': 'AB'}, moved=0x100, apart=0x20))
    assert not callee_deltas(rows['user']) and not hidden(rows['user'])


def test_a_callee_that_stayed_is_paired_with_itself_first(judged):
    """The newer build has one more dispatcher, and `user` calls it too. The cases of the one that both builds
    call changed, so nothing is known of that call, but it is not the added one."""
    rows = judged(callers({'B': (0, 1)}, {'user': 'B'}), callers({'A': (1, 1), 'B': (1, 0)}, {'user': 'BA'}))
    added = [delta.new for delta in rows['user'][2].deltas if delta.cls.startswith('call')]
    assert len(added) == 1 and '1000' in added[0]


@pytest.mark.parametrize('moved,apart', [(0, 0), (0x100, 0), (0x100, 0x20)],
                         ids=['in-place', 'moved', 'moved-apart'])
def test_two_dispatchers_with_other_cases_cost_their_callers_no_proof(judged, moved, apart):
    """Each caller calls both of them, and the callers agree where each of the two went. That their cases
    differ from each other says nothing about the calls."""
    orders, called = {'A': (0, 1), 'B': (1, 0)}, {f'user{i}': 'AB' for i in range(3)}
    rows = judged(callers(orders, called), callers(orders, called, moved=moved, apart=apart))
    assert len(users(rows)) == 3 and all(map(hidden, users(rows)))
    assert all(dict(found[2].channels)['C4'] == 'equal' for found in users(rows))


LEAF = [('cmp_ri', 'ECX', 3, True), ('jcc', 'A', 'two'), ('mov_ri', 'EAX', 1), ('ret',), ('label', 'two'),
        ('mov_ri', 'EAX', 2), ('ret',)]
SWITCH = [('lea_g', 'RAX', 0x200), ('switch_jmp', 'RAX', ['one', 'two']), ('label', 'one'), *LEAF[2:]]


def compared_calls(tmp_path, monkeypatch, count, body, *, moved=0, tables=lambda number, build: None):
    """A function calls `count` functions with equal bytes and no row, with `tables(number, build)` in front
    of their cases, as far from the code as in the others. Returns the number of callees without a counterpart
    in each build, whether one is not known, how often each function was decoded for that, and the counted
    work."""
    readers, at = [], (0x1800, 0x1800 + moved)
    for build, (label, sha) in enumerate((('old', OLD_SHA), ('new', NEW_SHA))):
        callees = [0x1000 + at[build] - at[0] + 0x40 * number for number in range(count)]
        reader = build_reader(tmp_path, f'{label}{count}', [
            *(function(rva, [('lea_g', 'RAX', rva - 0xe00) if item[0] == 'lea_g' else item for item in body])
              for rva in callees),
            function(at[build], [*(('call', rva) for rva in callees), ('ret',)])], sha=sha)
        monkeypatch.setattr(reader, 'blocks', lambda fid, read=reader.blocks, build=build: [
            block._replace(tables=tables(fid, build) if block.ord == 0 and fid < count else None)
            for block in read(fid)])
        readers.append(reader)
    views = [load_view(reader, side, count) for side, reader in zip(('older', 'newer'), readers, strict=True)]
    decoded: Counter = Counter()
    with monkeypatch.context() as patch:
        patch.setattr(IrReader, 'instructions', lambda self, fid, plain=IrReader.instructions, **how: (
            decoded.update([(self is readers[0], fid)]), plain(self, fid, **how))[1])
        budget = Budget()
        targets = TargetMap(*readers, [at], budget=budget)
        only = irchannels.callee_leftovers(*views, targets, at, budget)
        unknown = irchannels._undecided(*views, targets, at)
    return [len(side) for side in only], unknown, decoded, budget.used


def rotated(number, build):
    """Other cases in each function, and in each build."""
    return (tuple(1 + (number + build + place) // 2 % 2 for place in range(4)),)


@pytest.mark.parametrize('moved', [0, 0x300])
@pytest.mark.parametrize('body,tables', [(LEAF, lambda *_: None), (SWITCH, lambda *_: ((1, 2, 1),)),
                                         (SWITCH, lambda *_: ()), (SWITCH, rotated)],
                         ids=['no-switch', 'equal', 'unread', 'other-cases'])
def test_equal_callees_without_a_row_are_decoded_once_each(tmp_path, monkeypatch, body, tables, moved):
    """And not once for each two of them: with 400 of them that took half a minute for one caller."""
    _, _, decoded, _ = compared_calls(tmp_path, monkeypatch, 12, body, moved=moved, tables=tables)
    assert max(decoded.values(), default=0) <= (body is SWITCH)


@pytest.mark.parametrize('body,tables', [(LEAF, lambda *_: None), (SWITCH, lambda *_: ((1, 2) * 40,)),
                                         (SWITCH, lambda number, _build: ((1 + number % 2, 2) * 40,))],
                         ids=['no-switch', 'equal', 'other-cases'])
def test_the_work_for_callees_that_stayed_grows_with_their_number_only(tmp_path, monkeypatch, body, tables):
    work = []
    for count in (8, 16, 32):
        only, unknown, _decoded, used = compared_calls(tmp_path, monkeypatch, count, body, tables=tables)
        assert (only, unknown) == ([0, 0], False)
        work.append(used)
    assert work[2] - work[1] <= 2.1 * (work[1] - work[0])


PARTS = [[0, 0x20], [0x200, 0x10]]


@pytest.mark.parametrize('leads,parts,state', [
    ((0x204, 0x204), PARTS, MAPPED), ((0x204, 0x104), PARTS, CONFLICT), ((0x204, 0x20c), PARTS, CONFLICT),
    ((0x204, 0x104), [PARTS[0], [0x100, 0x18], PARTS[1]], UNMAPPED),
    ((0x204, 0x204), [PARTS[0], [0x100, 0x18], PARTS[1]], UNMAPPED)],
    ids=['same', 'behind-a-part', 'other-place', 'part-in-front', 'part-between'])
def test_a_case_in_another_part_is_no_proof_when_parts_changed(tmp_path, monkeypatch, leads, parts, state):
    """A place is the number of its .pdata part and the offset in that. One more part in front of it changes
    the number, so another part can seem to be the same place; nothing is claimed about it either."""
    readers = []
    for label, sha, lead, own in (('old', OLD_SHA, leads[0], PARTS), ('new', NEW_SHA, leads[1], parts)):
        reader = build_reader(tmp_path, label, [
            function(0x1000, SWITCH), function(0x1400, [('call', 0x1000), ('ret',)])], sha=sha)
        reader.functions.eh[0] = json.dumps({'v': 1, 'parts': own})
        monkeypatch.setattr(reader, 'blocks', lambda fid, read=reader.blocks, lead=lead: [
            block._replace(tables=((1, 2, -(0x1000 + lead)),) if fid == block.ord == 0 else None)
            for block in read(fid)])
        readers.append(reader)
    targets = TargetMap(*readers, [(0x1400, 0x1400)])
    assert targets._cases(0x1000, 0x1000)[1] == state
    assert targets.function_state(0x1000, 0x1000) == (MAPPED if state == MAPPED else UNMAPPED)
