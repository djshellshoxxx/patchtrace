"""SPEC-31 05 s2.7 rule 5(iv): what a function without a row leads to, as far as its bytes do not say it. The
name behind an import slot, the text at an address and the callee of a computed call can change under equal
bytes, and no row would show it. Through the real pipeline over hand-assembled x86-64. Synthetic: never live
evidence."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_unified_look_alike_switch import DATA, judged, users  # noqa: E402, F401  (`judged` is a fixture)
from unified_facts_builder import BASE, NEW_SHA, OLD_SHA, build_reader, function  # noqa: E402

from patchtrace.unified.facts.datamap import MAPPED, UNMAPPED, TargetMap  # noqa: E402

LEAVES = {'A': 0x1080, 'B': 0x10c0}         # two functions with equal bytes, each with an object of its own
SLOT = DATA + 0x200
BODIES = {'import': lambda to, moved: [('call_iat', SLOT + moved, f'kernel32.dll!Fn{to}')],
          'text': lambda to, moved: [('lea_g', 'RCX', SLOT + moved, f'text {to}')],
          'call': lambda to, moved: [('load_g', 'EAX', SLOT + moved), ('call_reg', 'RAX')],
          'jump': lambda to, moved: [('load_g', 'EAX', SLOT + moved),
                                     ('switch_jmp', 'RAX', [LEAVES[to] + moved])]}


def image(kind, to, *, moved=0, known=True):
    """`small` has no row. It uses an import, a text or, through a register, a function that is called `to`,
    and three functions call it. All of that `moved`. `known`: Ghidra found out what the register holds."""
    unnamed = {rva: {'name': f'FUN_{BASE + rva:x}', 'name_src': 'DEFAULT'}
               for rva in range(0x1000, 0x1200, 0x40)}
    small = function(0x1000 + moved, [*BODIES[kind](to, moved), *([('ret',)] if kind != 'jump' else [])],
                     **unnamed[0x1000 + moved])
    for row in small['calls'] if kind == 'call' else ():
        row[1] = LEAVES[to] + moved if known else None
    if kind == 'jump' and not known:
        small['calls'] = []
    functions = [small, *(function(rva + moved, [('load_g', 'EAX', rva + moved + DATA - 0x1000), ('ret',)],
                                   **unnamed[rva + moved]) for rva in LEAVES.values())]
    names = {rva + moved: name for name, rva in {'small': 0x1000, **LEAVES}.items()}
    for i in range(3):
        rva = 0x1200 + moved + 0x40 * i
        names[rva] = f'user{i}'
        functions.append(function(rva, [
            ('mov_ri', 'EAX', 100 + i), ('add_ri', 'EAX', 5), ('mov_ri', 'ECX', 7), ('call', 0x1000 + moved),
            ('xor_rr', 'EBX', 'EBX'), ('add_ri', 'EAX', 3), ('ret',)], name=names[rva]))
    return functions, names, {}


@pytest.mark.parametrize('kind', BODIES)
@pytest.mark.parametrize('moved', [0, 0x40, 0x100])
@pytest.mark.parametrize('new', ['A', 'B'])
def test_equal_bytes_do_not_hide_what_else_a_callee_leads_to(judged, new, moved, kind):  # noqa: F811
    """No row but those of the callers of `small` could show a change behind it. None is claimed there."""
    rows = judged(image(kind, 'A'), image(kind, new, moved=moved))
    assert len(users(rows)) == 3
    for _name, _row, facts in users(rows):
        assert (facts.verdict in ('unchanged', 'cosmetic')) is (new == 'A') and not facts.deltas
        assert dict(facts.channels)['C4'] == ('equal' if new == 'A' else 'unavailable')


@pytest.mark.parametrize('kind', ['call', 'jump'])
@pytest.mark.parametrize('known', [(True, False), (False, True), (False, False)])
def test_a_callee_that_one_build_alone_knows_is_no_proof(judged, known, kind):  # noqa: F811
    """What a register holds in both builds without anybody knowing it stays outside, as in every function."""
    rows = judged(*(image(kind, 'A', known=side) for side in known))
    assert len(users(rows)) == 3 and not any(facts.deltas for _name, _row, facts in users(rows))
    assert {facts.verdict == 'unchanged' for _name, _row, facts in users(rows)} == {known == (False, False)}


@pytest.mark.parametrize('second,known', [('A', True), ('B', False)])
@pytest.mark.parametrize('kind', ['import', 'text'])
def test_nor_do_callers_that_agree_hide_it_two_calls_away(tmp_path, kind, second, known):
    """Two callers switched together from one wrapper to another. The functions behind these have no row, and
    the second one uses the import or the text `second`."""
    wrappers, callers = (0x1000, 0x1040), ((0x1300, 0x1340), (0x1380, 0x13c0))       # all moved equally far
    builds = ('old', OLD_SHA), ('new', NEW_SHA)
    readers = [build_reader(tmp_path, label, [
        *(function(at, [('call', at + 0x100), ('ret',)]) for at in wrappers),
        *(function(at + 0x100, [*BODIES[kind](to, 0x2000 - DATA + 0x40 * (to == 'B')), ('ret',)])
          for at, to in zip(wrappers, ('A', second), strict=True)),
        *(function(user[side], [('mov_ri', 'EAX', user[0]), ('call', wrappers[side]), ('ret',)])
          for user in callers)], sha=sha) for side, (label, sha) in enumerate(builds)]
    targets = TargetMap(*readers, [wrappers, *callers], call_pairs={wrappers: None})
    assert targets.function_state(*wrappers, callers[0]) == (MAPPED if known else UNMAPPED)


def chain(to, *, moved=0):
    """`user0..2` -> `via` -> `mid` -> `leaf`, and only `leaf` uses the thing that is called `to`. `twin` has the code of
    `mid` and calls another function, `rest`. Only `leaf`, `rest` and `via` are too small for a row."""
    kind, what = to
    at = {name: 0x1000 + moved + 0x40 * i for i, name in enumerate(('leaf', 'rest', 'mid', 'twin', 'via', 'A', 'B'))}
    around = [('mov_ri', 'EAX', 1), ('add_ri', 'EAX', 5), ('mov_ri', 'ECX', 7)], [('xor_rr', 'EBX', 'EBX'), ('sub_ri', 'EAX', 3)]
    body = {'leaf': BODIES[kind](what, moved), 'rest': [('call_iat', SLOT + 0x80 + moved, 'kernel32.dll!Rest')],
            'mid': [*around[0], ('call', at['leaf']), *around[1]], 'twin': [*around[0], ('call', at['rest']), *around[1]],
            'via': [('call', at['mid'])], **{name: [('load_g', 'EAX', at[name] + DATA - 0x1000)] for name in 'AB'}}
    functions = [function(at[name], [*code, ('ret',)], name=f'FUN_{BASE + at[name]:x}', name_src='DEFAULT')
                 for name, code in body.items()]
    if kind == 'call':
        functions[0]['calls'][0][1] = at[what]
    for i in range(3):
        at[f'user{i}'] = 0x1200 + moved + 0x40 * i
        functions.append(function(at[f'user{i}'], [
            ('mov_ri', 'EAX', 100 + i), ('add_ri', 'EAX', 5), ('mov_ri', 'ECX', 7), ('call', at['via']),
            ('xor_rr', 'EBX', 'EBX'), ('add_ri', 'EAX', 3), ('ret',)], name=f'user{i}'))
    return sorted(functions, key=lambda made: made['rva']), {rva: name for name, rva in at.items()}, {}


@pytest.mark.parametrize('kind', ['import', 'text', 'call'])
@pytest.mark.parametrize('moved', [0, 0x40])
@pytest.mark.parametrize('new', ['A', 'B'])
def test_a_row_that_proves_nothing_is_no_claim_for_the_callers_above_it(judged, new, moved, kind):  # noqa: F811
    """`mid` has a row, but what it calls may be another function now, so the row does not say that `via` still leads
    to the same one. Nor does anything say that the callers of `via` call another one."""
    rows = judged(chain((kind, 'A')), chain((kind, new), moved=moved))
    assert len(users(rows)) == 3 and not any(facts.deltas for _name, _row, facts in users(rows))
    assert {dict(facts.channels)['C4'] for *_, facts in users(rows)} == {'equal' if new == 'A' else 'unavailable'}


@pytest.mark.parametrize('kind', ['import', 'text', 'call'])
@pytest.mark.parametrize('new', ['A', 'B'])
def test_nor_is_such_a_row_a_sign_that_the_callee_above_it_changed(tmp_path, new, kind):
    """The same without the row of `via` that the ladder suggests."""
    sides = [build_reader(tmp_path, label, chain((kind, to))[0], sha=sha)
             for label, sha, to in (('old', OLD_SHA, 'A'), ('new', NEW_SHA, new))]
    mid, twin, via, user = ((rva, rva) for rva in (0x1080, 0x10c0, 0x1100, 0x1200))
    targets = TargetMap(*sides, [mid, twin, user], call_pairs={mid: None, twin: None})
    assert targets.function_state(*via, user) == (MAPPED if new == 'A' else UNMAPPED)
    assert targets.undecided(*via, user) is (new == 'B')


@pytest.mark.parametrize('last', ['register', 'direct'])
def test_what_lies_too_deep_to_be_known_is_no_claim_either(tmp_path, last):
    """`user` calls three wrappers in a row, and the last of them calls a function whose own callee is a jump to
    `far`, which moved. That callee comes from a register or stands in the bytes. Behind that many calls the jump
    is not followed any more. So nothing is proved about the call of `user`, and it must not seem to be another
    call."""
    far, stub, computed, user = 0x1800, 0x1700, 0x1100, 0x1400
    readers = []
    for by, (label, sha) in zip((0, 0x40), (('old', OLD_SHA), ('new', NEW_SHA)), strict=True):
        functions = [
            *(function(at, [('call', at + 0x40), ('ret',)]) for at in (0x1040, 0x1080, 0x10c0)),
            function(computed, [('call_reg', 'RAX') if last == 'register' else ('call', stub), ('ret',)]),
            function(user, [('call', 0x1040), ('ret',)]),
            function(stub, [('jmp', far + by)], kind='thunk', thunk_target=far + by),
            function(far + by, [('mov_ri', 'EAX', 1), ('ret',)])]
        functions[3]['calls'][0][1] = stub
        readers.append(build_reader(tmp_path, label, functions, sha=sha))
    targets = TargetMap(*readers, [(user, user), (far, far + 0x40)])
    assert targets.function_state(stub, stub) == MAPPED
    assert targets.function_state(0x1040, 0x1040) == UNMAPPED
    assert targets.undecided(0x1040, 0x1040, (user, user))
