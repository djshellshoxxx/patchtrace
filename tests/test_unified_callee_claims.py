"""SPEC-31 05 s2.1/s7: what C4 may say about a call whose target is not known to be the same function and not known to
be another one. No row, a row that is only tentative, a candidate or contested, and look-alikes that nobody paired leave
the callee open: C4 is `unavailable`, never `equal` and never a changed callee. A callee that a row pairs with something
else, or whose code differs from the other one without any row between them, stays visible.
Hand-assembled x86-64 through the real ingest; synthetic, never live evidence."""
from __future__ import annotations

import pytest
from unified_facts_builder import build_pair, decided, function, run_facts

from patchtrace.unified.contracts import Atom, Support, ladder_ref
from patchtrace.unified.facts.channels import loose_pairs
from patchtrace.unified.facts.datamap import UNMAPPED, TargetMap
from patchtrace.unified.fusion.arbiter import Decided
from patchtrace.unified.limits import Budget

OLD = {'callee': 0x1200, 'second': 0x1240, 'jump': 0x1300, 'g': 0x3000}
NEW = {'callee': 0x1280, 'second': 0x12c0, 'jump': 0x1340, 'g': 0x3000}
BODY = [('mov_ri', 'EAX', 1), ('add_ri', 'EAX', 3), ('ret',)]
EDITED = [('mov_ri', 'EAX', 1), ('add_ri', 'EAX', 4), ('ret',)]
READS = [('load_g', 'EAX', 'g'), ('add_ri', 'EAX', 3), ('ret',)]
CALLER = [('mov_ri', 'EAX', 5), ('call', 'callee'), ('ret',)]
F, G = (0x1000, 0x1000), (0x1100, 0x1100)
CALLEE = (OLD['callee'], NEW['callee'])


def side(sym, body, *, caller=CALLER, second=None, jump=None, other=None):
    """`f` calls `callee`, which stands somewhere else in the newer build, so no address says what it is."""
    out = [function(0x1000, caller, name='f', sym=sym)]
    if other is not None:
        out.append(function(0x1100, other, name='g', sym=sym))
    out.append(function(sym['callee'], body, name='callee', sym=sym))
    if second is not None:
        out.append(function(sym['second'], second, name='second', sym=sym))
    if jump is not None:
        out.append(function(sym['jump'], [('tail_call', jump)], name='jump', sym=sym, kind='thunk',
                            thunk_target=sym[jump]))
    return sorted(out, key=lambda fn: fn['rva'])


def loose(pair, decision, *, anchors=(), tier='B', atoms=1):
    """A row that maps nothing, with `atoms` atoms of the ladder that rest on `anchors`."""
    found = tuple(Atom(source='pt-ladder', step=f'call-site{k or ""}', tier=tier, cardinality='1:1', cls='E-CALL',
                       older_rva=pair[0], newer_rva=pair[1], ref=ladder_ref(2, anchors)) for k in range(atoms))
    return Decided(older=(pair[0],), newer=(pair[1],), decision=decision,
                   support=(Support(component='K1', tier=tier, atom_index=0),), contest=None, atoms=found, hints=(),
                   pair=pair, mapped=False)


def judged(tmp_path, old, new, rows):
    """(C4, verdict, [(class, channel)]) of `f`."""
    facts = run_facts(tmp_path, old, new, rows=[decided(*F), *rows]).facts('f')
    return dict(facts.channels)['C4'], facts.verdict, [(d.cls, d.channel) for d in facts.deltas]


OPEN = ('unavailable', 'review', [])
CLAIMED = ('differs', 'review', [('callee', 'C4')])


# --- a row that maps nothing ----------------------------------------------------------------------------------------------

@pytest.mark.parametrize('body', [BODY, EDITED], ids=['same-code', 'edited'])
@pytest.mark.parametrize('decision', ['tentative', 'candidate', 'contested', 'matched'])
def test_an_unproven_row_of_the_callee_is_no_changed_callee(tmp_path, decision, body):
    """`matched` without a tier A or M support maps nothing either (05 s2.7)."""
    assert judged(tmp_path, side(OLD, BODY), side(NEW, body), [loose(CALLEE, decision)]) == OPEN


def test_a_row_of_the_thunks_or_of_their_targets_leaves_the_call_open(tmp_path):
    caller = [('mov_ri', 'EAX', 5), ('call', 'jump'), ('ret',)]
    old = side(OLD, BODY, caller=caller, jump='callee')
    new = side(NEW, EDITED, caller=caller, jump='callee')
    assert judged(tmp_path, old, new, [loose((OLD['jump'], NEW['jump']), 'tentative')]) == OPEN
    assert judged(tmp_path, old, new, [loose(CALLEE, 'tentative')]) == OPEN
    direct = side(NEW, EDITED)                         # the newer build calls the function itself
    assert judged(tmp_path, old, direct, [loose(CALLEE, 'tentative')]) == OPEN
    assert judged(tmp_path, old, new, []) == CLAIMED    # two jumps look alike, whatever they reach


def test_a_row_that_rests_on_the_judged_call_does_not_hide_a_retargeted_call(tmp_path):
    """The ladder derives such a row from the call itself: it knows nothing that the call does not say."""
    old, new = side(OLD, BODY), side(NEW, EDITED)
    assert judged(tmp_path, old, new, [loose(CALLEE, 'tentative', anchors=[F])]) == CLAIMED
    assert judged(tmp_path, old, new, [loose(CALLEE, 'tentative', anchors=[G])]) == OPEN
    assert judged(tmp_path, old, new, [loose(CALLEE, 'tentative', anchors=[F, G])]) == OPEN
    assert judged(tmp_path, old, new, [loose(CALLEE, 'tentative', anchors=[F], atoms=2)]) == OPEN


def test_loose_pairs_are_the_rows_that_map_nothing():
    rows = [decided(1, 1), decided(2, 2, tier='B'), loose((3, 3), 'tentative', anchors=[F]),
            loose((4, 4), 'candidate', anchors=[F], atoms=2), loose((5, 5), 'contested')]
    assert loose_pairs(rows) == {(2, 2): None, (3, 3): F, (4, 4): None, (5, 5): None}


# --- no row at all ----------------------------------------------------------------------------------------------------------

def test_look_alikes_that_nobody_paired_leave_the_call_open(tmp_path):
    assert judged(tmp_path, side(OLD, READS), side({**NEW, 'g': 0x3040}, READS), []) == OPEN


def test_other_code_that_nobody_paired_stays_visible(tmp_path):
    """The only trace of this change is C4: the address is masked in every other channel."""
    assert judged(tmp_path, side(OLD, BODY), side(NEW, EDITED), []) == CLAIMED


def test_a_look_alike_that_has_a_row_is_no_open_callee(tmp_path):
    """The older callee became `second`; the newer build calls the look-alike of it that is new."""
    old, new = side(OLD, BODY), side(NEW, BODY, second=EDITED)
    c4, _verdict, deltas = judged(tmp_path, old, new, [decided(OLD['callee'], NEW['second'])])
    assert c4 == 'differs' and [cls for cls, _channel in deltas] == ['callee']


# --- the calls of one function together ---------------------------------------------------------------------------------------

TWICE = [('mov_ri', 'EAX', 5), ('call', 'callee'), ('call', 'callee'), ('ret',)]
BOTH = [('mov_ri', 'EAX', 5), ('call', 'callee'), ('call', 'second'), ('ret',)]
SECOND = (OLD['second'], NEW['second'])


def test_another_number_of_calls_stays_visible(tmp_path):
    c4, _verdict, deltas = judged(tmp_path, side(OLD, BODY, caller=TWICE), side(NEW, EDITED),
                                  [loose(CALLEE, 'tentative')])
    assert c4 == 'differs' and deltas == [('call-removed', 'C2')]


def test_a_known_callee_is_never_used_up_by_an_open_one(tmp_path):
    """`callee` and `second` are look-alikes: the pair that a row proves comes first, whatever the addresses say."""
    swapped = {**NEW, 'callee': NEW['second'], 'second': NEW['callee']}
    for sym in (NEW, swapped):
        old = side(OLD, BODY, caller=BOTH, second=EDITED)
        new = side(sym, EDITED, caller=BOTH, second=EDITED)
        rows = [loose((OLD['callee'], sym['callee']), 'tentative'), decided(OLD['second'], sym['second'])]
        assert judged(tmp_path, old, new, rows) == OPEN


def test_an_open_callee_does_not_hide_a_changed_one(tmp_path):
    old = side(OLD, BODY, caller=BOTH, second=[('mov_ri', 'ECX', 9), ('ret',)])
    new = side(NEW, EDITED, caller=BOTH, second=[('mov_ri', 'EDX', 9), ('ret',)])
    assert judged(tmp_path, old, new, [loose(CALLEE, 'tentative')]) == CLAIMED


def added(tmp_path, new_caller, second, *, rows=()):
    """(C4, what is said, its newer address) when `f` calls `second` as well in the newer build only."""
    old, new = side(OLD, BODY), side(NEW, BODY, caller=new_caller, second=second)
    facts = run_facts(tmp_path, old, new, rows=[decided(*F), *rows]).facts('f')
    delta, = (d for d in facts.deltas if d.cls in ('callee', 'call-added', 'call-removed'))
    return dict(facts.channels)['C4'], (delta.cls, delta.channel), delta.newer_rva


def test_an_added_call_that_only_c4_sees_has_the_address_of_the_call(tmp_path):
    """The alignment lays the new call beside the call of `callee`, of which nothing says whether it is the same
    function, and leaves the call behind it unmatched. Which call is new is known all the same."""
    mov, *_ = CALLER
    first = [mov, ('call', 'second'), ('call', 'callee'), ('ret',)]
    other = [('mov_ri', 'ECX', 9), ('ret',)]
    loosely = [loose(CALLEE, 'tentative')]
    said = 'differs', ('call-added', 'C4')
    assert added(tmp_path, first, other, rows=loosely) == (*said, 0x1005)
    twice = [*first[:3], ('call', 'second'), ('ret',)]
    facts = run_facts(tmp_path, side(OLD, BODY), side(NEW, BODY, caller=twice, second=other),
                      rows=[decided(*F), *loosely]).facts('f')
    places = [d.newer_rva for d in facts.deltas if (d.cls, d.channel) == said[1]]
    assert 0x1000 in places and 0x1005 not in places         # one of two calls: which one is not known


def test_an_added_call_of_a_look_alike_has_the_address_of_the_call_that_it_names(tmp_path):
    """`second` has the code of `callee`, and only a tentative row says which of the two was there before. The delta
    names `second`, so it leads to the call of `second`."""
    first = [CALLER[0], ('call', 'second'), ('call', 'callee'), ('ret',)]
    c4, said, at = added(tmp_path, first, BODY, rows=[loose(CALLEE, 'tentative')])
    assert (c4, said) == ('differs', ('call-added', 'C4')) and at == 0x1005


def test_a_callee_that_a_row_proves_is_equal_beside_any_look_alikes(tmp_path):
    """Every call has its proven counterpart, so the look-alikes among the callees leave nothing open."""
    old, new = (side(sym, BODY, caller=BOTH, second=BODY) for sym in (OLD, NEW))
    c4, verdict, deltas = judged(tmp_path, old, new, [decided(*CALLEE), decided(*SECOND)])
    assert (c4, verdict, deltas) == ('equal', 'cosmetic', [])


@pytest.mark.parametrize('rows', [[], [loose(CALLEE, 'tentative')], [loose(CALLEE, 'candidate', anchors=[F])]])
@pytest.mark.parametrize('body', [BODY, EDITED], ids=['same-code', 'edited'])
def test_the_swapped_comparison_says_the_same(tmp_path, rows, body):
    back = [loose(row.pair[::-1], row.decision, anchors=[F] if 'by' in row.atoms[0].ref else ()) for row in rows]
    ahead = judged(tmp_path, side(OLD, BODY), side(NEW, body), rows)
    assert ahead == judged(tmp_path, side(NEW, body), side(OLD, BODY), back)


@pytest.mark.parametrize('to', ['callee', 'second', None])
def test_a_callee_that_only_the_call_record_names_can_be_open(tmp_path, to):
    """No operand names what a call through a register reaches, so nothing differs but what the record says. Nothing proves
    that the function is the same then, and the verdict says that somebody has to look."""
    caller = [('mov_ri', 'EAX', 5), ('call_reg', 'RAX'), ('ret',)]
    sides = [side(sym, BODY, caller=caller, second=BODY) for sym in (OLD, NEW)]
    for functions, sym, name in zip(sides, (OLD, NEW), (to and 'callee', to), strict=True):
        functions[0]['calls'][0][1] = sym.get(name)
    facts = run_facts(tmp_path, *sides, rows=[decided(*F)]).facts('f')
    found = dict(facts.channels)['C4'], facts.verdict, facts.proof, facts.deltas
    assert found == (('equal', 'unchanged', 'UNCH/1', ()) if to is None else ('unavailable', 'review', None, ()))


# --- equal bytes, so only the place and the other callers tell the callees apart ------------------------------------------

def table(calls, stubs, *, moved=0, jumps=(), imports=False, objects=False):
    """`u<i>` calls the stub `calls[i]`, or several. The `stubs` stand one behind the other and have the same bytes, or each calls an
    import of its name, or each reads an object of its own that two functions `w` write. `jumps`: every call goes through
    a jump, or only the calls in upper case, through the jump of that name to the stub or the other jump that is given. All
    functions stand `moved` farther."""
    calls, jumps = (calls.upper(), {name: name for name in stubs}) if jumps is True else (calls, dict(jumps))
    at = {name: 0x1400 + moved + 0x10 * i for i, name in enumerate(stubs)}
    jump = {name.upper(): 0x1600 + moved + 0x10 * i for i, name in enumerate(jumps)}
    sym = at | jump
    item = {name: 0x3000 + moved + 0x10 * i for i, name in enumerate(stubs)}
    out = [function(0x1000 + moved + 0x40 * i, [('mov_ri', 'EAX', 9 + i), *(('call', name) for name in names),
                                                    ('ret',)], name=f'u{i}', sym=sym) for i, names in enumerate(calls)]
    for name, rva in at.items():
        body = [('call_iat', 0x1f00 + 8 * ord(name) % 0x40, f'k.dll!{name}'), ('ret',)] if imports else \
            [('load_g', 'EAX', item[name]), ('ret',)] if objects else BODY
        out.append(function(rva, body, name=f's{rva:x}'))
        out += [function(0x1800 + moved + 0x20 * (2 * (ord(name) % 32) + k), [
            ('mov_ri', 'EDX', 2 * ord(name) + k), ('store_g', item[name], 'EDX'), ('ret',)], name=f'w{name}{k}')
            for k in (0, 1) if objects]
    out += [function(jump[name.upper()], [('tail_call', sym[to])], name=f'j{name}', kind='thunk', thunk_target=sym[to])
            for name, to in jumps.items()]
    return sorted(out, key=lambda fn: fn['rva'])


def said_of(tmp_path, old, new, *, also=(), known=()):
    """[(C4, proven, [class])] of the callers. Only they, the functions `w` and those of `known` have a row, and `also`
    one that maps nothing."""
    rva = {fn['name']: fn['rva'] for fn in new}
    rows = [decided(fn['rva'], rva[fn['name']]) for fn in old
            if (fn['name'][0] in 'uw' or fn['name'] in known) and fn['name'] in rva]
    rows += [loose((fn['rva'], rva[fn['name']]), 'tentative') for fn in old if fn['name'] in also]
    facts = run_facts(tmp_path, old, new, rows=rows)
    found = [facts.facts(fn['name']) for fn in old if fn['name'] in rva and (fn['name'][0] == 'u' or fn['name'] in also)]
    return [(dict(f.channels)['C4'], bool(f.proof), [d.cls for d in f.deltas]) for f in found]


KEPT, UNKNOWN, OTHER = ('equal', True, []), ('unavailable', False, []), ('differs', False, ['callee'])


@pytest.mark.parametrize('jumps', [(), True], ids=['direct', 'jumps'])
def test_the_callers_of_a_stub_count_also_when_they_reach_it_through_a_jump(tmp_path, jumps):
    """`a` was dropped, so `b` stands where it stood, and the only caller of `a` calls `b` now. Three callers that nobody
    touched say that the stub at that address is not `a`. Nothing says which of the four was changed."""
    old = table('bbba', 'abc', jumps=jumps)
    assert said_of(tmp_path, old, table('bbbb', 'bc', jumps=jumps)) == [UNKNOWN] * 4


@pytest.mark.parametrize('jumps', [{'c': 'b'}, {'c': 'D', 'd': 'b'}], ids=['one-jump', 'two-jumps'])
def test_nor_do_direct_callers_hide_what_the_callers_of_a_jump_say(tmp_path, jumps):
    """The same, but only the calls of `b` that nobody touched go through a jump. The three others call the same address
    in both builds and may have been switched together."""
    old, new = table('CCCaaa', 'ab', jumps=jumps), table('CCCbbb', 'b', jumps=jumps)
    assert said_of(tmp_path, old, new)[3:] == [UNKNOWN] * 3


@pytest.mark.parametrize('moved', [0x40, 0x100])
@pytest.mark.parametrize('calls', ['AA', 'AAAAb', 'AAAab'])
def test_the_callers_of_a_changed_jump_do_not_prove_that_it_stayed(tmp_path, calls, moved):
    """The jump that led to `a` leads to `b` now, and nobody touched its callers. All code moved, so its bytes do not
    show that. If the callers voted, they would prove that `a` became `b`, and nothing had changed."""
    old, new = table(calls, 'abc', jumps={'a': 'a'}), table(calls, 'abc', jumps={'a': 'b'}, moved=moved)
    assert said_of(tmp_path, old, new, also=['ja']) == [UNKNOWN] * (len(calls) + 1)
    same = table(calls, 'abc', jumps={'a': 'a'}, moved=moved)     # nothing changed: open, but no claim either
    assert not any(classes for _c4, _proven, classes in said_of(tmp_path, old, same, also=['ja']))


@pytest.mark.parametrize('calls,jumps,after', [
    ('AD', {'a': 'a', 'd': 'A'}, {'a': 'b', 'd': 'A'}), ('AEE', {'a': 'a', 'd': 'A', 'e': 'D'}, {'a': 'b', 'd': 'A', 'e': 'D'}),
    ('AD', {'a': 'a', 'd': 'a'}, {'a': 'b'})], ids=['two-jumps', 'three-jumps', 'one-jump-now'])
def test_nor_do_the_callers_of_other_jumps_that_lead_there(tmp_path, calls, jumps, after):
    """Only the jump that led to `a` was changed, and it leads to `b` now. It is called directly and through another jump, or
    two jumps to `a` have become this one. All that nobody touched would agree that `a` became `b`."""
    old = table(calls, 'ab', jumps=jumps)
    new = table(calls if after.keys() == jumps.keys() else 'AA', 'ab', jumps=after, moved=0x100)
    assert said_of(tmp_path, old, new, also=[f'j{name}' for name in after]) == [UNKNOWN] * (len(calls) + len(after))


def test_the_row_of_a_changed_jump_is_not_proven_by_its_only_caller(tmp_path):
    """The jump that led to `a` leads to `b` now, and only `u0` calls it. `u1` went from `a` to `b` as well, and `u2` still
    calls `a`: one against one."""
    old, new = table('Aaa', 'ab', jumps={'a': 'a'}), table('Aba', 'ab', jumps={'a': 'b'}, moved=0x100)
    assert said_of(tmp_path, old, new, also=['ja']) == [UNKNOWN] * 4


def test_functions_are_not_proven_by_the_jumps_that_they_call(tmp_path):
    """`u0` and `u1` called two jumps to `a` and call two jumps to `b` now. `u2` still calls `a`."""
    jumps = {'a': 'a', 'd': 'a', 'b': 'b', 'e': 'b'}
    old, new = table(['AD', 'AD', 'a'], 'ab', jumps=jumps), table(['BE', 'BE', 'a'], 'ab', jumps=jumps, moved=0x100)
    assert said_of(tmp_path, old, new) == [UNKNOWN] * 3


def test_the_jump_of_a_changed_call_does_not_speak_against_the_other_call_of_its_function(tmp_path):
    """One function calls `a` in both builds, directly, and went from the jump to `a` to the jump to `b`."""
    old, new = (table([calls], 'ab', jumps={'a': 'a', 'b': 'b'}) for calls in ('aA', 'aB'))
    assert said_of(tmp_path, old, new) == [OTHER]


def test_every_caller_behind_a_jump_is_counted_as_work(tmp_path):
    used = []
    for name in 'aA':
        budget, image = Budget(), table(name * 12, 'a', jumps={'a': 'a'})
        pairs = [(fn['rva'], fn['rva']) for fn in image if fn['name'][0] == 'u']
        folder = tmp_path / f'calls-{name.isupper()}'
        folder.mkdir()
        TargetMap(*build_pair(folder, image, image), pairs, budget=budget)
        used.append(budget.used)
    assert used[1] - used[0] >= 12


def test_a_function_that_calls_directly_and_through_a_jump_contradicts_once(tmp_path):
    """`u0` and the jump went from `b` to `a`. With the other caller of the jump that makes two against the four that
    call `a` in both builds, or against the three others when one of these is judged."""
    old = table(['bB', 'B', *'aaaa'], 'ab', jumps={'b': 'b'})
    assert said_of(tmp_path, old, table(['aB', 'B', *'aaaa'], 'ab', jumps={'b': 'a'}))[2:] == [KEPT] * 4


def test_jumps_that_only_unproven_look_alikes_call_prove_nothing(tmp_path):
    """`f` calls `y` and `z` instead of `v` and `w`. The ladder pairs these from that call, and all that they call are two
    jumps each, which lead to `a` before and to `b` now. If these said something, `a` would have become `b` and `f` be unchanged."""
    def image(moved, *calls):
        at = {name: 0x1100 + moved + 0x40 * i for i, name in enumerate('vyzwpqrsab')}
        leads = {'p': 'a', 'q': 'a', 'r': 'b', 's': 'b'}
        body = {'a': BODY, 'b': BODY, **{name: [('tail_call', to)] for name, to in leads.items()},
                'f': [('mov_ri', 'EAX', 5), *(('call', name) for name in calls), ('ret',)]}
        for name, jumps in {'v': 'pq', 'y': 'rs', 'w': 'pq', 'z': 'rs'}.items():
            first = ('mov_ri', 'EAX', 1) if name in 'vy' else ('mov_ri', 'ECX', 2)
            body[name] = [first, *(('call', jump) for jump in jumps), ('ret',)]
        at['f'] = 0x1000 + moved
        return at, sorted((function(at[name], items, name=name, sym=at, **(
            {'kind': 'thunk', 'thunk_target': at[leads[name]]} if name in leads else {})) for name, items in body.items()),
            key=lambda fn: fn['rva'])

    (old, before), (new, after) = image(0, *'vw'), image(0x400, *'yz')
    f, first, second = (old['f'], new['f']), (old['v'], new['y']), (old['w'], new['z'])
    targets = TargetMap(*build_pair(tmp_path, before, after), [f, first, second], call_pairs={first: f, second: f})
    assert [targets.function_state(*pair, f) for pair in (first, second)] == [UNMAPPED] * 2


def test_a_jump_to_the_same_address_may_have_been_changed(tmp_path):
    """`a` was dropped, so `b` stands where it stood, and the jump that led to `a` leads there. One function called `b` and
    still does. The callers of the jump, however many, do not outvote it."""
    old, new = table('AAAb', 'ab', jumps={'a': 'a'}), table('AAAb', 'b', jumps={'a': 'b'})
    assert said_of(tmp_path, old, new)[:3] == [UNKNOWN] * 3


def test_a_function_does_not_prove_itself_by_a_jump(tmp_path):
    """One function called `a`, directly and through a jump, and calls `b` in both ways now. It cannot prove itself."""
    old, new = (table([name + name.upper()], 'abc', jumps={'a': 'a', 'b': 'b'}, moved=moved)
                for name, moved in (('a', 0), ('b', 0x100)))
    assert said_of(tmp_path, old, new) == [UNKNOWN]


@pytest.mark.parametrize('known,last', [((), UNKNOWN), (('s1400',), KEPT)], ids=['no-row', 'row'])
def test_a_changed_jump_away_from_a_function_with_a_row_says_nothing_about_others(tmp_path, known, last):
    """The jump that led to `a` leads to `b` now, and another function calls `b` in both builds. A row says that `a` is
    still `a`, so the jump does not speak against `b`, like a call of `a` that went to `b`."""
    old, new = (table('AAb', 'ab', jumps={'a': to}) for to in 'ab')
    assert said_of(tmp_path, old, new, known=known) == [OTHER if known else UNKNOWN] * 2 + [last]


def test_a_stub_that_moved_with_the_code_around_it_is_no_changed_callee(tmp_path):
    """All code moved by the size of one stub, so `a` stands where `b` stood. A runtime library has such stubs behind each
    other, and only its entry function calls them."""
    assert said_of(tmp_path, table('a', 'ab'), table('a', 'ab', moved=0x10)) == [UNKNOWN]
    assert said_of(tmp_path, table('a', 'ab'), table('b', 'ab')) == [OTHER]


def test_a_function_that_is_known_to_be_another_one_is_no_third_function(tmp_path):
    """`x` was added in front, so each getter stands where the one behind it stood. Its object moved in the same way, which
    the functions that write the objects show: the getter at the old address is not the one that was called."""
    old = table('abc', 'abc', objects=True)
    assert said_of(tmp_path, old, table('abc', 'xabc', objects=True)) == [UNKNOWN] * 3
    assert said_of(tmp_path, old, table('abc', 'abc', objects=True)) == [KEPT] * 3
    assert said_of(tmp_path, old, table('bbc', 'abc', objects=True)) == [OTHER, UNKNOWN, KEPT]


def test_the_function_that_a_call_reaches_is_no_third_function(tmp_path):
    """Two of the three callers of `b` agree on what it became, and that is what the judged one calls too."""
    old, new = table('bbba', 'ab'), table('xbba', 'yaxb', moved=0x40)
    assert said_of(tmp_path, old, new) == [OTHER, UNKNOWN, UNKNOWN, UNKNOWN]


@pytest.mark.parametrize('moved', [0x10, 0x200])
def test_callers_that_were_switched_together_do_not_outvote_the_names(tmp_path, moved):
    """Three callers went from `b` to `e`, so most callers of `e` called another stub before. The import says that the
    first one still calls the same."""
    old, same, claimed = table('ebbb', 'abcde', imports=True), UNKNOWN, OTHER
    kept = said_of(tmp_path, old, table('eeee', 'abcde', moved=moved, imports=True))
    assert kept == [same, claimed, claimed, claimed]
    assert said_of(tmp_path, old, table('eeee', 'acde', moved=moved, imports=True))[0] == same
    assert said_of(tmp_path, table('eeee', 'acde', imports=True), table('ebbb', 'abcde', moved=moved, imports=True))[0] == same


@pytest.mark.parametrize('known', [(True, False), (False, True), (True, True)])
def test_an_import_that_one_build_alone_knows_leaves_the_stub_open(tmp_path, known):
    """Nothing moved, and the stub has the same bytes. But the import behind a slot is a part of what a stub does."""
    sides = [table('aa', 'a', imports=True) for _ in known]
    for functions, found in zip(sides, known, strict=True):
        operand = next(fn for fn in functions if fn['name'][0] == 's')['insns'][0][4][0]
        assert operand[3] == [['READ', 'ext:k.dll!a']]
        if not found:
            operand[3] = []
    assert said_of(tmp_path, *sides) == [KEPT if all(known) else UNKNOWN] * 2


def test_of_two_calls_that_may_be_the_same_the_one_at_its_old_place_is_kept(tmp_path):
    """The object that both read moved, so nothing is known about either. The call of the function at the other address is
    the one that was added."""
    at = {'callee': 0x1200, 'second': 0x1240}
    one = [('mov_ri', 'EAX', 5), ('call', 'second'), ('ret',)]
    old = side({**at, 'g': 0x3000}, READS, caller=one, second=READS)
    new = side({**at, 'g': 0x3040}, READS, caller=BOTH, second=READS)
    found = [(d.cls, d.newer_rva) for d in run_facts(tmp_path, old, new, rows=[decided(*F)]).facts('f').deltas]
    assert [d for d in found if d[0] != 'unknown'] == [('call-added', new[0]['calls'][0][0])]
