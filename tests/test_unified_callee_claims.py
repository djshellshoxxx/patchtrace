"""SPEC-31 05 s2.1/s7: what C4 may say about a call whose target is not known to be the same function and not known to
be another one. No row, a row that is only tentative, a candidate or contested, and look-alikes that nobody paired leave
the callee open: C4 is `unavailable`, never `equal` and never a changed callee. A callee that a row pairs with something
else, or whose code differs from the other one without any row between them, stays visible.
Hand-assembled x86-64 through the real ingest; synthetic, never live evidence."""
from __future__ import annotations

import pytest
from unified_facts_builder import decided, function, run_facts

from patchtrace.unified.contracts import Atom, Support, ladder_ref
from patchtrace.unified.facts.channels import loose_pairs
from patchtrace.unified.fusion.arbiter import Decided

OLD = {'callee': 0x1200, 'second': 0x1240, 'jump': 0x1300, 'g': 0x3000}
NEW = {'callee': 0x1280, 'second': 0x12c0, 'jump': 0x1340, 'g': 0x3000}
BODY = [('mov_ri', 'EAX', 1), ('add_ri', 'EAX', 3), ('ret',)]
EDITED = [('mov_ri', 'EAX', 1), ('add_ri', 'EAX', 4), ('ret',)]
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
    reads = [('load_g', 'EAX', 'g'), ('add_ri', 'EAX', 3), ('ret',)]
    assert judged(tmp_path, side(OLD, reads), side({**NEW, 'g': 0x3040}, reads), []) == OPEN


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
