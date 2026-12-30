"""SPEC-31 05 s2.2/s7: what C2 says about a call. The alignment leaves a call unmatched when its place in the code
changed; it is `call-removed` or `call-added` only when the number of calls of that callee changed too (C4 has it left
over). A call that is still made is one `unknown` delta with both addresses. A call through an import thunk is the
same callee for C2 and C4, so a changed one is listed once and C4 anchors it.
Hand-assembled x86-64 through the real ingest; synthetic, never live evidence."""
from __future__ import annotations

import random
from collections import Counter

import pytest
from unified_facts_builder import BASE, function, run_facts

from patchtrace.unified.registry import CHANNEL_VERSIONS

SYM = {'one': 0x1200, 'two': 0x1240, 'three': 0x1280, 'sleep': 0x1300, 'beep': 0x1320, 'i_sleep': 0x2100,
       'i_beep': 0x2108, 'i_open': 0x2110}
SLEEP, BEEP, OPEN = 'kernel32.dll!Sleep', 'kernel32.dll!Beep', 'kernel32.dll!Open'
THUNK = {'sleep': ('call_thunk', 'sleep', SLEEP), 'beep': ('call_thunk', 'beep', BEEP)}
SLOT = {'sleep': ('call_iat', 'i_sleep', SLEEP), 'beep': ('call_iat', 'i_beep', BEEP)}
ONE, TWO, THREE = (('call', name) for name in ('one', 'two', 'three'))
CHECK = [('cmp_ri', 'ECX', 6), ('jcc', 'A', 'skip'), ('mov_ri', 'EDX', 1), ('label', 'skip')]
TAIL = [('mov_rr', 'ECX', 'EAX'), ('ret',)]
RET = ('ret',)


def image(items):
    def stub(name, key, slot):
        return function(SYM[name], [('jmp_iat', slot, key)], name=name, sym=SYM, kind='thunk',
                        imp={'dll': 'KERNEL32.DLL', 'name': key.partition('!')[2], 'ordinal': None})
    return [function(0x1000, items, name='f', sym=SYM),
            *(function(SYM[name], [('mov_ri', 'EAX', i), ('ret',)], name=name) for i, name in enumerate(('one', 'two', 'three'))),
            stub('sleep', SLEEP, 'i_sleep'), stub('beep', BEEP, 'i_beep')]


@pytest.fixture
def judge(tmp_path):
    """`judge(old, new)` -> (verdict, second channel, C4, calls); a call is (class, channel, older RVA, newer RVA) in
    offsets from `f`. The swapped comparison must say the same with the sides exchanged, about everything."""
    mirror = {'call-removed': 'call-added', 'call-added': 'call-removed', 'block-removed': 'block-added',
              'block-added': 'block-removed'}

    def said(facts):
        return sorted(((d.cls, d.channel, d.older_rva, d.newer_rva, d.old, d.new) for d in facts.deltas),
                      key=repr)

    def run(old, new):
        there, back = (run_facts(tmp_path, image(a), image(b)).facts('f')
                       for a, b in ((old, new), (new, old)))
        assert (back.verdict, back.second_channel) == (there.verdict, there.second_channel)
        assert back.channels == there.channels
        assert said(there) == sorted(((mirror.get(cls, cls), channel, o, n, before, after)
                                      for cls, channel, n, o, after, before in said(back)), key=repr)
        calls = [(cls, channel, *(None if rva is None else rva - 0x1000 for rva in (o, n)))
                 for cls, channel, o, n, before, after in said(there)
                 if 'CALL' in f'{before}{after}' or channel == 'C4']
        return there.verdict, there.second_channel, dict(there.channels)['C4'], sorted(calls, key=repr)
    return run


# --- calls that are still made -------------------------------------------------------------------------------------------

def test_a_moved_call_is_one_unknown_change_with_both_addresses(judge):
    verdict, second, c4, calls = judge([ONE, *CHECK, *TAIL], [*CHECK, ONE, *TAIL])
    assert (verdict, second, c4) == ('review', None, 'equal')
    assert calls == [('unknown', 'C2', 0x0, 0xa)]


def test_a_removed_call_beside_a_moved_one_is_the_only_removed_call(judge):
    verdict, second, c4, calls = judge([ONE, THREE, *CHECK, *TAIL], [*CHECK, ONE, *TAIL])
    assert (verdict, second, c4) == ('material', 'C4', 'differs')
    assert calls == [('call-removed', 'C2', 0x5, None), ('unknown', 'C2', 0x0, 0xa)]


def test_one_of_two_calls_of_the_same_callee_is_gone(judge):
    """Which of the two is gone is not known; that one is gone is."""
    verdict, second, _c4, calls = judge([ONE, ONE, *CHECK, *TAIL], [*CHECK, ONE, *TAIL])
    assert (verdict, second) == ('material', 'C4')
    assert calls == [('call-removed', 'C2', 0x0, None), ('unknown', 'C2', 0x5, 0xa)]


def test_a_retargeted_call_explains_the_callee_that_is_left_over(judge):
    """`one` is called once less because the call behind the check went to `two`, not because of the moved call."""
    old = [ONE, *CHECK[:2], ONE, CHECK[3], ('ret',)]
    new = [*CHECK[:2], TWO, CHECK[3], ONE, ('ret',)]
    verdict, second, _c4, calls = judge(old, new)
    assert (verdict, second) == ('material', 'C4')
    assert calls == [('callee', 'C2', 0xa, 0x5), ('unknown', 'C2', 0x0, 0xa)]


def test_a_call_that_the_alignment_took_for_another_one_is_not_the_removed_one(judge):
    """The remaining call of `two` stands where `one` was called: `one` is gone, `two` moved up, and no callee changed."""
    verdict, second, c4, calls = judge([ONE, TWO, ('ret',)], [TWO, ('ret',)])
    assert (verdict, second, c4) == ('material', 'C4', 'differs')
    assert calls == [('call-removed', 'C2', 0x0, None), ('unknown', 'C2', 0x5, 0x0)]


@pytest.mark.parametrize('old, new, expected', [
    ([ONE, TWO, THREE, RET], [THREE, ONE, TWO, THREE, RET],
     [('call-added', 'C2', None, 0x0), ('unknown', 'C2', 0x0, 0x5), ('unknown', 'C2', 0x5, 0xa), ('unknown', 'C2', 0xa, 0xf)]),
    ([ONE, TWO, THREE, RET], [ONE, THREE, TWO, THREE, RET],
     [('call-added', 'C2', None, 0x5), ('unknown', 'C2', 0x5, 0xa), ('unknown', 'C2', 0xa, 0xf)]),
    ([ONE, TWO, THREE, TWO, RET], [ONE, THREE, TWO, RET],
     [('call-removed', 'C2', 0x5, None), ('unknown', 'C2', 0xa, 0x5), ('unknown', 'C2', 0xf, 0xa)]),
    ([ONE, TWO, RET], [TWO, THREE, RET],
     [('call-added', 'C2', None, 0x5), ('call-removed', 'C2', 0x0, None), ('unknown', 'C2', 0x5, 0x0)]),
], ids=['added-in-front', 'added-in-between', 'one-of-two-removed', 'removed-in-front-added-at-the-end'])
def test_one_call_more_or_less_in_a_run_of_calls_is_the_only_changed_call(judge, old, new, expected):
    """Calls that get the same arguments look alike, so the alignment shifts them against each other: each call stands
    where the next one was. The calls behind the added or removed one only moved."""
    verdict, second, c4, calls = judge(old, new)
    assert (verdict, second, c4) == ('material', 'C4', 'differs')
    assert calls == sorted(expected, key=repr)


NAMES = ('one', 'two', 'three')


@pytest.mark.parametrize('seed', range(40))
def test_what_is_said_about_calls_adds_up_to_what_changed(tmp_path, seed):
    """Random runs of calls, some behind a check, edited at random: the removed, added and replaced calls of a row are
    together exactly the change in the number of calls, and no call stands in two deltas."""
    rng = random.Random(f'calls:{seed}')
    run = [rng.choice(NAMES) for _ in range(rng.randint(1, 6))]
    after = list(run)
    for _ in range(rng.randint(1, 3)):
        kind, at = rng.choice(('add', 'remove', 'replace', 'move')), rng.randrange(len(after) + 1)
        if kind == 'add':
            after.insert(at, rng.choice(NAMES))
        elif after and kind == 'remove':
            after.pop(at % len(after))
        elif after and kind == 'replace':
            after[at % len(after)] = rng.choice(NAMES)
        elif after:
            after.insert(at, after.pop(rng.randrange(len(after))))

    def body(names, label):
        out = [item for name in names for item in ([('call', name)] if rng.random() < 0.7 else [
            ('mov_rr', 'ECX', 'EAX'), ('call', name)])]
        cut = rng.randrange(len(out) + 1) if rng.random() < 0.5 else None
        return [*(out if cut is None else [*out[:cut], ('cmp_ri', 'ECX', 6), ('jcc', 'A', label), *out[cut:]]),
                ('label', label), RET]
    facts = run_facts(tmp_path, image(body(run, 'end')), image(body(after, 'end'))).facts('f')
    target = {f'CALL 0x{BASE + SYM[name]:x}': name for name in NAMES} | {f'0x{SYM[name]:x}': name for name in NAMES}
    net, olds, news = Counter(), [], []
    for delta in facts.deltas:
        before, after_ = target.get(delta.old or ''), target.get(delta.new or '')
        if delta.cls in ('callee', 'call-removed', 'call-added'):
            net[before] -= 1
            net[after_] += 1
        if delta.channel == 'C2' and delta.cls in ('callee', 'call-removed', 'call-added', 'unknown'):
            olds += [delta.older_rva] if before else []
            news += [delta.newer_rva] if after_ else []
    del net[None]
    truth = Counter(after)
    truth.subtract(run)
    assert {name: n for name, n in net.items() if n} == {name: n for name, n in truth.items() if n}
    assert len(set(olds)) == len(olds) and len(set(news)) == len(news)


def guarded(number, *calls):
    """A block with these calls behind a check; `number` says which block it is."""
    label = f'skip{number}'
    return [('cmp_ri', 'ECX', 6 + number), ('jcc', 'A', label), ('mov_ri', 'EDX', number), *calls,
            ('label', label)]


@pytest.mark.parametrize('old, new, expected', [
    # both blocks called `one`, and one call of it is gone
    ([*guarded(1, ONE), *guarded(2, ONE), RET], [*guarded(2, THREE), *guarded(1, TWO), *guarded(3, ONE), RET],
     [('call-added', 'C2', None, 0xa), ('call-added', 'C2', None, 0x19), ('call-removed', 'C2', 0xa, None),
      ('unknown', 'C2', 0x19, None)]),
    # no call is gone: each block calls another function now
    ([*guarded(1, ONE), *guarded(2, ONE), RET], [*guarded(2, THREE), *guarded(1, TWO), RET],
     [('callee', 'C2', 0xa, 0x19), ('callee', 'C2', 0x19, 0xa)]),
    # the same around a block that kept its place and whose call is replaced for certain
    ([*guarded(1, ONE), *guarded(2, SLOT['sleep']), *guarded(3, ONE), RET],
     [*guarded(3, THREE), *guarded(2, SLOT['beep']), *guarded(1, TWO), *guarded(4, ONE), RET],
     [('call-added', 'C2', None, 0xa), ('call-added', 'C2', None, 0x29), ('call-removed', 'C2', 0xa, None),
      ('callee', 'C2', 0x19, 0x19), ('unknown', 'C2', 0x29, None)]),
], ids=['one-leftover-for-two', 'enough-for-both', 'around-a-replaced-call'])
def test_blocks_that_changed_places_say_the_same_in_both_directions(judge, old, new, expected):
    """Two blocks of equal size changed places, so nothing tells which of the two calls comes first. `judge`
    looks at the swapped comparison too: what is listed as replaced must not depend on which is older."""
    verdict, second, c4, calls = judge(old, new)
    assert (verdict, second, c4) == ('material', 'C4', 'differs')
    assert calls == sorted(expected, key=repr)


def test_function_pointers_in_blocks_that_changed_places_say_the_same_in_both_directions(judge):
    """Both blocks loaded `Sleep`; one loads `Beep` now and the other one `Open`, and both are called."""
    def load(name, key):
        return 'load_iat', 'RSI', name, key

    def call(key):
        return 'call_reg', 'RSI', key
    old = [*guarded(1, load('i_sleep', SLEEP)), *guarded(2, load('i_sleep', SLEEP)), call(SLEEP), RET]
    new = [*guarded(2, load('i_beep', BEEP)), *guarded(1, load('i_open', OPEN)), call(BEEP),
           *guarded(3, ('push', 'RBX'), call(OPEN), ('pop', 'RBX')), RET]
    *_verdict, c4, calls = judge(old, new)
    assert c4 == 'differs'
    assert [call for call in calls if call[1] == 'C4'] == [('call-added', 'C4', None, 0x2f),
                                                           ('callee', 'C4', 0x0, 0x0)]


@pytest.mark.parametrize('seed', range(60))
def test_edited_and_moved_blocks_say_the_same_in_both_directions(judge, seed):
    """05 s2.3: no verdict, proof or delta depends on which side is older. Blocks of equal size with one call
    or one function pointer each change places, come, go and refer to something else."""
    rng = random.Random(f'blocks:{seed}')
    pointers = [[('load_iat', 'RSI', slot, key), ('call_reg', 'RSI', key)] for slot, key in
                (('i_sleep', SLEEP), ('i_beep', BEEP), ('i_open', OPEN))]
    pool = [[ONE], [TWO], [THREE], *(pointers if rng.random() < 0.3 else [])]
    blocks = {number: rng.choice(pool[:2]) for number in range(1, rng.randint(3, 5))}
    after = {number: rng.choice(pool) if rng.random() < 0.6 else items for number, items in blocks.items()}
    if rng.random() < 0.5:
        after[9] = rng.choice(pool)
    order = sorted(after, reverse=True) if rng.random() < 0.5 else rng.sample(sorted(after), len(after))
    judge([*(item for number, items in blocks.items() for item in guarded(number, *items)), RET],
          [*(item for number in order for item in guarded(number, *after[number])), RET])


def test_calls_that_changed_places_with_each_other_are_changed_callees(judge):
    """No call is added, removed or unmatched: at each place another function is called now."""
    verdict, second, c4, calls = judge([ONE, TWO, RET], [TWO, ONE, RET])
    assert (verdict, second, c4) == ('review', None, 'equal')
    assert calls == [('callee', 'C2', 0x0, 0x0), ('callee', 'C2', 0x5, 0x5)]


def test_calls_that_changed_places_do_not_hide_a_call_that_is_gone(judge):
    """The removed call of `one` stood in a block that is gone. `one` also changed places with `two`, which is no
    explanation for it."""
    gone = [('cmp_ri', 'ECX', 6), ('jcc', 'A', 'end'), ONE, ('mov_ri', 'EDX', 7), ('label', 'end')]
    verdict, _second, c4, calls = judge([ONE, TWO, ('nop',), *gone, RET], [TWO, ONE, ('nop',), RET])
    assert (verdict, c4) == ('material', 'differs')
    assert calls.count(('call-removed', 'C4', 0x0, None)) == 1
    assert [call for call in calls if call[0] in ('callee', 'call-added', 'call-removed') and call[1] == 'C2'] == [
        ('callee', 'C2', 0x0, 0x0), ('callee', 'C2', 0x5, 0x5)]


def test_a_changed_function_pointer_does_not_use_up_a_removed_call(judge):
    """`Beep` is loaded instead of `Sleep`, and one call of `Sleep` is gone. The load calls nothing."""
    old = [('load_iat', 'RSI', 'i_sleep', SLEEP), ONE, SLOT['sleep'], ('mov_ri', 'EDX', 7), TWO, RET]
    new = [('load_iat', 'RSI', 'i_beep', BEEP), ONE, ('mov_ri', 'EDX', 7), TWO, RET]
    verdict, second, c4, calls = judge(old, new)
    assert (verdict, second, c4) == ('material', 'C4', 'differs')
    assert ('call-removed', 'C2', 0xc, None) in calls


def test_a_changed_function_pointer_does_not_stand_for_calls_elsewhere(judge):
    """The same load, and behind it one call of `Sleep` is gone and one of `Beep` is new: both are listed there."""
    old = [('load_iat', 'RSI', 'i_sleep', SLEEP), ONE, SLOT['sleep'], ('mov_ri', 'EDX', 7), RET]
    new = [('load_iat', 'RSI', 'i_beep', BEEP), ONE, ('mov_ri', 'EDX', 7), SLOT['beep'], RET]
    _verdict, _second, _c4, calls = judge(old, new)
    assert calls == [('call-added', 'C2', None, 0x11), ('call-removed', 'C2', 0xc, None)]


def test_a_call_through_a_changed_pointer_is_listed_once(judge):
    """The import is loaded into a register and called there: the load names both callees, so C4 adds nothing."""
    old = [('load_iat', 'RSI', 'i_sleep', SLEEP), ONE, ('call_reg', 'RSI', SLEEP), RET]
    new = [('load_iat', 'RSI', 'i_beep', BEEP), ONE, ('call_reg', 'RSI', BEEP), RET]
    verdict, second, c4, calls = judge(old, new)
    assert (verdict, second, c4) == ('material', 'C4', 'differs')
    assert not [call for call in calls if call[1] == 'C4']


def test_a_call_that_became_a_jump_is_not_a_removed_call(judge):
    verdict, _second, c4, calls = judge([('mov_ri', 'EDX', 1), ONE, ('ret',)], [('mov_ri', 'EDX', 1), ('tail_call', 'one')])
    assert (verdict, c4) == ('review', 'equal')
    assert not {cls for cls, *_ in calls} & {'call-removed', 'call-added', 'callee'}


def test_a_call_that_is_gone_stays_removed(judge):
    verdict, second, c4, calls = judge([ONE, ('xor_rr', 'ECX', 'ECX'), TWO, ('ret',)], [('xor_rr', 'ECX', 'ECX'), TWO, ('ret',)])
    assert (verdict, second, c4) == ('material', 'C4', 'differs')
    assert calls == [('call-removed', 'C2', 0x0, None)]


# --- calls through import thunks -------------------------------------------------------------------------------------------


@pytest.mark.parametrize('new', [THUNK, SLOT], ids=['to-thunk', 'to-slot'])
@pytest.mark.parametrize('old', [THUNK, SLOT], ids=['from-thunk', 'from-slot'])
def test_another_import_is_one_changed_callee_and_c4_sees_it(judge, old, new):
    verdict, second, c4, calls = judge([old['sleep'], *TAIL], [new['beep'], *TAIL])
    assert (verdict, second, c4) == ('material', 'C4', 'differs')
    assert calls == [('callee', 'C2', 0x0, 0x0)]


def test_the_same_import_through_a_thunk_and_through_the_slot_is_no_change_of_the_callee(judge):
    _verdict, _second, c4, calls = judge([THUNK['sleep'], *TAIL], [SLOT['sleep'], *TAIL])
    assert c4 == 'equal' and not [call for call in calls if call[0] != 'unknown']


def test_the_classifier_version_moved():
    assert dict(CHANNEL_VERSIONS)['C2'] == 5 and dict(CHANNEL_VERSIONS)['C4'] == 3
