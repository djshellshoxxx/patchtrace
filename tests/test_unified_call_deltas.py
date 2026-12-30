"""SPEC-31 05 s2.2/s7: what C2 says about a call. The alignment leaves a call unmatched when its place in the code
changed; it is `call-removed` or `call-added` only when the number of calls of that callee changed too (C4 has it left
over). A call that is still made is one `unknown` delta with both addresses. A call through an import thunk is the
same callee for C2 and C4, so a changed one is listed once and C4 anchors it.
Hand-assembled x86-64 through the real ingest; synthetic, never live evidence."""
from __future__ import annotations

import pytest
from unified_facts_builder import function, run_facts

from patchtrace.unified.registry import CHANNEL_VERSIONS

SYM = {'one': 0x1200, 'two': 0x1240, 'three': 0x1280, 'sleep': 0x1300, 'beep': 0x1320, 'i_sleep': 0x2100,
       'i_beep': 0x2108}
SLEEP, BEEP = 'kernel32.dll!Sleep', 'kernel32.dll!Beep'
ONE, TWO, THREE = (('call', name) for name in ('one', 'two', 'three'))
CHECK = [('cmp_ri', 'ECX', 6), ('jcc', 'A', 'skip'), ('mov_ri', 'EDX', 1), ('label', 'skip')]
TAIL = [('mov_rr', 'ECX', 'EAX'), ('ret',)]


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
    offsets from `f`. The swapped comparison must say the same with the sides exchanged."""
    mirror = {'call-removed': 'call-added', 'call-added': 'call-removed'}

    def one_way(old, new):
        facts = run_facts(tmp_path, image(old), image(new)).facts('f')
        calls = [(d.cls, d.channel, *(None if rva is None else rva - 0x1000 for rva in (d.older_rva, d.newer_rva)))
                 for d in facts.deltas if 'CALL' in f'{d.old}{d.new}' or d.channel == 'C4']
        return facts.verdict, facts.second_channel, dict(facts.channels)['C4'], sorted(calls, key=repr)

    def run(old, new):
        there, back = one_way(old, new), one_way(new, old)
        assert back[:3] == there[:3]
        assert sorted(((mirror.get(cls, cls), ch, o, n) for cls, ch, n, o in back[3]), key=repr) == there[3]
        return there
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


def test_a_call_that_the_alignment_took_for_another_one_is_not_called_removed(judge):
    """The remaining call of `two` stands where `one` was called: two calls, one of them gone, and it is not `two`."""
    verdict, _second, c4, calls = judge([ONE, TWO, ('ret',)], [TWO, ('ret',)])
    assert (verdict, c4) == ('review', 'differs')
    assert calls == [('callee', 'C2', 0x0, 0x0), ('unknown', 'C2', 0x5, None)]


def test_a_call_that_became_a_jump_is_not_a_removed_call(judge):
    verdict, _second, c4, calls = judge([('mov_ri', 'EDX', 1), ONE, ('ret',)], [('mov_ri', 'EDX', 1), ('tail_call', 'one')])
    assert (verdict, c4) == ('review', 'equal')
    assert not {cls for cls, *_ in calls} & {'call-removed', 'call-added', 'callee'}


def test_a_call_that_is_gone_stays_removed(judge):
    verdict, second, c4, calls = judge([ONE, ('xor_rr', 'ECX', 'ECX'), TWO, ('ret',)], [('xor_rr', 'ECX', 'ECX'), TWO, ('ret',)])
    assert (verdict, second, c4) == ('material', 'C4', 'differs')
    assert calls == [('call-removed', 'C2', 0x0, None)]


# --- calls through import thunks -------------------------------------------------------------------------------------------

THUNK = {'sleep': ('call_thunk', 'sleep', SLEEP), 'beep': ('call_thunk', 'beep', BEEP)}
SLOT = {'sleep': ('call_iat', 'i_sleep', SLEEP), 'beep': ('call_iat', 'i_beep', BEEP)}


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
