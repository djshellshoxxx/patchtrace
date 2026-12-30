"""Why EH-EQ is `unavailable` (SPEC-31 05 s2.5): every reason has a slug, and a sentence under Limitations."""
from __future__ import annotations

import json

import pytest
from test_unified_layout_eh import GUARD, doc, views
from unified_facts_builder import function, run_facts
from unified_read_support import make_facts, make_row

from patchtrace.unified.facts.eh import (
    DAMAGED,
    FILTER,
    FORM,
    HANDLER,
    IMAGE,
    KIND,
    LSDA,
    OBJECT,
    PLACES,
    REASONS,
    TARGET,
    TYPE,
    UNREAD,
    eh_evidence,
)
from patchtrace.unified.read_text import EH_REASON_TEXT, row_limitations

UNKNOWN = 'It is not known whether the exception and unwind data of this function are the same in both builds.'
NOWHERE = 0x1700                                    # no function begins there
CXX = {'form': 3, 'tables': 'aa', 'places': 'bb', 'targets': [], 'types': [], 'data': []}


def with_data(**data) -> dict:
    return {0x1000: json.dumps({**json.loads(doc(handler=0x1200)[0x1000]), 'v': 2, **data})}


def with_tables(**changes) -> dict:
    return with_data(cxx=CXX | changes)


CASES = {
    'image': (None, None, {'unreadable': True}, IMAGE),
    'image-before-its-records': (with_tables(), with_tables(form=4), {'unreadable': True}, IMAGE),
    'cut-record': ({0x1000: '{"trunc":true,"v":1}'}, doc(handler=0x1200), {}, DAMAGED),
    'later-record': ({0x1000: '{"v":99}'}, doc(handler=0x1200), {}, DAMAGED),
    'handler-data': (with_data(data='unknown'), with_data(data='unknown'), {}, UNREAD),
    'handler': (doc(handler=NOWHERE, scopes=[]), doc(handler=NOWHERE, scopes=[]), {}, HANDLER),
    'filter': (doc(handler=0x1200, scopes=[[1, 2, NOWHERE, 3]]), doc(handler=0x1200, scopes=[[1, 2, NOWHERE, 3]]), {},
               FILTER),
    'exception-table': (with_data(lsda='aa', types=[]), with_data(lsda='bb', types=[]), {}, LSDA),
    'catch-type': (with_data(lsda='aa', types=['?']), with_data(lsda='aa', types=['?']), {}, TYPE),
    'c++-type': (with_tables(types=['?']), with_tables(types=['?']), {}, TYPE),
    'form': (with_tables(), with_tables(form=4), {}, FORM),
    'one-table': (with_tables(), with_data(word=8), {}, KIND),
    'word': (with_data(word=8), with_data(word=16), {}, KIND),
    'other-code': (with_tables(), with_tables(places='cc'), {'same_body': False}, PLACES),
    'moved-blocks': (doc(handler=0x1200, scopes=[[1, 2, 1, 3]]), doc(handler=0x1200, scopes=[[1, 2, 1, 3]]),
                     {'same_body': False}, PLACES),
    'destructor': (with_tables(targets=[NOWHERE]), with_tables(targets=[NOWHERE]), {}, TARGET),
    'destructor-behind-a-jump': (with_tables(targets=[0x1200]), with_tables(targets=[-0x1200]), {}, TARGET),
    'object': (with_tables(data=[0x9000]), with_tables(data=[0x9100]), {}, OBJECT),
}


@pytest.mark.parametrize('case', CASES)
def test_what_is_unknown_has_a_name(tmp_path, case):
    old_eh, new_eh, options, reason = CASES[case]
    old, new, targets = views(tmp_path, GUARD, GUARD, old_eh=old_eh, new_eh=new_eh)
    assert eh_evidence(old, new, targets, (0x1000, 0x1000), **options) == ('unavailable', (reason,))


def test_every_reason_has_a_case_and_a_sentence():
    assert {reason for *_, reason in CASES.values()} == set(REASONS) and tuple(EH_REASON_TEXT) == REASONS
    assert len(set(EH_REASON_TEXT.values())) == len(REASONS)
    assert all(text.endswith('.') and text.isascii() for text in EH_REASON_TEXT.values())


def test_a_change_needs_no_reason_and_several_reasons_are_all_named(tmp_path):
    for name, old_eh, new_eh, expected in (
            ('equal', with_tables(), with_tables(), ('equal', ())),
            ('changed', with_tables(targets=[NOWHERE]), with_tables(tables='cc'), ('differs', ())),
            ('both', with_tables(targets=[NOWHERE], types=['?'], data=[0x9000]),
             with_tables(targets=[NOWHERE], types=['?'], data=[0x9100]), ('unavailable', (TYPE, TARGET, OBJECT)))):
        (tmp_path / name).mkdir()
        old, new, targets = views(tmp_path / name, GUARD, GUARD, old_eh=old_eh, new_eh=new_eh)
        assert eh_evidence(old, new, targets, (0x1000, 0x1000)) == expected, name


def test_the_row_names_the_reasons(tmp_path):
    fns = [function(0x1000, [('ret',)], name='f'), function(0x1200, [('mov_ri', 'EAX', 1), ('ret',)], name='g')]
    unread = with_data(data='unknown')
    facts = run_facts(tmp_path, fns, fns, old_eh=unread, new_eh=unread).facts('f')
    assert (facts.eh, facts.proof, facts.limits_hit) == ('unavailable', None, (UNREAD,))
    assert row_limitations(facts) == [f'{UNKNOWN} {EH_REASON_TEXT[UNREAD]}']
    both = facts.model_copy(update={'limits_hit': (TARGET, 'align-cap', TYPE)})
    assert row_limitations(both) == [f'{UNKNOWN} {EH_REASON_TEXT[TYPE]} {EH_REASON_TEXT[TARGET]}']


def test_a_row_without_a_reason_says_no_more_than_it_knows():
    """Results without IR, functions without instruction data, and results of an earlier version."""
    row = make_row([(0x1000, 'f')], [(0x1000, 'f')])
    without = make_facts(row, 'review', eh='unavailable')
    assert row_limitations(without) == [f'{UNKNOWN} This result holds no instruction data for this function in at '
                                        'least one build, so they were not compared.']
    earlier = make_facts(row, 'review', eh='unavailable', C2='equal')
    assert row_limitations(earlier) == [f'{UNKNOWN} This result does not say why.']
    for eh in ('equal', 'differs', 'absent'):
        assert row_limitations(make_facts(row, 'review', eh=eh, C2='equal')) == []
    one_sided = make_row([(0x1000, 'f')], decision='older-only')
    assert row_limitations(make_facts(one_sided, 'not-applicable', eh='unavailable')) == []
    assert row_limitations(None) == []
