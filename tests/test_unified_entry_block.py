"""SPEC-31 05 s2.5 (COS-LAYOUT/1 version 3): a proof needs the two entry points to correspond.

The same blocks with the same edges are another function when it is ENTERED at another block: a do-while loop
whose bound check moved in front of the first write (do-while -> while) keeps every body key and every edge.
Hand-assembled x86-64 through the real ingest, functions matched by name with tier-A rows. Synthetic: nothing
here is live Ghidra evidence."""
from __future__ import annotations

import pytest
from test_unified_ir_facts import PLAIN, image
from unified_facts_builder import run_facts

from patchtrace.unified.read_model import is_collapsed

# older: do { if (p->a) p->b = p->a; } while (--n >= 0);   the first write happens before n is checked
DO_WHILE = [('label', 'body'), ('load_m', 'EAX', 'RDX', 4), ('test_rr', 'EAX', 'EAX'), ('jcc', 'Z', 'next'),
            ('store_m', 'RDX', 8, 'EAX'), ('label', 'next'), ('sub_ri', 'ECX', 1), ('cmp_ri', 'ECX', 0),
            ('jcc', 'GE', 'body'), ('ret',)]
# newer: while (--n >= 0) { ... }   the same blocks and edges, entered at the check
WHILE = [('label', 'next'), ('sub_ri', 'ECX', 1), ('cmp_ri', 'ECX', 0), ('jcc', 'L', 'out'),
         ('load_m', 'EAX', 'RDX', 4), ('test_rr', 'EAX', 'EAX'), ('jcc', 'Z', 'next'),
         ('store_m', 'RDX', 8, 'EAX'),
         ('jmp', 'next'), ('label', 'out'), ('ret',)]
# a loop behind the entry block: rotating it needs no change of the entry
IF_ELSE = [('cmp_ri', 'ECX', 1), ('jcc', 'Z', 'then'), ('mov_ri', 'EAX', 2), ('jmp', 'end'),
           ('label', 'then'),
           ('mov_ri', 'EAX', 3), ('label', 'end'), ('ret',)]
IF_ELSE_REORDERED = [('cmp_ri', 'ECX', 1), ('jcc', 'NZ', 'else'), ('mov_ri', 'EAX', 3), ('jmp', 'end'),
                     ('label', 'else'), ('mov_ri', 'EAX', 2), ('label', 'end'), ('ret',)]


@pytest.mark.parametrize('old,new', [(DO_WHILE, WHILE), (WHILE, DO_WHILE)],
                         ids=['check-first', 'write-first'])
def test_a_function_entered_at_another_block_is_never_proved_cosmetic(tmp_path, old, new):
    facts = run_facts(tmp_path, image(old), image(new)).facts('f')
    assert (facts.verdict, facts.proof) == ('review', None)
    assert [(d.cls, d.older_rva, d.newer_rva) for d in facts.deltas] == [('cfg', 0x1000, 0x1000)]
    assert not is_collapsed('matched', facts.verdict, facts.proof)


def entered_at(items, entry):
    """`image(items)` whose function `f` keeps its bytes and blocks but is entered at the instruction number
    `entry`."""
    fns = image(items)
    for fn in fns:
        if fn['name'] == 'f':
            fn['rva'] += fn['insns'][entry][0]
    return fns


def test_equal_bytes_and_blocks_entered_elsewhere_are_never_unchanged(tmp_path):
    """UNCH/1 and COS-ADDR/1: every byte, block and edge is equal; only the entry moved from the first to the
    third block (the function starts below its entry, as Ghidra records a rotated loop)."""
    facts = run_facts(tmp_path, image(DO_WHILE), entered_at(DO_WHILE, 4)).facts('f')
    assert dict(facts.channels)['C0'] == dict(facts.channels)['C1'] == 'equal'
    assert (facts.verdict, facts.proof) == ('review', None)
    assert [d.cls for d in facts.deltas] == ['cfg']


def test_an_entry_inside_a_block_blocks_the_proof_without_claiming_a_change(tmp_path):
    """The entry lies inside the paired block, one instruction further on one side: the rule cannot tell what
    runs first, so there is no proof and no delta either."""
    facts = run_facts(tmp_path, image(DO_WHILE), entered_at(DO_WHILE, 1)).facts('f')
    assert (facts.verdict, facts.proof, facts.deltas) == ('review', None, ())
    assert facts.targets[1] == 1


@pytest.mark.parametrize('old,new,expected', [
    (IF_ELSE, IF_ELSE_REORDERED, ('cosmetic', 'COS-LAYOUT/1')),
    (DO_WHILE, DO_WHILE, ('unchanged', 'UNCH/1')),
    (PLAIN, PLAIN, ('unchanged', 'UNCH/1'))], ids=['reorder', 'same-loop', 'plain'])
def test_a_layout_change_that_keeps_the_entry_keeps_its_proof(tmp_path, old, new, expected):
    assert run_facts(tmp_path, image(old), image(new)).verdict('f') == expected


def test_a_function_that_starts_below_its_entry_on_both_sides_is_still_unchanged(tmp_path):
    r = run_facts(tmp_path, entered_at(DO_WHILE, 4), entered_at(DO_WHILE, 4))
    assert r.verdict('f') == ('unchanged', 'UNCH/1')


def test_the_new_entry_rule_moves_the_result_key():
    from patchtrace.unified.registry import PROOF_VERSIONS
    # three more each on 2026-12-30: uncovered code (XIR-1), unread handler data and the cases of a switch
    # (RM4-1) block every proof
    assert dict(PROOF_VERSIONS) == {'COS-ADDR/1': 5, 'COS-LAYOUT/1': 6, 'COS-PSEUDO/1': 6, 'UNCH/1': 5}
