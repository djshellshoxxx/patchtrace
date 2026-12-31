"""SPEC-31 S3 audit (card fct): verdict precedence (05 s2.5, s7) for the decompiler-relative proof COS-PSEUDO/1.

`register-only`, `address-only`, `frame` and `eh` stay `review` (05 s2.5): there is no register-renaming proof in v1,
because calling-convention registers make it unsound, and the decompiler is exactly the channel that may not show a
register change (it alpha-renames `in_`/`unaff_` registers and drops arguments beyond an inferred prototype, R-04).
So an IR `register-only` delta forbids COS-PSEUDO/1 like the other blocking classes (05 s7). Hand-assembled x86-64
through the real ingest with S3b decompiler text; synthetic, never live Ghidra evidence."""
from __future__ import annotations

from dataclasses import replace

import pytest
from test_unified_ir_facts import image
from unified_facts_builder import run_facts

from patchtrace.unified.contracts import Delta
from patchtrace.unified.facts import Evidence, IrEvidence, verdict

TEXT = 'void FUN_180001000(void)\n{\n  helper();\n  return;\n}\n'
SAME_TEXT = {'older': {0x1000: TEXT}, 'newer': {0x1000: TEXT}}


def test_an_argument_register_change_the_decompiler_drops_is_never_cosmetic(tmp_path):
    """`mov ecx, eax; call helper` -> `mov edx, eax; call helper`: the argument moves to another register; with an
    inferred prototype of no parameters the decompiled text of both sides is identical."""
    old = [('mov_rr', 'ECX', 'EAX'), ('call', 'helper'), ('ret',)]
    new = [('mov_rr', 'EDX', 'EAX'), ('call', 'helper'), ('ret',)]
    facts = run_facts(tmp_path, image(old), image(new), decompiled=SAME_TEXT).facts('f')
    assert dict(facts.channels)['C6'] == 'equal'
    assert facts.verdict == 'review' and facts.proof is None, (facts.verdict, facts.proof)
    assert [d.cls for d in facts.deltas] == ['register-only']


def test_the_same_text_still_proves_a_moved_function_with_mapped_targets(tmp_path):
    """Control: equal decompiler text over a pair whose IR shows no blocking delta keeps its proof."""
    body = [('mov_rr', 'ECX', 'EAX'), ('call', 'helper'), ('ret',)]
    facts = run_facts(tmp_path, image(body), image(body, f_rva=0x1100), decompiled={
        'older': {0x1000: TEXT}, 'newer': {0x1100: TEXT}}).facts('f')
    assert facts.verdict in ('unchanged', 'cosmetic') and facts.proof is not None


@pytest.mark.parametrize('cls', ['register-only', 'frame', 'eh', 'cfg', 'unknown', 'block-added'],
                         ids=['register', 'frame', 'eh', 'cfg', 'unknown', 'block'])
def test_blocking_classes_forbid_the_decompiler_proof_in_both_modes(cls):
    states = {'C0': 'differs', 'C1': 'differs', 'C2': 'differs', 'C3': 'equal', 'C4': 'equal', 'C5': 'equal',
              'C6': 'equal', 'C8': 'unavailable'}
    delta = Delta(cls=cls, channel='C2', older_rva=0x1000, newer_rva=0x1000)
    for ir in (IrEvidence(False, False, False), None):
        evidence = Evidence(states=states, deltas=(delta,), anchors=(None,), targets=(1, 0, 0), eh='absent',
                            change_signal=False, diff_types=(), limits_hit=(), ir=ir)
        facts = verdict.judge('a' * 64, 'matched', evidence).facts
        assert (facts.verdict, facts.proof) == ('review', None), (cls, ir)


@pytest.mark.parametrize('proof', ['UNCH/1', 'COS-ADDR/1', 'COS-LAYOUT/1', 'COS-PSEUDO/1',
                                   'COS-PSEUDO/1 without IR'])
def test_no_proof_holds_while_the_cases_of_a_switch_are_not_known(proof):
    """05 s2.5 (RM4-1). The decompiler text is no way out: a `switch` that it did not recover looks alike in
    both builds."""
    place = ('UNCH/1', 'COS-ADDR/1', 'COS-LAYOUT/1').index(proof) if '-PSEUDO' not in proof else None
    states = {'C0': 'equal' if place == 0 else 'differs', 'C1': 'equal' if place in (0, 1) else 'differs',
              'C2': 'equal', 'C3': 'equal', 'C4': 'equal', 'C5': 'equal',
              'C6': 'equal' if place is None else 'unavailable', 'C8': 'unavailable'}
    ir = None if 'without' in proof else IrEvidence(place is not None, place is not None, place in (0, 2))
    evidence = Evidence(states=states, deltas=(), anchors=(), targets=(1, 0, 0), eh='absent',
                        change_signal=False, diff_types=(), limits_hit=(), ir=ir)
    judged = verdict.judge('a' * 64, 'matched', evidence).facts
    assert judged.proof == proof.split()[0]
    judged = verdict.judge('a' * 64, 'matched', replace(evidence, limits_hit=('switch-not-compared',))).facts
    assert (judged.verdict, judged.proof) == ('review', None)


def test_the_rule_versions_changed_by_the_fct_audit_move_the_result_key():
    """Verdicts computed with the old rules must be recomputed, never served from the cache (02 s5)."""
    from patchtrace.unified.registry import CHANNEL_VERSIONS, PROOF_VERSIONS
    channels, proofs = dict(CHANNEL_VERSIONS), dict(PROOF_VERSIONS)
    # fct audit (2026-11-04): C1, C2 and datamap moved to 2; A-30/A-31 (2026-11-11): datamap 3, align 2;
    # 2026-12-24: C2 3, datamap 4; 2026-12-25: datamap 5; 2026-12-30: C2 4 (RBP is not always a frame register),
    # C2 5 (the cases of a switch, and a jump that only changed its length), datamap 6 (the parts of a function,
    # its .pdata range, and the cases of a switch in look-alikes)
    # C2 5 / C4 3 / C5 2 (a delta names the strings and targets that its instruction text cannot tell apart)
    # C2 5 (a call that is still made is not called removed or added), C4 3 (open callees)
    assert (channels['C1'], channels['C2'], channels['datamap'], channels['align']) == (2, 5, 6, 2)
    assert (channels['C4'], channels['C5']) == (3, 2)
    # R8 / R3-PC01 (2026-11-18, ported from PR #144): canon 2 keeps literal types; COS-PSEUDO/1 3 also needs EH-EQ;
    # 2026-12-30: uncovered code blocks every proof (4, 4), and so do handler data that nothing read (5, 5) and
    # the cases of a switch that are not known (6, 6)
    assert (proofs['COS-LAYOUT/1'], proofs['COS-PSEUDO/1'], channels['canon']) == (6, 6, 2)
