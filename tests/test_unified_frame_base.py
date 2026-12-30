"""RBP is a frame register only where the function makes it one (SPEC-31 03 s6, 05 F18; XIR-2).

Windows x64 compilers use RBP as an ordinary register in most functions. Every `[RBP + n]` was typed `stack`, so a
changed structure field read through RBP was reported as a frame-layout change, which hides the lead. The functions
`walk` and `one` follow what MinGW gcc -O2 makes of
    int walk(struct S *s, ...) { for (...) { t += next(...); if (t > s->len) break; } return t; }   // s in RBP
    int one(struct S *s, int v) { return next(v, 1, 2, 3) > s->len ? v : 0; }                      // s in RBX
where the newer build reads `s->cap`. The records are hand-assembled."""
from __future__ import annotations

import pytest
from test_unified_ir_facts import image
from unified_facts_builder import ENCODERS, eh_json, run_facts

from patchtrace.unified.ir.operands import VKIND_NAMES

LEN, CAP = 0x20, 0x24


def reads(base: str, disp: int, setup: tuple) -> list:
    """`t = helper(); if (t > base->field) return t; return 0;` with the pointer in `base`."""
    return [('push', base), ('sub_rsp', 0x20), *setup, ('call', 'helper'), ('load_m', 'EDX', base, disp),
            ('test_rr', 'EAX', 'EDX'), ('jcc', 'G', 'out'), ('xor_rr', 'EAX', 'EAX'), ('label', 'out'),
            ('add_rsp', 0x20), ('pop', base), ('ret',)]


CODE = 'int walk(int *param_1)\n{\n  int iVar1;\n  iVar1 = helper();\n  if (iVar1 <= *(int *)(param_1 + 0x%x)) {\n    ' \
       'iVar1 = 0;\n  }\n  return iVar1;\n}\n'


def kinds(run, side: str, name: str = 'f') -> list[str]:
    """The operand kinds of the function's `[RBP + n]` operands."""
    reader = getattr(run, side)
    fid = next(i for i in range(reader.functions.n) if reader.functions.name[i] == name)
    return [VKIND_NAMES[op.vkind] for insn in reader.instructions(fid) for op in insn.ops if op.regs[:1] == ('RBP',)]


@pytest.mark.parametrize('code', [False, True], ids=['no-decompiled-code', 'decompiled-code'])
def test_a_field_read_through_rbp_is_judged_like_one_read_through_rbx(tmp_path, code):
    decompiled = {'older': {0x1000: CODE % LEN}, 'newer': {0x1000: CODE % CAP}} if code else None
    found = {}
    for base in ('RBP', 'RBX'):
        setup = (('mov_rr64', base, 'RCX'),)
        r = run_facts(tmp_path, image(reads(base, LEN, setup)), image(reads(base, CAP, setup)), decompiled=decompiled)
        facts = r.facts('f')
        found[base] = (facts.verdict, [d.cls for d in facts.deltas], facts.second_channel)
    assert found['RBP'] == found['RBX']
    assert found['RBP'][1] == ['struct-offset']


FRAMES = {
    'mov': [('push', 'RBP'), ('mov_rr64', 'RBP', 'RSP'), ('sub_rsp', 0x20)],
    'lea': [('push', 'RBP'), ('sub_rsp', 0x40), ('lea_rsp', 'RBP', 0x20)],
    'through-rax': [('mov_rr64', 'RAX', 'RSP'), ('push', 'RBP'), ('lea_m', 'RBP', 'RAX', -0x58), ('sub_rsp', 0x40)],
    'handler-block-lea': [('push', 'RBP'), ('sub_rsp', 0x20), ('lea_m', 'RBP', 'RDX', 0x50)],
    'handler-block-mov': [('push', 'RBP'), ('sub_rsp', 0x20), ('mov_rr64', 'RBP', 'RDX')],
    'handler-block-home': [('store_s64', 0x10, 'RDX'), ('push', 'RBP'), ('push', 'RSI'), ('sub_rsp', 0x20),
                           ('mov_rr64', 'RBP', 'RDX')],
}
GENERALS = {
    'argument': [('push', 'RBP'), ('push', 'RBX'), ('sub_rsp', 0x20), ('mov_rr64', 'RBP', 'RCX')],
    'second-argument': [('push', 'RBX'), ('push', 'RBP'), ('sub_rsp', 0x20), ('mov_rr64', 'RBP', 'RDX')],
    'second-argument-first-pushed': [('push', 'RBP'), ('push', 'RBX'), ('sub_rsp', 0x20), ('mov_rr64', 'RBP', 'RDX')],
    'reloaded-from-the-stack': [('push', 'RBP'), ('sub_rsp', 0x20), ('load_s64', 'RBP', 0x50)],
    'rax-no-longer-the-stack': [('mov_rr64', 'RAX', 'RSP'), ('push', 'RBP'), ('push', 'RBX'), ('mov_ri', 'EAX', 1),
                                ('lea_m', 'RBP', 'RAX', 8), ('sub_rsp', 0x20)],
    'rax-after-a-call': [('mov_rr64', 'RAX', 'RSP'), ('push', 'RBP'), ('push', 'RBX'), ('sub_rsp', 0x20),
                         ('call', 'helper'), ('mov_rr64', 'RBP', 'RAX')],
}


@pytest.mark.parametrize('name', [*FRAMES, *GENERALS])
def test_rbp_is_a_frame_register_only_with_evidence(tmp_path, name):
    items = [*(FRAMES.get(name) or GENERALS[name]), ('load_m', 'EAX', 'RBP', 8), ('ret',)]
    r = run_facts(tmp_path, image(items), image(items))
    assert kinds(r, 'older')[-1] == ('stack' if name in FRAMES else 'memory')


def test_unwind_data_that_names_rbp_makes_it_a_frame_register(tmp_path):
    items = [('push', 'RBP'), ('push', 'RBX'), ('load_m', 'EAX', 'RBP', 8), ('ret',)]
    frame = {0x1000: eh_json().replace('"frame":[0,0]', '"frame":[5,32]')}
    other = {0x1000: eh_json().replace('"frame":[0,0]', '"frame":[3,32]')}      # RBX is the frame register
    r = run_facts(tmp_path, image(items), image(items), old_eh=frame, new_eh=other)
    assert (kinds(r, 'older'), kinds(r, 'newer')) == (['register', 'stack'], ['register', 'memory'])


def test_a_frame_offset_through_rbp_is_still_a_frame_change(tmp_path):
    old = [*FRAMES['lea'], ('load_m', 'EAX', 'RBP', 8), ('ret',)]
    new = [*FRAMES['lea'], ('load_m', 'EAX', 'RBP', 0x10), ('ret',)]
    facts = run_facts(tmp_path, image(old), image(new)).facts('f')
    assert facts.verdict == 'review' and [d.cls for d in facts.deltas] == ['frame']


def test_builds_that_disagree_about_rbp_are_compared_by_displacement(tmp_path):
    """The older build uses RBP as its frame register, the newer one as a pointer: `[RBP + 8]` against `[RBP + 0x10]`
    is a changed displacement, and equal displacements are no change of this operand."""
    def pair(disp):
        old = [*FRAMES['mov'], ('load_m', 'EAX', 'RBP', 8), ('ret',)]
        new = [('push', 'RBP'), ('mov_rr64', 'RBP', 'RCX'), ('sub_rsp', 0x20), ('load_m', 'EAX', 'RBP', disp), ('ret',)]
        r = run_facts(tmp_path, image(old), image(new))
        assert (kinds(r, 'older')[-1], kinds(r, 'newer')[-1]) == ('stack', 'memory')
        facts = r.facts('f')
        assert facts.verdict == 'review' and facts.proof is None
        return [d.cls for d in facts.deltas if d.old and '[RBP' in d.old]
    assert pair(8) == []
    assert pair(0x10) == ['struct-offset']


def test_a_stack_slot_against_a_field_through_another_register_stays_unknown(tmp_path):
    old = [('load_s', 'EAX', 0x20), ('ret',)]
    new = [('load_m', 'EAX', 'RBX', 0x20), ('ret',)]
    facts = run_facts(tmp_path, image(old), image(new)).facts('f')
    assert 'unknown' in {d.cls for d in facts.deltas} and 'struct-offset' not in {d.cls for d in facts.deltas}


def test_the_versions_moved_so_that_stored_results_are_computed_again():
    from patchtrace.unified.ir import schema
    from patchtrace.unified.registry import CHANNEL_VERSIONS
    assert dict(CHANNEL_VERSIONS)['C2'] == 4 and schema.INGEST_REVISION == 10




def test_a_stack_reference_of_one_build_is_not_taken_for_a_displacement(tmp_path, monkeypatch):
    """Ghidra may attach a stack reference in one build only. Its value is an offset in the frame, not the displacement
    that the instruction encodes, so the two are never compared with each other."""
    def with_reference(rva, resolver, *args):
        insn = ENCODERS['load_m'](rva, resolver, *args)
        insn['ops'][1][3] = [['READ', 'stack:-24']]
        return insn
    monkeypatch.setitem(ENCODERS, 'load_m_ref', with_reference)
    old = [('load_m_ref', 'EAX', 'RBX', 8), ('ret',)]
    for disp, classes in ((8, []), (0x10, ['struct-offset'])):
        facts = run_facts(tmp_path, image(old), image([('load_m', 'EAX', 'RBX', disp), ('ret',)])).facts('f')
        assert [d.cls for d in facts.deltas] == classes
