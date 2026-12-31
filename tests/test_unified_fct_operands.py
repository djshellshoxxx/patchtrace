"""SPEC-31 S3 audit (card fct): the operand-delta classifier C2 (05 s2.2) on shapes the block logic does not own.

A conditional jump is normally a block terminator compared by the CFG edge logic (`layout.py`). Two real shapes put it
inside a block body, where the alignment pairs it as a same-family substitution: a conditional tail call that Ghidra's
flow override records as CONDITIONAL_CALL_TERMINATOR (not a direct branch), and a function without a block list (one
synthesized block). Its condition change must still be a `condition` delta, never a silent substitution.
Hand-assembled x86-64 through the real ingest; synthetic, never live Ghidra evidence."""
from __future__ import annotations

import pytest
from test_unified_ir_facts import image
from unified_facts_builder import run_facts

SAFE = ('material', 'review')


def without_blocks(fns):
    for fn in fns:
        if fn['name'] == 'f':
            fn['blocks'] = []
    return fns


def call_terminator(fns):
    for fn in fns:
        if fn['name'] == 'f':
            fn['insns'][1][5] = 'CONDITIONAL_CALL_TERMINATOR'
    return fns


CASES = {
    'no-block-list': ([('cmp_ri', 'ECX', 6), ('jcc', '{cc}', 'out'), ('mov_ri', 'EAX', 1), ('label', 'out'), ('ret',)],
                      without_blocks),
    'call-terminator': ([('cmp_ri', 'ECX', 6), ('jcc', '{cc}', 'helper'), ('mov_ri', 'EAX', 1), ('ret',)],
                        call_terminator),
}


def items(shape, cc):
    return [tuple(cc if part == '{cc}' else part for part in item) for item in CASES[shape][0]]


@pytest.mark.parametrize('shape', sorted(CASES), ids=sorted(CASES))
@pytest.mark.parametrize('old_cc,new_cc', [('Z', 'NZ'), ('L', 'C'), ('L', 'LE')], ids=['flip', 'signedness', 'bound'])
def test_condition_change_of_a_jcc_inside_a_block_body_is_a_condition_delta(tmp_path, shape, old_cc, new_cc):
    edit = CASES[shape][1]
    facts = run_facts(tmp_path, edit(image(items(shape, old_cc))), edit(image(items(shape, new_cc)))).facts('f')
    assert facts.verdict in SAFE and facts.proof is None, (facts.verdict, facts.proof)
    assert 'condition' in {d.cls for d in facts.deltas}
    assert dict(facts.channels)['C2'] == 'differs'


def rescaled(fns, index, scale):
    """`f`'s instruction `index` (a `load_tab`, SIB scale 4) with another SIB scale: the operand facts (address target,
    base and index registers) stay equal, only the SIB byte, the scale object and the listing text change."""
    for fn in fns:
        if fn['name'] == 'f':
            offset, _length, _mnem, _imask, ops, _flow = fn['insns'][index]
            raw = bytearray.fromhex(fn['raw'])
            raw[offset + 2] = (raw[offset + 2] & 0x3F) | {1: 0x00, 2: 0x40, 4: 0x80, 8: 0xC0}[scale]
            fn['raw'] = raw.hex()
            ops[1][2] = [obj if obj[0] != 'scalar' else ['scalar', scale] for obj in ops[1][2]]
            fn['text'][index] = fn['text'][index].replace('*0x4', f'*0x{scale:x}')
    return fns


SAME_TEXT = {'older': {0x1000: 'int FUN_180001000(void)\n{\n  return DAT_180003000;\n}\n'},
             'newer': {0x1000: 'int FUN_180001000(void)\n{\n  return DAT_180003000;\n}\n'}}


def test_an_index_scale_change_is_a_delta_and_never_a_decompiler_proof(tmp_path):
    """`[RDX + RAX*0x4 + table]` -> `[RDX + RAX*0x8 + table]` reads another element: the operand facts are equal (the
    scale is no displacement), so only the instruction shape shows it; even with equal decompiler text it is no proof."""
    body = [('load_tab', 'EAX', 'RDX', 'RAX', 'g_a'), ('ret',)]
    facts = run_facts(tmp_path, image(body), rescaled(image(body), 0, 8), decompiled=SAME_TEXT).facts('f')
    assert facts.verdict == 'review' and facts.proof is None, (facts.verdict, facts.proof)
    assert [d.cls for d in facts.deltas] == ['unknown'] and dict(facts.channels)['C2'] == 'differs'


def test_a_moved_operand_keeps_its_shape(tmp_path):
    """Control: the same table read with a moved table (only the address literal changes) adds no shape delta."""
    body = [('load_tab', 'EAX', 'RDX', 'RAX', 'g_a'), ('ret',)]
    facts = run_facts(tmp_path, image(body), image(body, shift=0x40)).facts('f')
    assert facts.deltas == () and facts.verdict == 'cosmetic'


@pytest.mark.parametrize('shape', sorted(CASES), ids=sorted(CASES))
def test_an_unchanged_jcc_inside_a_block_body_adds_no_delta(tmp_path, shape):
    edit = CASES[shape][1]
    facts = run_facts(tmp_path, edit(image(items(shape, 'Z'))), edit(image(items(shape, 'Z'), f_rva=0x1100))).facts('f')
    assert facts.verdict == 'unchanged' and facts.deltas == ()


def short_tail_call(fns, target='helper'):
    """`f`'s last instruction, a tail call of 5 bytes, as GNU as writes it to a function that lies near: `EB
    rel8`."""
    by_name = {fn['name']: fn for fn in fns}
    fn = by_name['f']
    offset, _length, mnem, _imask, ops, flow = fn['insns'][-1]
    raw = bytes((0xEB, by_name[target]['rva'] - (fn['rva'] + offset + 2)))
    fn['raw'] = fn['raw'][:2 * offset] + raw.hex()
    fn['insns'][-1] = [offset, 2, mnem, 'ff00', [[ops[0][0], '00ff', *ops[0][2:]]], flow]
    fn['ranges'], fn['blocks'][-1][1] = [[fn['rva'], offset + 2]], fn['blocks'][-1][1] - 3
    return fns


def near(target='helper'):
    return image([('mov_ri', 'EAX', 1), ('tail_call', target)], f_rva=0x11e0)


@pytest.mark.parametrize('flip', [False, True], ids=['longer', 'shorter'])
def test_a_tail_call_with_another_encoding_names_its_reason(tmp_path, flip):
    """The callee moved out of reach of the 2-byte form (COMP-6). The row was `review` with no change class at
    all."""
    builds = [short_tail_call(near()), near()]
    judged = run_facts(tmp_path, *(builds[::-1] if flip else builds))['f']
    facts, (delta,) = judged.facts, judged.facts.deltas
    assert (facts.verdict, facts.proof, facts.targets) == ('review', None, (1, 0, 0))
    assert judged.classes == ('layout-only',)
    texts = ['JMP 0x180001200 (2 bytes)', 'JMP 0x180001200 (5 bytes)']
    assert [delta.old, delta.new] == (texts[::-1] if flip else texts)
    assert delta.older_rva == delta.newer_rva == 0x11e5
    states = dict(facts.channels)
    assert delta.channel == 'C1' and states['C1'] == 'differs' and states['C2'] == states['C4'] == 'equal'


def test_a_tail_call_to_another_function_is_no_layout_change(tmp_path):
    """The encoding differs too, and the callee is the reason that counts."""
    facts = run_facts(tmp_path, short_tail_call(near()), near('other')).facts('f')
    assert facts.verdict in SAFE and {d.cls for d in facts.deltas} == {'callee'}


def test_a_tail_call_with_an_unknown_target_claims_nothing(tmp_path):
    """Nothing says that the two callees are the same function: the reason is the unmapped address."""
    new = near()
    new[1]['insns'][0][4][1][2], new[1]['raw'] = [['scalar', 7]], 'b807000000c3'
    judged = run_facts(tmp_path, short_tail_call(near()), new, names=('f',))['f']
    assert judged.facts.targets == (0, 1, 0) and judged.facts.verdict == 'review'
    assert 'layout-only' not in judged.classes and [d.channel for d in judged.facts.deltas] == ['C4']


def test_a_moved_tail_call_with_the_same_encoding_adds_no_delta(tmp_path):
    items = [('mov_ri', 'EAX', 1), ('tail_call', 'helper')]
    facts = run_facts(tmp_path, image(items), image(items, f_rva=0x1100)).facts('f')
    assert facts.verdict == 'cosmetic' and facts.deltas == ()
