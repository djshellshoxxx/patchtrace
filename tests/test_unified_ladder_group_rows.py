"""A-29 follow-up (SPEC-31 04 s7, 05 s1.3): the functions that the ladder keeps in a group (`duplicate`,
`icf`, `inlined-into`, `outlined-from`) get a row that says why they are not paired. Synthetic only."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import unified_wire_support as wire  # noqa: E402
from unified_facts_builder import BASE, function  # noqa: E402
from unified_s0_fixtures import make_project  # noqa: E402

from patchtrace.unified import pipeline, store  # noqa: E402
from patchtrace.unified.contracts import Atom  # noqa: E402
from patchtrace.unified.fusion.arbiter import decide, to_match  # noqa: E402
from patchtrace.unified.ir import schema  # noqa: E402
from patchtrace.unified.ladder.types import Correspondence, CorrGroup, CorrPair  # noqa: E402
from patchtrace.unified.pipeline import UnifiedOptions  # noqa: E402
from patchtrace.unified.read_text import reason_text  # noqa: E402
from patchtrace.unified.sources.ladder import ladder_output  # noqa: E402

PAD = [('xor_rr', 'EDX', 'EDX'), ('test_rr', 'ECX', 'ECX'), ('mov_rr', 'EAX', 'ECX'), ('add_ri', 'EAX', 3)]
SYM = {'check_bounds': 0x1100, 'no_check': 0x1180}
BASE_FUNCTIONS = [
    function(0x1100, [('mov_ri', 'EAX', 0x41), ('add_ri', 'EAX', 9), ('xor_rr', 'ECX', 'ECX'),
                      ('test_rr', 'EAX', 'EAX'), ('ret',)], name='check_bounds', sym=SYM),
    function(0x1180, [('mov_ri', 'EAX', 0x77), ('sub_ri', 'EAX', 5), ('mov_rr', 'ECX', 'EAX'), ('ret',)],
             name='no_check', sym=SYM)]


def handlers(third: str, shift: int = 0) -> list[dict]:
    """Three unnamed look-alike handlers that nothing calls; the last one calls `third`."""
    return BASE_FUNCTIONS + [
        function(rva + shift, [*PAD, ('call', target), ('ret',)], name=f'FUN_{BASE + rva + shift:x}', sym=SYM,
                 name_src='DEFAULT')
        for rva, target in ((0x1200, 'check_bounds'), (0x1240, 'check_bounds'), (0x1280, third))]


VALIDATE = [('test_rr', 'ECX', 'ECX'), ('mov_ri', 'EAX', 0x1234), ('add_ri', 'EAX', 5), ('jcc', 'Z', 'x'),
            ('mov_ri', 'EDX', 0x4321), ('sub_ri', 'EDX', 9), ('xor_rr', 'ECX', 'ECX'),
            ('mov_rr', 'EAX', 'EDX'),
            ('label', 'x'), ('mov_ri', 'EBX', 0x5555), ('add_ri', 'EBX', 7), ('mov_rr', 'EAX', 'EBX'),
            ('ret',)]
HOST = [('cmp_ri', 'ECX', 6), ('jcc', 'A', 'x2'), ('mov_ri', 'EAX', 0x99),
        *[('add_ri', 'EAX', i) for i in range(1, 12)], ('label', 'x2')]
APART = [*BASE_FUNCTIONS, function(0x1200, VALIDATE, name='validate_len', sym=SYM),
         function(0x1300, [*HOST, ('call', 'check_bounds'), ('ret',)], name='host', sym=SYM)]
INLINED = [*BASE_FUNCTIONS, function(0x1300, [*HOST, *VALIDATE], name='host', sym=SYM)]


@pytest.fixture
def ir_only(tmp_path):
    def run(old, new):
        service = make_project(tmp_path / 'project')
        try:
            wire.place(service, 'older', old, scratch=tmp_path)
            wire.place(service, 'newer', new, scratch=tmp_path)
            pipeline.run_unified(service, UnifiedOptions(isolate=False, sources=('manual',)))
            loaded = pipeline.load_current(service, pipeline.make_plan(service, ('manual',)))
            return loaded.manifest, list(store.read_rows(loaded.directory, loaded.manifest))
        finally:
            service.close()
    return run


def entries(functions) -> set[int]:
    return {f['rva'] for f in functions}


def covered(rows, side) -> set[int]:
    return {ref.rva for row in rows for ref in getattr(row, side)}


def test_every_member_of_a_duplicate_group_has_a_row(ir_only):
    old, new = handlers('no_check'), handlers('check_bounds', 0x30)
    manifest, rows = ir_only(old, new)
    assert (covered(rows, 'older'), covered(rows, 'newer')) == (entries(old), entries(new))
    assert manifest.status == 'complete' and not [x for x in manifest.limitations if 'group' in x]
    members = [r for r in rows if r.hints == ('ladder-group:duplicate',)]
    assert [(len(r.older), len(r.newer), r.decision) for r in members] == [
        (1, 0, 'older-only')] * 3 + [(0, 1, 'newer-only')] * 3
    for row in members:
        assert 'same code' in reason_text(row) and 'No source pairs' not in reason_text(row)
        (atom,) = row.atoms
        assert (atom.step, atom.tier, atom.cls) == ('duplicate', 'W', 'E-UNKNOWN')
        assert dict(atom.native)['members'] == '3 older, 3 newer'


@pytest.mark.parametrize(('old', 'new', 'kind', 'side'), [
    (APART, INLINED, 'inlined-into', 'older'), (INLINED, APART, 'outlined-from', 'newer')])
def test_an_inlined_or_split_off_function_has_a_row_that_names_the_host(ir_only, old, new, kind, side):
    manifest, rows = ir_only(old, new)
    assert (covered(rows, 'older'), covered(rows, 'newer')) == (entries(old), entries(new))
    (row,) = [r for r in rows if f'ladder-group:{kind}' in r.hints]
    assert [ref.name for ref in getattr(row, side)] == ['validate_len'] and row.decision == f'{side}-only'
    assert dict(row.atoms[0].native)['host'] == '0x1300'
    assert 'may' in reason_text(row)                                         # a hint, not a fact
    (host,) = [r for r in rows if r.older and r.newer and r.older[0].name == 'host']
    assert host.decision == 'matched' and not host.hints                     # the host keeps its own pair


def test_a_group_member_never_contests_and_is_not_called_one_sided():
    member = Atom(source='pt-ladder', step='duplicate', tier='W', cardinality='1:1', cls='E-UNKNOWN',
                  older_rva=0x1000, newer_rva=None, native=(('reason', 'h1'),))
    pair = Atom(source='ghidriff', step='ExactBytesFunctionHasher', tier='A', cardinality='1:1', cls='E-BODY',
                older_rva=0x1000, newer_rva=0x2000)
    (row,) = decide([member, pair], [])
    assert (row.decision, row.contest, row.pair) == ('matched', None, (0x1000, 0x2000))
    assert row.hints == ('ladder-group:duplicate',) and member in row.atoms
    assert reason_text(to_match(row, {}, 'a' * 64, 'b' * 64)).startswith('A unique tier A key')


# --- the adapter alone --------------------------------------------------------------------------------------

class _Table:
    def __init__(self, rows):
        self.rows, self.name = rows, [r[3] for r in rows]

    def get(self, column, fid):
        return dict(zip(('rva', 'kind', 'flags'), self.rows[fid], strict=False))[column]


def reader(*rows):
    return SimpleNamespace(functions=_Table(rows))


NORMAL, EXTERNAL = schema.KIND_CODES['normal'], schema.KIND_CODES['external']


def test_only_the_exclusive_members_become_rows_and_externals_are_counted():
    older = reader((0x10, NORMAL, 0, 'host'), (0x20, NORMAL, 0, 'f'), (0x30, EXTERNAL, 0, 'ext'))
    newer = reader((0x40, NORMAL, 0, 'host'), (0x50, NORMAL, 0, 'g'), (0x60, NORMAL, 0, 'h'))
    pair = CorrPair(0, 0, 'P03', 'P03-name-exact', 'A', 'F-PT-NAMES', 'E-NAME', 1)
    groups = (CorrGroup('icf', (1, 2), (1,), 'alias-fold-changed'),
              CorrGroup('outlined-from', (0,), (2,), 'blocks:3'))
    corr = Correspondence(pairs=(pair,), groups=groups, older_only=(), newer_only=(), status='complete',
                          stop_reason=None, passes_completed=(), limits_hit=(), stats=(),
                          older_rva=(0x10, 0x20, 0x30),
                          newer_rva=(0x40, 0x50, 0x60))
    out = ladder_output(corr, older, newer)
    assert [(a.older_rva, a.newer_rva, a.step) for a in out.atoms if a.step != 'P03-name-exact'] == [
        (0x20, None, 'icf'), (None, 0x50, 'icf'), (None, 0x60, 'outlined-from')]
    assert sorted((n.side, n.rva) for n in out.nodes) == [
        ('newer', 0x40), ('newer', 0x50), ('newer', 0x60), ('older', 0x10), ('older', 0x20)]
    assert out.limitations == ('ladder-leftovers-not-shown:external:1',)
    decisions = [r.decision for r in decide(out.atoms, ())]
    assert decisions == ['matched', 'older-only', 'newer-only', 'newer-only']
