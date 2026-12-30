"""Code inside a function's `.pdata` range that the analysed body leaves out (SPEC-31 03 s7, 05 s2.5; XIR-1).

Ghidra builds a function body by following flow, so a block that only an exception scope table names is missing from
it. Such a block changed while the body stayed equal, and the pair was proved `unchanged`. The machine code of the two
`__try`/`__except` pairs is what clang 18 (x86_64-pc-windows-msvc, -O2) and lld-link made of the sources in the
docstrings; the instruction records are hand-built, so this is no evidence about real Ghidra output."""
from __future__ import annotations

import json
import struct
from types import SimpleNamespace

import pytest
from pe_builder import CODE, DATA, RDATA, PeSpec, SectionSpec, build_pe
from unified_extract_builder import footer, header, write_jsonl
from unified_facts_builder import BASE, function

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.unified.addressing import AddressMap, PeLayout
from patchtrace.unified.compute import IrInputs, compute_result
from patchtrace.unified.ir import schema
from patchtrace.unified.ir.ingest import ExpectedSide, ingest
from patchtrace.unified.ir.pe_tables import read_pe_tables
from patchtrace.unified.ir.reader import IrReader
from patchtrace.unified.read_model import is_collapsed
from patchtrace.unified.read_text import SidecarRecords, detail_text, provenance_block
from patchtrace.unified.sources import GhidriffRun, RawGhidriff, SourceInputs
from patchtrace.unified.store import read_facts, read_rows

TEXT, XDATA, PDATA, DATA_RVA = 0x1000, 0x2000, 0x3000, 0x4000
HANDLER, SLOT = 0x17f0, 0x4800
RISKY, SEH_HANDLER = 'risk.dll!risky', 'vcruntime140.dll!__C_specific_handler'


def scope_unwind(begin: int, scopes: list[tuple[int, int, int, int]], codes: bytes, frame: int = 0x25) -> bytes:
    """UNWIND_INFO with an exception handler (__C_specific_handler shape) and its scope table (function-relative)."""
    count = len(codes) // 2
    body = bytes([1 | (3 << 3), 10, count, frame]) + codes + (b'\0\0' if count & 1 else b'')
    body += struct.pack('<II', HANDLER, len(scopes))
    return body + b''.join(struct.pack('<IIII', begin + a, begin + b, f, begin + t) for a, b, f, t in scopes)


CODES = bytes.fromhex('0a03053201500000')


class Side:
    """One image: `body` are the instructions flow reaches, `rest` the bytes behind them inside the .pdata range."""

    def __init__(self, tmp_path, label: str, body: list, rest: bytes, *, scopes=None, end: int | None = None,
                 begin: int = TEXT, pad: bytes = b'', stamp: int = 1):
        record = function(begin, body, name='parse', sym={'slot': SLOT})
        handler = function(HANDLER, [('jmp_iat', SLOT + 8, SEH_HANDLER)], name='__C_specific_handler', kind='thunk',
                           imp={'dll': 'vcruntime140.dll', 'name': '__C_specific_handler', 'ordinal': None})
        code = bytes.fromhex(record['raw'])
        self.size, self.begin = len(code), begin
        end = begin + len(code) + len(rest) if end is None else end
        text = b'\xcc' * (begin - TEXT) + code + rest + pad
        unwind = (scope_unwind(begin, scopes, CODES) if scopes is not None
                  else bytes([1, 4, 1, 0]) + b'\x04\x42\0\0')
        path = tmp_path / f'{label}.dll'
        path.write_bytes(build_pe(PeSpec(kind='dll', image_base=BASE, timestamp=stamp, sections=[
            SectionSpec('.text', text.ljust(HANDLER - TEXT, b'\xcc') + bytes.fromhex(handler['raw']), CODE,
                        virtual_size=0x1000),
            SectionSpec('.xdata', unwind, RDATA),
            SectionSpec('.pdata', struct.pack('<III', begin, end, XDATA), RDATA),
            SectionSpec('.data', bytes(0x900), DATA)], extra_directories={3: (PDATA, 12)})))
        work = tmp_path / label
        (work / 'ir').mkdir(parents=True)
        with VerifiedArtifactReader.open_path(path) as reader:
            self.sha, self.tables = reader.sha256, read_pe_tables(reader)
            lines = write_jsonl(work / 'ir.jsonl', [
                header(self.sha, mode='analyze', size=self.tables.size_of_image), record, handler,
                footer(2, len(record['insns']) + 1)])
            ingest(lines, ExpectedSide('older', self.sha, self.tables, mode='analyze'), out_dir=work / 'ir')
        self.reader = IrReader.open(work / 'ir')

    def column(self, name: str):
        return self.reader.functions.get(name, 0)

    @property
    def eh(self) -> dict:
        return json.loads(self.reader.functions.eh[0])


def compare(tmp_path, old: Side, new: Side) -> SimpleNamespace:
    """The production path from the two sidecars to the stored result and its texts."""
    out = tmp_path / 'result'
    out.mkdir()
    layout = [PeLayout(image_base=BASE, size_of_image=s.tables.size_of_image) for s in (old, new)]
    raw = RawGhidriff(status='ok', address_matches={},
                      sha256='ab' * 32, older_sha256=old.sha, newer_sha256=new.sha)
    inputs = SourceInputs(older_sha256=old.sha, newer_sha256=new.sha, run=GhidriffRun('run-1', '1', raw), matches=())
    sections = [tuple((s.start, s.end) for s in side.tables.sections) for side in (old, new)]
    manifest = compute_result(inputs, AddressMap(*layout), result_dir=out, created_utc='2026-01-01T00:00:00+00:00',
                              ir=IrInputs(old.reader, new.reader, *sections))
    row = next(r for r in read_rows(out, manifest) if r.older and r.newer and r.older[0].rva == old.begin)
    facts = next(f for f in read_facts(out, manifest) if f.row_id == row.row_id)
    record = SidecarRecords(out, manifest).get([row.row_id])[row.row_id]
    return SimpleNamespace(row=row, facts=facts, detail=detail_text(manifest, record), record=record,
                           copied=provenance_block(manifest, [record]),
                           limits=limitations(detail_text(manifest, record)))


def limitations(detail: str) -> str:
    return detail.split('Limitations:\n', 1)[1].split('\n\n', 1)[0]


def except_returns_a_code(tmp_path, label: str, value: int, *, begin: int = TEXT, stamp: int = 0) -> Side:
    """`__try { r = risky(p, n); } __except (1) { r = CODE; } return r + 1;`: 7 bytes behind the return."""
    body = [('push', 'RBP'), ('sub_rsp', 0x20), ('lea_rsp', 'RBP', 0x20), ('call_iat', 'slot', RISKY), ('inc', 'EAX'),
            ('add_rsp', 0x20), ('pop', 'RBP'), ('ret',)]
    return Side(tmp_path, label, body, b'\xb8' + struct.pack('<i', value + 1) + b'\xeb\xf3', begin=begin,
                scopes=[(0x0a, 0x11, 1, 0x18)], stamp=stamp)


def except_sets_a_limit(tmp_path, label: str, limit: int, *, stamp: int = 0) -> Side:
    """`__except (1) { fails = fails + 1; state = 0; limit = LIM; p[0] = 0; r = -5; }`: 39 bytes behind the return."""
    body = [('push', 'RBP'), ('push', 'RSI'), ('sub_rsp', 0x28), ('lea_rsp', 'RBP', 0x20), ('mov_rr64', 'RSI', 'RCX'),
            ('call_iat', 'slot', RISKY), ('inc', 'EAX'), ('add_rsp', 0x28), ('pop', 'RSI'), ('pop', 'RBP'), ('ret',)]
    rest = (bytes.fromhex('ff05e12f0000c705db2f000000000000c705c92f0000') + struct.pack('<I', limit)
            + bytes.fromhex('c70600000000b8fcffffffebd2'))
    return Side(tmp_path, label, body, rest, scopes=[(0x0e, 0x15, 1, 0x1d)], stamp=stamp)


# --- the two reproduced pairs ---------------------------------------------------------------------------------------------

@pytest.mark.parametrize(('build', 'before', 'after', 'count'), [
    (except_returns_a_code, -5, 0, 7), (except_sets_a_limit, 9, 4096, 39)], ids=['short-gap', 'long-gap'])
def test_a_changed_except_block_is_not_proved_unchanged(tmp_path, build, before, after, count):
    old, new = build(tmp_path, 'old', before), build(tmp_path, 'new', after)
    assert old.size == {7: 24, 39: 29}[count] and old.column('extent_src') == new.column('extent_src') == 2
    assert not old.column('flags') & schema.FN_FLAGS['pdata-confirmed']
    r = compare(tmp_path, old, new)
    assert dict(r.facts.channels)['C0'] == 'equal' and r.facts.eh == 'equal' and r.facts.deltas == ()
    assert (r.facts.verdict, r.facts.proof) == ('review', None)
    assert 'uncovered-code' in r.row.flags and 'pdata-confirmed' not in r.row.flags
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)      # U-03: the default filter shows it
    assert f'{count} bytes' in r.limits and 'differ' in r.limits and 'none recorded' not in r.limits


@pytest.mark.parametrize(('build', 'value', 'count'), [(except_returns_a_code, -5, 7), (except_sets_a_limit, 9, 39)],
                         ids=['short-gap', 'long-gap'])
def test_an_equal_except_block_keeps_the_proof_and_names_the_bytes(tmp_path, build, value, count):
    old, new = build(tmp_path, 'old', value), build(tmp_path, 'new', value, stamp=1)
    assert old.sha != new.sha
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('unchanged', 'UNCH/1') and 'uncovered-code' in r.row.flags
    assert f'{count} bytes' in r.limits and 'no difference' in r.limits and 'not checked' in r.limits
    assert f'{count} bytes' in r.copied                                           # the clipboard carries the proof too


# --- what counts as filler, and what the bytes are compared by --------------------------------------------------------------

RET = [('mov_ri', 'EAX', 1), ('ret',)]                    # 6 bytes of analysed code
FILLERS = ['90', '6690', '0f1f00', '0f1f4000', '0f1f440000', '660f1f440000', '0f1f8000000000', '0f1f840000000000',
           '662e0f1f840000000000', '6666662e0f1f840000000000', 'cc', 'cccc90', '0f0b', '0f0bcc']


@pytest.mark.parametrize('filler', FILLERS)
def test_filler_behind_the_code_is_no_uncovered_code(tmp_path, filler):
    side = Side(tmp_path, 'f', RET, bytes.fromhex(filler))
    assert side.column('extent_src') == 1 and side.column('flags') & schema.FN_FLAGS['pdata-confirmed']
    assert not side.column('flags') & schema.FN_FLAGS['uncovered-code'] and 'uncovered' not in side.eh


@pytest.mark.parametrize('rest', ['c3', '33c0c3', '90ffc090', '0f1f', 'f390', 'eb00'],
                         ids=['ret', 'code', 'code-in-nops', 'cut-nop', 'pause', 'jmp'])
def test_any_other_byte_behind_the_code_is_a_conflict(tmp_path, rest):
    side = Side(tmp_path, 'c', RET, bytes.fromhex(rest))
    assert side.column('extent_src') == 2 and side.column('flags') & schema.FN_FLAGS['uncovered-code']
    assert side.eh['uncovered'][0] == len(rest) // 2 and len(side.eh['uncovered'][1]) == 32


@pytest.mark.parametrize(('rest', 'is_code'), [('cc', True), ('90cc', True), ('0f0b', True), ('90', False),
                                               ('0f1f4000', False)])
def test_a_trap_that_a_scope_record_lands_on_is_code_and_a_nop_is_not(tmp_path, rest, is_code):
    """`__except (1) { __debugbreak(); }` is one INT3: it looks like filler, but the exception handler runs it."""
    side = Side(tmp_path, 'h', RET, bytes.fromhex(rest), scopes=[(0, 5, 1, 6)])
    assert bool(side.column('flags') & schema.FN_FLAGS['uncovered-code']) is is_code


def test_a_trap_behind_a_landing_nop_differs_from_no_trap(tmp_path):
    old = Side(tmp_path, 'old', RET, b'\x90', scopes=[(0, 5, 1, 6)], end=TEXT + 8, pad=b'\xcc')
    new = Side(tmp_path, 'new', RET, b'\x90\x90', scopes=[(0, 5, 1, 6)], stamp=1)
    r = compare(tmp_path, old, new)
    assert r.facts.verdict == 'review' and '2 bytes (older) and 0 bytes (newer)' in r.limits


def test_the_table_entries_of_a_moved_function_compare_equal(tmp_path):
    """A jump table inside the .pdata range holds image-relative addresses of blocks: they move with the function."""
    body = [('test_rr', 'EAX', 'EAX'), ('jcc', 'Z', 'zero'), ('mov_ri', 'EAX', 1), ('ret',), ('label', 'zero'), ('nop',),
            ('ret',)]                                         # 12 bytes, blocks at 0, 4 and 10
    def side(label, begin, order, stamp=0):
        return Side(tmp_path, label, body, struct.pack('<III', *(begin + block for block in order)), begin=begin,
                    stamp=stamp)
    old, moved = side('old', TEXT, (0, 4, 10)), side('moved', TEXT + 0x40, (0, 4, 10), 1)
    swapped = side('swapped', TEXT + 0x40, (0, 10, 4), 2)
    assert old.eh['uncovered'] == moved.eh['uncovered'] and old.eh['uncovered'][0] == 12
    assert swapped.eh['uncovered'][1] != moved.eh['uncovered'][1]


def test_unreadable_bytes_block_the_proof_and_say_so(tmp_path):
    """The .pdata range reaches into the part of the section that the file does not hold."""
    old, new = (Side(tmp_path, name, RET, b'', end=TEXT + 0xa00, stamp=stamp) for name, stamp in (('old', 0), ('new', 1)))
    assert old.eh['uncovered'][1] is None
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and 'could not be read' in r.limits
    assert 'uncovered-unread' in r.facts.limits_hit


def test_every_component_of_a_chunked_function_is_checked(tmp_path):
    Side(tmp_path, 'k', RET, b'')
    with VerifiedArtifactReader.open_path(tmp_path / 'k.dll') as reader:
        tables = read_pe_tables(reader)
        tables.primaries[TEXT].chunks.append((HANDLER, HANDLER + 6))      # a chained entry far away
        assert tables.uncovered(TEXT, [(TEXT, 6)]).size == 6
        assert tables.uncovered(TEXT, [(TEXT, 6), (HANDLER, 6)]) is None
        assert tables.uncovered(TEXT, [(TEXT, 2), (TEXT + 4, 2), (HANDLER, 6)]).size == 2
        assert tables.uncovered(TEXT + 0x100, [(TEXT + 0x100, 6)]) is None      # no .pdata entry: nothing to compare with


# --- the verdict rules -------------------------------------------------------------------------------------------------------

def evidence(state: str, **changes):
    from patchtrace.unified.facts import Evidence, IrEvidence
    states = {c: 'equal' for c in ('C0', 'C1', 'C2', 'C3', 'C4', 'C5', 'C6')}
    states.update(changes.pop('states', {}))
    ir = changes.pop('ir', IrEvidence(positional_cfg=True, layout_ok=True, mask_unlocated=False))
    return Evidence(states=states, deltas=(), anchors=(), targets=(1, 0, 0), eh='equal', change_signal=False,
                    diff_types=(), limits_hit=(), ir=ir, uncovered=state, **changes)


@pytest.mark.parametrize('states', [{}, {'C0': 'differs'}, {'C0': 'differs', 'C1': 'differs'}],
                         ids=['UNCH/1', 'COS-ADDR/1', 'COS-LAYOUT/1'])
@pytest.mark.parametrize('ir', [True, False], ids=['ir', 'no-instruction-data'])
def test_no_proof_holds_over_differing_or_unread_code(states, ir):
    from patchtrace.unified.facts.verdict import judge
    extra = {'states': states} if ir else {'states': states, 'ir': None}
    for state in ('', 'equal'):
        assert judge('a' * 64, 'matched', evidence(state, **extra)).facts.proof is not None
    for state in ('differs', 'unread'):
        judged = judge('a' * 64, 'matched', evidence(state, **extra))
        assert (judged.facts.verdict, judged.facts.proof) == ('review', None)
        assert ('unknown' in judged.classes) is (state == 'differs')


def test_a_function_without_instruction_data_keeps_the_limit(tmp_path):
    """A truncated record falls back to the stored decompiler text; the bytes outside its body still block a proof."""
    from patchtrace.unified.facts.channels import FactsContext
    from patchtrace.unified.facts.eh import uncovered_state
    from patchtrace.unified.facts.irchannels import IrPair
    found, slugs = uncovered_state('{"v":1,"uncovered":[3,"aa"]}', '{"v":1,"uncovered":[3,"bb"]}')
    pair = IrPair(dict.fromkeys(('C0', 'C1', 'C2'), 'unavailable'), (), (0, 0, 0), 'unavailable', False, False, False,
                  ((), ()), slugs, ('truncated', 'uncovered-code'), uncovered=found)
    context = object.__new__(FactsContext)
    context.ir = SimpleNamespace(analyze=lambda o, n: pair)
    out = context._with_ir(evidence('', ir=None), 1, 1, None, None, None)
    assert out.uncovered == 'differs' and 'uncovered-differs' in out.limits_hit and 'ir-missing' in out.row_flags


def test_a_sidecar_from_before_the_check_says_nothing():
    from patchtrace.unified.facts.eh import uncovered_state
    assert uncovered_state(None, None) == uncovered_state('{"v":1,"ver":1}', None) == ('', ())
    assert uncovered_state('{"trunc":true,"v":1}', '{"v":1,"uncovered":[4,"aa"]}') == (
        'differs', ('uncovered-older-0', 'uncovered-newer-4', 'uncovered-differs'))


def test_the_rule_versions_moved_so_that_stored_verdicts_are_computed_again():
    from patchtrace.unified.registry import PROOF_VERSIONS
    assert dict(PROOF_VERSIONS)['UNCH/1'] == 3 and schema.INGEST_REVISION >= 5
