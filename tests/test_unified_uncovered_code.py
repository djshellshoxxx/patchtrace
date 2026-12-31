"""Code inside a function's `.pdata` range that the analysed body leaves out (SPEC-31 03 s7, 05 s2.5; XIR-1).

Ghidra builds a function body by following flow, so a block that only an exception scope table names is missing from
it. Such a block changed while the body stayed equal, and the pair was proved `unchanged`. The machine code of the two
`__try`/`__except` pairs is what clang 18 (x86_64-pc-windows-msvc, -O2) and lld-link made of the sources in the
docstrings; the instruction records are hand-built, so this is no evidence about real Ghidra output."""
from __future__ import annotations

import json
import struct
import time
import tracemalloc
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
from patchtrace.unified.ir.pe_tables import PeTables, Primary, read_pe_tables
from patchtrace.unified.ir.reader import IrReader
from patchtrace.unified.read_model import is_collapsed
from patchtrace.unified.read_text import SidecarRecords, detail_text, provenance_block
from patchtrace.unified.sources import GhidriffRun, RawGhidriff, SourceInputs
from patchtrace.unified.store import read_facts, read_rows

TEXT, XDATA, PDATA, DATA_RVA = 0x1000, 0x2000, 0x3000, 0x4000
HANDLER, SLOT = 0x17f0, 0x4800
IAT = 0x5028                                            # the first import slot of a `Side` with `imports`
RISKY, SEH_HANDLER = 'risk.dll!risky', 'vcruntime140.dll!__C_specific_handler'


def scope_unwind(begin: int, scopes: list[tuple[int, int, int, int]], codes: bytes, frame: int = 0x25) -> bytes:
    """UNWIND_INFO with an exception handler (__C_specific_handler shape) and its scope table (function-relative)."""
    count = len(codes) // 2
    body = bytes([1 | (3 << 3), 10, count, frame]) + codes + (b'\0\0' if count & 1 else b'')
    body += struct.pack('<II', HANDLER, len(scopes))
    return body + b''.join(struct.pack('<IIII', begin + a, begin + b, f, begin + t) for a, b, f, t in scopes)


def data_unwind(data: bytes) -> bytes:
    """UNWIND_INFO with a handler whose data are no C scope table (__gxx_personality_seh0, __GSHandlerCheck)."""
    return bytes([1 | (3 << 3), 10, len(CODES) // 2, 0x25]) + CODES + struct.pack('<I', HANDLER) + data


CODES = bytes.fromhex('0a03053201500000')


def with_hole(record: dict, hole: bytes) -> tuple[dict, bytes]:
    """The record without its NOPs, which stand for bytes that flow does not reach, and the code with `hole`
    there."""
    rva, raw = record['rva'], bytes.fromhex(record['raw'])
    skipped = [insn[2] == 'NOP' for insn in record['insns']]
    first, size = record['insns'][skipped.index(True)][0], len(hole)
    assert skipped.count(True) == size
    insns = [[insn[0] - size * (insn[0] > first), *insn[1:]]
             for insn, out in zip(record['insns'], skipped, strict=True) if not out]
    return {**record, 'raw': (raw[:first] + raw[first + size:]).hex(), 'insns': insns,
            'ranges': [[rva, first], [rva + first + size, len(raw) - first - size]],
            'blocks': [block for block in record['blocks'] if block[0] != rva + first],
            'text': [text for text, out in zip(record['text'], skipped, strict=True) if not out]
            }, raw[:first] + hole + raw[first + size:]


class Side:
    """One image: `body` are the instructions flow reaches, `rest` the bytes behind them inside the .pdata
    range. The NOPs of the body stand for `hole`, if any. `entries` are those of `others` that have a `.pdata`
    entry of their own: (place in `others`, unwind data, and the `rest` of it, if any). `stub`: the bytes of the
    handler, which is no function of the analysis then."""

    def __init__(self, tmp_path, label: str, body: list, rest: bytes, *, scopes=None, end: int | None = None,
                 begin: int = TEXT, pad: bytes = b'', stamp: int = 1, imports: dict | None = None,
                 others: tuple = (), data: bytes = b'', virtual: int = 0, unwind: bytes = b'',
                 hole: bytes = b'', entries: tuple[tuple, ...] = (), stub: bytes = b''):
        code_size = len(function(begin, body, sym={'slot': SLOT, 'table': 0})['raw']) // 2
        record = function(begin, body, name='parse', sym={'slot': SLOT, 'table': begin + code_size})
        handler = function(HANDLER, [('jmp_iat', SLOT + 8, SEH_HANDLER)], name='__C_specific_handler', kind='thunk',
                           imp={'dll': 'vcruntime140.dll', 'name': '__C_specific_handler', 'ordinal': None})
        code = bytes.fromhex(record['raw'])
        if hole:
            record, code = with_hole(record, hole)
        self.size, self.begin = len(code), begin
        end = begin + len(code) + len(rest) if end is None else end
        text = b'\xcc' * (begin - TEXT) + code + rest + pad
        rests = {place: b''.join(more) for place, _info, *more in entries}
        for place, other in enumerate(others):              # further functions, ascending
            text = text.ljust(other['rva'] - TEXT, b'\xcc') + bytes.fromhex(other['raw']) + rests.get(place, b'')
        unwind = unwind or (scope_unwind(begin, scopes, CODES) if scopes is not None
                            else bytes([1, 4, 1, 0]) + b'\x04\x42\0\0')
        pdata = struct.pack('<III', begin, end, XDATA)
        for place, info, *_more in entries:
            first, size = others[place]['rva'], len(others[place]['raw']) // 2 + len(rests[place])
            pdata += struct.pack('<III', first, first + size, XDATA + len(unwind))
            unwind += info
        path = tmp_path / f'{label}.dll'
        path.write_bytes(build_pe(PeSpec(kind='dll', image_base=BASE, timestamp=stamp, imports=imports or {}, sections=[
            SectionSpec('.text', text.ljust(HANDLER - TEXT, b'\xcc') + (stub or bytes.fromhex(handler['raw'])), CODE,
                        virtual_size=0x1000),
            SectionSpec('.xdata', unwind, RDATA),
            SectionSpec('.pdata', pdata, RDATA),
            SectionSpec('.data', data.ljust(0x900, b'\0'), DATA, virtual_size=virtual or None)], extra_directories={3: (PDATA, len(pdata))})))
        work = tmp_path / label
        (work / 'ir').mkdir(parents=True)
        with VerifiedArtifactReader.open_path(path) as reader:
            self.sha, self.tables = reader.sha256, read_pe_tables(reader)
            records = [record, *others, *(() if stub else (handler,))]
            lines = write_jsonl(work / 'ir.jsonl', [
                header(self.sha, mode='analyze', size=self.tables.size_of_image), *records,
                footer(len(records), sum(len(item['insns']) for item in records))])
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
    rows, every = list(read_rows(out, manifest)), {f.row_id: f for f in read_facts(out, manifest)}
    row = next(r for r in rows if r.older and r.newer and r.older[0].rva == old.begin)
    facts = every[row.row_id]
    record = SidecarRecords(out, manifest).get([row.row_id])[row.row_id]
    pairs = {(r.older[0].rva, r.newer[0].rva): (r, every[r.row_id]) for r in rows if r.older and r.newer}
    return SimpleNamespace(row=row, facts=facts, pairs=pairs, detail=detail_text(manifest, record), record=record,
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


def except_stores(tmp_path, label: str, limit: int, *, stamp: int = 0) -> Side:
    """`__except (1) { state = 0; limit = LIM; r = -5; }`: 27 bytes behind the return, LIM 4-byte aligned."""
    body = [('push', 'RBP'), ('sub_rsp', 0x20), ('lea_rsp', 'RBP', 0x20), ('call_iat', 'slot', RISKY), ('inc', 'EAX'),
            ('add_rsp', 0x20), ('pop', 'RBP'), ('ret',)]
    rest = (bytes.fromhex('c705e21f000000000000c705d41f0000') + struct.pack('<I', limit)
            + bytes.fromhex('b8fcffffffebdf'))
    return Side(tmp_path, label, body, rest, scopes=[(0x0a, 0x11, 1, 0x18)], stamp=stamp)


def except_writes_through(tmp_path, label: str, value: int, *, begin: int = TEXT, stamp: int = 0) -> Side:
    """`__except (1) { p[1] = VALUE; r = -5; }`: 14 bytes behind the return, VALUE 4-byte aligned."""
    body = [('push', 'RBP'), ('push', 'RSI'), ('sub_rsp', 0x28), ('lea_rsp', 'RBP', 0x20), ('mov_rr64', 'RSI', 'RCX'),
            ('call_iat', 'slot', RISKY), ('inc', 'EAX'), ('add_rsp', 0x28), ('pop', 'RSI'), ('pop', 'RBP'), ('ret',)]
    return Side(tmp_path, label, body, bytes.fromhex('c74604') + struct.pack('<I', value) + bytes.fromhex('b8fcffffffebeb'),
                scopes=[(0x0e, 0x15, 1, 0x1d)], begin=begin, stamp=stamp)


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


def test_an_equal_except_block_keeps_the_proof_and_names_the_bytes(tmp_path):
    old, new = except_returns_a_code(tmp_path, 'old', -5), except_returns_a_code(tmp_path, 'new', -5, stamp=1)
    assert old.sha != new.sha
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('unchanged', 'UNCH/1') and 'uncovered-code' in r.row.flags
    assert '7 bytes' in r.limits and 'no difference' in r.limits and 'not checked' in r.limits
    assert '7 bytes' in r.copied                                        # the clipboard carries the proof too


def assert_not_shown_equal(r: SimpleNamespace, count: int) -> None:
    """Equal bytes that may do something else: visible, no proof, and no claim that anything changed."""
    assert dict(r.facts.channels)['C0'] == 'equal' and r.facts.deltas == ()
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and 'uncovered-targets' in r.facts.limits_hit
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)
    assert 'unknown' not in r.row.change_classes and 'They differ' not in r.limits
    assert f'{count} bytes' in r.limits
    assert 'Compared as bytes they show no difference, but it could not be shown' in r.limits


def test_an_equal_except_block_that_writes_to_globals_is_not_proved(tmp_path):
    """Nothing shows that the three globals are the same ones: no analysed code refers to them."""
    old, new = except_sets_a_limit(tmp_path, 'old', 9), except_sets_a_limit(tmp_path, 'new', 9, stamp=1)
    assert_not_shown_equal(compare(tmp_path, old, new), 39)


@pytest.mark.parametrize(('before', 'after'), [(0, TEXT), (TEXT, 0)])
def test_a_constant_that_equals_a_block_address_is_a_change(tmp_path, before, after):
    """0x1000 is the page size and the usual RVA of the first function. Nothing says that it is an address here."""
    old, new = except_stores(tmp_path, 'old', before), except_stores(tmp_path, 'new', after, stamp=1)
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and 'uncovered-differs' in r.facts.limits_hit
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)
    assert '27 bytes' in r.limits and 'They differ between the builds.' in r.limits


def test_equal_bytes_stay_equal_when_the_function_moves(tmp_path):
    """The constant 0x1000 is the entry of the older function only."""
    old = except_writes_through(tmp_path, 'old', TEXT)
    new = except_writes_through(tmp_path, 'new', TEXT, begin=TEXT + 0x10, stamp=1)
    r = compare(tmp_path, old, new)
    assert r.facts.proof is not None and 'uncovered-equal' in r.facts.limits_hit
    assert '14 bytes' in r.limits and 'Compared as bytes they show no difference' in r.limits


def except_calls(tmp_path, label: str, imports: dict, *, begin: int = TEXT, stamp: int = 0) -> Side:
    """`__except (1) { r = IMPORT(); } return r;`: `CALL [rip + slot]; RET`, 7 bytes behind the return."""
    rest = b'\xff\x15' + struct.pack('<i', IAT - (begin + 6 + 6)) + b'\xc3'
    return Side(tmp_path, label, [('mov_ri', 'EAX', 1), ('ret',)], rest, scopes=[(0, 5, 1, 6)], begin=begin, stamp=stamp,
                imports=imports)


@pytest.mark.parametrize('after', [{'risk.dll': ['bravo', 'other']}, {'riot.dll': ['alpha', 'other']},
                                   {'risk.dll': [7, 'other']}], ids=['name', 'dll', 'ordinal'])
def test_a_handler_that_calls_another_import_through_the_same_slot_is_not_equal(tmp_path, after):
    """The linker gave the slot of the older import to the newer one, so the CALL has the same bytes."""
    old = except_calls(tmp_path, 'old', {'risk.dll': ['alpha', 'other']})
    r = compare(tmp_path, old, except_calls(tmp_path, 'new', after, stamp=1))
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and 'uncovered-imports' in r.facts.limits_hit
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)
    assert '7 bytes' in r.limits and 'could not be shown that they use the same imports' in r.limits
    assert 'not checked' not in r.limits


def test_a_handler_that_calls_the_same_import_keeps_the_proof(tmp_path):
    """An import that the handler does not use may change, and the case of a DLL name means nothing."""
    old = except_calls(tmp_path, 'old', {'risk.dll': ['alpha', 'other']})
    r = compare(tmp_path, old, except_calls(tmp_path, 'new', {'RISK.dll': ['alpha', 'another']}, stamp=1))
    assert (r.facts.verdict, r.facts.proof) == ('unchanged', 'UNCH/1') and 'uncovered-equal' in r.facts.limits_hit


# --- equal bytes that call or use something else ------------------------------------------------------------

LOG = [('load_g', 'EAX', 'fails'), ('add_ri', 'EAX', 1), ('store_g', 'fails', 'EAX'), ('ret',)]
WIPE = [('load_g', 'EAX', 'limit'), ('xor_rr', 'EAX', 'ECX'), ('store_g', 'limit', 'EAX'), ('ret',)]
CALLS_BACK = [('push', 'RBP'), ('push', 'RSI'), ('sub_rsp', 0x28), ('lea_rsp', 'RBP', 0x20),
              ('mov_rr64', 'RSI', 'RCX'), ('call_iat', 'slot', RISKY), ('inc', 'EAX'), ('add_rsp', 0x28),
              ('pop', 'RSI'), ('pop', 'RBP'), ('ret',)]
CALL_BACK_SCOPES = [(0x0e, 0x15, 1, 0x1d)]


def except_calls_a_function(tmp_path, label: str, order: tuple[str, str], *, begin: int = TEXT, stamp: int = 0,
                            rest: str = '4889f1e80b000000ebed', at: int = 0x30, code: dict | None = None) -> Side:
    """`__except (1) { r = CALLEE(p); }`: `MOV RCX,RSI; CALL rel32; JMP`, 10 bytes behind the return. The
    callee is the function 0x30 behind the entry; `order` says which of the two the linker put there."""
    others = tuple(function(begin + place, {'log_only': LOG, 'wipe': WIPE, **(code or {})}[name], name=name,
                            sym={'limit': DATA_RVA, 'fails': DATA_RVA + 4})
                   for place, name in zip((at, at + 0x20), order, strict=True))
    return Side(tmp_path, label, CALLS_BACK, bytes.fromhex(rest), scopes=CALL_BACK_SCOPES,
                begin=begin, stamp=stamp, others=others)


def test_a_handler_that_calls_another_function_at_the_same_address_is_not_equal(tmp_path):
    """The older build calls log_only(), the newer one wipe(). They swapped places, so the CALL is equal."""
    old = except_calls_a_function(tmp_path, 'old', ('log_only', 'wipe'))
    r = compare(tmp_path, old, except_calls_a_function(tmp_path, 'new', ('wipe', 'log_only'), stamp=1))
    assert_not_shown_equal(r, 10)


@pytest.mark.parametrize(('begin', 'proof'), [(TEXT, 'UNCH/1'), (TEXT + 0x10, 'COS-ADDR/1')],
                         ids=['in-place', 'moved'])
def test_a_handler_that_calls_the_same_function_keeps_the_proof(tmp_path, begin, proof):
    old = except_calls_a_function(tmp_path, 'old', ('log_only', 'wipe'))
    new = except_calls_a_function(tmp_path, 'new', ('log_only', 'wipe'), begin=begin, stamp=1)
    r = compare(tmp_path, old, new)
    assert (r.facts.proof, 'uncovered-equal' in r.facts.limits_hit) == (proof, True)


SHORT_JUMPS = ['4889f14883c4285e5deb08', '85c04883c4285e5d75096690', '4889f14883c4285e5de308']


@pytest.mark.parametrize('rest', SHORT_JUMPS, ids=['jmp', 'jcc', 'jrcxz'])
def test_a_short_jump_to_another_function_at_the_same_address_is_not_equal(tmp_path, rest):
    """`} catch (...) {} return CALLEE(p);`: GNU as makes a tail call of two bytes to a static function that lies
    near. The older build jumps to log_only(), the newer one to wipe()."""
    old = except_calls_a_function(tmp_path, 'old', ('log_only', 'wipe'), rest=rest)
    new = except_calls_a_function(tmp_path, 'new', ('wipe', 'log_only'), rest=rest, stamp=1)
    assert_not_shown_equal(compare(tmp_path, old, new), len(rest) // 2)


@pytest.mark.parametrize(('begin', 'proof'), [(TEXT, 'UNCH/1'), (TEXT + 0x10, 'COS-ADDR/1')],
                         ids=['in-place', 'moved'])
@pytest.mark.parametrize('rest', SHORT_JUMPS, ids=['jmp', 'jcc', 'jrcxz'])
def test_a_short_jump_to_the_same_function_keeps_the_proof(tmp_path, rest, begin, proof):
    old = except_calls_a_function(tmp_path, 'old', ('log_only', 'wipe'), rest=rest)
    new = except_calls_a_function(tmp_path, 'new', ('log_only', 'wipe'), rest=rest, begin=begin, stamp=1)
    r = compare(tmp_path, old, new)
    assert (r.facts.proof, 'uncovered-equal' in r.facts.limits_hit) == (proof, True)


@pytest.mark.parametrize(('at', 'code', 'order', 'same'), [
    (0x3f, {}, ('log_only', 'wipe'), True), (0x40, {}, ('log_only', 'wipe'), True),
    (0x40, {'log_only': [LOG[0], ('add_ri', 'EAX', 2), *LOG[2:]]}, ('log_only', 'wipe'), False),
    (0x40, {}, ('wipe', 'log_only'), False), (0x30, {}, ('log_only', 'wipe'), False)],
    ids=['same', 'inside-an-instruction', 'changed', 'swapped', 'between-functions'])
def test_an_operand_that_reads_like_a_short_jump_into_the_next_function(tmp_path, at, code, order, same):
    """`MOV RSI,[RSP + 30h]` holds `74 24`, a JZ to 0x45 of this function. When the same unchanged function lies there
    in both builds, a real jump would do the same too. Otherwise nothing shows that it is no jump."""
    rest = '488b7424304883c4285dc3'
    old = except_calls_a_function(tmp_path, 'old', ('log_only', 'wipe'), rest=rest, at=at)
    new = except_calls_a_function(tmp_path, 'new', order, rest=rest, at=at, code=code, stamp=1)
    assert old.eh['uncovered_calls'] == [[0x1f, TEXT + 0x45]]
    r = compare(tmp_path, old, new)
    if same:
        assert (r.facts.proof, 'uncovered-equal' in r.facts.limits_hit) == ('UNCH/1', True)
    else:
        assert_not_shown_equal(r, 11)


@pytest.mark.parametrize(('before', 'after', 'same'), [
    ('alpha', 'beta', False), ('strcpy', 'strcpy_s', False), ('alpha', 'alpha', True)])
def test_a_handler_that_calls_an_import_through_a_thunk(tmp_path, before, after, same):
    """Without __declspec(dllimport) the linker makes `JMP [slot]` and the handler calls that. The slot stays,
    so the files differ only in the name of the import."""
    def side(label, name, stamp):
        imp = {'dll': 'risk.dll', 'name': name, 'ordinal': None}
        jump = [('jmp_iat', IAT, f'risk.dll!{name}')]
        thunk = function(TEXT + 0x50, jump, name=name, kind='thunk', imp=imp)
        return Side(tmp_path, label, CALLS_BACK, bytes.fromhex('4889f1e82b000000ebed'),
                    scopes=CALL_BACK_SCOPES, imports={'risk.dll': [name]}, others=(thunk,), stamp=stamp)
    r = compare(tmp_path, side('old', before, 0), side('new', after, 1))
    if same:
        assert (r.facts.verdict, r.facts.proof) == ('unchanged', 'UNCH/1')
        assert 'uncovered-equal' in r.facts.limits_hit
    else:
        assert_not_shown_equal(r, 10)


def test_a_handler_that_uses_a_changed_string_is_not_equal(tmp_path):
    """`__except (1) { r = alpha(msg); }`: another text at the same address, which the bytes do not show."""
    def side(label, text, stamp):
        body = [('push', 'RBP'), ('sub_rsp', 0x20), ('lea_rsp', 'RBP', 0x20), ('call_iat', 'slot', RISKY),
                ('inc', 'EAX'), ('add_rsp', 0x20), ('pop', 'RBP'), ('ret',)]
        rest = (b'\x48\x8d\x0d' + struct.pack('<i', DATA_RVA - 0x101f)
                + b'\xff\x15' + struct.pack('<i', IAT - 0x1025) + b'\xeb\xe9')
        return Side(tmp_path, label, body, rest, scopes=[(0x0a, 0x11, 1, 0x18)],
                    imports={'risk.dll': ['alpha']}, data=text, stamp=stamp)
    assert_not_shown_equal(compare(tmp_path, side('old', b'ALLOW*', 0), side('new', b'DENY *', 1)), 15)


INC, ZERO, PAD, RETURN = ('inc', 'EAX'), ('xor_rr', 'EAX', 'EAX'), ('nop',), ('ret',)
ONE, CHOICE = ('mov_ri', 'EAX', 1), ('test_rr', 'ECX', 'ECX')


@pytest.mark.parametrize(('before', 'after'), [
    ([ONE, INC, PAD, PAD, RETURN], [ONE, PAD, PAD, INC, RETURN]),
    ([CHOICE, ('jcc', 'NZ', 'b'), INC, RETURN, ('label', 'b'), ZERO, RETURN],
     [CHOICE, ('jcc', 'Z', 'a'), ZERO, RETURN, ('label', 'a'), INC, RETURN])], ids=['padding', 'blocks'])
def test_a_handler_that_returns_into_code_at_another_place_is_not_equal(tmp_path, before, after):
    """The jump behind the code goes to offset 7 in both builds, and another instruction is there. The change
    of the body alone is cosmetic: padding moved (COS-ADDR/1), or two blocks swapped places (COS-LAYOUT/1)."""
    old, new = (Side(tmp_path, name, body, bytes.fromhex('ebfb'), scopes=[(0, 2, 1, 10)], stamp=stamp)
                for name, body, stamp in (('old', before, 0), ('new', after, 1)))
    assert old.size == new.size == 10 and old.eh['uncovered'] == new.eh['uncovered']
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and 'uncovered-targets' in r.facts.limits_hit


GAP = TEXT + 6                                              # where the bytes behind `RET` start
FREE = 0x1400                                               # in .text, but no function of the IR


def rel(target: int, end: int) -> bytes:
    return struct.pack('<i', target - GAP - end)


@pytest.mark.parametrize('rest', [
    b'\xe8' + rel(FREE, 5) + b'\xc3', b'\xe9' + rel(FREE, 5), b'\x0f\x85' + rel(FREE, 6) + b'\xc3',
    b'\x8b\x05' + rel(DATA_RVA, 6) + b'\xc3',
    b'\x83\x3d' + rel(DATA_RVA, 7) + b'\x05\xc3', b'\x48\x8d\x15' + rel(0, 7) + b'\xc3',
    b'\x66\x81\x3d' + rel(0, 9) + b'MZ\xc3', b'\x8b\x84\x8a' + struct.pack('<I', DATA_RVA + 0x10) + b'\xc3',
    b'\x48\xb8' + struct.pack('<Q', BASE + FREE) + b'\xff\xd0\xc3',
    b'\x48\x8d\x8f' + struct.pack('<I', DATA_RVA) + b'\xc3', b'\x49\x8d\x8c\x24' + struct.pack('<I', DATA_RVA) + b'\xc3',
    b'\x8b\x04\x15' + struct.pack('<I', DATA_RVA) + b'\xc3'],
    ids=['call', 'jmp', 'jcc', 'load', 'compare', 'image-base', 'image-header', 'image-relative', 'absolute',
         'image-relative-rdi', 'image-relative-r12', 'image-relative-index'])
def test_an_address_outside_the_function_that_nothing_maps_blocks_the_proof(tmp_path, rest):
    old, new = (Side(tmp_path, name, RET, rest, stamp=stamp) for name, stamp in (('old', 0), ('new', 1)))
    assert_not_shown_equal(compare(tmp_path, old, new), len(rest))


@pytest.mark.parametrize('rest', [
    b'\xb8\x00\x10\x00\x00\xc3', b'\xff\xd0\xc3', b'\xe9' + rel(TEXT, 5),
    b'\x0f\x84' + rel(TEXT, 6) + b'\xc3',
    b'\x8b\x84\x24\x34\x12\x00\x00\xc3', b'\x8b\x84\x8a\x40\x00\x00\x00\xc3', b'\xb8\xe8\x03\x00\x00\xc3',
    b'\x8b\x05' + rel(GAP + 7, 6) + b'\xc3' + bytes(7) + b'\xc3'],
    ids=['constant', 'register', 'own-entry', 'own-entry-jcc', 'stack', 'field', 'constant-e8', 'own-data'])
def test_a_handler_without_an_address_outside_the_function_keeps_the_proof(tmp_path, rest):
    old, new = (Side(tmp_path, name, RET, rest, stamp=stamp) for name, stamp in (('old', 0), ('new', 1)))
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('unchanged', 'UNCH/1')
    assert 'uncovered-equal' in r.facts.limits_hit


def test_the_same_artifact_on_both_sides_is_equal_whatever_its_handlers_use(tmp_path):
    from patchtrace.unified.facts.irchannels import IrFacts, IrSides
    side = except_sets_a_limit(tmp_path, 'one', 9)
    pair = IrFacts(IrSides(side.reader, side.reader, identical=True), [(TEXT, TEXT)]).analyze(TEXT, TEXT)
    assert pair.uncovered == 'equal' and 'uncovered-equal' in pair.limits_hit


@pytest.mark.parametrize(('base', 'rest', 'known'), [
    (0x180000000, '48b80010008001000000c3', False), (0x180000000, 'a1ff40008001000000c3', False),
    (0x180000000, '48b80050008001000000c3', True), (0x180000000, 'b800100080c3', True),
    (0x10000000, '48c70600100010c3', False), (0x10000000, '8b048500400010c3', False),
    (0x10000000, 'b800500010c3', True), (0xffffffff90000000, 'b800100090c3', False)],
    ids=['imm64', 'moffs64', 'behind-the-image', 'imm32-far-image', 'imm32', 'table', 'imm32-behind-the-image',
         'sign-extended'])
def test_an_absolute_address_is_seen_without_a_relocation(tmp_path, base, rest, known):
    """An image that is linked at a fixed address has no relocations, and one below 2 GiB can use 32-bit addresses."""
    Side(tmp_path, 'k', RET, bytes.fromhex(rest))
    with VerifiedArtifactReader.open_path(tmp_path / 'k.dll') as reader:
        tables = read_pe_tables(reader)
        assert tables.size_of_image == 0x5000 and not tables.relocs
        tables.image_base = base
        assert tables.uncovered(TEXT, [(TEXT, 6)]).calls == ([] if known else None)


@pytest.mark.parametrize(('relocs', 'known'), [
    (b'', True), (struct.pack('<IIHH', TEXT, 12, 10 << 12 | 8, 0), False),
    (struct.pack('<IIHH', TEXT, 12, 3 << 12 | 8, 0), False), (struct.pack('<IIHH', TEXT, 12, 3 << 12 | 0x30, 0), True),
    (struct.pack('<IIHH', TEXT, 400, 0, 0), False)], ids=['none', 'dir64', 'highlow', 'elsewhere', 'damaged'])
def test_a_relocation_of_any_type_in_the_bytes_is_an_absolute_address(tmp_path, relocs, known):
    """The value need not lie in the image: `table - 0x1000000` with an index that makes up for it."""
    code = bytes.fromhex('b801000000c3') + bytes.fromhex('48b80000007f01000000c3')
    path = tmp_path / 'r.dll'
    path.write_bytes(build_pe(PeSpec(kind='dll', image_base=BASE, sections=[
        SectionSpec('.text', code.ljust(0x200, b'\xcc'), CODE), SectionSpec('.xdata', bytes([1, 0, 0, 0]), RDATA),
        SectionSpec('.pdata', struct.pack('<III', TEXT, TEXT + len(code), XDATA), RDATA),
        SectionSpec('.reloc', relocs or bytes(8), RDATA)],
        extra_directories={3: (PDATA, 12), 5: (DATA_RVA, len(relocs))})))
    with VerifiedArtifactReader.open_path(path) as reader:
        assert read_pe_tables(reader).uncovered(TEXT, [(TEXT, 6)]).calls == ([] if known else None)


NARROW_TRY = 'ff0019010c000a00000a061601101a0000010000' + '00' * 8      # the last 8 bytes: `catch (...)`
WIDE_TRY = 'ff00150108040c1601101a0000010000' + '00' * 8


@pytest.mark.parametrize(('before', 'after', 'eh'), [
    (NARROW_TRY, NARROW_TRY, 'equal'), (NARROW_TRY, WIDE_TRY, 'unavailable'),
    ('30000000', '30000000', 'equal')], ids=['same', 'wider-try', 'stack-cookie'])
def test_the_exception_table_of_a_gcc_handler_must_be_equal(tmp_path, before, after, eh):
    """`safe(); try { risky(); } catch (...) { return -5; }` and `try { safe(); risky(); } ..` have the same code
    (clang 18, x86_64-w64-windows-gnu). Only the call-site table says which calls reach the landing pad."""
    old, new = (Side(tmp_path, name, RET, bytes.fromhex('b8fbffffffc3'), stamp=stamp, unwind=data_unwind(bytes.fromhex(data)))
                for name, stamp, data in (('old', 0, before), ('new', 1, after)))
    assert old.eh['handler'] == HANDLER and old.eh['scopes'] is None and ('lsda' in old.eh) is before.startswith('ff')
    r = compare(tmp_path, old, new)
    assert (r.facts.eh, r.facts.proof) == (eh, 'UNCH/1' if eh == 'equal' else None)
    assert is_collapsed(r.row.decision, r.row.materiality, r.facts.proof) is (eh == 'equal')


def test_an_exception_table_ends_where_the_next_unwind_record_begins(tmp_path):
    """What lies behind the table belongs to another function. A table that cannot be read whole is never equal."""
    from patchtrace.unified.ir.lsda import MAX_LSDA_BYTES
    from patchtrace.unified.ir.pe_tables import EH_UNAVAILABLE
    records, tables = 0x3000, 0x2000
    def signature(data, second=records + 0x20, size=None):
        path = tmp_path / 'x.dll'
        path.write_bytes(build_pe(PeSpec(kind='dll', image_base=BASE, sections=[
            SectionSpec('.text', bytes(0x100), CODE),
            SectionSpec('.pdata', struct.pack('<6I', TEXT, TEXT + 16, records, TEXT + 16, TEXT + 32, second), RDATA),
            SectionSpec('.xdata', data, RDATA, virtual_size=size)], extra_directories={3: (tables, 24)})))
        with VerifiedArtifactReader.open_path(path) as reader:
            return read_pe_tables(reader).eh_for(TEXT)
    table, tail = data_unwind(b'\xff\x00\x01\x02').ljust(0x20, b'\0'), bytes([1, 0, 0, 0])
    assert signature(table + tail + b'a') == signature(table + tail + b'b')
    assert json.loads(signature(table + tail))['lsda'] != json.loads(signature(table[:-1] + b'c' + tail))['lsda']
    assert signature(table + tail, second=records, size=0x800) == EH_UNAVAILABLE      # the file does not hold the end
    assert signature(table.ljust(MAX_LSDA_BYTES + 0x20, b'\0') + tail, second=records) == EH_UNAVAILABLE


def test_more_calls_than_are_listed_block_the_proof(tmp_path):
    from patchtrace.unified.ir.pe_tables import MAX_OUTWARD_CALLS
    def rest(count):
        return b''.join(b'\xe8' + rel(HANDLER, 5 * k + 5) for k in range(count)) + b'\xc3'
    side = Side(tmp_path, 'few', RET, rest(MAX_OUTWARD_CALLS))
    assert side.eh['uncovered_calls'] == [[6 + 5 * k, HANDLER] for k in range(MAX_OUTWARD_CALLS)]
    many = [Side(tmp_path, name, RET, rest(MAX_OUTWARD_CALLS + 1), stamp=stamp)
            for name, stamp in (('old', 0), ('new', 1))]
    assert 'uncovered_calls' not in many[0].eh
    assert_not_shown_equal(compare(tmp_path, *many), 5 * MAX_OUTWARD_CALLS + 6)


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


TWO_PARTS = [('test_rr', 'ECX', 'ECX'), ('jcc', 'Z', 'b'), ('inc', 'EAX'), ('ret',)]     # and a hole at 7
LAST_PART = [('label', 'b'), ('xor_rr', 'EAX', 'EAX'), ('ret',)]


def handler_beside_a_hole(tmp_path, label: str, hole: str, jump: bytes, *, stamp: int = 0) -> Side:
    """`__except (1) { if (code == STATUS_ACCESS_VIOLATION) __debugbreak(); .. }`, the trap in a gap of its
    own between two parts of the body. `jump` stands behind `CMP EAX,0C0000005h` and in front of `RET`."""
    code = bytes.fromhex(hole)
    body = [*TWO_PARTS, *[('nop',)] * len(code), *LAST_PART]
    return Side(tmp_path, label, body, bytes.fromhex('3d050000c0') + jump + b'\xc3', hole=code, stamp=stamp,
                scopes=[(0, 2, 1, 10 + len(code))])


def jumps_to_the_hole(size: int) -> list[bytes]:
    """`JZ` and `JMP` with 8 bits, `JNZ` and `JMP` with 32 bits, and `LEA RAX,[rip + ..]`; `JMP RAX`."""
    at = 10 + size + 5                                       # of the jump, from the function entry
    return [b'\x74' + struct.pack('<b', 7 - at - 2), b'\xeb' + struct.pack('<b', 7 - at - 2),
            b'\x0f\x85' + struct.pack('<i', 7 - at - 6), b'\xe9' + struct.pack('<i', 7 - at - 5),
            b'\x48\x8d\x05' + struct.pack('<i', 7 - at - 7) + b'\xff\xe0']


@pytest.mark.parametrize(('before', 'after'), [('cc', '90'), ('90', 'cc'), ('0f0b', '6690'),
                                               ('cc90', '6690')])
@pytest.mark.parametrize('form', range(5), ids=['jz', 'jmp', 'jnz-near', 'jmp-near', 'lea'])
def test_a_trap_that_only_unread_code_jumps_to_is_code(tmp_path, before, after, form):
    """With a NOP in its place the handler runs on into the next block of the function."""
    jump = jumps_to_the_hole(len(before) // 2)[form]
    old, new = (handler_beside_a_hole(tmp_path, label, hole, jump, stamp=stamp)
                for label, hole, stamp in (('old', before, 0), ('new', after, 1)))
    count, sizes = 6 + len(jump), (old.eh['uncovered'][0], new.eh['uncovered'][0])
    assert sorted(sizes) == [count, count + len(before) // 2]
    r = compare(tmp_path, old, new)
    assert dict(r.facts.channels)['C0'] == 'equal' and r.facts.deltas == ()
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and 'uncovered-differs' in r.facts.limits_hit
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)
    assert f'{sizes[0]} bytes (older) and {sizes[1]} bytes (newer)' in r.limits


@pytest.mark.parametrize('hole', ['cc', '0f0b'])
def test_a_trap_that_unread_code_jumps_to_in_both_builds_keeps_the_proof(tmp_path, hole):
    jump = jumps_to_the_hole(len(hole) // 2)[0]
    old, new = (handler_beside_a_hole(tmp_path, label, hole, jump, stamp=stamp)
                for label, stamp in (('old', 0), ('new', 1)))
    assert old.eh['uncovered'][0] == 8 + len(hole) // 2
    assert compare(tmp_path, old, new).facts.proof == 'UNCH/1'


def test_a_trap_that_nothing_leads_to_is_filler(tmp_path):
    """Compilers fill gaps as they like. A jump to a NOP in front of the next block meets no trap either."""
    old, new = (handler_beside_a_hole(tmp_path, label, hole, b'\xeb\xf4', stamp=stamp)
                for label, hole, stamp in (('old', 'cc', 0), ('new', '90', 1)))
    assert old.eh['uncovered'][0] == new.eh['uncovered'][0] == 8
    assert compare(tmp_path, old, new).facts.proof == 'UNCH/1'
    jump = jumps_to_the_hole(2)[0]
    assert handler_beside_a_hole(tmp_path, 'nop', '6690', jump).eh['uncovered'][0] == 8


def one_function(code: bytes) -> PeTables:
    """The tables of an image with one function, `code`."""
    tables = PeTables(image_base=BASE, size_of_image=TEXT + len(code), code_loader=lambda rva, length:
                      code[rva - TEXT:rva - TEXT + length])
    tables.primaries[TEXT] = Primary(TEXT, TEXT + len(code), XDATA)
    return tables


def test_jumps_beside_a_trap_need_no_memory_of_their_own():
    """Every byte of the unread code reads like an operand. Only what leads to the trap is kept."""
    code = b'\xc3\xcc\xc3' + b'\x0d' * 60_000
    tables = one_function(code)
    tracemalloc.start()
    try:
        found = tables.uncovered(TEXT, [(TEXT, 1), (TEXT + 2, 1)])
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert found.size == 60_000 and peak < 16 * len(code)


@pytest.mark.parametrize('scopes', [True, False], ids=['scope-records', 'jumps'])
def test_many_places_in_a_long_run_of_nops_are_read_once(scopes):
    """A run of NOPs is read from every place that something leads to, so its length is limited. The trap in
    front of them is what makes the bytes worth a look."""
    count, run = 60, 6_000_000
    filler = b'\xc3\xcc' + b'\x90' * run + b'\xc3'
    jumps = b'' if scopes else b''.join(b'\xe9' + struct.pack('<i', 2 + i - (len(filler) + 5 * i + 5))
                                       for i in range(count))
    tables = one_function(filler + jumps)
    if scopes:
        tables.eh[TEXT] = json.dumps({'scopes': [[0, 1, 1, 2 + i] for i in range(count)]})
    start = time.process_time()
    found = tables.uncovered(TEXT, [(TEXT, 1), (TEXT + len(filler) - 1, 1)])
    assert time.process_time() - start < 4
    assert found.size == run + 1 + len(jumps)                       # too long to tell, so it counts as code


def test_more_jumps_to_filler_than_are_kept_make_every_trap_count_as_code():
    filler, plain = b'\xc3\xcc' + b'\x90' * 3000 + b'\xc3', b'\x90' * 9 + b'\xc3'
    code = filler + b'\xc3\xcc\xcc\xc3' + plain
    jumps = b''.join(b'\xe9' + struct.pack('<i', 2 + i % 3000 - (len(code) + 5 * i + 5)) for i in range(3000))
    ends = [TEXT, TEXT + len(filler) - 1, TEXT + len(filler), TEXT + len(filler) + 3, TEXT + len(code) - 1]
    size = one_function(code + jumps).uncovered(TEXT, [(rva, 1) for rva in ends]).size
    assert size == 3001 + len(jumps)                       # 3000 places in the first run, none in the second
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr('patchtrace.unified.ir.pe_tables.MAX_JUMPS', 2999)
        found = one_function(code + jumps).uncovered(TEXT, [(rva, 1) for rva in ends])
    assert found.size == size + 2                          # the two INT3, and never the NOPs alone


def switch_function(tmp_path, label: str, begin: int, order: tuple[int, ...], stamp: int, *, load='load_tab',
                    jump: tuple = ('switch_jmp', 'RCX', ('zero', 'one', 'two')), tail: bytes = b'',
                    last: tuple = ('test_rr', 'EAX', 'EAX'), virtual: int = 0) -> Side:
    """`switch (n) { .. }` as MSVC lays it out: a table of image-relative block addresses behind the code, inside the
    .pdata range. Offsets 0x00 to 0x14, blocks of the cases at 0x09, 0x0c and 0x0f."""
    read = (load, 'ECX', 'RDX', 'RAX', 'table') if load == 'load_tab' else (load, 'ECX', 'RDX', 4)
    body = [read, jump, ('label', 'zero'), ('xor_rr', 'EAX', 'EAX'), ('ret',), ('label', 'one'), ('inc', 'EAX'),
            ('ret',), ('label', 'two'), ('inc', 'EAX'), last, ('ret',)]
    return Side(tmp_path, label, body, struct.pack(f'<{len(order)}I', *(begin + block for block in order)) + tail,
                begin=begin, stamp=stamp, virtual=virtual)


CASES = (0x09, 0x0c, 0x0f)


def test_the_table_entries_of_a_moved_function_compare_equal(tmp_path):
    """A jump table inside the .pdata range holds image-relative addresses of blocks: they move with the function."""
    old, moved = (switch_function(tmp_path, name, begin, CASES, stamp)
                  for name, begin, stamp in (('old', TEXT, 0), ('moved', TEXT + 0x40, 1)))
    swapped = switch_function(tmp_path, 'swapped', TEXT + 0x40, (0x09, 0x0f, 0x0c), 2)
    assert old.size == 0x14 and [b.rva - TEXT for b in old.reader.blocks(0)] == [0, *CASES]
    assert old.eh['uncovered'] == moved.eh['uncovered'] and old.eh['uncovered'][0] == 12
    assert swapped.eh['uncovered'][1] != moved.eh['uncovered'][1]
    r = compare(tmp_path, old, moved)
    assert 'uncovered-moved' in r.facts.limits_hit and 'unknown' not in r.row.change_classes
    assert '12 bytes' in r.limits and 'They differ only in jump table entries, which moved with the function' in r.limits
    assert 'no difference' not in r.limits and 'not checked' in r.limits                    # as bytes they do differ


@pytest.mark.parametrize('shape', ['changed-body', 'index-table', 'both'])
def test_a_moved_table_that_cannot_be_proved_equal_is_no_change(tmp_path, shape):
    """Only the entries differ and they moved with the function. The proof can still fail: an instruction of the body
    changed, or the index table of a two-level switch, `05 05 05 05 00`, reads like the operand of a load from
    another place of a large image."""
    index, changed = shape != 'changed-body', shape != 'index-table'
    old, new = (switch_function(tmp_path, name, begin, CASES, stamp, last=last, virtual=0x80000 * index,
                                tail=bytes.fromhex('05050505050001020304') if index else b'')
                for name, begin, stamp, last in (
                    ('old', TEXT, 0, ('add_ri', 'EAX', 16)), ('new', TEXT + 0x10, 1, ('add_ri', 'EAX', 16 + 16 * changed))))
    assert old.eh['uncovered'] == new.eh['uncovered'] and old.eh['uncovered_raw'] != new.eh['uncovered_raw']
    assert ('uncovered_calls' in old.eh) is not index
    r = compare(tmp_path, old, new)
    assert (r.facts.verdict, r.facts.proof) == ('review', None) and 'uncovered-moved-targets' in r.facts.limits_hit
    assert 'unknown' not in r.row.change_classes and ('constant' in r.row.change_classes) is changed
    assert ('They differ only in jump table entries, which moved with the function, but it could not be shown that '
            'they use the same code and data in both builds.') in r.limits
    assert 'They differ between' not in r.limits and 'no difference' not in r.limits


def test_the_bytes_of_a_table_entry_are_not_read_as_an_operand(tmp_path):
    """The last entry is 0x103d and a byte table follows: `3D 10 00 00 00` reads like the operand of a load
    from behind the function."""
    old, new = (switch_function(tmp_path, name, begin, (0x09, 0x0f, 0x0c), stamp, tail=bytes(3))
                for name, begin, stamp in (('old', TEXT + 0x31, 0), ('new', TEXT + 0x41, 1)))
    assert old.eh.get('uncovered_calls') == new.eh.get('uncovered_calls') == []
    assert 'uncovered-moved' in compare(tmp_path, old, new).facts.limits_hit


def test_a_moved_table_with_two_cases_swapped_differs(tmp_path):
    old = switch_function(tmp_path, 'old', TEXT, CASES, 0)
    r = compare(tmp_path, old, switch_function(tmp_path, 'new', TEXT + 0x40, (0x09, 0x0f, 0x0c), 1))
    assert 'uncovered-differs' in r.facts.limits_hit and r.facts.proof is None


@pytest.mark.parametrize('changes', [{'load': 'load_m'}, {'jump': ('jmp_iat', 'slot', RISKY)}], ids=['no-read', 'no-jump'])
def test_block_addresses_that_no_code_reads_as_a_table_are_only_bytes(tmp_path, changes):
    """Without a table read and a computed jump nothing shows what the values are. They are compared as they stand."""
    old = switch_function(tmp_path, 'old', TEXT, CASES, 0, **changes)
    r = compare(tmp_path, old, switch_function(tmp_path, 'new', TEXT + 0x40, CASES, 1, **changes))
    assert 'uncovered_raw' not in old.eh and 'uncovered-differs' in r.facts.limits_hit and r.facts.proof is None
    assert 'They differ between the builds.' in r.limits


def test_a_constant_behind_the_table_is_not_an_entry(tmp_path):
    """The table ends at the first value that is no target of the jump: `XOR EAX,EAX`,
    `MOV dword ptr [RSI + 4],0x1009`, `RET` behind it."""
    def side(label, value, stamp):
        return switch_function(tmp_path, label, TEXT, CASES, stamp,
                               tail=bytes.fromhex('33c0c78604000000') + struct.pack('<I', value) + b'\xc3')
    old, new = side('old', 0, 0), side('new', TEXT + 0x09, 1)
    assert old.eh['uncovered'][1] != new.eh['uncovered'][1] and old.eh['uncovered_raw'] != new.eh['uncovered_raw']
    assert 'uncovered-differs' in compare(tmp_path, old, new).facts.limits_hit


def test_a_handler_block_ends_the_table_in_front_of_it(tmp_path):
    """The first four bytes of the handler read like one more entry."""
    side = switch_function(tmp_path, 'h', TEXT, CASES, 0, tail=struct.pack('<I', TEXT + 0x09) + b'\xc3')
    entry, ranges = TEXT, [(TEXT, 0x14)]
    tables = frozenset({TEXT + 0x14}), frozenset(TEXT + case for case in CASES)
    with VerifiedArtifactReader.open_path(tmp_path / 'h.dll') as reader:
        plain, handler = read_pe_tables(reader), read_pe_tables(reader)
        handler.eh[entry] = json.dumps({'v': 1, 'scopes': [[0, 5, 1, 0x14 + 12]]})
        four, three = plain.uncovered(entry, ranges, *tables), handler.uncovered(entry, ranges, *tables)
    assert four.digest == side.eh['uncovered'][1] and three.raw == four.raw and three.digest != four.digest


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


def test_equal_bytes_prove_nothing_without_what_ingest_found_in_them():
    """A stored document without `uncovered_calls` is no document without calls."""
    from patchtrace.unified.facts.eh import uncovered_state
    def state(old, new=None, **known):
        texts = [json.dumps({'v': 1, 'uncovered': [3, 'aa'], 'uncovered_at': 'q', **part})
                 for part in (old, new or old)]
        return uncovered_state(*texts, **known)[0]
    bound = {'same_body': True, 'same_callee': lambda t, u: (t, u) == (5, 6)}
    assert state({}) == state({}, **bound) == state({'uncovered_calls': []}) == 'unread'
    assert state({'uncovered_calls': []}, **bound) == 'equal'
    assert state({'uncovered_calls': []}, {'uncovered_calls': [], 'uncovered_at': 'r'}, **bound) == 'unread'
    assert state({'uncovered_calls': [[1, 5]]}, {'uncovered_calls': [[1, 6]]}, **bound) == 'equal'
    assert state({'uncovered_calls': [[1, 5]]}, **bound) == 'unread'
    assert state({'uncovered_calls': [[1, 5]]}, {'uncovered_calls': [[2, 6]]}, **bound) == 'unread'
    assert state({'uncovered_calls': [[1, 5]]}, {'uncovered_calls': []}, **bound) == 'unread'


def test_a_table_with_equal_entries_in_a_moved_function_is_not_equal():
    """The entries are addresses of blocks: with equal ones the switch of a moved function goes elsewhere."""
    from patchtrace.unified.facts.eh import uncovered_state
    old, new = (json.dumps({'v': 1, 'uncovered': [12, digest], 'uncovered_raw': 'same', 'uncovered_at': 'q',
                            'uncovered_calls': []}) for digest in ('aa', 'bb'))
    state, slugs = uncovered_state(old, new, same_body=True, same_callee=lambda t, u: True)
    assert state == 'unread' and slugs[-1] == 'uncovered-targets'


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


@pytest.mark.parametrize('uncovered', ['5', '[1]', '{"a":1}', '["x",5]', '[-4,"q"]', '[true,"q"]', '[1,"q",2]', 'true', '[1e400,"q"]'])
def test_a_damaged_document_is_a_named_error(uncovered):
    from patchtrace.unified.facts.eh import uncovered_state
    from patchtrace.unified.limits import UnifiedError
    for pair in ((f'{{"v":1,"uncovered":{uncovered}}}', None), (None, f'{{"v":1,"uncovered":{uncovered}}}')):
        with pytest.raises(UnifiedError) as error:
            uncovered_state(*pair)
        assert error.value.code == 'PT-UNIFIED-STORE' and error.value.reason == 'ir-corrupt'


@pytest.mark.parametrize('field', ['"uncovered_at":5', *(
    f'"uncovered_calls":{value}' for value in ('5', '[5]', '[[1]]', '[[1,true]]', '[["1",2]]', '{}'))])
def test_a_damaged_list_of_calls_is_a_named_error(field):
    from patchtrace.unified.facts.eh import uncovered_state
    from patchtrace.unified.limits import UnifiedError
    with pytest.raises(UnifiedError) as error:
        uncovered_state(f'{{"v":1,"uncovered":[3,"aa"],{field}}}', None)
    assert error.value.code == 'PT-UNIFIED-STORE' and error.value.reason == 'ir-corrupt'


def test_the_rule_versions_moved_so_that_stored_verdicts_are_computed_again():
    from patchtrace.unified.registry import PROOF_VERSIONS
    assert dict(PROOF_VERSIONS)['UNCH/1'] == 5 and schema.INGEST_REVISION >= 7
