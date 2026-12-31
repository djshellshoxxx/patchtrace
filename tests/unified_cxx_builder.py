"""Images whose functions have Microsoft C++ exception tables (SPEC-31 03 s12.6), for the EH-EQ tests.

`form3` and `form4` write a `Table` the way MSVC and clang lay it out: form 3 as clang 18
(x86_64-pc-windows-msvc) and MSVC emit it, form 4 as in the MSVC output that 03 s12.6 names. The code of the
functions is hand-assembled, so nothing here is evidence about real Ghidra output. No image is ever run."""
from __future__ import annotations

import struct
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from pe_builder import CODE, DATA, RDATA, PeSpec, SectionSpec, build_pe
from unified_extract_builder import footer, header, write_jsonl
from unified_facts_builder import (
    BASE,
    CC,
    COND,
    ENCODERS,
    FALL,
    OPT_ADDR_CODE,
    OPT_ADDR_DATA,
    OPT_REG,
    UNCOND,
    _blocks,
    assemble,
    function,
)

from patchtrace.artifact_bytes import VerifiedArtifactReader
from patchtrace.unified.ir.ingest import ExpectedSide, ingest
from patchtrace.unified.ir.pe_tables import read_pe_tables
from patchtrace.unified.ir.reader import IrReader


def _load_cookie(rva, resolve, name):
    """MOV RAX,qword ptr [cookie]"""
    target = resolve(name)
    return {'raw': b'\x48\x8b\x05' + struct.pack('<i', target - rva - 7), 'imask': 'ffffff00000000',
            'mnem': 'MOV', 'flow': FALL, 'text': f'MOV RAX,qword ptr [0x{BASE + target:x}]', 'data': target,
            'ops': [[OPT_REG, '00003800000000', [['reg', 'RAX']], []],
                    [OPT_ADDR_DATA, '000000ffffffff', [['addr', target]], [['READ', f'rva:{target}']]]]}


def _xor_cookie(rva, resolve, base: str = 'RSP'):
    """XOR RAX,RSP, or RBP where that is the frame register"""
    return {'raw': b'\x48\x33' + {'RSP': b'\xc4', 'RBP': b'\xc5'}[base], 'imask': 'fbffc0', 'mnem': 'XOR',
            'flow': FALL, 'text': f'XOR RAX,{base}',
            'ops': [[OPT_REG, '000038', [['reg', 'RAX']], []], [OPT_REG, '000007', [['reg', base]], []]]}


def _far(rva, resolve, opcode: bytes, mnem: str, flow: str, name):
    """A branch with a 32-bit displacement: into another part of the function."""
    target, length = resolve(name), len(opcode) + 4
    return {'raw': opcode + struct.pack('<i', target - rva - length), 'imask': 'ff' * len(opcode) + '00000000',
            'mnem': mnem, 'flow': flow, 'text': f'{mnem} 0x{BASE + target:x}', 'branch': target,
            'ops': [[OPT_ADDR_CODE, '00' * len(opcode) + 'ffffffff', [['addr', target]],
                     [[flow, f'rva:{target}']]]]}


def _far_jcc(rva, resolve, condition, name):
    return _far(rva, resolve, bytes([0x0f, 0x80 + CC[condition]]), f'J{condition}', COND, name)


def _far_jmp(rva, resolve, name):
    return _far(rva, resolve, b'\xe9', 'JMP', UNCOND, name)


ENCODERS.update(load_cookie=_load_cookie, xor_cookie=_xor_cookie, far_jcc=_far_jcc, far_jmp=_far_jmp)

TEXT, XDATA, PDATA, DATA_RVA, SLOTS = 0x1000, 0x2000, 0x3000, 0x4000, 0x4ff0
FRAME = bytes.fromhex('0401000442')                              # prolog, codes, register; sub rsp, 28h
HANDLER_IMPORT = {'dll': 'vcruntime140.dll', 'name': '__CxxFrameHandler3', 'ordinal': None}
MAGIC = 0x19930522

# The functions of every image. `parse` calls `safe` and `risky`; the rest is what its table can name.
BODIES: dict[str, list] = {
    'parse': [('sub_rsp', 0x28), ('call', 'safe'), ('call', 'risky'), ('mov_ri', 'EAX', 1), ('add_rsp', 0x28),
              ('ret',)],
    'catch': [('sub_rsp', 0x28), ('mov_ri', 'EAX', 0x7ffffffb), ('add_rsp', 0x28), ('ret',)],
    'catch_2': [('sub_rsp', 0x28), ('mov_ri', 'EAX', 0x7ffffff7), ('add_rsp', 0x28), ('ret',)],
    'clean': [('sub_rsp', 0x28), ('call', 'free_a'), ('add_rsp', 0x28), ('ret',)],
    'clean_2': [('sub_rsp', 0x28), ('call', 'free_b'), ('add_rsp', 0x28), ('ret',)],
    'safe': [('mov_ri', 'EAX', 3), ('add_ri', 'EAX', 4), ('ret',)],
    'risky': [('mov_ri', 'EAX', 5), ('sub_ri', 'EAX', 6), ('ret',)],
    'free_a': [('xor_rr', 'EAX', 'EAX'), ('add_ri', 'EAX', 9), ('ret',)],
    'free_b': [('mov_ri', 'EAX', 11), ('mov_ri', 'ECX', 12), ('ret',)],
}
LEAVES = ('safe', 'risky', 'free_a', 'free_b')                   # no .pdata entry
AFTER_SAFE, AFTER_RISKY, END = 9, 14, 24                         # offsets in `parse`


@dataclass
class Catch:
    code: int
    type: int = 0                       # RVA of a type descriptor
    adjectives: int = 0
    place: int = 0
    frame: int = 0x38
    resumes: tuple[int, ...] = ()       # form 4 only
    header: int | None = None


@dataclass
class Table:
    """`actions` are (state that follows, code or 0) or with (kind, place) behind; `tries` (low, high, last,
    [Catch]); `ranges` (RVA, state)."""
    actions: list[tuple] = field(default_factory=list)
    tries: list[tuple] = field(default_factory=list)
    ranges: list[tuple[int, int]] = field(default_factory=list)
    frame: int = 0x20
    flags: int = 1
    magic: int = MAGIC
    specification: int = 0
    header: int = 0x20


class _Parts:
    """Consecutive tables behind each other, each aligned."""

    def __init__(self, at: int, align: int, head: int) -> None:
        self.at, self.align, self.head, self.body = at, align, head, b''

    def add(self, data: bytes) -> int:
        self.body += bytes(-(self.head + len(self.body)) % self.align)
        place = self.at + self.head + len(self.body)
        self.body += data
        return place


def form3(at: int, table: Table) -> bytes:
    parts = _Parts(at, 4, 40)
    actions = [(*action, 0)[:2] for action in table.actions]
    unwind = parts.add(b''.join(struct.pack('<iI', *action) for action in actions)) if actions else 0
    tries = b''.join(struct.pack('<iiiII', low, high, last, len(catches), parts.add(b''.join(
        struct.pack('<IIiIi', c.adjectives, c.type, c.place, c.code, c.frame) for c in catches)))
        for low, high, last, catches in table.tries)
    blocks = parts.add(tries) if tries else 0
    ranges = parts.add(b''.join(struct.pack('<Ii', *item) for item in table.ranges)) if table.ranges else 0
    return struct.pack('<7IiII', table.magic, len(actions), unwind, len(table.tries), blocks,
                       len(table.ranges), ranges, table.frame, table.specification, table.flags) + parts.body


def number(value: int) -> bytes:
    """A number of form 4: 7, 14, 21, 28 or 32 bits in 1 to 5 bytes."""
    for size in range(1, 5):
        if value < 1 << 7 * size:
            return (value << size | (1 << size - 1) - 1).to_bytes(size, 'little')
    return b'\x0f' + struct.pack('<I', value)


def unwind_map(actions: list[tuple]) -> bytes:
    """(state that follows, code, kind, place) each. An entry holds how far back that state's entry begins."""
    count = number(len(actions))
    starts, body = {-1: -1}, b''
    for state, action in enumerate(actions):
        after, code, kind, place = (*action, 0, 0, 0)[:4]
        kind = kind or (3 if code else 0)
        starts[state] = len(body)
        body += number((len(body) - starts[after]) << 2 | kind)
        body += (struct.pack('<I', code) if kind else b'') + (number(place) if kind in (1, 2) else b'')
    return count + body


def form4(at: int, table: Table, entry: int) -> bytes:
    parts = _Parts(at, 1, 24)
    header = table.header
    fields = b''
    if table.actions:
        header |= 0x08
        fields += struct.pack('<I', parts.add(unwind_map(table.actions)))
    if table.tries:
        header |= 0x10
        tries = number(len(table.tries))
        for low, high, last, catches in table.tries:
            body = number(len(catches))
            for c in catches:
                head = (bool(c.adjectives) | bool(c.type) << 1 | bool(c.place) << 2 | len(c.resumes) << 4
                        if c.header is None else c.header)
                body += bytes([head]) + (number(c.adjectives) if head & 1 else b'')
                body += struct.pack('<I', c.type) if head & 2 else b''
                body += number(c.place) if head & 4 else b''
                body += struct.pack('<I', c.code) + b''.join(map(number, c.resumes))
            tries += number(low) + number(high) + number(last) + struct.pack('<I', parts.add(body))
        fields += struct.pack('<I', parts.add(tries))
    ranges, before = number(len(table.ranges)), entry
    for rva, state in table.ranges:
        ranges, before = ranges + number(rva - before) + number(state + 1), rva
    fields += struct.pack('<I', parts.add(ranges)) + (number(table.frame) if header & 1 else b'')
    return (bytes([header]) + fields).ljust(24, b'\0') + parts.body


Place = Mapping[str, int]


def in_parts(bodies: Mapping[str, list], names: list[str], at: Place) -> dict:
    """One record of a function whose code lies in the bodies `names`, the entry first."""
    pieces = [function(at[name], bodies[name], name=name, sym=at) for name in names]
    out, size = dict(pieces[0]), 0
    for key in ('ranges', 'calls', 'strings', 'text'):
        out[key] = [item for piece in pieces for item in piece[key]]
    out['raw'], out['insns'] = ''.join(piece['raw'] for piece in pieces), []
    for piece in pieces:
        out['insns'] += [[size + insn[0], *insn[1:]] for insn in piece['insns']]
        size += len(piece['raw']) // 2
    out['blocks'] = _blocks(at[names[0]], [insn for name in names
                                           for insn in assemble(at[name], bodies[name], at)[0]])
    return out


class Image:
    """One build. `tables` gives the table of each function by name from the places of all functions and
    types; `shift` and `data_shift` move the code and the data, as a rebuild with other neighbours does.
    `extra` adds or replaces functions, `code` adds bytes that no function holds, `tail` more data
    behind those of a handler, `after` bytes at the end of a function that are not in its analysed body,
    and `hidden` functions are missing from the IR. `directories` adds data directories by number.
    `parts` names bodies that are a further part of another function, with a chained .pdata entry. `ahead`
    puts bytes in front of a body, so everything from there on moves. `goes_on` is an offset in `parse`.
    `frames` gives functions another frame: the bytes of the unwind record from the prolog size on.
    `unnamed` functions have the name that Ghidra gives one without a symbol, and `bare` ones no .pdata entry.
    `cases` names jump tables of up to 4 entries: (function, the label or function that each leads to), as offsets
    from the table, or with `pointers` as addresses."""

    def __init__(self, tmp_path, label: str, tables: Callable[[Place], Mapping[str, Table | bytes]], *,
                 form: int = 3, types: Mapping[str, bytes] | None = None, shift: int = 0, data_shift: int = 0,
                 stamp: int = 0, extra: Mapping[str, list] | None = None,
                 code: Mapping[str, Callable[[Place], bytes]] | None = None,
                 tail: Mapping[str, bytes] | None = None, after: Mapping[str, bytes] | None = None,
                 hidden: tuple[str, ...] = (),
                 directories: Mapping[int, tuple[int, int]] | None = None,
                 parts: Mapping[str, str] | None = None, ahead: Mapping[str, int] | None = None,
                 goes_on: int = END, frames: Mapping[str, bytes] | None = None,
                 unnamed: tuple[str, ...] = (), bare: tuple[str, ...] = (),
                 cases: Mapping[str, tuple[str, tuple[str, ...]]] | None = None, pointers: bool = False) -> None:
        types = {'int': b'.H'} if types is None else dict(types)
        bodies, parts, ahead = {**BODIES, **(extra or {})}, parts or {}, ahead or {}
        self.at: dict[str, int] = {'handler': TEXT + 0x7f0, 'cookie': DATA_RVA + data_shift,
                                   'nowhere': 0x900000}
        place = TEXT + shift
        self.begin = place
        for name in (*bodies, *(code or {})):
            place += ahead.get(name, 0)
            self.at[name], place = place, place + 0x40
        self.at['goes_on'] = self.at['parse'] + goes_on
        size = 0x20 if pointers else 0x10
        self.at |= {name: DATA_RVA + data_shift + 0x20 + size * number for number, name in enumerate(cases or {})}
        data, data_at = bytearray(0x1000), DATA_RVA + 0x100 + data_shift
        for name, (owner, order) in (cases or {}).items():
            labels, table = self.at | assemble(self.at[owner], bodies[owner], self.at)[1], self.at[name]
            places = [labels[case] + BASE if pointers else labels[case] - table for case in order]
            struct.pack_into(f'<{len(order)}{"Q" if pointers else "i"}', data, table - DATA_RVA, *places)
        for name, text in types.items():
            self.at[name] = data_at
            struct.pack_into('<QQ', data, data_at - DATA_RVA, BASE + 0x500, 0)
            data[data_at - DATA_RVA + 16:data_at - DATA_RVA + 17 + len(text)] = text + b'\0'
            data_at += 0x20 + len(text) // 16 * 16
        records = {name: function(self.at[name], items, name=name, sym=self.at)
                   for name, items in bodies.items()}
        for name in unnamed:
            records[name] |= {'name': f'FUN_{BASE + self.at[name]:x}', 'name_src': 'DEFAULT'}
        text = bytearray(b'\xcc' * 0x1000)
        pieces = {name: bytes.fromhex(record['raw']) + (after or {}).get(name, b'')
                  for name, record in records.items()}
        pieces |= {name: make(self.at) for name, make in (code or {}).items()}
        ends = [TEXT, *sorted(self.at[name] + len(raw) for name, raw in pieces.items())]
        assert all(end <= begin for end, begin in zip(ends, sorted(self.at[name] for name in pieces), strict=False))
        for name, raw in pieces.items():
            text[self.at[name] - TEXT:self.at[name] - TEXT + len(raw)] = raw
        handler = function(self.at['handler'], [('jmp_iat', SLOTS, 'vcruntime140.dll!__CxxFrameHandler3')],
                           name='__CxxFrameHandler3', kind='thunk', imp=HANDLER_IMPORT)
        text[0x7f0:0x7f0 + len(handler['raw']) // 2] = bytes.fromhex(handler['raw'])
        found, xdata, pdata, written = tables(self.at), b'', {}, {}
        data_at = DATA_RVA + 0x800 + data_shift
        for name in sorted((n for n in bodies if n not in {*LEAVES, *bare}), key=self.at.__getitem__):
            table = found.get(name)
            if isinstance(table, Table):
                content = form3(data_at, table) if form == 3 else form4(data_at, table, self.at[name])
                key = (content if form == 4 else id(table))
                if key not in written:              # functions can share a table
                    written[key] = data_at
                    data[data_at - DATA_RVA:data_at - DATA_RVA + len(content)] = content
                    data_at += len(content) + (-len(content) % 4 if form == 3 else 0)
                table = struct.pack('<I', written[key])
            unwind = bytes([1 | (3 << 3 if table is not None else 0)]) + (frames or {}).get(name, FRAME)
            unwind += bytes(-len(unwind) % 4)
            if table is not None:
                unwind += struct.pack('<I', self.at['handler']) + table + (tail or {}).get(name, b'')
            if name in parts:
                unwind = bytes([1 | 4 << 3, 0, 0, 0]) + pdata[parts[name]]
            end = self.at[name] + len(pieces[name])
            pdata[name] = struct.pack('<III', self.at[name], end, XDATA + len(xdata))
            xdata += unwind + bytes(-len(unwind) % 4)
        path = tmp_path / f'{label}.dll'
        path.write_bytes(build_pe(PeSpec(kind='dll', image_base=BASE, timestamp=stamp, sections=[
            SectionSpec('.text', bytes(text), CODE), SectionSpec('.xdata', xdata, RDATA),
            SectionSpec('.pdata', b''.join(pdata.values()), RDATA), SectionSpec('.data', bytes(data), DATA)],
            extra_directories={3: (PDATA, 12 * len(pdata)), **(directories or {})})))
        self.path = path
        work = tmp_path / label
        (work / 'ir').mkdir(parents=True)
        for name in {*parts.values()}:
            records[name] = in_parts(bodies, [name, *(part for part in parts if parts[part] == name)], self.at)
        lines = [*(record for name, record in records.items() if name not in {*hidden, *parts}), handler]
        with VerifiedArtifactReader.open_path(path) as reader:
            self.sha, self.tables = reader.sha256, read_pe_tables(reader)
            path = write_jsonl(work / 'ir.jsonl', [
                header(self.sha, mode='analyze', size=self.tables.size_of_image), *lines,
                footer(len(lines), sum(len(record['insns']) for record in lines))])
            ingest(path, ExpectedSide('older', self.sha, self.tables, mode='analyze'), out_dir=work / 'ir')
        self.reader = IrReader.open(work / 'ir')

    def eh(self, name: str = 'parse') -> str | None:
        table = self.reader.functions
        return table.eh[table.rva_to_fid[self.at[name]]]
