"""Ingest of the extractor's untrusted JSON Lines into the `program-ir/1` sidecar (03 s5, s12).

`ingest()` streams `ir.jsonl` once (strict validation per line), computes operand types, located address fields,
the normalised keys (`h0..h3`, `hm`, `hms`), block keys, loops, MD indices, PE-table facts, then writes one SQLite
file and a manifest into a private directory the caller owns. The result is deterministic: rows are ordered by
RVA/fid, nothing time- or path-dependent enters a table, and `content_digest` is computed from the rows.
Pure except for file I/O below `out_dir`; runs in the PatchTrace worker child, never in the GUI process.
"""
from __future__ import annotations

import hashlib
import json
import os
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from operator import itemgetter
from pathlib import Path
from typing import Protocol

from .. import keys
from ..contracts import IrCounts, IrKeyInputs, IrProducer, ProgramIrManifest
from ..limits import DEFAULT_LIMITS, Budget, UnifiedError, UnifiedLimits
from . import schema
from .cfg import count_back_edges
from .features import (
    KeyStream,
    constant_context,
    h64,
    instruction_flags,
    is_direct_branch,
    is_nop,
    multiset_key,
    padding_start,
    sequence_key,
)
from .ins import encode_instructions, encode_text
from .labels import CODE, FOREIGN, MAYBE, OWN, REACH, WIDTH, pieces
from .mdindex import flow_graph_md, md_key
from .operands import (
    STATE_LOCATED,
    STATE_UNLOCATED,
    VK_ADDRESS,
    VK_REGISTER,
    VK_SCALAR,
    apply_instruction_mask,
    base_pointer_is_frame,
    classify_operand,
    mask_instruction,
)
from .parts import Parts
from .records import (
    FnRec,
    bad,
    check_instruction_layout,
    fail,
    parse_fn,
    parse_footer,
    parse_header,
    parse_json_line,
)
from .switches import (
    ADDRESSES,
    End,
    Lead,
    Read,
    Switch,
    Tables,
    TooMuch,
    Work,
    computed_jumps,
    reached,
    remember,
    switches,
    trimmed,
)

FLUSH_EVERY = 500
MAX_WARNINGS = 64


class PeView(Protocol):
    image_base: int
    size_of_image: int
    warnings: list[str]
    primaries: Mapping[int, object]     # by the entry of the function: those that have a .pdata range
    prefix_loader: Read | None

    def section_of(self, rva: int) -> object | None: ...
    def in_range_of(self, entry: int, rva: int) -> bool: ...
    def function_at(self, rva: int) -> int | None: ...
    def reloc_in(self, low: int, high: int) -> bool: ...
    def is_executable(self, rva: int) -> bool: ...
    def extent(self, entry: int, ranges) -> int: ...
    def eh_for(self, entry: int) -> str | None: ...
    def uncovered(self, entry: int, ranges, table_reads: frozenset[int], jump_targets: frozenset[int]): ...


@dataclass(frozen=True)
class ExpectedSide:
    """What the caller knows before ingesting: the project artifact, its PE tables and the producer it asked for."""
    side: str
    artifact_sha256: str
    pe: PeView
    mode: str = 'analyze'
    analysis_options_digest: str | None = None
    symbols: str | None = None
    script_sha256: str | None = None
    gzf_sha256: str | None = None
    other_sha256: str | None = None   # the other side's artifact hash (a swapped pair is ORIENTATION, not PAIR)


@dataclass(frozen=True)
class IrBuildResult:
    directory: Path
    manifest: ProgramIrManifest


def ingest_identity_digest(limits: UnifiedLimits = DEFAULT_LIMITS) -> str:
    """`ingest_limits_digest` input of `ir_key`: the content-changing limits plus `schema.INGEST_REVISION`, so a change
    that turns the SAME extractor output into different IR content moves the key (cached sidecars then miss)."""
    payload = schema.canonical_json({'domain': 'unified-ingest-revision/1', 'limits': keys.ingest_limits_digest(limits),
                                     'revision': schema.INGEST_REVISION})
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def ir_key_inputs(header, limits: UnifiedLimits = DEFAULT_LIMITS) -> IrKeyInputs:
    """02 s5 payload of `ir_key`, from the validated header (the probed versions are authoritative)."""
    producer = header.producer
    return IrKeyInputs(artifact_sha256=header.artifact_sha256, producer_kind='ghidra', mode=producer.mode,
                       symbols=producer.symbols, ghidra=producer.ghidra, pyghidra=producer.pyghidra,
                       python=producer.python, script_sha256=producer.script_sha256,
                       analysis_options_digest=producer.analysis_options_digest,
                       ingest_limits_digest=ingest_identity_digest(limits))


def is_current(manifest: ProgramIrManifest, limits: UnifiedLimits = DEFAULT_LIMITS) -> bool:
    """Whether this ingest, with these limits, would store the same extraction under the key of `manifest`. When not,
    the content can hold what a later `INGEST_REVISION` corrected."""
    return manifest.producer.kind == 'ghidra' and manifest.ir_key == keys.ir_key(ir_key_inputs(manifest, limits))


def _lines(path: Path, limits: UnifiedLimits) -> Iterator[bytes]:
    try:
        info = path.lstat()
    except OSError:
        raise fail('no-output') from None
    if path.is_symlink() or not path.is_file():
        raise fail('no-output')
    if info.st_size > limits.l05_output_bytes:
        raise UnifiedError('PT-UNIFIED-LIMIT', 'The extractor output exceeds L-05', reason='output-limit')
    cap = limits.l05_line_bytes
    with open(path, 'rb') as stream:
        while True:
            line = stream.readline(cap + 1)
            if not line:
                return
            if len(line) > cap and not line.endswith(b'\n'):
                raise UnifiedError('PT-UNIFIED-LIMIT', 'An extractor line exceeds L-05', reason='line-too-long')
            if not line.endswith(b'\n'):
                raise fail('truncated')
            yield line


class _Tables:
    """Buffered rows of one side; flushed to SQLite every FLUSH_EVERY functions."""

    def __init__(self, connection, pe: PeView) -> None:
        self.db = connection
        self.fn: list[tuple] = []
        self.bb: list[tuple] = []
        self.str: list[tuple] = []
        self.cst: list[tuple] = []
        self.ref: list[tuple] = []
        self.ins: list[tuple] = []
        self.calls: list[tuple] = []        # (fid, site, target_rva, import_key, kind) until callees are resolved
        # (fid, entry of the function, `Switch.leads`, blocks) of the jumps without known targets, until all
        # functions are known
        self.open_jumps: list[tuple[int, int, tuple[Lead, ...] | None, list[int]]] = []
        # (fid, block, the evidence for the end of its tables, whether it has no other), until the tables of all
        # functions are known
        self.table_ends: list[tuple[int, int, tuple[End, ...], bool]] = []
        # (fid, entry of the function, block that begins there, `Switch.labels`), also until then
        self.labels: list[tuple[int, int, int | None, Switch]] = []
        self.table_starts: set[tuple[int, int, int]] = set()  # (rva, fid, form)
        self.arrays: dict[int, list[int]] = {}  # where an address of code stands -> the functions that name it
        self.parts = Parts(pe.function_at, pe.eh_for, bool(pe.primaries))
        # `.pdata` function -> the functions there with a computed jump, or with code that was left out
        self.jumping: dict[int, list[int]] = {}
        self.table_work = Work()
        self.mnemonics: set[str] = set()
        self.rva_to_fid: dict[int, int] = {}
        self.counts = {'functions': 0, 'blocks': 0, 'instructions': 0, 'call_edges': 0, 'strings': 0, 'consts': 0,
                       'refs': 0, 'thunks': 0, 'imports': 0, 'pdata_confirmed': 0, 'mask_unlocated': 0}
        self.limits_hit: set[str] = set()
        self.l2_unlocated = 0
        self.sanitized = 0

    def flush(self) -> None:
        for table, rows in (('fn', self.fn), ('bb', self.bb), ('str', self.str), ('cst', self.cst),
                            ('ref', self.ref), ('ins', self.ins)):
            if rows:
                marks = ','.join('?' * len(rows[0]))
                self.db.executemany(f'INSERT INTO {table} VALUES ({marks})', rows)
                rows.clear()


def _import_key(imported: dict | None) -> str | None:
    if imported is None:
        return None
    name = imported['name'] if imported['name'] is not None else f'#{imported["ordinal"]}'
    return f'{imported["dll"].lower()}!{name}'


def _near_labels(pe: PeView, data: Iterable[int]) -> list[int]:
    """The addresses in `data` behind which an address of code can stand: the image has a base relocation
    there. In an image without relocations only the first value counts."""
    if pe.reloc_in(0, pe.size_of_image):
        return [rva for rva in data if pe.reloc_in(rva, rva + REACH)]
    return [rva for rva in data if _names_code(pe, rva)]


def _names_code(pe: PeView, rva: int) -> bool:
    """Whether an address of code stands at a place."""
    return pe.is_executable(int.from_bytes(pe.prefix_loader(rva, WIDTH), 'little') - pe.image_base)


def _jump_tables(record: FnRec) -> tuple[frozenset[int], frozenset[int]]:
    """Where the code can read the entries of a jump table, `MOV/MOVSXD r,[base + index*4 ..]` with a reference to an
    image address, and the blocks that its computed jumps reach (03 s12.6)."""
    targets = frozenset(target for block in record.blocks for target, kind in zip(block.succ, block.kinds, strict=True)
                         if kind == 'switch')
    if not targets:
        return targets, targets
    return frozenset(int(text[4:]) for insn in record.insns if insn.mnem in ('MOV', 'MOVSXD') for op in insn.ops[1:]
                     if [kind for kind, _ in op.objs[:3]] == ['reg', 'reg', 'scalar'] and op.objs[2][1] == 4
                     for _, text in op.refs if text.startswith('rva:')), targets


def _with_uncovered(eh: str | None, rest, has_table: bool) -> str:
    """The `eh` document of the function plus what its .pdata range holds beyond the body (03 s12.6)."""
    document = {**json.loads(eh or '{"v":1}'), 'uncovered': [rest.size, rest.digest]}
    if rest.raw is not None:
        document['uncovered_raw'] = rest.raw
    for name in ('imports', 'at', 'calls', *(('spans',) if has_table else ())):
        if (value := getattr(rest, name)) is not None:
            document[f'uncovered_{name}'] = value
    return json.dumps(document, sort_keys=True, separators=(',', ':'))


def _ref_rows(fid: int, ordinal: int, opi: int, refs, pe: PeView) -> list[tuple]:
    out = []
    for _kind, text in refs:
        if text.startswith('rva:'):
            target = int(text[4:])
            out.append((fid, ordinal, opi, 0 if pe.is_executable(target) else 1, target, None))
        elif text.startswith('stack:'):
            out.append((fid, ordinal, opi, 3, int(text[6:]), None))
        else:
            out.append((fid, ordinal, opi, 2, None, text[4:]))
    return out


def _process(record: FnRec, fid: int, pe: PeView, limits: UnifiedLimits, tables: _Tables) -> None:
    """Derive every column and child row of one function (03 s12.4, s12.5)."""
    flags = schema.FN_FLAGS['thunk'] if record.kind == 'thunk' else 0
    import_key = _import_key(record.imp)
    if import_key is not None:
        flags |= schema.FN_FLAGS['import']
    size = sum(length for _, length in record.ranges)
    h0 = h1 = h2 = h3 = hm = hms = md_td = md_bu = None
    n_bb = n_edge = loops = 0
    n_insn = len(record.insns)
    reads, targets = _jump_tables(record)
    rest = pe.uncovered(record.rva, record.ranges, reads, targets)
    if record.raw is None:
        flags |= schema.FN_FLAGS['truncated' if record.truncated else 'oversize']
        tables.limits_hit.add('fn-truncated' if record.truncated else 'fn-oversize')
    else:
        h0, h1, h2, h3, hm, hms, n_bb, n_edge, loops, md_td, md_bu, flags = _keys_and_rows(
            record, fid, pe, limits, tables, flags,
            base_pointer_is_frame(pe.eh_for(record.rva), record.insns), rest is not None)
    for site, target, key, kind in record.calls:
        tables.calls.append((fid, site, target, key, schema.CALL_KIND_CODES[kind]))
    for site, sha, length, prefix in record.strings:
        tables.str.append((fid, site, sha, length, prefix))
    tables.counts['strings'] += len(record.strings)
    extent, eh = pe.extent(record.rva, record.ranges), pe.eh_for(record.rva)
    if rest is not None:
        extent, flags = 2, flags | schema.FN_FLAGS['uncovered-code']
        labels = bool(tables.labels) and tables.labels[-1][0] == fid
        eh = _with_uncovered(eh, rest, bool(targets) or labels)
    if extent == 1:
        flags |= schema.FN_FLAGS['pdata-confirmed']
        tables.counts['pdata_confirmed'] += 1
    if flags & schema.FN_FLAGS['mask-unlocated']:
        tables.counts['mask_unlocated'] += 1
    if record.kind == 'thunk':
        tables.counts['thunks'] += 1
    if import_key is not None:
        tables.counts['imports'] += 1
    aliases = json.dumps(record.aliases, separators=(',', ':'), ensure_ascii=False) if record.aliases else None
    tables.fn.append((fid, record.rva, size, schema.KIND_CODES[record.kind], record.name,
                      schema.NAME_SRC_CODES[record.name_src], aliases, import_key, record.thunk_target,
                      n_bb, n_edge, n_insn, len(record.calls), loops, h0, h1, h2, h3, hm, hms, md_td, md_bu,
                      extent, flags, eh))
    tables.counts['instructions'] += n_insn
    tables.counts['functions'] += 1
    tables.sanitized += record.sanitized
    tables.rva_to_fid[record.rva] = fid


def _keys_and_rows(record: FnRec, fid: int, pe: PeView, limits: UnifiedLimits, tables: _Tables, flags: int,
                   rbp_frame: bool, hidden: bool):
    raw = record.raw
    rvas = check_instruction_layout(record)
    mnemonics = [insn.mnem for insn in record.insns]
    padding = padding_start(mnemonics)
    tables.mnemonics.update(mnemonics)
    s1, s2, s3 = KeyStream(), KeyStream(), KeyStream()
    mask_missing = unlocated = False
    kept = 0
    l1_chunks: list[bytes | None] = []
    skipped: list[bool] = []
    ins_records, ref_seen = [], set()
    for index, insn in enumerate(record.insns):
        chunk = raw[insn.off:insn.off + insn.length]
        facts = []
        for opi, op in enumerate(insn.ops):
            fact = classify_operand(rvas[index], insn.length, chunk, insn.imask, op.optype, op.mask, op.objs, op.refs,
                                    pe, rbp_frame=rbp_frame)
            facts.append(fact)
            if fact.vkind != VK_REGISTER and op.mask is None:
                mask_missing = True
            if fact.state == STATE_UNLOCATED:
                if fact.vkind == VK_ADDRESS:
                    unlocated = True
                else:
                    tables.l2_unlocated += 1
            if fact.vkind == VK_SCALAR and isinstance(fact.value, int):
                tables.cst.append((fid, rvas[index], fact.value, constant_context(insn.mnem)))
                tables.counts['consts'] += 1
            for row in _ref_rows(fid, index, opi, op.refs, pe):
                if row not in ref_seen:
                    ref_seen.add(row)
                    tables.ref.append(row)
        if insn.imask is None:
            mask_missing = True
        nop = is_nop(insn.mnem) or index >= padding
        skipped.append(nop)
        l1 = mask_instruction(chunk, facts, 1)
        l1_chunks.append(l1)
        if not nop:
            kept += 1
            s1.add(l1)
            s2.add(mask_instruction(chunk, facts, 2))
            l3 = apply_instruction_mask(chunk, insn.imask)
            if l3 is None:
                mask_missing = True
            else:
                s3.add(l3)
        ins_records.append([rvas[index], chunk.hex(), insn.mnem, instruction_flags(insn.mnem, insn.flow) |
                            (32 if nop else 0), insn.flow,
                            [[f.vkind, op.optype, f.value, f.offset if f.state == STATE_LOCATED else None,
                              f.length if f.state == STATE_LOCATED else None, list(f.regs)]
                             for f, op in zip(facts, insn.ops, strict=True)]])
    tables.counts['refs'] += len(ref_seen)
    h0 = h64(raw)
    kept_mnemonics = [m for m, skip in zip(mnemonics, skipped, strict=True) if not skip]
    h1v, h2v = s1.value(), s2.value()
    h3v = None if mask_missing else s3.value()
    hmv, hmsv = sequence_key(kept_mnemonics), multiset_key(kept_mnemonics)
    if kept == 0:
        h1v = h2v = h3v = hmv = hmsv = None
    data = {row[4] for row in ref_seen if row[3] == schema.REF_KIND_CODES['data']}
    found = _switches(record, fid, rvas, pe, tables, hidden, data)
    starts = [block.rva for block in record.blocks]
    first = starts.index(record.rva) if record.rva in starts else None
    tables.labels += [(fid, record.rva, first, item) for item in found if item.labels]
    found = [item for item in found if not item.labels]
    cases = {item.ord: item for item in found if item.leads == ()}
    tables.table_ends += [(fid, item.ord, item.ends, len(item.tables) == 1) for item in found if item.ends]
    tables.table_starts.update((rva, fid, form) for item in found for rva, form in item.starts)
    unknown = [item for item in found if item.leads != ()]
    if unknown:                             # `leads` are those of the function
        tables.open_jumps.append((fid, record.rva, unknown[0].leads, [item.ord for item in unknown]))
    n_bb, n_edge, loops, md_td, md_bu = _blocks(record, fid, rvas, l1_chunks, skipped, cases, tables, limits)
    if mask_missing:
        flags |= schema.FN_FLAGS['mask-missing']
    if unlocated:
        flags |= schema.FN_FLAGS['mask-unlocated']
    if kept <= limits.l10_tiny_instructions:
        flags |= schema.FN_FLAGS['tiny']
    if ins_records:
        tables.ins.append((fid, encode_instructions(ins_records), encode_text(record.texts)))
    return h0, h1v, h2v, h3v, hmv, hmsv, n_bb, n_edge, loops, md_td, md_bu, flags


def _switches(record: FnRec, fid: int, rvas: list[int], pe: PeView, tables: _Tables, hidden: bool,
              data: set[int]) -> list[Switch]:
    """`switches` for one function. What that tells about the others is taken down, too."""
    parts, home = tables.parts, pe.function_at(record.rva)
    outward = {site: target for site, target, _key, _kind in record.calls if target is not None}
    for rva, insn in zip(rvas, record.insns, strict=True):
        if rva in outward and insn.mnem.startswith('J') and 'COMPUTED' not in insn.flow:
            parts.link(rva, outward[rva])
    if home is not None and record.blocks and (hidden or any(computed_jumps(record, rvas))):
        tables.jumping.setdefault(home, []).append(fid)
    if pe.prefix_loader is None:
        return []
    near = _near_labels(pe, data)
    for rva in near:
        if _names_code(pe, rva):
            remember(tables.arrays.setdefault(rva, []), fid)
    found = switches(
        record, rvas, pe.prefix_loader, pe.image_base, lambda rva: pe.section_of(rva) is not None,
        pe.is_executable, lambda rva: _belongs(record, pe, rva), tables.table_work,
        parts=parts, hidden=hidden, near=near)
    parts.reach(home, None if hidden or home != record.rva else reached(record, rvas, found))
    return found


def _belongs(record: FnRec, pe: PeView, rva: int) -> bool:
    """Whether an address lies in the function: in its analysed body or in its .pdata range."""
    place = bisect_right(record.ranges, rva, key=itemgetter(0)) - 1
    return pe.in_range_of(record.rva, rva) or place >= 0 and rva < sum(record.ranges[place])


def _blocks(record: FnRec, fid: int, rvas: list[int], l1_chunks, skipped, cases: dict[int, Switch],
            tables: _Tables, limits: UnifiedLimits):
    blocks = record.blocks
    if not blocks:
        return 0, 0, 0, None, None
    starts = [block.rva for block in blocks]
    members: list[list[int]] = [[] for _ in blocks]
    for index, rva in enumerate(rvas):
        position = bisect_right(starts, rva) - 1
        if position < 0:
            raise bad('blocks')
        members[position].append(index)
    ordinal = {start: i for i, start in enumerate(starts)}
    succ_lists: list[list[int]] = []
    edges: list[tuple[int, int]] = []
    for i, (block, indexes) in enumerate(zip(blocks, members, strict=True)):
        if len(indexes) != block.n_insn:
            raise bad('blocks')
        pairs = sorted(((ordinal[t], kind) for t, kind in zip(block.succ, block.kinds, strict=True)),
                       key=lambda item: (item[0], schema.EDGE_KIND_CODES[item[1]]))
        targets = [t for t, _ in pairs]
        succ_lists.append(targets)
        edges.extend((i, t) for t in targets)
        body = [k for k in indexes if not skipped[k]]
        if body and is_direct_branch(record.insns[body[-1]].flow):
            body = body[:-1]
        stream = KeyStream()
        for k in body:
            stream.add(l1_chunks[k])
        mnemonics = [record.insns[k].mnem for k in indexes if not skipped[k]]
        successors: list = [[t, schema.EDGE_KIND_CODES[kind]] for t, kind in pairs]
        if i in cases:
            successors.append({'tables': cases[i].tables, 'sure': cases[i].sure}
                              | ({'chosen': True} if cases[i].chosen else {}))
        succ_json = json.dumps(successors, separators=(',', ':'))
        tables.bb.append((fid, i, block.rva, block.length, block.n_insn, stream.value() if body else None,
                          multiset_key(mnemonics) if mnemonics else None, succ_json))
    tables.counts['blocks'] += len(blocks)
    entry = max(0, bisect_right(starts, record.rva) - 1)
    loops = count_back_edges(len(blocks), succ_lists, entry)
    md_td = md_bu = None
    if len(blocks) >= limits.l11_md_min_blocks:
        top, bottom = flow_graph_md(len(blocks), edges)
        md_td, md_bu = md_key(top), md_key(bottom)
    return len(blocks), len(edges), loops, md_td, md_bu


def _check_header(header, expect: ExpectedSide) -> None:
    pe, producer = expect.pe, header.producer
    if header.image_base != pe.image_base:
        raise UnifiedError('PT-UNIFIED-IR', 'The extractor image base differs from the PE header',
                           reason='image-base-mismatch')
    if header.size_of_image != pe.size_of_image:
        raise UnifiedError('PT-UNIFIED-IR', 'The extractor image size differs from the PE header',
                           reason='size-of-image-mismatch')
    if not producer.analyzed:
        raise UnifiedError('PT-UNIFIED-EXTRACT', 'The extractor program was not analysed', reason='gzf-not-analyzed')
    for field, got, want in (('mode', producer.mode, expect.mode),
                             ('options-digest', producer.analysis_options_digest, expect.analysis_options_digest),
                             ('symbols', producer.symbols, expect.symbols),
                             ('script', producer.script_sha256, expect.script_sha256)):
        if want is not None and got != want:
            raise UnifiedError('PT-UNIFIED-IR', 'The extractor producer differs from the request',
                               reason=f'{field}-mismatch')


def ingest(jsonl: Path, expect: ExpectedSide, limits: UnifiedLimits = DEFAULT_LIMITS, budget: Budget | None = None,
           *, out_dir: Path, created_utc: str | None = None) -> IrBuildResult:
    """Validate `jsonl` and build `out_dir/{ir.sqlite3, manifest.json}` (a private, existing, empty directory)."""
    budget = budget or Budget()
    out_dir = Path(out_dir)
    db_path = out_dir / schema.DB_NAME
    lines = _lines(Path(jsonl), limits)
    first = next(lines, None)
    if first is None:
        raise fail('no-output')
    header = parse_header(parse_json_line(first), expect.artifact_sha256, expect.other_sha256)
    _check_header(header, expect)
    connection = schema.create_database(db_path)
    try:
        connection.execute('BEGIN')
        tables = _Tables(connection, expect.pe)
        footer = None
        previous = -1
        size_of_image = header.size_of_image
        for line in lines:
            budget.tick()
            document = parse_json_line(line)
            if document.get('type') == 'footer':
                footer = parse_footer(document)
                if next(lines, None) is not None:
                    raise fail('trailing-data')
                break
            record = parse_fn(document, size_of_image, limits)
            if record.rva <= previous:
                raise UnifiedError('PT-UNIFIED-IR', 'Extractor functions are not in ascending RVA order',
                                   reason='fn-order')
            previous = record.rva
            if tables.counts['functions'] >= limits.l01_functions_per_side:
                raise UnifiedError('PT-UNIFIED-LIMIT', 'The image has more functions than L-01', reason='functions-cap')
            _process(record, tables.counts['functions'], expect.pe, limits, tables)
            budget.tick(len(record.insns))
            if tables.counts['instructions'] > limits.l02_instructions_per_side \
                    or tables.counts['blocks'] > limits.l02_instructions_per_side:
                raise UnifiedError('PT-UNIFIED-LIMIT', 'The image has more instructions than L-02',
                                   reason='instructions-cap')
            if tables.counts['functions'] % FLUSH_EVERY == 0:
                tables.flush()
        if footer is None:
            raise fail('no-footer')
        _check_footer(footer, tables)
        return _finish(connection, db_path, header, expect, tables, limits, budget, footer, created_utc)
    except BaseException:
        connection.close()
        _discard(out_dir)   # cancel, timeout, hostile input or a cap: no half-written sidecar stays in the directory
        raise
    finally:
        connection.close()


def _discard(out_dir: Path) -> None:
    """Remove what `ingest` wrote (the database and the manifest with its temp file); never raises."""
    for name in (schema.DB_NAME, schema.MANIFEST_NAME, schema.MANIFEST_NAME + '.part'):
        try:
            (out_dir / name).unlink(missing_ok=True)
        except OSError:
            pass


def _check_footer(footer, tables: _Tables) -> None:
    if footer.status != 'complete':
        reason = 'functions-cap' if any(w.startswith('functions-cap') for w in footer.warnings) else 'instructions-cap'
        raise UnifiedError('PT-UNIFIED-LIMIT', 'The extractor stopped at a cap', reason=reason)
    if footer.functions != tables.counts['functions'] or footer.instructions != tables.counts['instructions']:
        raise UnifiedError('PT-UNIFIED-IR', 'The extractor footer counts differ from the records',
                           reason='footer-mismatch')


def _settled_tables(tables: _Tables, known: Tables, read: dict[int, list[range]]
                    ) -> Iterator[tuple[int, int, list[tuple[int, int | None]] | None]]:
    """(fid, block, `settle` for each of its tables) of the switches whose tables end earlier, or are certain for
    longer, now that the tables of all functions are known (03 s12.10). None: that took too much work. `read` gets
    the places of the entries that are compared for the jumps of each function."""
    for fid, number, ends, alone in tables.table_ends:
        try:
            settled = [known.settle(end, fid, alone) for end in ends]
        except TooMuch:
            settled = None
        else:
            read.setdefault(fid, []).extend(
                range(end.start, end.start + cases * (end.step or end.width), end.step or end.width)
                for end, (cases, _sure) in zip(ends, settled, strict=True))
        if settled != [(end.cases, end.sure) for end in ends]:
            yield fid, number, settled


def _known_labels(tables: _Tables, pe: PeView, budget: Budget
                  ) -> Iterator[tuple[int, int, list[tuple[End, Sequence[int | None]]]]]:
    """(fid, block, the labels of the function that are some). Which addresses can lead into the function is known
    now that the direct jumps of all functions are (`Parts`). For a function without `.pdata` the next known one
    tells where it ends."""
    entries, fids = sorted(tables.rva_to_fid), list(tables.rva_to_fid)

    def ends(rva: int, fid: int) -> bool:
        """Whether another function names an array of addresses that begins here."""
        homes = {pe.function_at(fids[other]) for other in tables.arrays.get(rva, ())}
        return any(tables.parts.related(pe.function_at(fids[fid]), home) is False for home in homes)

    for fid, entry, first, item in tables.labels:
        home, behind, known = pe.function_at(entry), _next_entry(entries, entry, pe), []

        def kind(case: int | None, home=home, entry=entry, first=first, behind=behind) -> str | None:
            if case is None or case >= 0:
                return None if case is None else CODE if case == first else OWN
            if found := tables.parts.kind(home, -case):
                return found
            # Without `.pdata` every function can be another part of this one.
            inside = CODE if home is not None or -case in tables.rva_to_fid else MAYBE
            return OWN if home is None and entry < -case < behind else inside

        for array in item.labels:
            budget.tick(len(array.entries))
            end, kinds = array.end, [kind(case) for case in array.entries]
            if array.form != ADDRESSES or not kinds:
                own = max((place + 1 for place, name in enumerate(kinds) if name == OWN), default=0)
                own = max(own, end.own)
                if own or not array.unsure:
                    size = next((place for place in range(own, len(kinds)) if kinds[place] == FOREIGN), len(kinds))
                    known.append((end._replace(cases=size, own=own), array.entries[:size]))
                continue
            for piece in pieces(array.entries, kinds, array.compared, item.loose):
                start, size = end.start + piece.first * WIDTH, len(piece.entries)
                size = next((place for place in range(piece.labels, size) if ends(start + place * WIDTH, fid)), size)
                known.append((end._replace(start=start, cases=size, own=piece.own), piece.entries[:size]))
        if known:
            yield fid, item.ord, known


def _unrecovered_switches(tables: _Tables, pe: PeView) -> Iterator[tuple[int, int]]:
    """(fid, block) of the jumps without known targets that a jump table feeds (03 s12.10)."""
    entries = sorted(tables.rva_to_fid)
    for fid, entry, leads, blocks in tables.open_jumps:
        if leads is None or any(_is_jump_table(lead, entry, entries, tables, pe) for lead in leads):
            yield from ((fid, number) for number in blocks)


def _is_jump_table(lead: Lead, entry: int, entries: list[int], tables: _Tables, pe: PeView) -> bool:
    """Whether a table that the function at `entry` names leads into that function, or to code that may be a part
    of it. Entries of other functions make an array of function pointers. An absolute address of other code does
    too: GCC, clang and MSVC write a `switch` with 4-byte entries, and only `goto *labels[i]` with addresses.
    (Go writes a `switch` with addresses. Its cases lead into the function itself, which counts here.)"""
    behind = _next_entry(entries, entry, pe)

    def inside(rva: int) -> bool:
        return rva != entry and (pe.in_range_of(entry, rva) if entry in pe.primaries else entry < rva < behind)

    if lead.absolute:
        return any(map(inside, lead.rvas))
    return any(rva not in tables.rva_to_fid or inside(rva) for rva in lead.rvas)


def _next_entry(entries: list[int], entry: int, pe: PeView) -> int:
    following = bisect_right(entries, entry)
    return entries[following] if following < len(entries) else pe.size_of_image


def _successors(connection, place: Sequence[int]) -> tuple[list, dict]:
    """(edges, what is stored behind them about jump tables)."""
    (succ,) = connection.execute('SELECT succ FROM bb WHERE fid=? AND ord=?', tuple(place)).fetchone()
    edges = json.loads(succ)
    return edges, edges.pop() if edges and type(edges[-1]) is dict else {}


def _store_tables(connection, place: Sequence[int], edges: list, item: dict) -> None:
    succ = json.dumps([*edges, item], separators=(',', ':'))
    connection.execute('UPDATE bb SET succ=? WHERE fid=? AND ord=?', (succ, *place))


def _store_switches(connection, tables: _Tables, pe: PeView, budget: Budget) -> None:
    """What `bb.succ` says about jump tables and depends on the other functions (03 s12.10)."""
    fids, work = list(tables.rva_to_fid), Work()
    work.function = work.image

    def spend(units: int) -> None:
        budget.tick(units)
        work.spend(units)

    def parts(one: int, other: int) -> bool:
        return tables.parts.related(pe.function_at(fids[one]), pe.function_at(fids[other])) is not False

    labels = [(fid, items) for fid, _number, items in _known_labels(tables, pe, budget)]  # at the first block
    known = Tables(tables.table_starts, parts, spend)
    read: dict[int, list[range]] = {}
    for *place, settled in _settled_tables(tables, known, read):
        edges, found = _successors(connection, place)
        if settled is None:
            _store_tables(connection, place, edges, {'tables': [], 'sure': []})
            continue
        cases, sure = [], []
        for table, (length, count) in zip(found['tables'], settled, strict=False):
            cases.append(trimmed(table[:length]))
            sure.append(count if len(cases[-1]) == length else min(count or 0, len(cases[-1])))
        missing = found['tables'][len(cases):]    # an empty one, which stands for a table that is not known
        sure += [0] * len(missing)
        _store_tables(connection, place, edges, {'tables': cases + missing, 'sure': sure})
    for place in _unrecovered_switches(tables, pe):
        _store_tables(connection, place, _successors(connection, place)[0], {'tables': [], 'sure': []})
    named: dict[int, list[tuple[End, list[int | None]]]] = {}
    for fid, items in labels:
        # An empty one stands for labels that are not known. One that is empty now held those of another
        # function.
        try:
            kept = [(end, trimmed(table[:known.settle(end, fid, False)[0]])) for end, table in items]
            kept = [item for item, (_end, whole) in zip(kept, items, strict=True) if item[1] or not whole]
        except TooMuch:
            kept = [(items[0][0], [])]
        if kept:
            named[fid] = kept
    shared = _labels_of_parts(connection, tables, named, read, spend)
    for fid in sorted({*named, *shared}):
        arrays = [table for _end, table in named.get(fid, ())] + shared.get(fid, [])
        edges, found = _successors(connection, (fid, 0))
        _store_tables(connection, (fid, 0), edges, {**found, 'labels': arrays})
    tables.table_work.exceeded |= work.exceeded


def _labels_of_parts(connection, tables: _Tables, named: dict[int, list[tuple[End, list[int | None]]]],
                     read: dict[int, list[range]], spend: Callable[[int], None]) -> dict[int, list[list[int | None]]]:
    """fid -> the labels that another part of the function names. The jump that reads them can be in this one, so its
    row must not say that nothing has changed (03 s12.10, "Parts of a function"). What is compared for a jump of
    this part is left out."""
    parts, fids = tables.parts, list(tables.rva_to_fid)
    found: dict[int, list[tuple[End, list[int | None]]]] = {}
    out: dict[int, list[list[int | None]]] = {}

    def blocks(fid: int) -> list[int]:
        rows = connection.execute('SELECT rva FROM bb WHERE fid=? ORDER BY ord', (fid,)).fetchall()
        spend(len(rows))
        return [rva for rva, in rows]

    try:
        for fid, arrays in named.items():
            home = parts.function_at(fids[fid])
            if home is None:
                continue
            here, placed = blocks(fid), []
            leads: dict[int, list[int]] = {}  # function -> the arrays with an address in it
            for number, (end, table) in enumerate(arrays):
                spend(len(table))
                placed.append((end, [case if case is None else here[case] if case >= 0 else -case for case in table]))
                for other in {parts.function_at(rva) for rva in placed[-1][1] if rva is not None} - {None}:
                    leads.setdefault(other, []).append(number)
            for other in sorted({home, *parts.links.get(home, ()), *leads}):
                spend(1)
                same = parts.related(home, other)
                if same is None and (parts.headless(home) or parts.headless(other)):
                    numbers = leads.get(other, ())  # the frame allows it, and one of them is a cold part
                else:
                    numbers = range(len(placed)) if same else ()
                for reader in tables.jumping.get(other, ()) if numbers else ():
                    if reader != fid:
                        spend(len(numbers))
                        found.setdefault(reader, []).extend(placed[number] for number in numbers)
        for fid, arrays in found.items():
            ordinal = {rva: number for number, rva in enumerate(blocks(fid))}
            spend(sum(map(len, read.get(fid, ()))))
            compared = {place for places in read.get(fid, ()) for place in places}
            for end, table in arrays:
                spend(1 + len(table))
                rest = [None if rva is None or end.start + place * end.width in compared else ordinal.get(rva, -rva)
                        for place, rva in enumerate(table)]
                if not table or (rest := trimmed(rest)):
                    out.setdefault(fid, []).append(rest)
    except TooMuch:
        return {fid: [[]] for readers in tables.jumping.values() for fid in readers}
    return out


def _finish(connection, db_path: Path, header, expect: ExpectedSide, tables: _Tables, limits: UnifiedLimits,
            budget: Budget, footer, created_utc: str | None) -> IrBuildResult:
    tables.flush()
    _store_switches(connection, tables, expect.pe, budget)
    resolved = []
    for fid, site, target, key, kind in tables.calls:
        callee = tables.rva_to_fid.get(target) if target is not None else None
        resolved.append((fid, site, callee, key, kind))
    connection.executemany('INSERT INTO call VALUES (?,?,?,?,?)', resolved)
    tables.counts['call_edges'] = sum(1 for row in resolved if row[2] is not None)
    connection.executemany('INSERT INTO mnem VALUES (?,?)', list(enumerate(sorted(tables.mnemonics))))
    inputs = ir_key_inputs(header, limits)
    key = keys.ir_key(inputs)
    connection.execute('COMMIT')
    digest = schema.content_digest(connection)
    for name, value in (('contract', schema.CONTRACT), ('ir_key', key), ('content_digest', digest),
                        ('ingest_version', schema.INGEST_VERSION), ('norm_version', schema.NORM_VERSION),
                        ('artifact_sha256', header.artifact_sha256), ('image_base', str(header.image_base)),
                        ('size_of_image', str(header.size_of_image))):
        connection.execute('INSERT INTO meta VALUES (?,?)', (name, value))
    connection.commit()
    connection.close()
    size = db_path.stat().st_size
    if size > limits.l07_ir_file_bytes:
        raise UnifiedError('PT-UNIFIED-LIMIT', 'The IR database exceeds L-07', reason='ir-too-large')
    file_sha = _sha256_file(db_path)
    producer = header.producer
    warnings = [*(f'extractor: {w}' for w in footer.warnings), *(f'pe: {w}' for w in expect.pe.warnings)]
    if tables.sanitized:
        warnings.append(f'sanitized-text-fields: {tables.sanitized}')
    if tables.l2_unlocated:
        warnings.append(f'l2-unlocated-operands: {tables.l2_unlocated}')
    if tables.table_work.exceeded:
        tables.limits_hit.add('jump-tables')
        warnings.append('jump-tables: some jump tables were not read, because that would take too much work')
    manifest = ProgramIrManifest(
        ir_key=key, content_digest=digest, artifact_sha256=header.artifact_sha256,
        program_sha256=header.program_sha256, image_base=header.image_base, size_of_image=header.size_of_image,
        producer=IrProducer(kind='ghidra', mode=producer.mode, ghidra=producer.ghidra, pyghidra=producer.pyghidra,
                            java=producer.java, python=producer.python, script_sha256=producer.script_sha256,
                            analysis_options_digest=producer.analysis_options_digest,
                            gzf_sha256=expect.gzf_sha256, symbols=producer.symbols),
        ingest_version=schema.INGEST_VERSION, norm_version=schema.NORM_VERSION, counts=IrCounts(**tables.counts),
        limits_hit=tuple(sorted(tables.limits_hit)), warnings=tuple(w[:200] for w in warnings[:MAX_WARNINGS]),
        file_sha256=file_sha, created_utc=created_utc or datetime.now(UTC).isoformat(timespec='seconds'))
    text = json.dumps(manifest.model_dump(mode='json'), sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    part = db_path.with_name(schema.MANIFEST_NAME + '.part')
    part.write_text(text + '\n', encoding='utf-8', newline='\n')
    os.replace(part, db_path.with_name(schema.MANIFEST_NAME))
    return IrBuildResult(db_path.parent, manifest)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        while chunk := stream.read(1 << 22):
            digest.update(chunk)
    return digest.hexdigest()
