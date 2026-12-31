"""What the exception table of a GCC or LLVM function names (SPEC-31 03 s12.6, 05 s2.5; XIR-1).

The type entries at the end of the table are addresses. Another type at the same address, or another import in
the same slot, leaves the bytes of the table as they are, and the pair was proved `unchanged`: clang 18
(x86_64-w64-windows-gnu, -O2) and GNU ld made such pairs of `catch (int)` and `catch (unsigned)` and the like.
The tables here have the shape that clang gives them; the instruction records are hand-built."""
from __future__ import annotations

import dataclasses
import json
import random
import struct
from time import perf_counter

import pytest
from test_unified_uncovered_code import (
    BASE,
    DATA_RVA,
    IAT,
    LAST_PART,
    RET,
    TEXT,
    TWO_PARTS,
    XDATA,
    Side,
    compare,
    data_unwind,
)

from patchtrace.unified.facts.datamap import TargetMap
from patchtrace.unified.facts.eh import eh_state
from patchtrace.unified.facts.fnview import load_view
from patchtrace.unified.ir.lsda import MAX_CATCH_TYPES, MAX_LSDA_BYTES, MAX_TYPE_NAME, ExceptionTables
from patchtrace.unified.limits import UnifiedError
from patchtrace.unified.read_model import is_collapsed
from patchtrace.unified.read_text import EH_REASON_TEXT

LSDA = XDATA + 0x10                                      # behind the UNWIND_INFO of `data_unwind`
HANDLER_CODE = bytes.fromhex('b8fbffffffc3')             # `return -5;` at offset 6, behind the body
POINTER, FIRST, OTHER = DATA_RVA + 0x20, DATA_RVA + 0x100, DATA_RVA + 0x200
ABSOLUTE, RELATIVE, ABSOLUTE_SLOT, SLOT = 0x00, 0x1b, 0x80, 0x9b       # clang writes 00h, GCC 9Bh
INDIRECT = (ABSOLUTE_SLOT, SLOT)


def uleb(value: int) -> bytes:
    out = b''
    while value > 0x7f:
        out, value = out + bytes([value & 0x7f | 0x80]), value >> 7
    return out + bytes([value])


def table(*targets: int | None, encoding: int = ABSOLUTE, sites: bytes = b'', actions: bytes = b'',
          listed: bytes = b'') -> bytes:
    """The exception table of a call at offset 0 with a landing pad at offset 6 that tries the types from the
    last one down to the first. `targets` are the RVAs that the type entries hold, None for `catch (...)`."""
    actions = actions or b'\x01\x00' + b''.join(bytes([index, 0x7d]) for index in range(2, len(targets) + 1))
    sites = sites or bytes([0, 5, 6, 2 * len(targets) - 1])
    form = '<i' if encoding & 15 else '<Q'
    body = b'\x01' + bytes([len(sites)]) + sites + actions
    head = 2 + len(uleb(len(body) + 3 + struct.calcsize(form) * len(targets)))
    body += bytes(-(head + len(body)) % 4)
    at, entries = LSDA + head + len(body), b''
    for target in reversed(targets):
        value = 0 if target is None else target - at - len(entries) if encoding & 0x70 else BASE + target
        entries += struct.pack(form, value)
    return bytes([0xff, encoding]) + uleb(len(body) + len(entries)) + body + entries + listed


def typeinfos(names: dict[int, bytes], pointer: int | None = None) -> bytes:
    """The data section: typeinfo objects, each followed by its name, and one pointer to an object or a
    slot."""
    data = bytearray(0x800)
    for rva, name in names.items():
        place = rva - DATA_RVA
        data[place:place + 17 + len(name)] = struct.pack('<QQ', BASE + 0x500, BASE + rva + 16) + name + b'\0'
    if pointer is not None:
        struct.pack_into('<Q', data, POINTER - DATA_RVA, BASE + pointer)
    return bytes(data)


def catches(tmp_path, label: str, target: int, names: dict[int, bytes], *, encoding: int = ABSOLUTE,
            stamp: int = 0, imports: dict | None = None) -> Side:
    """`try { r = 1; } catch (TYPE) { return -5; } return r;`. `target` is a typeinfo object or an import
    slot."""
    slot = encoding in INDIRECT
    unwind = data_unwind(table(POINTER if slot else target, encoding=encoding))
    data = typeinfos(names, target if slot else None)
    return Side(tmp_path, label, RET, HANDLER_CODE, unwind=unwind, data=data, stamp=stamp, imports=imports)


def assert_proved(r) -> None:
    assert (r.facts.eh, r.facts.verdict, r.facts.proof) == ('equal', 'unchanged', 'UNCH/1')


def assert_changed(r) -> None:
    assert (r.facts.eh, r.facts.verdict, r.facts.proof) == ('differs', 'review', None)
    assert 'eh' in r.row.change_classes
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)


def assert_open(r) -> None:
    """No proof, and no claim that the exception data changed. The row says why."""
    assert (r.facts.eh, r.facts.proof) == ('unavailable', None) and 'eh' not in r.row.change_classes
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)
    reasons = [text for slug, text in EH_REASON_TEXT.items() if slug in r.facts.limits_hit]
    assert reasons and all(text in r.limits for text in ('It is not known whether the exception', *reasons))


ENCODINGS = pytest.mark.parametrize('encoding', [ABSOLUTE, RELATIVE, ABSOLUTE_SLOT, SLOT],
                                    ids=['absolute', 'relative', 'absolute-slot', 'slot'])


@ENCODINGS
def test_another_catch_type_at_the_same_address_is_a_change(tmp_path, encoding):
    """`catch (const ParseError&)` became `catch (const AnyError&)`. The bytes of the table are equal."""
    old, new = (catches(tmp_path, label, FIRST, {FIRST: name}, encoding=encoding, stamp=stamp)
                for label, name, stamp in (('old', b'10ParseError', 0), ('new', b'8AnyError', 1)))
    r = compare(tmp_path, old, new)
    assert_changed(r)


@ENCODINGS
@pytest.mark.parametrize('after', [{'libstdc++-6.dll': ['_ZTIj', 'x']}, {'libc++.dll': ['_ZTIi', 'x']}],
                         ids=['name', 'dll'])
def test_another_import_in_the_slot_that_a_catch_type_names_is_a_change(tmp_path, encoding, after):
    """`catch (int)` became `catch (unsigned)`: the linker gave the slot of `_ZTIi` to `_ZTIj`."""
    old = catches(tmp_path, 'old', IAT, {}, encoding=encoding, imports={'libstdc++-6.dll': ['_ZTIi', 'x']})
    r = compare(tmp_path, old, catches(tmp_path, 'new', IAT, {}, encoding=encoding, imports=after, stamp=1))
    assert_changed(r)


@ENCODINGS
def test_an_equal_catch_type_that_moved_keeps_the_proof(tmp_path, encoding):
    """Only the data section moved. The type entries, or the pointers to which they lead, hold other
    addresses."""
    old = catches(tmp_path, 'old', FIRST, {FIRST: b'10ParseError'}, encoding=encoding)
    new = catches(tmp_path, 'new', OTHER, {OTHER: b'10ParseError', FIRST: b'8AnyError'}, encoding=encoding,
                  stamp=1)
    assert_proved(compare(tmp_path, old, new))


@ENCODINGS
def test_an_equal_imported_type_in_another_slot_keeps_the_proof(tmp_path, encoding):
    old = catches(tmp_path, 'old', IAT, {}, encoding=encoding, imports={'libstdc++-6.dll': ['_ZTIi', 'x']})
    new = catches(tmp_path, 'new', IAT + 8, {}, encoding=encoding, stamp=1,
                  imports={'LIBSTDC++-6.dll': ['x', '_ZTIi']})
    assert_proved(compare(tmp_path, old, new))


def test_a_type_of_the_image_against_an_imported_one_is_not_told_apart(tmp_path):
    """The C++ runtime was linked statically into one build. Both entries may name `int`."""
    old = catches(tmp_path, 'old', FIRST, {FIRST: b'i'})
    new = catches(tmp_path, 'new', IAT, {}, imports={'libstdc++-6.dll': ['_ZTIi']}, stamp=1)
    assert_open(compare(tmp_path, old, new))


def test_every_type_that_a_landing_pad_tries_is_compared(tmp_path):
    """Three handlers of one `try`, and an exception specification that lists its types behind the entries."""
    names = {DATA_RVA + 0x100 * place: name for place, name in enumerate((b'2E1', b'P2E2', b'i', b'j'), 1)}
    first, second, third, other = names
    def state(old, new, **changes):
        work = tmp_path / f'{len(list(tmp_path.iterdir()))}'
        for label in ('old', 'new', 'both'):
            (work / label).mkdir(parents=True)
        a, b = (Side(work / label, 'x', RET, HANDLER_CODE, unwind=data_unwind(table(*targets, **changes)),
                     data=typeinfos(names), stamp=stamp)
                for label, targets, stamp in (('old', old, 0), ('new', new, 1)))
        return compare(work / 'both', a, b).facts.eh
    listed = {'actions': b'\x7f\x00', 'sites': bytes([0, 5, 6, 1]), 'listed': b'\x01\x02\x00'}
    for changes in ({}, listed):
        assert state((first, second, third), (first, second, third), **changes) == 'equal'
        assert state((first, second, third), (first, other, third), **changes) == 'differs'
    assert state((first, second, None), (first, second, None)) == 'equal'
    assert state((first, second, None), (first, second, third)) == 'differs'    # `catch (...)`, `catch (int)`
    assert state((first, second, third), (first, second, other), **listed) == 'equal'  # not read


@pytest.mark.parametrize('data', [table(None), bytes.fromhex('ffff010400050600'), bytes.fromhex('ffff0100')],
                         ids=['catch-all', 'cleanup', 'no-call-sites'])
def test_a_table_that_names_no_type_is_compared_by_its_bytes(tmp_path, data):
    old, new = (Side(tmp_path, label, RET, HANDLER_CODE, unwind=data_unwind(data), stamp=stamp)
                for label, stamp in (('old', 0), ('new', 1)))
    assert_proved(compare(tmp_path, old, new))


LONG = b'N' + b'9namespace' * 500 + b'E'
UNRESOLVED = {
    'no-typeinfo': (table(DATA_RVA + 0x700), {}), 'no-name': (table(FIRST), {FIRST: b''}),
    'no-plain-name': (table(FIRST), {FIRST: b'\x01\x02'}), 'an-endless-name': (table(FIRST), {FIRST: LONG}),
    'outside-the-image': (table(0x900000), {}), 'no-file-bytes': (table(XDATA + 0x900), {}),
    'outside-32-bits': (table(-BASE + (1 << 63)), {}),
    'data-relative': (table(FIRST, encoding=0x3b), {FIRST: b'i'}),
    'a-slot-without-a-pointer': (table(POINTER, encoding=SLOT), {FIRST: b'i'}),
    'too-many': (table(*[FIRST] * 63, encoding=RELATIVE, sites=bytes([0, 5, 6, 1]), actions=b''.join(
        bytes([index & 0x3f, 1]) for index in range(1, 64)) + b'\xc0\x00\x01\xc1\x00\x00'), {FIRST: b'i'}),
    'broken': (bytes.fromhex('ff00190104000506'), {}),
    'call-site-form': (table(FIRST).replace(b'\x01\x04', b'\x02\x04'), {FIRST: b'i'}),
    'no-type-table': (bytes.fromhex('ffff010400050601') + b'\x01\x00', {})}


@pytest.mark.parametrize('case', UNRESOLVED)
def test_a_type_that_cannot_be_resolved_is_equal_only_in_the_same_artifact(tmp_path, case):
    """Equal bytes of two builds do not show what such an entry names. In one file it names the same thing."""
    data, names = UNRESOLVED[case]
    old, new = (Side(tmp_path, label, RET, HANDLER_CODE, unwind=data_unwind(data), data=typeinfos(names),
                     stamp=stamp) for label, stamp in (('old', 0), ('new', 1)))
    assert old.eh['lsda'] == new.eh['lsda']
    assert_open(compare(tmp_path, old, new))
    (tmp_path / 'same').mkdir()
    assert_proved(compare(tmp_path / 'same', old, old))


@pytest.mark.parametrize(('before', 'after'), [('cc', '90'), ('6690', '0f0b')])
def test_a_trap_that_only_a_landing_pad_reaches_is_code(tmp_path, before, after):
    """The whole handler is the trap. With a NOP in its place it runs on into the next block of the body."""
    def side(label, hole, stamp):
        code = bytes.fromhex(hole)
        body = [*TWO_PARTS, *[('nop',)] * len(code), *LAST_PART]
        return Side(tmp_path, label, body, b'', hole=code, stamp=stamp,
                    unwind=data_unwind(table(None, sites=bytes([0, 5, 7, 1]))))
    old, new = side('old', before, 0), side('new', after, 1)
    assert [('uncovered' in one.eh) for one in (old, new)] == [before == 'cc', before != 'cc']
    r = compare(tmp_path, old, new)
    assert (r.facts.eh, r.facts.verdict, r.facts.proof) == ('equal', 'review', None)
    assert 'uncovered-differs' in r.facts.limits_hit
    assert not is_collapsed(r.row.decision, r.row.materiality, r.facts.proof)


class Memory:
    """The bytes of an image without a file."""

    def __init__(self, parts: dict[int, bytes]) -> None:
        self.parts, self.most = parts, 0

    def read_prefix(self, rva: int, length: int) -> bytes:
        self.most = max(self.most, length)
        held = ((rva - at, data) for at, data in self.parts.items() if at <= rva < at + len(data))
        return next((data[offset:offset + length] for offset, data in held), b'')

    def read(self, rva: int, length: int) -> bytes | None:
        data = self.read_prefix(rva, length)
        return data if len(data) == length else None

    def table(self, rva: int, length: int):
        return ExceptionTables(self.read, self.read_prefix, BASE, [rva + length], dict).at(rva)


def test_a_damaged_exception_table_never_stops_the_ingest():
    """Any bytes give a table. A chain of actions may lead back to itself."""
    names, picks = {FIRST: b'10ParseError', OTHER: b'8AnyError'}, random.Random(7)
    good = [table(FIRST, OTHER, None), table(FIRST, OTHER, encoding=RELATIVE), table(POINTER, encoding=SLOT),
            table(FIRST, OTHER, actions=b'\x7f\x00', listed=b'\x01\x02\x00'),
            table(FIRST, actions=b'\x01\x7f'), table(FIRST, sites=struct.pack('<IIIB', 0, 5, 6, 1)).replace(b'\x01\x0d', b'\x03\x0d')]
    seen = set()
    for data in good:
        found = Memory({LSDA: data, DATA_RVA: typeinfos(names, FIRST)}).table(LSDA, len(data))
        assert found.pads == (6,) and all(item[:1] in ('', 't') for item in found.types)
    for _ in range(3000):
        data = bytearray(picks.choice(good))
        for _ in range(picks.randrange(4)):
            data[picks.randrange(1, len(data))] = picks.choice((0, 1, 0x7f, 0x80, 0xff, picks.randrange(256)))
        if picks.random() < 0.2:
            del data[picks.randrange(1, len(data)):]
        memory = Memory({LSDA: bytes(data), DATA_RVA: typeinfos(names, FIRST)})
        found = memory.table(LSDA, len(data))
        assert len(found.digest) == 32 and all(isinstance(item, str) for item in found.types)
        assert len(found.types) <= MAX_CATCH_TYPES and memory.most <= MAX_TYPE_NAME + 1
        seen.add(found.types)
    assert len(seen) > 5


@pytest.mark.parametrize('data', [
    b'\xff\x00' + b'\x80' * (MAX_LSDA_BYTES - 2), b'\xff\xff\x01' + b'\x80' * (MAX_LSDA_BYTES - 3),
    b'\xff\xff\x01\x04\x00\x05\x06\x01' + b'\x00\x01' * (MAX_LSDA_BYTES // 2 - 4),
    b'\xff\xff\x01\x80\x80\x03' + b''.join(b'\x00\x01\x02' + uleb(1 + n % 16000) for n in range(9000))],
    ids=['distance', 'size', 'chain', 'call-sites'])
def test_a_hostile_exception_table_takes_bounded_time(data):
    data, start = data.ljust(MAX_LSDA_BYTES, b'\0'), perf_counter()
    assert len(Memory({0: data}).table(0, len(data)).digest) == 32
    assert perf_counter() - start < 2


@pytest.mark.parametrize('value', ['5', '{}', '[5]', '[null]', '"t"'])
def test_a_damaged_list_of_types_is_a_named_error(tmp_path, value):
    side = catches(tmp_path, 'k', FIRST, {FIRST: b'i'})
    view = load_view(side.reader, 'older', 0)
    damaged = dataclasses.replace(view, eh=json.dumps({**side.eh, 'types': json.loads(value)}))
    targets = TargetMap(side.reader, side.reader, [(TEXT, TEXT)], older_sections=(), newer_sections=())
    with pytest.raises(UnifiedError) as error:
        eh_state(damaged, view, targets)
    assert (error.value.code, error.value.reason) == ('PT-UNIFIED-STORE', 'ir-corrupt')
