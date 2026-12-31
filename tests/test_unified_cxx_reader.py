"""`ir/cxxeh.py` reads the tables of the Microsoft C++ handlers from hostile bytes (SPEC-31 03 s12.6)."""
from __future__ import annotations

import dataclasses
import random
import struct
from collections import Counter
from time import perf_counter

import pytest
from unified_cxx_builder import MAGIC, Catch, Table, form3, form4, number

from patchtrace.unified.ir import cxxeh
from patchtrace.unified.ir.cxxeh import MAX_ENTRIES, CxxTables, Unread

FORMS = pytest.mark.parametrize('form', [3, 4])
INFO, FUNCTION = 0x20000, 0x1000


class Memory:
    """The bytes of an image without a file. Code can lie below `data`."""

    def __init__(self, parts: dict[int, bytes], data: int = INFO, top: int = 1 << 24) -> None:
        self.parts, self.most, self.count = parts, 0, 0
        self.tables = CxxTables(self.read, self.read_prefix,
                                lambda rva: rva < data if 0 <= rva < top else None, dict)

    def read_prefix(self, rva: int, length: int) -> bytes:
        self.most, self.count = max(self.most, length), self.count + 1
        held = ((rva - at, data) for at, data in self.parts.items() if at <= rva < at + len(data))
        return next((data[offset:offset + length] for offset, data in held), b'')

    def read(self, rva: int, length: int) -> bytes | None:
        data = self.read_prefix(rva, length)
        return data if len(data) == length else None

    def describe(self, rva: int = INFO, size: int = 0x4000) -> dict:
        return self.tables.describe(rva, [(FUNCTION, FUNCTION + size)], FUNCTION)[0]


# clang 18.1.3 (x86_64-pc-windows-msvc, -O2) and lld-link made this of
#   int f(int a) {
#       A x{a}; try { return risky(a); } catch (const ErrB& e) { return e.c; } catch (...) { return 5; }
#   }
# at RVA 0x1000, with the FuncInfo at 0x2194 and the type descriptor of ErrB at 0x3000.
CLANG = bytes.fromhex(
    '2205931903000000bc21000001000000d42100000500000010220000300000000000000001000000ffffffff90100000'
    '0000000000000000000000000000000001000000010000000200000002000000e8210000080000000030000038000000'
    '3010000038000000400000000000000000000000601000003800000000100000ffffffff16100000010000001f100000'
    'ffffffff30100000020000006010000002000000')
ERR_B = bytes.fromhex('002000800100000000000000000000002e3f4155457272424040000000000000')


def test_the_output_of_a_real_compiler():
    found = Memory({0x2194: CLANG, 0x3000: ERR_B}, data=0x2000).describe(0x2194, 0x30)
    table = Table(actions=[(-1, 0x1090), (0, 0), (0, 0)], frame=0x30,
                  tries=[(1, 1, 2, [Catch(0x1030, 0x3000, 8, 0x38), Catch(0x1060, 0, 0x40)])],
                  ranges=[(0x1000, -1), (0x1016, 1), (0x101f, -1), (0x1030, 2), (0x1060, 2)])
    built = Memory({0x2194: form3(0x2194, table), 0x3000: ERR_B}, data=0x2000)
    assert found == built.describe(0x2194, 0x30)
    assert found['targets'] == [0x1090, 0x1030, 0x1060] and found['form'] == MAGIC
    assert [kind[:1] for kind in found['types']] == ['t', ''] and found['data'] == []


@pytest.mark.parametrize('value,known', [(0, True), (127, True), (128, True), (16383, True), (16384, False),
                                         (1 << 21, False), (1 << 28, False), ((1 << 32) - 1, False)])
def test_numbers_of_form_4(value, known):
    """1 and 2 bytes occur in real files. How longer ones read is only described, so they are unknown."""
    encoded = number(value)
    if known:
        assert cxxeh._number(b'\xff' + encoded + b'\xff', 1) == (value, 1 + len(encoded))
    else:
        with pytest.raises(Unread) as error:
            cxxeh._number(encoded, 0)
        assert error.value.reason == 'unknown'


def test_the_state_at_the_entry_can_begin_in_front_of_the_function():
    """A handler shares the table of its function. The range that covers its start can begin elsewhere, and
    what lies in other functions is not compared here."""
    def places(*ranges):
        table = Table(actions=[(-1, 0), (0, 0)], ranges=[(0x100, -1), *ranges])
        return Memory({INFO: form3(INFO, table)}).describe()['places']
    base = places((0x900, 0), (0x1008, 1), (0x5000, -1))
    assert base == places((0x980, 0), (0x1008, 1), (0x6000, 0))
    assert base != places((0x900, 1), (0x1008, 1), (0x5000, -1))
    assert base != places((0x900, 0), (0x100c, 1), (0x5000, -1))


@FORMS
def test_the_parts_of_a_function_can_lie_anywhere(form):
    """The states of each part, and the places where form 4 goes on, are found by part and offset."""
    def places(cold: int, *changes: int) -> str:
        first, second, back = (value + change for value, change in zip((9, 20, 4), changes or (0, 0, 0), strict=True))
        table = Table(actions=[(-1, 0), (0, 0)], ranges=sorted([
            (cold, 0), (cold + first, 1), (FUNCTION, -1), (FUNCTION + second, 0)]),
            tries=[(0, 0, 1, [Catch(0x3000, resumes=(cold + back - FUNCTION,) if form == 4 else ())])])
        data = form3(INFO, table) if form == 3 else form4(INFO, table, FUNCTION)
        parts = sorted([(FUNCTION, FUNCTION + 0x40), (cold, cold + 0x30)])
        return Memory({INFO: data}).tables.describe(INFO, parts, FUNCTION)[0]['places']
    base = places(0x2000)
    assert base == places(0x2080) == places(FUNCTION + 0x40)
    assert form == 4 or base == places(0x800)           # form 4 counts upwards from the entry
    assert base not in (places(0x2000, 1, 0, 0), places(0x2000, 0, 1, 0), places(0x2080, 1, 0, 0))
    assert (base == places(0x2000, 0, 0, 1)) is (form == 3)


def rich(form: int) -> bytes:
    handlers = [Catch(0x3000, 0x40000, 9, 0x24, resumes=(5,)), Catch(0x3000, 0, 0x40, resumes=(5, 9)),
                Catch(0x3040)]
    if form == 3:
        handlers = [dataclasses.replace(catch, resumes=()) for catch in handlers]
    table = Table(actions=[(-1, 0x3080), (0, 0x3084), (1, 0), (0, 0x3080)],
                  tries=[(1, 1, 2, handlers), (0, 2, 3, handlers[:1])],
                  ranges=[(FUNCTION + 9 * n, n % 5 - 1) for n in range(40)])
    return form3(INFO, table) if form == 3 else form4(INFO, table, FUNCTION)


@FORMS
def test_damaged_tables_never_stop_the_ingest(form):
    """Any bytes give a document or a named state."""
    good, picks, seen = rich(form), random.Random(form), Counter()
    names = b'\0' * 16 + b'.?AVBase@@\0'
    assert Memory({INFO: good, 0x40000: names}).describe()['types'][0].startswith('t')
    for _ in range(4000):
        data = bytearray(good)
        for _ in range(picks.randrange(1, 4)):
            value = picks.choice((0, 1, 0x0f, 0x7f, 0x80, 0xff, picks.randrange(256)))
            data[picks.randrange(len(data))] = value
        if picks.random() < 0.2:
            del data[picks.randrange(1, len(data)):]
        memory = Memory({INFO: bytes(data), 0x40000: names[:picks.randrange(40)]})
        try:
            found = memory.describe()
        except Unread as error:
            seen[error.reason] += 1
        else:
            seen['read'] += 1
            assert len(found['tables']) == len(found['places']) == 32 and -1 not in found['targets']
        assert memory.most <= MAX_ENTRIES * 20
    assert seen['read'] > 100 and seen['unknown' if form == 4 else 'damaged'] > 100
    assert seen.keys() <= {'read', 'unknown', 'damaged', 'limit'}


def shared_handlers(form: int) -> bytes:
    """Each of 16,383 `try` blocks names the same 16,383 handlers."""
    count = MAX_ENTRIES - 1
    if form == 3:
        catches = INFO + 40 + 20 * count
        return (struct.pack('<7IiII', MAGIC, 0, 0, count, INFO + 40, 0, 0, 0, 0, 1)
                + struct.pack('<iiiII', 0, 0, 0, count, catches) * count
                + struct.pack('<IIiIi', 0, 0, 0, 0x3000, 0) * count)
    head = struct.pack('<BII', 0x10, INFO + 0x100, INFO + 0x100).ljust(0x100, b'\0')
    tries = number(count) + (b'\0\0\0' + struct.pack('<I', INFO + 0x20000)) * count
    return (head + tries).ljust(0x20000, b'\0') + number(count) + b'\0\x00\x30\0\0' * count


def many_states(form: int) -> bytes:
    """As many states as a table can hold, each with an address."""
    table = Table(actions=[(state - 1, 0x3000) for state in range(MAX_ENTRIES - 1)], ranges=[(FUNCTION, 0)])
    return form3(INFO, table) if form == 3 else form4(INFO, table, FUNCTION)


@FORMS
@pytest.mark.parametrize('make', [shared_handlers, many_states], ids=['handlers', 'states'])
def test_a_hostile_table_takes_bounded_time(form, make, monkeypatch):
    """20,000 functions have a FuncInfo each, and all of these lead to the same table. The time follows the
    limit for one image, which is a sixteenth here to save time."""
    assert cxxeh.MAX_WORK == 1 << 23
    monkeypatch.setattr(cxxeh, 'MAX_WORK', 1 << 19)
    data = make(form)
    heads = {0x800000 + 64 * n: data[:40 if form == 3 else 24] for n in range(20000)}
    memory = Memory({INFO: data, 0x800000: b''.join(head.ljust(64, b'\0') for head in heads.values())})
    start, seen = perf_counter(), Counter()
    for rva in heads:
        try:
            memory.describe(rva)
            seen['read'] += 1
        except Unread as error:
            seen[error.reason] += 1
    assert seen['limit'] > 19900 and perf_counter() - start < 10




@FORMS
def test_the_parts_of_a_function_are_not_searched_one_by_one(form):
    """A function can have a million chained parts. The places in its tables were looked for in each."""
    parts, ranges = 200_000, MAX_ENTRIES - 1
    spans = [(FUNCTION + 0x40 * n, FUNCTION + 0x40 * n + 8) for n in range(parts)]
    table = Table(ranges=[(FUNCTION + 0x40 * 12 * n + 4, 0) for n in range(ranges)], tries=[
        (0, 0, 0, [Catch(0x3000, resumes=(0x40 * 250,) if form == 4 else ())] * 10_000)],
        actions=[(-1, 0)])
    data = 1 << 24
    content = form3(data, table) if form == 3 else form4(data, table, FUNCTION)
    memory = Memory({data: content}, data=data, top=1 << 26)
    start = perf_counter()
    found, _parts = memory.tables.describe(data, spans, FUNCTION)
    assert found['targets'] == [0x3000] and perf_counter() - start < 5


def test_every_cleanup_that_is_looked_at_counts(monkeypatch):
    """Eight unwind maps with 16,383 cleanups each are more than are remembered. Looking at the code of one
    takes about as long as reading ten entries."""
    monkeypatch.setattr(cxxeh, 'MAX_WORK', 1 << 19)
    states, data = MAX_ENTRIES - 1, 1 << 23
    maps = b''.join(struct.pack('<iI', -1, 0x3000 + 4 * n) for n in range(8 * states))
    heads = b''.join(struct.pack('<7IiII', MAGIC, states, data + 8 * states * (n % 8), 0, 0, 0, 0, 0, 0, 1)
                     for n in range(1000))
    memory, seen = Memory({data: maps, data + len(maps): heads}, data=data), Counter()
    for n in range(1000):
        with pytest.raises(Unread) as error:
            memory.describe(data + len(maps) + 40 * n)          # more targets than a document lists
        seen[error.value.reason] += 1
    assert seen == {'limit': 1000} and memory.count < cxxeh.MAX_WORK // 8


def answers(ask) -> int:
    """How often `ask` gets an answer before the limit of the image, at most 1,000 times."""
    for count in range(1000):
        try:
            ask()
        except Unread as error:
            assert error.reason == 'limit'
            return count
    return 1000


def test_functions_that_share_a_table_count_for_what_they_take_from_it(monkeypatch):
    """A form 3 table is read once, and each of its functions gets the list of all handlers or targets."""
    monkeypatch.setattr(cxxeh, 'MAX_WORK', 1 << 19)
    handlers = Table(actions=[(-1, 0)], tries=[(0, 0, 0, [Catch(0x3000)] * 16_000)] * 4,
                     ranges=[(FUNCTION, 0)])
    memory = Memory({INFO: form3(INFO, handlers)})
    assert 1 <= answers(lambda: memory.tables.catches(INFO, [(FUNCTION, FUNCTION + 8)], FUNCTION)) < 10
    cleanups = Table(actions=[(-1, 0x3000 + 4 * n) for n in range(cxxeh.MAX_LISTED)], ranges=[(FUNCTION, 0)])
    memory = Memory({INFO: form3(INFO, cleanups)})
    assert 400 < answers(memory.describe) < 600


def test_a_damaged_table_costs_its_functions_one_reading():
    """A function with 500 handlers and one wrong byte in its table took the whole limit of the image, which
    left the functions behind it without a comparison."""
    bad = Table(actions=[(-1, 0)] * 16_000 + [(16_001, 0)], ranges=[(FUNCTION, 0)])  # after a missing state
    good = Table(actions=[(-1, 0x3000)], ranges=[(FUNCTION, 0)])
    memory = Memory({INFO: form3(INFO, bad), INFO << 4: form3(INFO << 4, good)})
    for _ in range(1000):
        with pytest.raises(Unread) as error:
            memory.describe()
        assert error.value.reason == 'damaged'
    assert memory.describe(INFO << 4)['targets'] == [0x3000]
