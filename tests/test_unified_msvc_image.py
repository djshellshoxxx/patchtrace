"""The forms of the images of the compiler check (tools/unified/msvc_image.py) on bytes that are put together here."""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from patchtrace.unified.ir.pe_tables import Primary, Section  # noqa: E402
from tools.unified import msvc_build, msvc_image  # noqa: E402
from tools.unified.msvc_listing import Table  # noqa: E402

CODE, DATA = 0x1000, 0x3000
SECTIONS = (Section('.text', CODE, CODE + 0x200, True), Section('.rdata', DATA, DATA + 0x200, False))
SLOTS = {DATA + 0x40: 'vcruntime140_1.dll!__CxxFrameHandler4', DATA + 0x48: 'vcruntime140.dll!__CxxFrameHandler3'}
PLACES = (0x1020, 0x1030, 0x1028, 0x1020)


def image(*parts: tuple[int, bytes], primaries=(), **symbols: int) -> msvc_image.Image:
    memory = {section.start: bytearray(section.end - section.start) for section in SECTIONS}
    for rva, data in parts:
        start = CODE if rva < DATA else DATA
        memory[start][rva - start:rva - start + len(data)] = data

    def read(rva: int, length: int) -> bytes:
        return next((bytes(data[rva - start:][:length]) for start, data in memory.items()
                     if start <= rva < start + len(data)), b'')
    return msvc_image.Image(read, SECTIONS, SLOTS, {primary.begin: primary for primary in primaries}, symbols)


def jump(at: int, to: int, code: bytes = b'\xe9') -> tuple[int, bytes]:
    return at, code + struct.pack('<i', to - at - len(code) - 4)


def words(*values: int) -> bytes:
    return struct.pack(f'<{len(values)}I', *(value & 0xffffffff for value in values))


def test_where_a_table_lies():
    table = Table(CODE + 0x80, PLACES, PLACES, None)
    behind, apart = image((CODE + 0x80, words(*PLACES))), image((DATA + 0x20, words(*PLACES)))
    clang = image((DATA + 0x24, words(*(place - DATA - 0x24 for place in PLACES))))
    assert behind.find(table) == CODE + 0x80 and behind.find(table._replace(at=None)) is None
    assert apart.find(table._replace(at=None)) == apart.find(table) == DATA + 0x20
    assert clang.find(table._replace(at=None)) == DATA + 0x24
    for given, form in ((behind, 'tables-in-code'), (apart, 'tables-in-data'), (clang, 'tables-in-data')):
        found = {each: msvc_image.form_of(each, given, [table], ())[0] for each in ('tables-in-code', 'tables-in-data')}
        assert found == {'tables-in-code': False, 'tables-in-data': False, form: True}
    # cl puts the table right behind the bytes that select its entries, at any address (/jumptablerdata)
    assert image((DATA + 0x22, words(*PLACES))).find(table._replace(at=None)) == DATA + 0x22
    # one other entry is another table
    assert image((DATA + 0x20, words(*PLACES[:3], 0x1030))).find(table) is None


def test_a_call_through_the_dispatch_slot():
    slot, names = DATA + 0x60, ('call_pointer_same', 'call_text_same')
    symbols = {'call_pointer_same': CODE, 'call_text_same': CODE + 0x40, msvc_image.DISPATCH: slot}
    functions = (Primary(CODE, CODE + 0x20, 0), Primary(CODE + 0x40, CODE + 0x60, 0))
    for code, at, ok in ((b'\xff\x15', CODE + 8, True), (b'\x48\xff\x25', CODE + 8, True),
                         (b'\xff\x15', CODE + 0x48, False),             # of a function that has no such form
                         (b'\xe8', CODE + 8, False)):
        built = image(jump(at, slot, code), primaries=functions, **symbols)
        assert msvc_image.form_of('guard-calls', built, (), names)[0] is ok
    other = image(jump(CODE + 8, DATA + 0x68, b'\xff\x15'), primaries=functions, **symbols)
    assert not msvc_image.form_of('guard-calls', other, (), names)[0]
    assert not msvc_image.form_of('guard-calls', other, (), names[1:])[0]       # no form to look at is no form


def test_the_table_of_an_incremental_link():
    names = {'a': CODE + 0x100, 'b': CODE + 0x110, 'c': CODE + 0x120}
    chain = image(*(jump(CODE + 5 + 5 * at, to) for at, to in enumerate((names['a'], CODE + 0x180, names['b']))),
                  **names)
    assert chain.linked(names) == {'a', 'b'}
    assert msvc_image.form_of('link-table', chain, (), tuple(names)) == (
        True, '2 of 3 functions have a jump in such a table')
    # jumps of a function to others at its end are no table
    apart = image(jump(CODE + 0x105, names['b']), jump(CODE + 0x115, names['c']), **names)
    assert apart.linked(names) == set() and not msvc_image.form_of('link-table', apart, (), tuple(names))[0]


def unwound(info: bytes, slot: int, *more: tuple[int, bytes]) -> msvc_image.Image:
    """`cpp_cleanup_same` with three unwind codes and a handler that jumps through an import slot."""
    unwind, handler, tables = DATA + 0x80, CODE + 0x100, DATA + 0xc0
    return image((unwind, bytes((0x19, 4, 3, 0)) + bytes(8) + words(handler, tables)), jump(handler, slot, b'\xff\x25'),
                 (tables, info), *more, primaries=(Primary(CODE, CODE + 0x20, unwind),), cpp_cleanup_same=CODE)


def form_3(flags: int, action: int) -> msvc_image.Image:
    states = DATA + 0x100
    return unwound(words(msvc_image.FUNC_INFO_3, 2, states, 0, 0, 0, 0, 0, 0, flags), DATA + 0x48,
                   (states, words(-1, 0, 0, action)))


@pytest.mark.parametrize('built, forms', [
    (form_3(1, CODE + 0x40), {'frame-handler-3', 'synchronous', 'cleanup'}),
    (form_3(0, 0), {'frame-handler-3', 'asynchronous'}),
    (unwound(b'\x28', DATA + 0x40), {'frame-handler-4', 'synchronous', 'cleanup'}),
    (unwound(b'\x08', DATA + 0x40), {'frame-handler-4', 'asynchronous', 'cleanup'}),
    (unwound(b'\x20', DATA + 0x40), {'frame-handler-4', 'synchronous'}),
    (unwound(b'\x28', DATA + 0x50), set()),                             # the import is another one
    (image(cpp_cleanup_same=CODE), set()),                              # a function without exception tables
])
def test_the_tables_of_cpp(built, forms):
    asked = ('frame-handler-3', 'frame-handler-4', 'synchronous', 'asynchronous', 'cleanup')
    assert {form for form in asked if msvc_image.form_of(form, built, (), ('cpp_cleanup_same',))[0]} == forms


def test_every_variant_asks_for_a_form_that_is_known():
    for variant in msvc_build.VARIANTS:
        assert variant.forms and (variant.clang is None or variant.clang_forms), variant.name
        for form in (*variant.forms, *variant.clang_forms):
            assert msvc_image.form_of(form, image(), (), ())[0] is False        # and an empty image has none
    with pytest.raises(ValueError, match='no such form'):
        msvc_image.form_of('other', image(), (), ())
