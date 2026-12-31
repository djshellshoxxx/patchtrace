"""The handler of an exception table when it is a jump to an import (SPEC-31 03 s12.6, 05 s2.5).

cl.exe and lld-link leave `jmp [__imp___C_specific_handler]` in the image, and only the unwind records name it. The
real Ghidra 12.0.4 makes no function of it: in a zlib DLL of cl 19.44 none of the 305 functions is the handler of its
four functions with `__try`. No row could say that two of these are the same, so no such function had a proof. The
records here are hand-built after that."""
from __future__ import annotations

import dataclasses
import json
import struct

import pytest
from test_unified_uncovered_code import CODES, DATA_RVA, HANDLER, IAT, TEXT, Side, compare, scope_unwind
from unified_facts_builder import function

from patchtrace.unified.facts.datamap import TargetMap
from patchtrace.unified.facts.eh import eh_state
from patchtrace.unified.facts.fnview import load_view
from patchtrace.unified.limits import UnifiedError

HANDLERS = {'vcruntime140.dll': ['__C_specific_handler', '__CxxFrameHandler3']}
BODY = [('push', 'RBP'), ('sub_rsp', 0x20), ('lea_rsp', 'RBP', 0x20), ('call', TEXT + 0x200), ('inc', 'EAX'),
        ('add_rsp', 0x20), ('pop', 'RBP'), ('ret',)]


def through(slot: int, *, at: int = HANDLER, prefix: bytes = b'') -> bytes:
    """`jmp [slot]` at the RVA `at`."""
    size = len(prefix) + 6
    return prefix + b'\xff\x25' + struct.pack('<i', slot - at - size)


def jump(target: int, at: int = HANDLER) -> bytes:
    return b'\xe9' + struct.pack('<i', target - at - 5)


def side(tmp_path, label: str, stub: bytes, *, begin: int = TEXT, imports=HANDLERS, handler: int = HANDLER,
         data: bytes = b'') -> Side:
    callee = function(TEXT + 0x200, [('mov_ri', 'EAX', 7), ('add_rr64', 'RAX', 'RCX'), ('xor_rr', 'ECX', 'ECX'), ('inc', 'EAX'),
                                     ('inc', 'ECX'), ('add_ri', 'EAX', 3), ('ret',)], name='callee', sym={})
    unwind = scope_unwind(begin, [(0x0a, 0x0f, 1, 0x11)], CODES)
    assert unwind.count(struct.pack('<I', HANDLER)) == 1
    unwind = unwind.replace(struct.pack('<I', HANDLER), struct.pack('<I', handler))
    return Side(tmp_path, label, BODY, b'', begin=begin, unwind=unwind, data=data,
                imports=imports, others=(callee,), stub=stub, stamp=1 if label == 'old' else 2)


@pytest.mark.parametrize('stub', [
    through(IAT), through(IAT, prefix=b'\x48'),
    jump(HANDLER + 5) + through(IAT, at=HANDLER + 5),                           # /INCREMENTAL jumps to the stub
])
def test_an_unchanged_function_with_an_imported_handler_has_a_proof(tmp_path, stub):
    old, new = side(tmp_path, 'old', stub), side(tmp_path, 'new', stub, begin=TEXT + 0x20)
    assert HANDLER not in old.reader.functions.rva
    assert old.eh['handler_import'] == new.eh['handler_import']
    r = compare(tmp_path, old, new)
    assert (r.facts.eh, r.facts.verdict) == ('equal', 'cosmetic') and r.facts.proof is not None


def test_another_imported_handler_is_a_change(tmp_path):
    old, new = side(tmp_path, 'old', through(IAT)), side(tmp_path, 'new', through(IAT + 8))
    r = compare(tmp_path, old, new)
    assert r.facts.eh == 'differs' and r.facts.proof is None and 'eh' in r.row.change_classes


@pytest.mark.parametrize('stub', [
    through(IAT + 0x100),                                                       # a slot of no import
    b'\x90' * 4 + through(IAT, at=HANDLER + 4),                                 # code in front of the jump
    b'\xeb\xfe',
    jump(-0x7000), through(-0x7000), jump(0x7fffff00),                          # places outside the image
    b'\xe9\x00', b'\xff',                                                       # cut off
    jump(HANDLER),                                                              # a circle
    b''.join(jump(HANDLER + 5 * n + 5, HANDLER + 5 * n) for n in range(40)) + through(IAT, at=HANDLER + 200),
])
def test_a_handler_that_leads_to_no_import_is_not_named(tmp_path, stub):
    old, new = side(tmp_path, 'old', stub), side(tmp_path, 'new', stub, begin=TEXT + 0x20)
    assert 'handler_import' not in old.eh
    r = compare(tmp_path, old, new)
    assert r.facts.eh == 'unavailable' and r.facts.proof is None and 'eh-handler' in r.facts.limits_hit


@pytest.mark.parametrize('direct', [True, False])
def test_a_jump_in_a_section_without_code_is_no_handler(tmp_path, direct):
    """Nothing can run there, so the bytes of the jump say nothing about what the handler does."""
    there = DATA_RVA
    old = side(tmp_path, 'old', through(IAT))
    new = side(tmp_path, 'new', through(IAT) if direct else jump(there), handler=there if direct else HANDLER,
               data=through(IAT, at=there))
    assert not new.tables.may_run(there) and 'handler_import' in old.eh and 'handler_import' not in new.eh
    r = compare(tmp_path, old, new)
    assert r.facts.eh == 'unavailable' and r.facts.proof is None and 'eh-handler' in r.facts.limits_hit


@pytest.mark.parametrize(('older', 'newer'), [
    ({'a.dll': ['x']}, {'b.dll': ['x']}),                                       # one name in two DLLs
    ({'a.dll': [5]}, {'a.dll': [6]}),
    ({'a.dll!x': ['y']}, {'a.dll': ['x!y']}),                                   # both would be a.dll!x!y
    ({'a.dll': [5]}, {'a.dll': ['#5']}),                                        # both would be a.dll!#5
])
def test_two_imports_are_never_one_handler(tmp_path, older, newer):
    old, new = side(tmp_path, 'old', through(IAT), imports=older), side(tmp_path, 'new', through(IAT), imports=newer)
    assert old.tables.import_slots() != new.tables.import_slots()
    r = compare(tmp_path, old, new)
    assert r.facts.eh != 'equal' and r.facts.proof is None


def test_one_ordinal_of_one_dll_is_the_same_handler(tmp_path):
    old, new = (side(tmp_path, label, through(IAT), imports={dll: [5]}) for label, dll in (('old', 'A.dll'), ('new', 'a.DLL')))
    assert compare(tmp_path, old, new).facts.eh == 'equal'


def test_only_one_side_names_the_import(tmp_path):
    """The other handler has an equal jump, but nothing says where it leads."""
    old, new = side(tmp_path, 'old', through(IAT)), side(tmp_path, 'new', through(IAT), imports={})
    r = compare(tmp_path, old, new)
    assert r.facts.eh == 'unavailable' and r.facts.proof is None


@pytest.mark.parametrize('damage', [{'handler_import': 5}, {'handler_import': ''}, {'handler_import': None}])
def test_a_damaged_document_is_a_named_error(tmp_path, damage):
    image = side(tmp_path, 'old', through(IAT))
    view = load_view(image.reader, 'older', 0)
    targets = TargetMap(image.reader, image.reader, [(rva, rva) for rva in image.reader.functions.rva])
    assert eh_state(view, view, targets) == 'equal'
    with pytest.raises(UnifiedError) as error:
        eh_state(dataclasses.replace(view, eh=json.dumps({**image.eh, **damage})), view, targets)
    assert (error.value.code, error.value.reason) == ('PT-UNIFIED-STORE', 'ir-corrupt')
