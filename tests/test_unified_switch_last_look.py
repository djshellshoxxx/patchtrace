"""What the look at the tables of all functions may cost (SPEC-31 03 s12.10, Bounds).

Where a table ends depends on the tables of the other functions, so ingest decides it after the last one. Thousands
of functions can name one array."""

from __future__ import annotations

import sqlite3
import struct
import threading
from types import SimpleNamespace

import pytest
from test_unified_switch_gaps import LOAD
from test_unified_switch_parts import unwind
from test_unified_switch_tables import NAMES, READERS, TAIL
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import BASE, assemble, function

from patchtrace.unified.ir import ingest as ingest_module
from patchtrace.unified.ir import switches
from patchtrace.unified.ir.parts import Parts
from patchtrace.unified.limits import Budget, BudgetExhausted

SECOND = TEXT + 0x400


def image(tmp_path, stamp: int) -> Side:
    """Two functions with a `goto *labels[i]` each. The tables stand one behind the other."""
    first = [*LOAD, ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    second = [('lea_g', 'RBX', DATA_RVA + 32), ('switch_mem', 'RBX', 'RCX', NAMES), *TAIL]
    tables = [assemble(rva, code, {})[1][name] for rva, code in ((TEXT, first), (SECOND, second)) for name in NAMES]
    return Side(
        tmp_path, f'side{stamp}', first, b'', stamp=stamp, others=(*READERS, function(SECOND, second, name='second', sym={})),
        entries=((len(READERS), unwind(4, '0442')),), data=struct.pack('<8Q', *(BASE + rva for rva in tables)),
    )  # fmt: skip


def limit_the_last_look(monkeypatch, units: int) -> None:
    store = ingest_module._store_switches

    def limited(*args):
        with monkeypatch.context() as patch:
            patch.setattr(switches, 'MAX_IMAGE_WORK', units)
            store(*args)

    monkeypatch.setattr(ingest_module, '_store_switches', limited)


def test_twice_the_functions_cost_twice_the_work():
    """Each of them looked at the tables of all others, 218 s for 32,000 functions."""
    units = []
    for count in (2000, 4000):
        spent: list[int] = []
        tables = {(DATA_RVA + 8 * (function % 4), function, switches.ADDRESSES) for function in range(count)}
        known = switches.Tables(tables, lambda one, other: False, spent.append)
        for number in range(count):
            end = switches.End(DATA_RVA + 8 * (number % 4), 8, 4, 0, 5, 4, 4, 4, switches.ADDRESSES)
            known.settle(end, number, False)
        units.append(sum(spent))
    assert units[1] <= 2.1 * units[0] < 200 * 4000


def test_tables_that_the_last_look_cannot_reach_are_not_known(tmp_path, monkeypatch):
    limit_the_last_look(monkeypatch, 1)
    old, new = (image(tmp_path, stamp) for stamp in (0, 1))
    facts = compare(tmp_path, old, new).facts
    assert facts.proof is None and 'switch-not-compared' in facts.limits_hit
    assert any(text.startswith('jump-tables') for text in old.reader.manifest.warnings)


@pytest.mark.parametrize(('units', 'known'), [(30_000, True), (10_000, False), (3000, False), (1, False)])
def test_the_labels_that_many_parts_share_are_counted(tmp_path, monkeypatch, units, known):
    """60 functions in one range of the `.pdata` name the same array, and each has a jump. So each gets the labels of all
    others, and 100 times as many functions would store 10,000 times as many cases."""
    limit_the_last_look(monkeypatch, units)
    begin, count = TEXT + 0x240, 60
    others = [
        function(begin + 16 * number, [('lea_g', 'RBX', DATA_RVA), ('switch_jmp', 'RAX', ())], name=f'f{number}', sym={})
        for number in range(count)
    ]
    labels = struct.pack('<4Q', *(BASE + assemble(TEXT, TAIL, {})[1][name] for name in NAMES))
    built = Side(tmp_path, 'side', TAIL, b'', others=(*READERS, *others), data=labels, end=begin + 16 * count)
    for number in range(count):
        found = built.reader.blocks(3 + number)[0].labels
        assert len(found) == count and all(map(len, found)) if known else () in found


def test_every_part_that_is_asked_about_is_counted():
    """100 functions in one range of the `.pdata` name labels, and 100 other ones without a jump are parts of it."""
    home, others = TEXT, [TEXT + 0x1000 * number for number in range(1, 101)]
    parts = Parts(lambda rva: rva if rva in others else home, lambda _home: None)
    parts.links[home] = set(others)
    asked, spent, related = [], [], parts.related
    parts.related = lambda *pair: asked.append(pair) or related(*pair)
    tables = SimpleNamespace(parts=parts, rva_to_fid={home + number: number for number in range(100)}, jumping={})
    connection = sqlite3.connect(':memory:')
    connection.execute('CREATE TABLE bb (fid INTEGER, ord INTEGER, rva INTEGER)')
    connection.executemany('INSERT INTO bb VALUES (?,0,?)', [(number, home + number) for number in range(100)])
    end = switches.End(DATA_RVA, 8, 1, 0, 5, 0, 0)
    named = {number: [(end, [0])] for number in range(100)}
    assert ingest_module._labels_of_parts(connection, tables, named, {}, spent.append) == {}
    assert len(asked) == 100 * 101 <= sum(spent)


def test_the_last_look_can_be_cancelled(tmp_path, monkeypatch):
    store, cancel = ingest_module._store_switches, threading.Event()

    def cancelled(connection, tables, pe, _budget):
        cancel.set()
        store(connection, tables, pe, Budget(cancel=cancel, check_every=1))

    monkeypatch.setattr(ingest_module, '_store_switches', cancelled)
    with pytest.raises(BudgetExhausted):
        image(tmp_path, 0)
