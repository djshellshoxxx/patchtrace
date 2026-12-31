"""What the look at the tables of all functions may cost (SPEC-31 03 s12.10, Bounds).

Where a table ends depends on the tables of the other functions, so ingest decides it after the last one. Thousands
of functions can name one array."""

from __future__ import annotations

import struct
import threading

import pytest
from test_unified_switch_gaps import LOAD
from test_unified_switch_parts import unwind
from test_unified_switch_tables import NAMES, READERS, TAIL
from test_unified_uncovered_code import DATA_RVA, TEXT, Side, compare
from unified_facts_builder import BASE, assemble, function

from patchtrace.unified.ir import ingest as ingest_module
from patchtrace.unified.ir import switches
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


def test_the_last_look_can_be_cancelled(tmp_path, monkeypatch):
    store, cancel = ingest_module._store_switches, threading.Event()

    def cancelled(connection, tables, pe, _budget):
        cancel.set()
        store(connection, tables, pe, Budget(cancel=cancel, check_every=1))

    monkeypatch.setattr(ingest_module, '_store_switches', cancelled)
    with pytest.raises(BudgetExhausted):
        image(tmp_path, 0)
