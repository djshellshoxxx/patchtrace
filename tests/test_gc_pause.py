"""The save builds every record of the project anew: the cyclic garbage collector waits for it, and only for that."""
from __future__ import annotations

import gc
import subprocess
import sys
import weakref

import pytest

from patchtrace import gc_pause, persistence
from patchtrace.gc_pause import gc_paused
from patchtrace.service import ProjectService


@pytest.fixture(params=[True, False], ids=['on', 'off'])
def collector(request):
    """The collector as the caller left it."""
    before = gc.isenabled()
    (gc.enable if request.param else gc.disable)()
    yield request.param
    (gc.enable if before else gc.disable)()


@pytest.mark.parametrize('failure', [None, ValueError, KeyboardInterrupt])
def test_a_save_pauses_the_collector_and_leaves_it_as_it_was(tmp_path, monkeypatch, collector, failure):
    seen = []
    with ProjectService.sample(tmp_path / 'case') as service:
        original = persistence.validate_project

        def observed(project):
            seen.append(gc.isenabled())
            if failure is not None:
                raise failure('authored')
            return original(project)
        with monkeypatch.context() as patch:
            patch.setattr(persistence, 'validate_project', observed)
            if failure is None:
                service.store.save(service.project)
            else:
                with pytest.raises(failure):
                    service.store.save(service.project)
        assert seen == [False] and gc.isenabled() is collector


# ---- what the work leaves behind ------------------------------------------------------------------------------------

class Node:
    """A tracked object that can be part of a cycle."""


@pytest.fixture
def thawed(monkeypatch):
    """The objects of the collected suite are frozen (conftest), and the pause leaves frozen objects alone."""
    monkeypatch.setattr(gc_pause, 'IMMORTAL', gc.get_freeze_count() + 100_000)
    monkeypatch.setitem(gc_pause._STATE, 'size', 0)  # an earlier test may have left the size of a smaller program
    before = gc.isenabled()
    gc.enable()
    yield
    gc.collect()
    gc.freeze()
    (gc.enable if before else gc.disable)()


def test_the_objects_of_the_work_are_not_walked_when_it_ends(thawed):
    """300,000 records set off three collections in a row, 1 to 2 s in a window with a project of 10,000 pairs."""
    walked = []

    def note(phase, info):
        if phase == 'stop':
            walked.append(info['generation'])
    gc.callbacks.append(note)
    try:
        with gc_paused():
            held = [Node() for _ in range(50_000)]
        after = [Node() for _ in range(gc.get_threshold()[0] - 100)]
    finally:
        gc.callbacks.remove(note)
    assert walked == [] and len(held) == 50_000 and after
    oldest = {id(item) for item in gc.get_objects(generation=2) if type(item) is Node}
    assert {id(item) for item in held} <= oldest


def test_a_cycle_that_the_work_left_is_collected_later(thawed):
    with gc_paused():
        first, second = Node(), Node()
        first.other, second.other = second, first
        gone = weakref.ref(first)
        del first, second
    assert gone() is not None
    gc.collect()
    assert gone() is None


PROGRAM = """
import gc, weakref
from patchtrace.gc_pause import gc_paused

class Node:
    pass

program, records, left, most, full = [Node() for _ in range(100_000)], None, [], 0, []
gc.collect()
gc.callbacks.append(lambda phase, info: full.append(1) if phase == 'stop' and info['generation'] == 2 else None)
for _ in range(60):
    with gc_paused():
        %s
    most = max(most, sum(node() is not None for node in left))
print(most, len(full))
"""


def in_a_program(work: str) -> tuple[int, int]:
    """60 pauses, each with this work, in a program of its own with 100,000 objects, none of them frozen: (the most
    pieces of left work that were alive at once, full collections)."""
    done = subprocess.run([sys.executable, '-c', PROGRAM % work.replace('\n', '\n        ')], capture_output=True,
                          text=True, check=True, timeout=60)
    most, full = map(int, done.stdout.split())
    return most, full


def test_the_cycles_that_paused_work_leaves_do_not_pile_up():
    """The collector does not count what a pause puts among the oldest objects, and a pause sets its counters back: 60
    pieces of 40,000 records stayed in memory, and in a window every save and every panel would add one."""
    most, full = in_a_program('''first, second = Node(), Node()
first.other, second.other = second, first
first.records = [Node() for _ in range(40_000)]
left.append(weakref.ref(first))
del first, second''')
    assert most <= 8 and full >= 6  # about four of them are as large as the program


def test_paused_work_that_leaves_nothing_sets_off_no_full_collection():
    """An edit builds the project anew, and the earlier one is still there when the pause ends."""
    assert in_a_program('earlier, records = records, [Node() for _ in range(100_000)]') == (0, 0)


def test_objects_that_somebody_froze_stay_frozen():
    assert gc.get_freeze_count() > gc_pause.IMMORTAL  # the suite's own
    before = gc.get_freeze_count()
    with gc_paused():
        pass
    assert gc.get_freeze_count() == before
