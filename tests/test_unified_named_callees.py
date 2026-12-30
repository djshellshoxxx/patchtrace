"""SPEC-31 05 s2.7/s7, *names decide*: look-alikes that differ only in the import that they call. The switched call
itself makes the target map refute their pairs, because they also read a global, but what they name still says which is
which: the caller that was switched shows it, and nobody else does. When the wrappers themselves may have been edited,
their callers say nothing.
Hand-assembled x86-64 through the real pipeline in both directions; synthetic, never live evidence."""
from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import unified_wire_support as wire  # noqa: E402
from test_unified_followup_datamap import StubReader  # noqa: E402
from unified_facts_builder import BASE, function  # noqa: E402
from unified_s0_fixtures import make_project  # noqa: E402

from patchtrace.unified import pipeline, store  # noqa: E402
from patchtrace.unified.facts.datamap import TargetMap  # noqa: E402
from patchtrace.unified.ir.pe_tables import PeTables, Section  # noqa: E402
from patchtrace.unified.ir.reader import RefRow  # noqa: E402
from patchtrace.unified.pipeline import UnifiedOptions  # noqa: E402

CODE, DATA, STEP = 0x1600, 0x1c00, 0x40
KEYS = {name: f'user32.dll!{name}' for name in ('Copy', 'Name', 'Text', 'Real', 'Edited', 'Plain')}
MOVED = 0x40


def wrapper(rva, key):
    """It reads the global that all of them share and calls one import. `Plain` is called by other code."""
    sym = {'ready': DATA, 'slot': 0x1f00 + 8 * sorted(KEYS).index(key)}
    return function(rva, [*([('inc', 'ECX')] if key == 'Plain' else ()), ('load_g', 'EAX', 'ready'), ('test_rr', 'EAX', 'EAX'), ('jcc', 'Z', 'end'),
                          ('mov_rr', 'ECX', 'EDX'), ('call_iat', 'slot', KEYS[key]), ('label', 'end'), ('ret',)],
                    name=f'FUN_{BASE + rva:x}', name_src='DEFAULT', sym=sym)


def image(callers, wrappers, code=0):
    """`callers`: what each of them calls, by the name of the wrapper; `wrappers`: (name, import) in address order. Two
    more functions use the global."""
    sym = {name: CODE + code + STEP * i for i, (name, _key) in enumerate(wrappers)} | {'ready': DATA}
    out = [function(0x1000 + STEP * i, [
        ('mov_ri', 'EAX', 1), ('cmp_ri', 'ECX', 6 + i), ('jcc', 'A', 'd'), *(('call', name) for name in names),
        ('label', 'd'), ('mov_rr', 'EDX', 'EAX'), ('ret',)], name=f'load_{i}', sym=sym) for i, names in enumerate(callers)]
    for i, items in enumerate(([('store_g', 'ready', 'ECX')], [('load_g', 'EDX', 'ready'), ('inc', 'EDX')])):
        out.append(function(0x1500 + STEP * i, [*items, ('ret',)], name=f'uses_{i}', sym=sym))
    return [*out, *(wrapper(sym[name], key) for name, key in wrappers)], sym


@pytest.fixture
def said(tmp_path, monkeypatch):
    """`said(old, new)` -> ([what is said about calls per caller], {older wrapper: newer wrapper}); a statement is
    (class, older callee, newer callee) by name. The swapped comparison must say the same, mirrored."""
    sections = (Section('.text', 0x1000, DATA, True), Section('.data', DATA, wire.SIZE, False))
    monkeypatch.setattr(wire, 'pe_tables', lambda: PeTables(image_base=BASE, size_of_image=wire.SIZE, sections=sections))
    mirror = {'call-removed': 'call-added', 'call-added': 'call-removed'}

    def compare(name, old, new):
        service = make_project(tmp_path / name)
        try:
            for side, (functions, _sym) in (('older', old), ('newer', new)):
                wire.place(service, side, functions, scratch=tmp_path)
            pipeline.run_unified(service, UnifiedOptions(isolate=False, sources=('manual',)))
            loaded = pipeline.load_current(service, pipeline.make_plan(service, ('manual',)))
            facts = {f.row_id: f for f in store.read_facts(loaded.directory, loaded.manifest)}
            rows = {r.older[0].rva: r for r in store.read_rows(loaded.directory, loaded.manifest) if r.older and r.newer}
        finally:
            service.close()
        names = [{rva: name for name, rva in sym.items()} for _functions, sym in (old, new)]
        callers = []
        for fn in old[0]:
            if fn['name'].startswith('load_'):
                found = facts[rows[fn['rva']].row_id]
                assert rows[fn['rva']].newer[0].rva == fn['rva']
                calls = []
                for d in found.deltas:
                    texts = [None if text is None else int(text.split()[-1], 16) % BASE for text in (d.old, d.new)]
                    calls.append((d.cls, *(at if at is None else side.get(at) for side, at in zip(names, texts, strict=True))))
                assert bool(calls) == (dict(found.channels)['C4'] == 'differs') and (not calls or not found.proof)
                callers.append(sorted(calls, key=repr))
        return callers, {names[0][o]: names[1][r.newer[0].rva] for o, r in rows.items() if names[0].get(o, 'ready') != 'ready'}

    def run(old, new):
        there, pairs = compare('there', old, new)
        back, pairs_back = compare('back', new, old)
        assert pairs == {o: n for n, o in pairs_back.items()}
        assert there == [sorted(((mirror.get(cls, cls), o, n) for cls, n, o in calls), key=repr) for calls in back]
        return there, pairs
    return run


TWO = [('text', 'Text'), ('name', 'Name')]
FOUR = [('text', 'Text'), ('name', 'Name'), ('copy', 'Copy'), ('real', 'Real')]
PLAIN = ('plain', 'Plain')


@pytest.mark.parametrize('code', [0, MOVED])
@pytest.mark.parametrize('callers, switched', [
    ([['text'], ['text'], ['name']], [1]),
    ([['text']], [0]),
    ([['text'], ['text'], ['text']], [0, 1, 2]),
], ids=['one-of-three', 'the-only-caller', 'every-caller'])
def test_a_call_that_was_switched_to_the_other_wrapper_is_shown(said, callers, switched, code):
    after = [['name'] if i in switched else names for i, names in enumerate(callers)]
    found, pairs = said(image(callers, TWO), image(after, TWO, code))
    assert pairs == {'text': 'text', 'name': 'name'}
    assert found == [[('callee', 'text', 'name')] if i in switched else [] for i in range(len(callers))]


@pytest.mark.parametrize('code', [0, MOVED])
def test_the_calls_of_other_wrappers_beside_the_switched_one_are_not_called_changed(said, code):
    """Every wrapper has the same masked bytes, so each could be any other one: only the names tell that `copy` and
    `real` are still called."""
    users = [['text'], ['name'], ['copy'], ['real']]
    found, pairs = said(image([['copy', 'real', 'text'], *users], FOUR), image([['copy', 'real', 'name'], *users], FOUR, code))
    assert pairs == {name: name for name, _key in FOUR}
    assert found == [[('callee', 'text', 'name')], [], [], [], []]


@pytest.mark.parametrize('kept', [True, False], ids=['kept', 'dropped'])
def test_a_wrapper_that_is_still_called_is_not_called_removed(said, kept):
    """`plain` has other code, so nothing is open about it: the wrapper that it replaced is the one that is gone. The
    row of `real` maps nothing here, because the compiler put it behind `copy`, but it is a better sign than none:
    also when the newer build has no wrapper any more that names what `text` did."""
    users = [['name'], ['copy'], ['copy'], ['real'], ['real']]
    order = [*([FOUR[0]] if kept else ()), FOUR[2], FOUR[1], FOUR[3], PLAIN]
    found, pairs = said(image([['text', 'real'], *users], [*FOUR[:2], FOUR[3], FOUR[2], PLAIN]),
                        image([['plain', 'real'], *users], order, MOVED))
    assert pairs == {name: name for name in ('text', 'name', 'copy', 'real', 'plain') if kept or name != 'text'}
    assert found == [[('callee', 'text', 'plain')], [], [], [], [], []]


@pytest.mark.parametrize('callers, switched, shown', [
    ([['text'], ['text'], ['name']], 1, True),
    ([['text'], ['text']], 1, True),
    ([['text'], ['name']], 0, True),
    ([['text'], ['copy']], 0, False),
], ids=['both-are-called-by-others', 'the-older-one-is', 'the-newer-one-is', 'neither-is'])
def test_the_other_callers_decide_when_the_wrappers_changed_places(said, callers, switched, shown):
    """The compiler may order functions anew. Then only the other callers tell a switched call from wrappers that
    exchanged their imports, and without them nothing is said."""
    after = [['name'] if i == switched else names for i, names in enumerate(callers)]
    found, _pairs = said(image(callers, FOUR[:3]), image(after, FOUR[2::-1], MOVED))
    assert found == [[('callee', 'text', 'name')] if shown and i == switched else [] for i in range(len(callers))]


@pytest.mark.parametrize('code', [0, MOVED])
@pytest.mark.parametrize('wrappers', [
    [('text', 'Name'), ('name', 'Name')],
    [('text', 'Name')],
    [('text', 'Edited'), ('name', 'Name')],
    [('text', 'Name'), ('name', 'Text')],
], ids=['edited-like-the-other', 'the-other-one-is-gone', 'edited-to-something-new', 'exchanged'])
def test_the_callers_of_a_wrapper_that_was_edited_say_nothing(said, wrappers, code):
    """Nobody touched the callers. A wrapper that names now what the other one named is no evidence that they call
    another function."""
    callers = [['text'], ['text'], ['name'], ['name']]
    after = callers if len(wrappers) == 2 else [['text']] * 4
    found, _pairs = said(image(callers, TWO), image(after, wrappers, code))
    assert found[:2] == [[], []]
    if len(wrappers) == 2:
        assert found[2:] == [[], []]


@pytest.mark.parametrize('keys', [('Name', 'Copy', 'Text'), ('Name', 'Copy', 'Edited'), ('Name', 'Copy')],
                         ids=['round', 'and-the-last-is-new', 'and-the-last-is-gone'])
@pytest.mark.parametrize('code', [0, MOVED])
def test_the_callers_say_nothing_when_each_wrapper_names_what_the_next_one_did(said, keys, code):
    """Nobody touched the callers of the first two. The names stand in the same order as before, but `name` stands
    where it stood among the look-alikes, so a caller of it need not have changed."""
    callers = [['text'], ['name'], ['copy' if len(keys) == 3 else 'text']]
    wrappers = [(name, key) for (name, _key), key in zip(FOUR, keys, strict=False)]
    found, _pairs = said(image([['text'], ['name'], ['copy']], FOUR[:3]), image(callers, wrappers, code))
    assert found[:2] == [[], []] and (len(keys) == 2 or not found[2])


# --- the target map alone ------------------------------------------------------------------------------------------


def reader(rows):
    """The functions of one image in address order, for a `TargetMap`."""
    rows = sorted(rows, key=lambda row: row['rva'])
    out = StubReader(rows)
    out.functions.rva = [row['rva'] for row in rows]
    return out


def test_names_decide_the_same_in_both_directions():
    """A-30, p11: older against newer mirrors newer against older, whatever the functions name and wherever they
    stand."""
    seen = set()
    for seed in range(300):
        rng = random.Random(f'names:{seed}')
        count = rng.randrange(2, 6)
        sides, places = [], []
        for base in (0x5000, 0x6000):
            names = [rng.choice(('a', 'b', 'c', 'd', 'e')) for _ in range(count)]
            rows = [{'rva': base + 0x40 * i, 'h1': 7, 'h0': base + i, 'kind': 0, 'size': 0x20, 'refs': [
                RefRow(0, 0, 'data', 0x9000, None), RefRow(1, 0, 'import', None, f'k!{name}')]}
                for i, name in enumerate(names)]
            sides.append(rows)
            places.append([row['rva'] for row in rows])
        callers = [0x1000 + 0x40 * i for i in range(rng.randrange(1, 6))]
        for i, rva in enumerate(callers):
            for rows, called in zip(sides, places, strict=True):
                rows.append({'rva': rva, 'h1': 100 + i, 'h0': 100 + i, 'kind': 0, 'size': 0x20,
                             'refs': [RefRow(0, 0, 'code', rng.choice(called), None)]})
        pairs = dict(zip(places[0], rng.sample(places[1], count), strict=True)) if rng.random() < 0.8 else {}
        rows = [*pairs.items(), *((c, c) for c in callers)]
        forward = TargetMap(reader(sides[0]), reader(sides[1]), rows, call_pairs=dict.fromkeys(pairs.items()))
        mirror = TargetMap(reader(sides[1]), reader(sides[0]), [(n, o) for o, n in rows],
                           call_pairs=dict.fromkeys((n, o) for o, n in pairs.items()))
        for voter in [None, *((c, c) for c in callers)]:
            for t in places[0]:
                for u in places[1]:
                    apart = forward.names_tell_apart(t, u, voter)
                    assert apart == mirror.names_tell_apart(u, t, voter), (seed, t, u, voter)
                    seen.add(apart)
    assert seen == {True, False}
