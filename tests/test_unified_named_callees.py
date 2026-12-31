"""SPEC-31 05 s2.7/s7, *names decide*: look-alikes that differ only in the import or the function that they
call, or in the string that they use. The switched call itself makes the target map refute their pairs,
because they also read a global, but what they refer to still says which is which: the caller that was
switched shows it, and nobody else does. When the wrappers themselves may have been edited, their callers say
nothing.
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
HELPERS, NAMED_BY = 0x1900, ('import', 'string', 'function', 'small-function', 'thunk', 'stub')
LOOSE = ('string', 'small-function', 'thunk')        # the ladder may pair these wrappers crosswise


def helpers(by, code):
    """What the wrappers call apart from an import: functions with different code (a small one has too little
    of it for a row of its own), jumps to such functions, jumps to the imports, or one function that all
    strings go to."""
    sym, out = {'ready': DATA}, []
    for i, key in enumerate(sorted(KEYS)):
        at, slot = HELPERS + code + 0x20 * i, 0x1f00 + 8 * i
        size = 1 if by == 'small-function' else 5 + i
        body = [('mov_ri', 'EAX', 9 + i), *[('inc', 'EAX')] * size, ('ret',)]
        sym |= {f'slot_{key}': slot, f'text_{key}': 0x1e00 + 0x20 * i, f'help_{key}': at,
                'emit': HELPERS + code}
        if by == 'stub':
            out.append(function(at, [('jmp_iat', slot, KEYS[key])], name=key, kind='thunk',
                                imp={'dll': 'user32.dll', 'name': key, 'ordinal': None}))
        elif by == 'string' and not i or by in ('function', 'small-function', 'thunk'):
            out.append(function(at, body, name=f'FUN_{BASE + at:x}', name_src='DEFAULT'))
        if by == 'thunk':
            jump = sym[f'help_{key}'] = 0x1a00 + code + 0x10 * i
            out.append(function(jump, [('tail_call', at)], name=f'FUN_{BASE + jump:x}', name_src='DEFAULT',
                                kind='thunk', thunk_target=at))
    return sorted(out, key=lambda fn: fn['rva']), sym


def wrapper(rva, key, sym, by='import'):
    """It reads the global that all of them share and names one thing: an import, a string or a function of
    the program. `Plain` is called by other code."""
    what = [('call', f'help_{key}')]
    if by == 'import':
        what = [('call_iat', f'slot_{key}', KEYS[key])]
    elif by == 'string':
        what = [('lea_g', 'RCX', f'text_{key}', f'{key} is not ready'), ('call', 'emit')]
    return function(rva, [*([('inc', 'ECX')] if key == 'Plain' else ()), ('load_g', 'EAX', 'ready'),
                          ('test_rr', 'EAX', 'EAX'), ('jcc', 'Z', 'end'),
                          ('mov_rr', 'ECX', 'EDX'), *what, ('label', 'end'), ('ret',)],
                    name=f'FUN_{BASE + rva:x}', name_src='DEFAULT', sym=sym)


def image(callers, wrappers, code=0, by='import', jumps=False):
    """`callers`: what each of them calls, by the name of the wrapper; `wrappers`: (name, what it names) in
    address order. Two more functions use the global. `jumps`: every wrapper is called through a jump, as in a
    debug build."""
    called, named = helpers(by, code)
    sym = bodies = {name: CODE + code + STEP * i for i, (name, _key) in enumerate(wrappers)}
    if jumps:
        sym = {name: 0x1b00 + code + 0x10 * i for i, name in enumerate(bodies)}
        called += [function(sym[name], [('tail_call', at)], name=f'FUN_{BASE + sym[name]:x}',
                            name_src='DEFAULT', kind='thunk', thunk_target=at) for name, at in bodies.items()]
    out = [function(0x1000 + STEP * i, [
        ('mov_ri', 'EAX', 1), ('cmp_ri', 'ECX', 6 + i), ('jcc', 'A', 'd'), *(('call', name) for name in names),
        ('label', 'd'), ('mov_rr', 'EDX', 'EAX'), ('ret',)], name=f'load_{i}', sym=sym) for i, names in enumerate(callers)]
    for i, items in enumerate(([('store_g', 'ready', 'ECX')], [('load_g', 'EDX', 'ready'), ('inc', 'EDX')])):
        out.append(function(0x1500 + STEP * i, [*items, ('ret',)], name=f'uses_{i}', sym=named))
    return [*out, *(wrapper(bodies[name], key, named, by) for name, key in wrappers), *called], sym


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
                    texts = [None if text is None else int(text.partition(' ; ')[0].split()[-1], 16) % BASE
                             for text in (d.old, d.new)]
                    calls.append((d.cls, *(at if at is None else side.get(at) for side, at in zip(names, texts, strict=True))))
                assert bool(calls) == (dict(found.channels)['C4'] == 'differs') and (not calls or not found.proof)
                callers.append(sorted(calls, key=repr))
        return callers, {names[0][o]: names[1][r.newer[0].rva] for o, r in rows.items() if o in names[0]}

    def run(old, new):
        there, pairs = compare('there', old, new)
        back, pairs_back = compare('back', new, old)
        assert pairs == {o: n for n, o in pairs_back.items()}
        assert there == [sorted(((mirror.get(cls, cls), o, n) for cls, n, o in calls), key=repr) for calls in back]
        return there, pairs
    return run


TWO = [('text', 'Text'), ('name', 'Name')]
KINDS = [('import', 0), ('import', MOVED), ('string', 0), ('function', MOVED)]
FOUR = [('text', 'Text'), ('name', 'Name'), ('copy', 'Copy'), ('real', 'Real')]
PLAIN = ('plain', 'Plain')


SWITCHED = {'one-of-three': ([['text'], ['text'], ['name']], [1]), 'the-only-caller': ([['text']], [0]),
            'every-caller': ([['text'], ['text'], ['text']], [0, 1, 2])}
WAYS = [('import', 0), ('thunk', 0), *((by, MOVED) for by in NAMED_BY)]


@pytest.mark.parametrize('by, code, case', [
    (by, code, case) for by, code in WAYS for case in SWITCHED
    if (by, case) != ('small-function', 'every-caller')])
def test_a_call_that_was_switched_to_the_other_wrapper_is_shown(said, case, code, by):
    """Not among them: every caller of wrappers of small functions. The ladder pairs `text` with `name` for
    good then (residual (1) of 2.7), and the row of the wrapper shows the change instead of its callers."""
    callers, switched = SWITCHED[case]
    after = [['name'] if i in switched else names for i, names in enumerate(callers)]
    found, pairs = said(image(callers, TWO, by=by), image(after, TWO, code, by))
    crosswise = {'text': 'name', 'name': 'text'}
    assert pairs == {'text': 'text', 'name': 'name'} or by in LOOSE and pairs == crosswise
    assert found == [[('callee', 'text', 'name')] if i in switched else [] for i in range(len(callers))]


@pytest.mark.parametrize('by, code, jumps', [
    ('import', 0, False), ('import', MOVED, True), ('string', MOVED, False), ('function', MOVED, False)])
@pytest.mark.parametrize('callers, after, wrappers, shown', [
    (['text', 'text', 'name'], ['text', 'copy', 'name'], [*TWO, FOUR[2]], [1]),
    (['text', 'text', 'name'], ['text', 'copy', 'name'], [TWO[0], FOUR[2], TWO[1]], [1]),
    (['text', 'name'], ['copy', 'name'], [*TWO, FOUR[2]], [0]),
    (['text', 'text', 'text', 'name'], ['copy', 'copy', 'text', 'name'], [*TWO, FOUR[2]], [0, 1]),
    (['text', 'text', 'name'], ['text', 'copy', 'name'], [FOUR[2], *TWO], []),
], ids=['behind-all', 'between', 'the-only-caller', 'two-of-three', 'at-the-place-of-the-other'])
def test_a_call_that_was_switched_to_an_added_wrapper_is_shown(
        said, callers, after, wrappers, shown, code, by, jumps):
    """The mirrored comparison is the call that left a wrapper which was then removed. When the added wrapper
    stands where the other one stood, that one may as well be the edited one."""
    found, _pairs = said(image([[name] for name in callers], TWO, by=by, jumps=jumps),
                         image([[name] for name in after], wrappers, code, by, jumps))
    assert found == [[('callee', 'text', 'copy')] if i in shown else [] for i in range(len(callers))]


@pytest.mark.parametrize('by, code', KINDS)
def test_the_callers_say_nothing_when_an_added_wrapper_took_over_what_theirs_named(said, code, by):
    """Nobody touched the callers: `text` was edited, and a new wrapper in front of it names now what it
    named. That all its callers would have been switched in the same way speaks against a switched call."""
    callers = [['text'], ['text'], ['name']]
    wrappers = [('added', 'Text'), ('text', 'Copy'), TWO[1]]
    found, _pairs = said(image(callers, TWO, by=by), image(callers, wrappers, code, by))
    assert found == [[], [], []]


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


@pytest.mark.parametrize('by', NAMED_BY)
@pytest.mark.parametrize('callers, before, after', [
    ([['copy', 'real']], FOUR, [FOUR[0], *FOUR[2:]]),
    ([['name', 'real', 'copy']], [FOUR[1], FOUR[3], FOUR[2], FOUR[0]], [('edited', 'Edited'), FOUR[1], FOUR[3], FOUR[2], FOUR[0]]),
    ([['name', 'real', 'copy'], ['text', 'text', 'name', 'real']], [FOUR[1], FOUR[3], FOUR[2], FOUR[0]],
     [('edited', 'Edited'), FOUR[1], FOUR[3], FOUR[2], FOUR[0]])], ids=['one-dropped', 'one-added', 'one-added-two-callers'])
@pytest.mark.parametrize('code, jumps', [(MOVED, False), (0x80, True)], ids=['direct', 'jumps'])
def test_an_untouched_caller_of_several_wrappers_shows_no_changed_call(said, callers, before, after, by, code, jumps):
    """A wrapper was added or dropped, and none was edited. The rows of the others may be crosswise then, and what they
    refer to still says which of them is which."""
    found, _pairs = said(image(callers, before, by=by, jumps=jumps), image(callers, after, code, by, jumps))
    assert found == [[] for _ in callers]


@pytest.mark.parametrize('by', NAMED_BY)
def test_a_switched_call_beside_others_names_the_two_wrappers_that_it_reaches(said, by):
    """One wrapper was added in front and one behind. The other two calls keep the wrappers that they reach."""
    names = [FOUR[2], *FOUR[:2]]
    found, _pairs = said(image([['text', 'name', 'copy']], names, by=by),
                         image([['real', 'name', 'copy']], [FOUR[3], *names, ('edited', 'Edited')], MOVED, by))
    assert found in ([[('callee', 'text', 'real')]], [[]])


@pytest.mark.parametrize('callers, switched, shown', [
    ([['text'], ['text'], ['name']], 1, True),
    ([['text'], ['text']], 1, True),
    ([['text'], ['name']], 0, True),
    ([['text'], ['copy']], 0, False),
], ids=['both-are-called-by-others', 'the-older-one-is', 'the-newer-one-is', 'neither-is'])
@pytest.mark.parametrize('by', ['import', 'string', 'function'])
def test_the_other_callers_decide_when_the_wrappers_changed_places(said, callers, switched, shown, by):
    """The compiler may order functions anew. Then only the other callers tell a switched call from wrappers that
    exchanged their imports, and without them nothing is said."""
    after = [['name'] if i == switched else names for i, names in enumerate(callers)]
    found, _pairs = said(image(callers, FOUR[:3], by=by), image(after, FOUR[2::-1], MOVED, by))
    assert found == [[('callee', 'text', 'name')] if shown and i == switched else [] for i in range(len(callers))]


@pytest.mark.parametrize('by, code', KINDS)
@pytest.mark.parametrize('wrappers', [
    [('text', 'Name'), ('name', 'Name')],
    [('text', 'Name')],
    [('text', 'Edited'), ('name', 'Name')],
    [('text', 'Name'), ('name', 'Text')],
], ids=['edited-like-the-other', 'the-other-one-is-gone', 'edited-to-something-new', 'exchanged'])
def test_the_callers_of_a_wrapper_that_was_edited_say_nothing(said, wrappers, code, by):
    """Nobody touched the callers. A wrapper that names now what the other one named is no evidence that they call
    another function."""
    callers = [['text'], ['text'], ['name'], ['name']]
    after = callers if len(wrappers) == 2 else [['text']] * 4
    found, _pairs = said(image(callers, TWO, by=by), image(after, wrappers, code, by))
    assert found[:2] == [[], []]
    if len(wrappers) == 2:
        assert found[2:] == [[], []]


@pytest.mark.parametrize('keys', [('Name', 'Copy', 'Text'), ('Name', 'Copy', 'Edited'), ('Name', 'Copy')],
                         ids=['round', 'and-the-last-is-new', 'and-the-last-is-gone'])
@pytest.mark.parametrize('by, code', KINDS)
def test_the_callers_say_nothing_when_each_wrapper_names_what_the_next_one_did(said, keys, code, by):
    """Nobody touched the callers of the first two. The names stand in the same order as before, but `name` stands
    where it stood among the look-alikes, so a caller of it need not have changed."""
    callers = [['text'], ['name'], ['copy' if len(keys) == 3 else 'text']]
    wrappers = [(name, key) for (name, _key), key in zip(FOUR, keys, strict=False)]
    found, _pairs = said(image([['text'], ['name'], ['copy']], FOUR[:3], by=by),
                         image(callers, wrappers, code, by))
    assert found[:2] == [[], []] and (len(keys) == 2 or not found[2])


# --- the target map alone ------------------------------------------------------------------------------------------


def reader(rows):
    """The functions of one image in address order, for a `TargetMap`."""
    rows = sorted(rows, key=lambda row: row['rva'])
    out = StubReader(rows)
    out.functions.rva = [row['rva'] for row in rows]
    return out


def named(rva, *names):
    """A look-alike that reads a common global and refers to `names`: imports by name, functions by
    address."""
    return {'rva': rva, 'h1': 7, 'h0': rva, 'kind': 0, 'refs': [RefRow(0, 0, 'data', 0x9000, None), *(
        RefRow(i, 0, 'code', name, None) if isinstance(name, int)
        else RefRow(i, 0, 'import', None, f'k!{name}') for i, name in enumerate(names, 1))]}


def calling(rva, *targets, h1=None, **more):
    return {'rva': rva, 'h1': h1 or rva, 'h0': rva, 'kind': 0, **more,
            'refs': [RefRow(i, 0, 'code', target, None) for i, target in enumerate(targets)]}


@pytest.mark.parametrize('jump', [False, True])
@pytest.mark.parametrize('others, apart', [
    ([], True), (['went'], False), (['went', 'stayed'], True), (['went', 'went', 'stayed'], False)])
def test_the_other_callers_can_contradict_an_added_look_alike_also_through_jumps(others, apart, jump):
    """What the look-alike at 0x5000 named, the one at 0x5040 names now, and nothing named before what the one
    at 0x5080 does. Callers that all went from the first one to the last one could all be untouched: it was
    edited then."""
    before, went, stayed = (0x4000, 0x4010, 0x4020) if jump else (0x5000, 0x5080, 0x5040)
    jumps = [[(0x4000, 0x5000)], [(0x4010, 0x5080), (0x4020, 0x5040)]] if jump else [[], []]
    rows = [[named(0x5000, 'a'), named(0x5040, 'b')],
            [named(0x5000, 'x'), named(0x5040, 'a'), named(0x5080, 'c')]]
    callers = [0x1000 + 0x40 * i for i in range(1 + len(others))]
    for side, leads in zip(rows, jumps, strict=True):
        side += [calling(at, target, h1=9, kind=1, thunk_target=target) for at, target in leads]
    for at, how in zip(callers, ['went', *others], strict=True):
        rows[0].append(calling(at, before))
        rows[1].append(calling(at, went if how == 'went' else stayed))
    targets = TargetMap(*map(reader, rows), [(at, at) for at in callers])
    assert targets.names_tell_apart(0x5000, 0x5080, (callers[0], callers[0])) == apart


@pytest.mark.parametrize('alike', [False, True])
def test_a_caller_that_is_a_look_alike_itself_does_not_speak_for_a_switched_call(alike):
    """Its own pair is not certain. The world is the one above: one other caller went and one stayed."""
    rows = [[named(0x5000, 'a'), named(0x5040, 'b')],
            [named(0x5000, 'x'), named(0x5040, 'a'), named(0x5080, 'c')]]
    for side, went, stayed in zip(rows, (0x5000, 0x5080), (0x5000, 0x5040), strict=True):
        side += [calling(0x1000, went), calling(0x1040, went), calling(0x1080, stayed, h1=50),
                 calling(0x10c0, h1=50 if alike else 51)]
    targets = TargetMap(*map(reader, rows), [(at, at) for at in (0x1000, 0x1040, 0x1080)],
                        call_pairs={(0x1080, 0x1080): None} if alike else {})
    assert targets.names_tell_apart(0x5000, 0x5080, (0x1000, 0x1000)) != alike


@pytest.mark.parametrize('called, apart', [
    ((0x7000, 0x7040), True), ((0x7080, 0x70c0), True), ((0x7100, 0x7140), False), ((0x7000, 0x7100), True),
    ((0x7180, 0x71c0), False), ((0x7200, 0x7210), True), ((0x7220, 0x7230), False),
], ids=['with-a-row', 'with-other-code', 'look-alikes', 'one-with-a-row', 'with-an-unproven-row',
        'jumps-to-other-code', 'jumps-to-look-alikes'])
def test_functions_that_the_wrappers_call_name_them_as_far_as_they_are_known(called, apart):
    """By their matched row; without one by their code, unless they are look-alikes themselves. A row that
    pairs look-alikes of which nothing says that they belong together is none, and a jump stands for its
    target."""
    helpers = [*(calling(at, h1=at) for at in (0x7000, 0x7040, 0x7080, 0x70c0)),
               *(calling(at, h1=8) for at in (0x7100, 0x7140))]
    helpers += [{**calling(at, h1=6), 'refs': [RefRow(0, 0, 'data', 0x9100 + at, None)]}
                for at in (0x7180, 0x71c0)]
    helpers += [calling(at, to, h1=9, kind=1, thunk_target=to)
                for at, to in ((0x7200, 0x7080), (0x7210, 0x70c0), (0x7220, 0x7100), (0x7230, 0x7140))]
    older, newer = ([named(at + 0x40 * i, name) for i, name in enumerate(called)] for at in (0x5000, 0x6000))
    unproven = [(0x7180, 0x7180), (0x71c0, 0x71c0)]
    pairs = [(0x1000, 0x1000), (0x7000, 0x7000), (0x7040, 0x7040), *unproven]
    targets = TargetMap(reader([*older, *helpers, calling(0x1000, 0x5000)]),
                        reader([*newer, *helpers, calling(0x1000, 0x6040)]), pairs,
                        call_pairs=dict.fromkeys(unproven))
    assert targets.names_tell_apart(0x5000, 0x6040, (0x1000, 0x1000)) == apart
    assert not targets.names_tell_apart(0x5000, 0x6000, (0x1000, 0x1000))


def test_names_decide_the_same_in_both_directions():
    """A-30, p11: older against newer mirrors newer against older, whatever the functions name, how many there
    are and wherever they stand."""
    seen = set()
    helpers = [0x7000 + 0x40 * i for i in range(5)]
    for seed in range(600):
        rng = random.Random(f'names:{seed}')
        choices = ['a', 'b', 'c', 'd', 'e'] if seed % 2 else ['a', 'b', *helpers]
        sides, places = [], []
        for base in (0x5000, 0x6000):
            found = [base + 0x40 * i for i in range(rng.randrange(2, 6))]
            jumps = {at - 0x800: at for at in found if rng.random() < 0.3}
            wrappers = [named(at, rng.choice(choices), *(['a'] if rng.random() < 0.1 else []))
                        for at in found]
            leads = [calling(at, to, h1=9, kind=1, thunk_target=to) for at, to in jumps.items()]
            called = [calling(at, h1=min(at, 0x70c0) + (base if at == 0x7080 else 0)) for at in helpers]
            sides.append([*wrappers, *leads, *called])
            places.append([found, [*found, *jumps]])
        callers = [0x1000 + 0x40 * i for i in range(rng.randrange(1, 6))]
        for i, rva in enumerate(callers):
            for rows, (_found, called) in zip(sides, places, strict=True):
                rows.append(calling(rva, rng.choice(called), h1=100 + i))
        some = min(len(found) for found, _called in places)
        pairs = dict(zip(*(rng.sample(found, some) for found, _called in places), strict=True))
        if rng.random() >= 0.8:
            pairs = {}
        rows = [*pairs.items(), *((c, c) for c in [*callers, 0x7000, 0x7080])]
        forward = TargetMap(reader(sides[0]), reader(sides[1]), rows, call_pairs=dict.fromkeys(pairs.items()))
        mirror = TargetMap(reader(sides[1]), reader(sides[0]), [(n, o) for o, n in rows],
                           call_pairs=dict.fromkeys((n, o) for o, n in pairs.items()))
        for voter in [None, *((c, c) for c in callers)]:
            for t in places[0][0]:
                for u in places[1][0]:
                    apart = forward.names_tell_apart(t, u, voter)
                    assert apart == mirror.names_tell_apart(u, t, voter), (seed, t, u, voter)
                    seen.add(apart)
    assert seen == {True, False}
