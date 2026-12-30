"""What look-alikes call decides which of them belong together (SPEC-31 04 s4 P15, s5). SYNTHETIC IR only.

Look-alikes are functions with equal masked bytes (`h1`): wrappers that differ only in the import or the function
that they call. When one other function is edited, the number of their callers changes, and then a call-graph key,
the neighbour set of one caller or the bytes at an old address fit the wrong one of them. Before `ladder/8` such
wrappers were paired crosswise, and two unchanged functions were shown as materially changed."""
from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from unified_ir_builder import (  # noqa: E402
    SyntheticIr,
    assert_partition,
    make_body,
    mirror,
    mirrored,
    pairs_by_tag,
    seed_cfg,
    tag_pairs,
)

from patchtrace.unified.ladder import lookalikes  # noqa: E402
from patchtrace.unified.ladder.engine import run_ladder  # noqa: E402
from patchtrace.unified.ladder.residual import pass_table  # noqa: E402
from patchtrace.unified.limits import Budget  # noqa: E402

NOTE, SHAPE = 1, 5                    # body of the shared callee, body of the look-alikes
TEXT, NAME, CLASS, REAL = ('imp:u32!OemToCharBuffA', 'imp:u32!CharToOemBuffA', 'imp:u32!GetClassNameA',
                           'imp:u32!RealGetWindowClassA')


def wrapper(ir, tag, *calls, place=None):
    """One of the look-alikes: equal masked bytes; the located bytes are those of its place in the table."""
    if place is None:
        place = len(ir.specs) + 100 * ir.new
    ir.add(tag, calls=calls, cfg=seed_cfg(SHAPE), body=tuple(
        i if i.addr is None else i._replace(addr=i.addr + 0x40 * place) for i in make_body(SHAPE, 12)))


def images(build, *, row_order=None):
    """An older and a newer image; the newer one has one more function in front, so all code moved."""
    out = []
    for new in (False, True):
        ir = SyntheticIr(row_order=row_order)
        ir.new = new
        if new:
            ir.add('added', seed=9000)
        ir.add('note', seed=NOTE)
        build(ir)
        out.append(ir)
    return out


def paired(build):
    older, newer = images(build)
    corr = run_ladder(older, newer)
    assert corr.status == 'complete'
    return corr, pairs_by_tag(corr, older, newer)


# ---- the finding: two and three wrappers, one edited caller ----------------------------------------------------------

def two_wrappers(ir):
    wrapper(ir, 'text', 'note', TEXT)
    wrapper(ir, 'name', 'note', NAME)
    ir.add('load_a', seed=21, calls=('text',))
    ir.add('edited', seed=22, calls=('name' if ir.new else 'text',))
    ir.add('load_c', seed=23, calls=('name',))


def three_wrappers(ir):
    wrapper(ir, 'title', 'note', TEXT)
    wrapper(ir, 'class', 'note', CLASS)
    wrapper(ir, 'real', 'note', REAL)
    ir.add('both', seed=31, calls=('title', 'class'))
    ir.add('edited', seed=32, calls=('class' if ir.new else 'title',))
    ir.add('third', seed=33, calls=('real',))
    ir.add('fourth', seed=34, calls=('real',))


def wrappers_of_functions(ir):
    """The same with functions of the image instead of imports."""
    for i in range(3):
        ir.add(f'help{i}', seed=60 + i)
    wrapper(ir, 'title', 'note', 'help0')
    wrapper(ir, 'class', 'note', 'help1')
    wrapper(ir, 'real', 'note', 'help2')
    ir.add('both', seed=31, calls=('title', 'class'))
    ir.add('edited', seed=32, calls=('class' if ir.new else 'title',))
    ir.add('third', seed=33, calls=('real',))


def bytes_of_the_next_one(ir):
    """The table moved by one entry against its imports: each place holds the bytes that the next wrapper had."""
    wrapper(ir, 'title', 'note', TEXT, place=1 - ir.new)
    wrapper(ir, 'class', 'note', CLASS, place=2 - ir.new)
    ir.add('both', seed=31, calls=('title', 'class'))
    ir.add('user', seed=32, calls=('class',))


def bytes_of_the_next_one_with_functions(ir):
    """The same, and the exact pass that would trust those bytes is the pass that pairs the functions they call."""
    ir.add('help0', seed=60)
    ir.add('help1', seed=61)
    wrapper(ir, 'title', 'note', 'help0', place=1 - ir.new)
    wrapper(ir, 'class', 'note', 'help1', place=2 - ir.new)
    ir.add('both', seed=31, calls=('title', 'class'))


def an_edited_caller_with_a_name(ir):
    """The edited caller is paired by its name, before the bytes of the called functions pair these."""
    for i in range(3):
        ir.add(f'help{i}', seed=60 + i)
    for i in range(3):
        wrapper(ir, f'wrap{i}', 'note', f'help{i}')
    ir.add('edited', seed=31, name='edited', calls=('wrap2' if ir.new else 'wrap0',))
    ir.add('user', seed=32, calls=('wrap1',))


WORLDS = [two_wrappers, three_wrappers, wrappers_of_functions, bytes_of_the_next_one,
          bytes_of_the_next_one_with_functions, an_edited_caller_with_a_name]


@pytest.mark.parametrize('build', WORLDS)
def test_wrappers_that_call_different_things_are_not_paired_crosswise(build):
    older, newer = images(build)
    corr = run_ladder(older, newer)
    pairs = pairs_by_tag(corr, older, newer)
    assert set(pairs) == {(s.tag, s.tag) for s in older.specs}
    assert {p.tier for p in pairs.values()} == {'A'}
    assert mirror(corr.pairs) == mirrored(run_ladder(newer, older).pairs)


# ---- a call that was really replaced ---------------------------------------------------------------------------------

def test_a_wrapper_whose_import_was_replaced_is_still_the_same_function():
    """No other look-alike calls what the older one called: the pair stands, and the replaced call can be shown."""
    def build(ir):
        wrapper(ir, 'class', 'note', REAL if ir.new else CLASS)
        ir.add('both', seed=31, calls=('class',))
        ir.add('second', seed=32, calls=('class',))
    _corr, pairs = paired(build)
    assert (pairs[('class', 'class')].pass_id, pairs[('class', 'class')].tier) == ('P05', 'A')


def test_a_replaced_import_beside_an_unchanged_look_alike_is_still_the_same_function():
    def build(ir):
        wrapper(ir, 'title', 'note', TEXT)
        wrapper(ir, 'class', 'note', REAL if ir.new else CLASS)
        ir.add('both', seed=31, calls=('title', 'class'))
        ir.add('second', seed=32, calls=('class',))
    _corr, pairs = paired(build)
    assert {('title', 'title'), ('class', 'class')} <= set(pairs)
    assert pairs[('class', 'class')].tier == 'A'


@pytest.mark.parametrize('front', [False, True])
def test_one_look_alike_removed_and_one_added_leave_the_others_alone(front):
    def build(ir):
        odd = ('fresh', REAL) if ir.new else ('gone', CLASS)
        entries = [('text', TEXT), ('name', NAME)]
        for tag, called in [odd, *entries] if front == ir.new else [*entries, odd]:
            wrapper(ir, tag, 'note', called)
        ir.add('load_a', seed=21, calls=('text',))
        ir.add('edited', seed=22, calls=('fresh' if ir.new else 'text',))
        ir.add('load_c', seed=23, calls=('name', 'text'))
    _corr, pairs = paired(build)
    assert {('text', 'text'), ('name', 'name')} <= set(pairs)


def test_look_alikes_that_call_the_same_two_by_two_are_never_paired_across():
    """Two copies of each wrapper: what they call cannot say which copy it is, but still that it is no other."""
    def build(ir):
        for tag, called in (('text1', TEXT), ('text2', TEXT), ('name1', NAME), ('name2', NAME)):
            wrapper(ir, tag, 'note', called)
        ir.add('edited', seed=22, calls=('name1' if ir.new else 'text1',))
    _corr, pairs = paired(build)
    assert not [pair for pair in pairs if pair[0][:4] != pair[1][:4]]


def test_a_refused_pair_is_looked_at_again_when_the_better_look_alike_is_taken():
    """`first` and `second` call one import. `first` got another one, and its caller says that it is still the same
    function; `second` fits as well until its own caller has paired it, one wave later."""
    def build(ir):
        wrapper(ir, 'first', 'note', REAL if ir.new else CLASS)
        wrapper(ir, 'second', 'note', CLASS)
        for tag, seed, called in (('user1', 41, 'first'), ('user2', 42, 'second')):       # paired by P06, after P05
            ir.add(tag, body=tuple(i if i.imm is None else i._replace(imm=i.imm + ir.new) for i in make_body(seed, 12)),
                   cfg=seed_cfg(seed), calls=(called,))
    corr, pairs = paired(build)
    assert {k: (p.pass_id, p.round) for k, p in pairs.items() if k[0] in ('first', 'second')} == {
        ('first', 'first'): ('P05', 3), ('second', 'second'): ('P05', 3)}
    assert dict(corr.stats)['calls-fit-another'] >= 1


# ---- what a call site says --------------------------------------------------------------------------------------------

@pytest.mark.parametrize('older, newer, expected', [
    ((('I', 'a'),), (('I', 'b'),), True),
    ((('P', 1),), (('P', 2),), True),
    ((('P', 1),), (('U',),), True),                      # the partner of a paired callee is known; an open one is not it
    ((('S',),), (('P', 1),), True),
    ((('U',),), (('U',),), False),
    ((('?',),), (('P', 1),), False),
    ((('I', 'a'), ('?',)), (('I', 'a'), ('P', 1)), False),
    ((('I', 'a'),), (('I', 'b'), ('I', 'a')), False),    # call sites that cannot be laid side by side say nothing
])
def test_only_known_and_different_targets_contradict(older, newer, expected):
    assert lookalikes.contradict(older, newer) is expected
    assert lookalikes.contradict(newer, older) is expected


# ---- properties ------------------------------------------------------------------------------------------------------

def random_table(seed):
    """2-5 kinds of wrapper around one shape, some removed, added or with a replaced call, and edited callers."""
    rng = random.Random(f'call-targets:{seed}')
    kinds = [f'imp:u32!Api{i}' if rng.random() < 0.6 else f'help{i}' for i in range(rng.randint(2, 5))]
    table = [(f'w{i}', rng.choice(kinds)) for i in range(rng.randint(2, 7))]
    fate = {tag: rng.random() for tag, _called in table}
    after = [(tag, rng.choice(kinds) if fate[tag] < 0.15 else called) for tag, called in table if fate[tag] < 0.85]
    after += [(f'n{i}', rng.choice(kinds)) for i in range(rng.randint(0, 2))]
    rng.shuffle(after)
    users = [(f'u{i}', 100 + i, rng.choice(table)[0], rng.choice(after)[0] if after else 'note', rng.random())
             for i in range(rng.randint(1, 8))]
    kept = {tag for tag, _called in after}
    by_place = rng.random() < 0.3

    def build(ir):
        for kind in kinds:
            if kind.startswith('help'):
                ir.add(kind, seed=60 + int(kind[4:]))
        for place, (tag, called) in enumerate(after if ir.new else table):
            wrapper(ir, tag, 'note', called, place=place if by_place else None)
        for tag, body, before, now, roll in users:
            ir.add(tag, seed=body, calls=(now if ir.new and (roll < 0.3 or before not in kept) else before,))
    return build, dict(table), dict(after)


@pytest.mark.parametrize('seed', range(60))
def test_no_wrapper_is_left_open_beside_a_pair_that_its_calls_contradict(seed):
    build, before, after = random_table(seed)
    older, newer = images(build)
    table = pass_table()                           # the residual passes too
    corr = run_ladder(older, newer, passes=table)
    assert_partition(corr, len(older.specs), len(newer.specs))
    pairs = tag_pairs(corr, older, newer)
    open_before = {called for tag, called in before.items() if tag not in {x for x, _y in pairs}}
    open_after = {called for tag, called in after.items() if tag not in {y for _x, y in pairs}}
    for x, y in pairs:
        if x in before and y in after and before[x] != after[y]:
            assert before[x] not in open_after and after[y] not in open_before
    assert mirror(corr.pairs) == mirrored(run_ladder(newer, older, passes=table).pairs)
    shuffled = images(build, row_order=seed)
    assert mirror(run_ladder(*shuffled, passes=table).pairs) == mirror(corr.pairs)


class Countdown:
    """A cancel event that fires after `limit` polls (the ladder polls it once per tick)."""

    def __init__(self, limit):
        self.left = limit

    def is_set(self):
        self.left -= 1
        return self.left < 0


@pytest.mark.parametrize('build', WORLDS)
def test_the_budget_ends_the_early_rehash_like_any_pass(build):
    """Whatever tick the budget ends on, the pairs are a prefix of the whole run and no wave is half applied."""
    older, newer = images(build)
    full = [(p.older_fid, p.newer_fid, p.pass_id) for p in sorted(run_ladder(older, newer).pairs, key=lambda p: p.seq)]
    wrappers = sum(pass_id == 'P15' for _x, _y, pass_id in full)
    assert wrappers >= 2
    seen, limit, status = set(), 0, 'partial'
    while status == 'partial':
        part = run_ladder(older, newer, budget=Budget(cancel=Countdown(limit), check_every=1))
        got = [(p.older_fid, p.newer_fid, p.pass_id) for p in sorted(part.pairs, key=lambda p: p.seq)]
        assert got == full[:len(got)]
        seen.add(sum(pass_id == 'P15' for _x, _y, pass_id in got))
        status, limit = part.status, limit + 1
    assert seen == {0, wrappers} and got == full
