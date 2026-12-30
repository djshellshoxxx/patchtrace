"""Raw `address_matches` relations are judged per whole group (docs/specs/nway.md s3): 1:1 is `unchanged`, every larger
group is `ambiguous` for all its functions, and the verdict is the same whichever side keys the table."""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from test_nway_support import HASHES, PairBuilder, fn

from patchtrace.intelligence.tools import capa_pairs
from patchtrace.intelligence.tools.capa_pairs import groups_from_project
from patchtrace.intelligence.tools.normalize import FunctionPairing
from patchtrace.normalization import relation_groups
from patchtrace.nway import graph

BASES = (0x1000, 0x5000)
RVAS = range(0, 8)


def table(pairs, bases=BASES) -> dict:
    out: dict = {}
    for old, new in pairs:
        out.setdefault(f'{bases[0] + old:x}', []).append([f'{bases[1] + new:x}', ['BSIM']])
    return {'address_matches': out}


def statuses(pairs, matches=(), bases=BASES):
    pairing = FunctionPairing.from_project(matches, table(pairs, bases), older_base=bases[0], newer_base=bases[1])
    return [{rva: (pairing.status(side, rva), pairing.partners(side, rva)) for rva in RVAS}
            for side in ('older', 'newer')]


def capa(pairs, matches=(), bases=BASES):
    return {(g.older_rvas, g.newer_rvas, g.category) for g in groups_from_project(matches, table(pairs, bases), bases)}


def nway(pairs, matched=(), bases=BASES):
    """(older RVA, newer RVA, category) of every raw relation the chain reader keeps, and of nothing else."""
    builder = PairBuilder(HASHES[0], HASHES[1])
    for old, new in matched:
        builder.one(fn(f'f{old}', bases[0] + old), fn(f'f{old}', bases[1] + new))
    pair = graph._Pair(builder.build(), table(pairs, bases))
    kept = {id(r): r for index in (pair.older, pair.newer) for items in index.values() for r in items}
    return {(graph._key(o) - bases[0], graph._key(n) - bases[1], r.category)
            for r in kept.values() if r.id.startswith('raw:') for o in r.older for n in r.newer}


def rows(matched, bases=BASES):
    def side(rva, base):
        return [SimpleNamespace(id=f'{base}-{rva}', name='f', address=f'{base + rva:x}', address_space='virtual')]
    return [SimpleNamespace(id=f'm{o}', category='modified', older=side(o, bases[0]), newer=side(n, bases[1]))
            for o, n in matched]


def flip(pairs):
    return [(n, o) for o, n in pairs]


@pytest.mark.parametrize('pairs', [[(1, 1), (1, 2)], [(1, 1), (2, 1)]], ids=['1:N', 'N:1'])
def test_a_function_with_several_counterparts_is_ambiguous_on_both_sides(pairs):
    older, newer = statuses(pairs)
    involved = ({o for o, _ in pairs}, {n for _, n in pairs})
    for found, rvas in zip((older, newer), involved, strict=True):
        assert {rva for rva in RVAS if found[rva][0] == 'ambiguous'} == rvas
        assert not any(status == 'unchanged' for status, _ in found.values())
    assert capa(pairs) == {(tuple(sorted(involved[0])), tuple(sorted(involved[1])), 'ambiguous')}
    assert nway(pairs) == {(o, n, 'ambiguous') for o, n in pairs}


def test_a_group_with_a_normalized_function_adds_nothing():
    pairs, matched = [(1, 1), (1, 2), (2, 2), (4, 4)], [(2, 2)]      # 1 -> 1 is connected to the modified pair 2 -> 2
    older, newer = statuses(pairs, rows(matched))
    assert older[2][0] == newer[2][0] == 'modified' and older[4][0] == newer[4][0] == 'unchanged'
    assert older[1] == newer[1] == ('unknown', ())
    assert capa(pairs, rows(matched)) == {((2,), (2,), 'modified'), ((4,), (4,), 'unchanged')}
    assert nway(pairs, matched) == {(4, 4, 'unchanged')}


def test_an_address_below_the_image_still_counts_as_a_counterpart():
    for pairs in ([(1, -0x10), (1, 2)], flip([(1, -0x10), (1, 2)])):
        older, newer = statuses(pairs)
        assert {s for found in (older, newer) for s, _ in found.values()} == {'ambiguous', 'unknown'}
        assert {category for *_, category in capa(pairs)} == {'ambiguous'}


def test_an_ambiguous_group_above_the_contract_bound_is_cut_not_refused(monkeypatch):
    monkeypatch.setattr(capa_pairs, 'MAX_GROUP_FUNCTIONS', 3)
    for pairs in ([(1, n) for n in range(7)], [(n, 1) for n in range(7)]):
        groups = groups_from_project([], table(pairs), BASES)
        assert len({g.group_id for g in groups}) == len(groups) == 3 and {g.category for g in groups} == {'ambiguous'}
        assert sorted(len(g.older_rvas) + len(g.newer_rvas) for g in groups) == [1, 3, 4]


@settings(max_examples=150, deadline=None)
@given(st.lists(st.tuples(st.sampled_from(RVAS), st.sampled_from(RVAS)), max_size=12, unique=True),
       st.lists(st.sampled_from(RVAS), max_size=2, unique=True))
def test_swapping_the_table_mirrors_every_reader(pairs, touched):
    matched = [(rva, rva) for rva in touched]
    flipped, bases = flip(pairs), BASES[::-1]
    assert statuses(flipped, rows(matched, bases), bases) == statuses(pairs, rows(matched))[::-1]
    assert capa(flipped, rows(matched, bases), bases) == {(n, o, c) for o, n, c in capa(pairs, rows(matched))}
    assert nway(flipped, matched, bases) == {(n, o, c) for o, n, c in nway(pairs, matched)}


def test_groups_keep_every_pair_once_in_input_order():
    assert relation_groups([]) == []
    assert relation_groups([(1, 1), (2, 2), (1, 3), (4, 3), (2, 2)]) == [[(1, 1), (1, 3), (4, 3)], [(2, 2), (2, 2)]]
