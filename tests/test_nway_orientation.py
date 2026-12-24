"""The preserved Ghidriff `matches` tables are read in the project's current orientation, whoever reads them (A-28 rule
outside the unified engine): a swapped project gives every consumer the exact mirror of the unswapped one.

SYNTHETIC ONLY: PE images and Ghidriff documents are made up in code; no engine or Microsoft binary was run."""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace

import pytest
from strings_pe import builtin_table
from test_nway_series import builds, create, import_pair  # noqa: F401  (fixture and helper reuse)
from test_nway_support import HASHES, PairBuilder, fn
from unified_s0_fixtures import BASE, make_project, patch_document, va

from patchtrace import normalization
from patchtrace.callgraph.pairing import PairMap
from patchtrace.callgraph.project_input import read_project_input
from patchtrace.callgraph.resolver import Resolver
from patchtrace.enrichment.identity import parse_address
from patchtrace.intelligence.tools import capa_data
from patchtrace.intelligence.tools import cli as tools_cli
from patchtrace.nway import graph
from patchtrace.nway.series import load, read_raw_matches
from patchtrace.service import ProjectService
from patchtrace.strings import pairing as strings_pairing
from patchtrace.unified.sources import RawGhidriff
from patchtrace.unified.sources import ghidriff as unified_ghidriff

OTHER = {'older': 'newer', 'newer': 'older'}
TYPES = ['ExactBytesFunctionHasher', 'SymbolsHash']
# On top of `patch_document` (three modified pairs and the unchanged pair 0x1300 -> 0x1380), only in the raw tables:
EXTRA_ADDRESSES = {
    va(0x1900): [[va(0x1980), TYPES]],                                       # unchanged 1:1, several match types
    va(0x1a00): [[va(0x1a80), ['SymbolsHash']], [va(0x1a90), ['BSIM']]],      # 1:N
    va(0x1b00): [[va(0x1b80), ['SymbolsHash']]],                             # N:1
    va(0x1b10): [[va(0x1b80), ['BSIM']]],
    va(0x1c00): [[va(0x1c80), ['BSIM']], [va(0x1700), ['BSIM']]],             # N:M: 0x1700 is in a modified pair
    'EXTERNAL:0000000c': [['EXTERNAL:0000000d', ['ExternalsName']]],         # an import, no image function
    va(0x1d00): [['EXTERNAL:0000000e', ['BSIM']], [va(0x1d80), ['BSIM']]],    # partly external: no usable relation
}
NAMES = {'same': [['same_moved', TYPES]], 'dup': [['dup_a', ['SymbolsHash']], ['dup_b', ['BSIM']]],
         'one': [['shared', ['SymbolsHash']]], 'two': [['shared', ['BSIM']]]}
UNCHANGED = {(0x1300, 0x1380), (0x1900, 0x1980)}
GROUPS = {((0x1a00,), (0x1a80, 0x1a90)), ((0x1b00, 0x1b10), (0x1b80,))}


@pytest.fixture
def service(tmp_path):
    with make_project(tmp_path / 'scratch') as plain:
        document = patch_document(plain.project)      # the two synthetic images are the same in every project
    document['matches']['address_matches'] |= EXTRA_ADDRESSES
    document['matches']['name_matches'] = NAMES
    with make_project(tmp_path / 'project', document=document) as opened:
        yield opened


def relations(table: dict) -> set[tuple[str, str, tuple[str, ...]]]:
    return {(old, new, tuple(types)) for old, targets in table.items() for new, types in targets}


def with_document(service, change) -> SimpleNamespace:
    """The project (a copy) whose current run points at an edited raw document with a correct recorded hash."""
    project = service.project.model_copy(deep=True)
    document = json.loads((service.root / project.runs[-1].raw_path).read_text(encoding='utf-8'))
    change(document)
    data = json.dumps(document).encode()
    (service.root / 'runs' / 'edited.json').write_bytes(data)
    project.runs[-1].raw_path, project.runs[-1].raw_sha256 = 'runs/edited.json', hashlib.sha256(data).hexdigest()
    return project


def drop_identity(document):
    del document['old_meta'], document['new_meta']


def other_inputs(document):
    document['old_meta'] = {'Executable SHA256': 'd' * 64}


# ---- the reader ---------------------------------------------------------------------------------------------------

def test_a_swapped_project_reads_both_tables_from_the_side_that_is_now_older(service):
    before, notes = read_raw_matches(service.root, service.project)
    assert before['address_matches'] == patch_table() and before['name_matches'] == NAMES  # exactly as recorded
    service.swap_orientation()
    after, swapped_notes = read_raw_matches(service.root, service.project)
    usable = {r for r in relations(before['address_matches']) if 0x1d00 != rva_of(r[0]) is not None}
    assert relations(after['address_matches']) == {(new, old, types) for old, new, types in usable}
    assert relations(after['name_matches']) == {(new, old, types) for old, new, types in relations(NAMES)}
    assert swapped_notes[:len(notes)] == notes and any('EXTERNAL' in n for n in notes)  # the same skips are counted
    assert any('swapped' in n for n in swapped_notes[len(notes):])
    service.swap_orientation()
    assert read_raw_matches(service.root, service.project) == (before, notes)


def patch_table() -> dict:
    base = {va(0x1000): [[va(0x1080), ['SymbolsHash']]], va(0x1600): [[va(0x1700), ['SymbolsHash']]],
            va(0x1200): [[va(0x1280), ['SymbolsHash']]], va(0x1300): [[va(0x1380), ['ExactBytesFunctionHasher']]]}
    return base | EXTRA_ADDRESSES


def rva_of(text: str) -> int | None:
    address = parse_address(text)
    return None if address is None else address - BASE


def test_a_run_made_after_the_swap_is_read_as_recorded(service):
    service.swap_orientation()
    now = {a.side: a.sha256 for a in service.project.artifacts}

    def rerun(document):  # what a new comparison of the swapped project records
        document['old_meta'], document['new_meta'] = {'SHA256': now['older'].upper()}, {'sha256': now['newer']}
    matches, notes = read_raw_matches(service.root, with_document(service, rerun))
    assert matches['address_matches'] == patch_table() and not any('swapped' in n for n in notes)


def test_a_raw_without_its_own_identity_is_read_as_recorded_and_says_so(service):
    matches, notes = read_raw_matches(service.root, with_document(service, drop_identity))
    assert matches['address_matches'] == patch_table() and matches['name_matches'] == NAMES
    assert any('does not name its two inputs' in n for n in notes)


def test_a_raw_of_other_inputs_gives_no_relations_and_says_so(service):
    for _ in range(2):   # neither orientation matches
        matches, notes = read_raw_matches(service.root, with_document(service, other_inputs))
        assert matches is None and len(notes) == 1 and 'other input files' in notes[0]
        service.swap_orientation()


def test_a_malformed_name_table_is_left_for_its_reader_to_reject(service):
    service.swap_orientation()
    for bad in ([], {'a': 'b'}, {'a': [['b']]}, {'a': [['b', 'x']]}):
        project = with_document(service, lambda d, bad=bad: d['matches'].update(name_matches=bad))
        matches, _ = read_raw_matches(service.root, project)
        assert matches['name_matches'] == bad and va(0x1380) in matches['address_matches']
        assert read_project_input(project, service.root, read_raw_matches).raw.status == 'degraded'


def test_two_spellings_of_one_target_address_stay_one_function(service):
    def respell(document):
        document['matches']['address_matches'] = {va(0x1b00): [[va(0x1b80), ['BSIM']]],
                                                  va(0x1b10): [['0x' + va(0x1b80), ['BSIM']]]}
    service.swap_orientation()
    matches, _ = read_raw_matches(service.root, with_document(service, respell))
    assert matches['address_matches'] == {va(0x1b80): [[va(0x1b00), ['BSIM']], [va(0x1b10), ['BSIM']]]}


def test_the_orientation_verdict_is_the_one_of_the_unified_engine():
    metas = [{'SHA256': HASHES[0]}, {'sha256': HASHES[1].upper()}, {'sha256_hash': HASHES[1]}, {'SHA256': HASHES[2]}, {},
             None, [], {'SHA256': 5}, {'SHA256': HASHES[0], 'sha256': HASHES[1]}]
    documents = [{'old_meta': old, 'new_meta': new} for old in metas for new in metas] + [{}, [], None]
    seen = set()
    for document in documents:
        older, newer = unified_ghidriff._identity(document)
        expected = unified_ghidriff._orientation(RawGhidriff(status='ok', older_sha256=older, newer_sha256=newer),
                                                 HASHES[0], HASHES[1])
        assert normalization.raw_orientation(document, HASHES[0], HASHES[1]) == expected, document
        seen.add(expected)
    assert seen == {'forward', 'crosswise', 'unverified', 'mismatch'}


# ---- consumers: swapped == mirror of unswapped --------------------------------------------------------------------

def nway_relations(service) -> set:
    raw, _ = read_raw_matches(service.root, service.project)
    pair = graph._Pair(service.project, raw)
    found = {id(r): r for index in (pair.older, pair.newer) for items in index.values() for r in items}
    return {(tuple(graph._key(f) - BASE for f in r.older), tuple(graph._key(f) - BASE for f in r.newer),
             r.category, tuple(r.match_types)) for r in found.values() if r.id.startswith('raw:')}


def edges(rows) -> set:
    """1:N and N:1 are recorded per source key, so ambiguous rows are compared by the function pairs they hold."""
    return {(o, n, category) for olds, news, category, _ in rows for o in olds for n in news}


def test_nway_relations_mirror(service):
    before = nway_relations(service)
    assert {(o[0], n[0]) for o, n, c, _ in before if c == 'unchanged'} == UNCHANGED
    assert ((0x1900,), (0x1980,), 'unchanged', tuple(TYPES)) in before
    assert {(o, n) for o, n, c in edges(before) if c == 'ambiguous'} == {
        (o, n) for olds, news in GROUPS for o in olds for n in news}
    service.swap_orientation()
    after = nway_relations(service)
    assert edges(after) == {(n, o, c) for o, n, c in edges(before)}
    assert ((0x1980,), (0x1900,), 'unchanged', tuple(TYPES)) in after


def test_nway_chain_runs_through_a_swapped_pair_project(service):
    """X -> older -> newer on the project as created, newer -> older -> X on the swapped one: the same functions."""
    sides = {a.side: a.sha256 for a in service.project.artifacts}
    first = PairBuilder(HASHES[0], sides['older']).one(fn('f', 0x10), fn('f', BASE + 0x1300))
    raw, _ = read_raw_matches(service.root, service.project)
    [chain] = graph.extract_chains([HASHES[0], sides['older'], sides['newer']], [first.build(), service.project],
                                   raw_matches=[None, raw])[0]
    assert [n.address for n in chain.nodes] == [0x10, BASE + 0x1300, BASE + 0x1380]
    service.swap_orientation()
    last = PairBuilder(sides['older'], HASHES[0]).one(fn('f', BASE + 0x1300), fn('f', 0x10))
    raw, _ = read_raw_matches(service.root, service.project)
    [mirror] = graph.extract_chains([sides['newer'], sides['older'], HASHES[0]], [service.project, last.build()],
                                    raw_matches=[raw, None])[0]
    assert [n.address for n in mirror.nodes] == [n.address for n in reversed(chain.nodes)]
    assert [(e.category, e.match_types) for e in mirror.edges] == [
        (e.category, e.match_types) for e in reversed(chain.edges)]


def test_series_reuses_a_swapped_pair_project(builds, tmp_path, capsys):  # noqa: F811
    """End to end: the pair b1 -> b2 exists only as the swapped comparison b2 -> b1. `series create` finds it, and the
    chain through its raw table is the one the ordinary comparison gives."""
    straight, swapped = tmp_path / 'straight', tmp_path / 'swapped'
    chains = {}
    for root, reverse in ((straight, False), (swapped, True)):
        pair = root / 'pair-b1-b2'
        root.mkdir()
        ProjectService.create(*(builds[2:0:-1] if reverse else builds[1:3]), 'pair', pair).close()
        table = {'2000': [['3000', TYPES]], '2100': [['3100', ['BSIM']], ['3200', ['BSIM']]]}
        import_pair(pair, [], matches={'address_matches': keyed_by_target(table) if reverse else table})
        if reverse:
            with ProjectService.open(pair) as opened:
                opened.swap_orientation()
        assert create(capsys, builds[:3], root)[0] == 0
        series = load(root / 'series.json')
        import_pair(root / series.pair_projects[0].path, [(('f', 0x1000, 'v0'), ('f', 0x2000, 'v1'), 0.75),
                                                          (('g', 0x1100, 'g0'), ('g', 0x2100, 'g1'), 0.5)])
        code, doc, _ = create(capsys, builds[:3], root)
        assert code == 0 and doc['result']['created'] == []
        series = load(root / 'series.json')
        chains[reverse] = [([(n.address, n.name) for n in c.nodes], [(e.category, e.match_types) for e in c.edges], c.events)
                           for c in series.chains]
        assert any('swapped' in note for note in series.pair_projects[1].notes) is reverse
    assert chains[True] == chains[False] == [([(0x1000, 'f'), (0x2000, 'f'), (0x3000, None)],
                                              [('modified', ('SymbolsHash',)), ('unchanged', tuple(TYPES))], ())]


def keyed_by_target(table: dict) -> dict:
    out: dict = {}
    for old, targets in table.items():
        for new, types in targets:
            out.setdefault(new, []).append([old, types])
    return out


def function_statuses(pairing) -> dict:
    return {side: {rva: (pairing.status(side, rva), pairing.partners(side, rva)) for rva in range(0x1000, 0x2000, 0x10)}
            for side in OTHER}


def strings_statuses(service, project=None) -> tuple[dict, tuple[str, ...]]:
    project = project or service.project
    artifacts = {a.side: a for a in project.artifacts}
    images = {side: strings_pairing.inspect_image(service.root / a.relative_path, a.sha256)
              for side, a in artifacts.items()}
    tables = {side: builtin_table(side, a.sha256, []) for side, a in artifacts.items()}
    found = strings_pairing.project_links(service.root, project, tables, images, [])
    assert found.pairing.available and found.reason is None
    return function_statuses(found.pairing), found.pairing.notes


def test_strings_pairing_mirrors(service):
    before, _ = strings_statuses(service)
    assert before['older'][0x1300] == ('unchanged', (0x1380,)) and before['newer'][0x1980] == ('unchanged', (0x1900,))
    # a function with several counterparts is ambiguous whichever side has the several
    assert before['older'][0x1a00] == ('ambiguous', (0x1a80, 0x1a90))
    assert before['newer'][0x1b80] == ('ambiguous', (0x1b00, 0x1b10))
    assert {before['older'][0x1b00][0], before['older'][0x1b10][0], before['newer'][0x1a90][0]} == {'ambiguous'}
    # a group that touches a normalized pair, or an import, says nothing about its other functions
    assert before['newer'][0x1700] == ('modified', (0x1600,)) and before['older'][0x1c00] == ('unknown', ())
    assert before['older'][0x1d00] == ('unknown', ())
    service.swap_orientation()
    after, notes = strings_statuses(service)
    flipped = {'added': 'removed', 'removed': 'added'}
    assert after == {OTHER[side]: {rva: (flipped.get(status, status), partners) for rva, (status, partners) in rows.items()}
                     for side, rows in before.items()}
    assert any('swapped' in n for n in notes)


def pair_groups(reader, service, project=None) -> set:
    latest = {side: (None, SimpleNamespace(image_base=BASE)) for side in OTHER}
    source = SimpleNamespace(root=service.root, project=project or service.project)
    return {(g.older_rvas, g.newer_rvas, g.category) for g in reader(source, latest)}


@pytest.mark.parametrize('reader', [tools_cli._groups, capa_data._groups], ids=['cli', 'panel'])
def test_capa_pair_groups_mirror(service, reader):
    before = pair_groups(reader, service)
    raw_only = {(o, n, c) for o, n, c in before if c in ('unchanged', 'ambiguous')}
    assert raw_only == {((o,), (n,), 'unchanged') for o, n in UNCHANGED} | {(o, n, 'ambiguous') for o, n in GROUPS}
    service.swap_orientation()
    flipped = {'added': 'removed', 'removed': 'added'}
    assert pair_groups(reader, service) == {(n, o, flipped.get(c, c)) for o, n, c in before}


def callgraph_pairs(service, project=None) -> dict:
    data = read_project_input(project or service.project, service.root, read_raw_matches)
    pairs = PairMap(data)
    names = {'older': [*NAMES, 'read_item', 'debug_dump'], 'newer': ['same_moved', 'dup_a', 'dup_b', 'shared', 'read_item']}
    wanted = names['older'] + names['newer']
    default = [f'FUN_{va(rva)}' for rva in (0x1300, 0x1380, 0x1900, 0x1980, 0x1a00, 0x1a80, 0x1b00, 0x1b80, 0x1d00, 0x1d80)]
    out = {}
    for side in OTHER:
        resolver = Resolver(data, side)
        out[side] = {label: (pairs.partner(side, label).model_dump(), resolver.resolve(label).kind,
                             resolver.resolve(label).address) for label in wanted + default}
    return out


def test_callgraph_pairs_and_nodes_mirror(service):
    before = callgraph_pairs(service)
    assert before['older']['same'][0]['partners'] == ('same_moved',)
    assert before['older'][f'FUN_{va(0x1300)}'][1] == 'paired-unchanged'
    assert before['older'][f'FUN_{va(0x1380)}'][1] == 'label-only'
    assert before['older'][f'FUN_{va(0x1a00)}'][1] == 'ambiguous'
    assert before['newer'][f'FUN_{va(0x1d80)}'][1] == 'label-only'     # its relation is partly external
    service.swap_orientation()
    after = callgraph_pairs(service)

    def mirrored(row):
        text = json.dumps(row[0]).replace('"removed"', '"ADDED"').replace('"added"', '"removed"')
        text = text.replace('ghidriff:removed', 'GHIDRIFF-ADDED').replace('ghidriff:added', 'ghidriff:removed')
        return json.loads(text.replace('"ADDED"', '"added"').replace('GHIDRIFF-ADDED', 'ghidriff:added')), *row[1:]
    assert {side: {k: (json.loads(json.dumps(v[0])), *v[1:]) for k, v in rows.items()} for side, rows in after.items()} \
        == {OTHER[side]: {k: mirrored(v) for k, v in rows.items()} for side, rows in before.items()}


# ---- consumers: raw identity absent or of other inputs ------------------------------------------------------------

def test_consumers_read_an_identity_less_raw_as_recorded(service):
    project = with_document(service, drop_identity)
    assert strings_statuses(service, project)[0] == strings_statuses(service)[0]
    assert any('does not name its two inputs' in n for n in strings_statuses(service, project)[1])
    assert callgraph_pairs(service, project) == callgraph_pairs(service)
    for reader in (tools_cli._groups, capa_data._groups):
        assert pair_groups(reader, service, project) == pair_groups(reader, service)


@pytest.mark.parametrize('swapped', [False, True], ids=['as-created', 'swapped'])
def test_consumers_use_nothing_from_a_raw_of_other_inputs(service, swapped):
    if swapped:
        service.swap_orientation()
    project = with_document(service, other_inputs)
    assert graph._Pair(project, read_raw_matches(service.root, project)[0]).older.keys() == \
        graph._Pair(project).older.keys()
    statuses, notes = strings_statuses(service, project)
    found = {status for rows in statuses.values() for status, _ in rows.values()}
    assert found == {'added', 'removed', 'modified', 'unknown'} and any('other input files' in n for n in notes)
    for reader in (tools_cli._groups, capa_data._groups):
        assert {c for _, _, c in pair_groups(reader, service, project)} == {'added', 'removed', 'modified'}
    raw = read_project_input(project, service.root, read_raw_matches).raw
    assert raw.matches is None and raw.status == 'absent' and any('other input files' in n for n in raw.notes)
