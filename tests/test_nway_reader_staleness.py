"""SPEC-09 s3: a series.json made before the raw tables were read in the project's orientation says so, unless the pair
is provably unaffected. Synthetic images and made-up Ghidriff documents only; no engine ran."""
from __future__ import annotations

import json
import random
import threading

import pytest
from test_nway_series import builds, create, import_pair, jrun  # noqa: F401  (fixture and helper reuse)
from test_nway_support import HASHES, PairBuilder, fn

from patchtrace.nway import graph
from patchtrace.nway import series as store
from patchtrace.nway import view_model as vm
from patchtrace.nway.contracts import NwayError
from patchtrace.nway.pair_access import DiskPairReader
from patchtrace.service import ProjectService

TYPES = ['SymbolsHash']
OLD_READER = 'computed by an older reader of the raw matches'
F, G = (('f', 0x1000, 'v0'), ('f', 0x2000, 'v1'), 0.75), (('g', 0x1100, 'g0'), ('g', 0x2100, 'g1'), 0.5)
FORWARD = {'address_matches': {'2000': [['3000', TYPES]], '2100': [['3100', TYPES]]}}


def pair_1_2(root, builds, table, *, swapped):  # noqa: F811
    """The comparison of b1 and b2; `swapped` = it was run as b2 -> b1 and its orientation was swapped afterwards."""
    root.mkdir()
    ProjectService.create(*(builds[2:0:-1] if swapped else builds[1:3]), 'pair', root / 'pair-b1-b2').close()
    import_pair(root / 'pair-b1-b2', [], matches=table)
    if swapped:
        with ProjectService.open(root / 'pair-b1-b2') as opened:
            opened.swap_orientation()


def series_of(root, builds, capsys, *extra):  # noqa: F811
    """`series create`, with an analysed first pair."""
    assert create(capsys, builds[:3], root, *extra)[0] == 0
    first = store.load(root / 'series.json').pair_projects[0]
    if first.run_id is None:
        import_pair(root / first.path, [F, G])
        assert create(capsys, builds[:3], root, *extra)[0] == 0
    return root / 'series.json'


def without_reader_version(path):
    document = json.loads(path.read_text(encoding='utf-8'))
    document.pop('raw_reader', None)
    path.write_text(json.dumps(document), encoding='utf-8')
    return path


def by_the_old_reader(root, builds, capsys, monkeypatch, *extra):  # noqa: F811
    """What the version before the orientation fix wrote: every table as recorded, no reader version, no note."""
    with monkeypatch.context() as patch:
        patch.setattr(store, 'raw_orientation', lambda *_: 'forward')
        path = series_of(root, builds, capsys, *extra)
    return without_reader_version(path)


def chains(path):
    return [[(n.address, n.name) for n in c.nodes] for c in store.load(path).chains]


def stale(path):
    return store.staleness(store.load(path), path)


def test_a_series_the_old_reader_made_over_a_swapped_pair_is_stale_until_it_is_made_again(builds, tmp_path, capsys,  # noqa: F811
                                                                                          monkeypatch):
    root = tmp_path / 's'
    # run as b2 -> b1: b2's 0x2000 is b1's 0x5000, b2's 0x3000 is b1's 0x2100
    pair_1_2(root, builds, {'address_matches': {'2000': [['5000', TYPES]], '3000': [['2100', TYPES]]}}, swapped=True)
    path = by_the_old_reader(root, builds, capsys, monkeypatch)
    assert chains(path) == [[(0x1000, 'f'), (0x2000, 'f'), (0x5000, None)]]      # invented; the real one is missing
    found = stale(path)
    assert found.pairs == {1} and not found.direct
    [reason] = found.reasons
    assert reason.startswith('pair 1→2: ') and OLD_READER in reason
    code, doc, _ = jrun(['series', 'chains', path], capsys)
    assert code == 0 and doc['status'] == 'stale' and doc['result']['chains'][0]['stale'] is True
    assert any(OLD_READER in w and 'series create' in w for w in doc['warnings'])

    assert create(capsys, builds[:3], root)[0] == 0
    assert chains(path) == [[(0x1100, 'g'), (0x2100, 'g'), (0x3000, None)]] and stale(path).reasons == ()


@pytest.mark.parametrize('swapped', [2, 0], ids=['the-pair-after-its-end', 'the-pair-before-its-start'])
def test_a_chain_that_stops_at_an_affected_pair_is_stale(builds, tmp_path, capsys, monkeypatch, swapped):  # noqa: F811
    """The old reader also missed real hops: no saved hop lies in the affected pair, and the chain is too short."""
    root = tmp_path / 's'
    root.mkdir()
    addresses = ['1000', '2000', '3000', '4000']
    for i in range(3):
        older, newer = (i + 1, i) if i == swapped else (i, i + 1)
        ProjectService.create(builds[older], builds[newer], 'pair', root / f'pair-{i}').close()
        import_pair(root / f'pair-{i}', [], matches={'address_matches': {addresses[older]: [[addresses[newer], TYPES]]}})
        if i == swapped:
            with ProjectService.open(root / f'pair-{i}') as opened:
                opened.swap_orientation()
    with monkeypatch.context() as patch:
        patch.setattr(store, 'raw_orientation', lambda *_: 'forward')
        assert create(capsys, builds, root)[0] == 0
    path = without_reader_version(root / 'series.json')
    whole = [(int(a, 16), None) for a in addresses]
    assert chains(path) == [whole[:3] if swapped else whole[1:]] and stale(path).pairs == {swapped}
    assert jrun(['series', 'chains', path], capsys)[1]['result']['chains'][0]['stale'] is True
    assert [r.stale for r in view(path).rows] == [True]
    assert create(capsys, builds, root)[0] == 0
    assert chains(path) == [whole] and [r.stale for r in view(path).rows] == [False]


def test_a_chain_is_stale_exactly_when_a_stale_pair_touches_one_of_its_builds():
    pairs = [PairBuilder(HASHES[i], HASHES[i + 1]) for i in range(5)]
    for i in (1, 2):
        pairs[i].one(fn('f', 0x1000 + i, 'a'), fn('f', 0x1001 + i, 'b'))
    [chain], _ = graph.extract_chains(HASHES[:6], [p.build() for p in pairs])
    assert [n.ordinal for n in chain.nodes] == [1, 2, 3]
    marked = [i for i in range(5) if store.Staleness(frozenset({i}), False, ('x',)).chain_stale(chain, 5)]
    assert marked == [0, 1, 2, 3]


def test_an_old_series_over_pairs_that_were_never_swapped_stays_current(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    root = tmp_path / 's'
    pair_1_2(root, builds, FORWARD, swapped=False)
    path = by_the_old_reader(root, builds, capsys, monkeypatch)
    before = path.read_bytes()
    assert stale(path) == store.Staleness(frozenset(), False, ()) and len(chains(path)) == 2
    assert path.read_bytes() == before                                           # reading never rewrites the file


def test_an_old_series_without_a_raw_table_stays_current(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    """No run, or a run whose document has no `matches`: there was nothing to read the wrong way round."""
    root = tmp_path / 's'
    pair_1_2(root, builds, None, swapped=True)
    path = by_the_old_reader(root, builds, capsys, monkeypatch)
    assert stale(path).reasons == ()


def test_an_old_series_whose_raw_does_not_name_its_inputs_is_stale(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    """Nobody can tell which way round such a table lies, so nothing proves the saved chains."""
    root = tmp_path / 's'
    pair_1_2(root, builds, FORWARD, swapped=False)
    path = by_the_old_reader(root, builds, capsys, monkeypatch)
    monkeypatch.setattr(store, 'raw_orientation', lambda *_: 'unverified')
    assert stale(path).pairs == {1} and OLD_READER in stale(path).reasons[0]


def test_only_an_old_series_reads_the_raw_again_and_a_failed_read_is_its_reason(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    root = tmp_path / 's'
    pair_1_2(root, builds, FORWARD, swapped=False)
    path = series_of(root, builds, capsys)
    current = path.read_bytes()
    by_the_old_reader(root, builds, capsys, monkeypatch)
    monkeypatch.setattr('patchtrace.service.MAX_RAW_BYTES', 1)
    found = stale(path)
    assert found.pairs == {0, 1} and all('preserved raw output is missing or exceeds' in r for r in found.reasons)
    path.write_bytes(current)
    assert stale(path).reasons == ()


def test_the_direct_pair_is_judged_too(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    root = tmp_path / 's'
    pair_1_2(root, builds, FORWARD, swapped=False)
    ProjectService.create(builds[2], builds[0], 'direct', root / 'direct').close()
    import_pair(root / 'direct', [], matches={'address_matches': {'3000': [['1000', TYPES]]}})
    with ProjectService.open(root / 'direct') as opened:
        opened.swap_orientation()
    path = by_the_old_reader(root, builds, capsys, monkeypatch, '--direct')
    found = stale(path)
    assert found.pairs == frozenset() and found.direct and found.reasons[0].startswith('pair 0→2: ')
    assert create(capsys, builds[:3], root, '--direct')[0] == 0
    assert stale(path).reasons == () and {c.status for c in store.load(path).chains} == {'confirmed', 'inferred'}


def test_the_reader_version_is_recorded_and_an_unknown_one_is_refused(builds, tmp_path, capsys):  # noqa: F811
    path = series_of(tmp_path / 's', builds, capsys)
    document = json.loads(path.read_text(encoding='utf-8'))
    assert document['raw_reader'] == 2
    path.write_text(json.dumps(document | {'raw_reader': 3}), encoding='utf-8')
    with pytest.raises(NwayError, match='PT-NWAY-STORAGE'):
        store.load(path)


# ---- a table in the recorded order: the relation-group rule ---------------------------------------------------------

def relations_by_entry(raw, taken_old, taken_new):
    """The rule before relation groups: every entry is judged on its own."""
    parsed = graph._read_address_matches(raw)[0]
    claims = {}
    for entries in parsed.values():
        for new in {new for new, _ in entries}:
            claims[new] = claims.get(new, 0) + 1
    for old, entries in sorted(parsed.items()):
        targets = sorted({new for new, _ in entries})
        if old not in taken_old and not any(new in taken_new for new in targets):
            one = len(targets) == len(entries) == 1 and claims[targets[0]] == 1
            yield old, tuple(targets), one, tuple(entries[0][1]) if one else ()


def test_the_check_of_the_group_rule_is_exact():
    """`entry_rule_differs` is true exactly when the two rules give different relations."""
    seen, rng = set(), random.Random(9)
    for _ in range(600):
        news = [f'{0x2000 + n:x}' for n in range(5)]
        raw = {'address_matches': {f'{0x1000 + o:x}': [[new, TYPES] for new in rng.choices(news, k=rng.choice((0, 1, 1, 2)))]
                                   for o in range(rng.randint(1, 5))}}
        pair = PairBuilder(HASHES[0], HASHES[1])
        for i in range(rng.randint(0, 2)):
            pair.one(fn(f'o{i}', 0x1000 + rng.randrange(6) + 16 * i), fn(f'n{i}', 0x2000 + rng.randrange(6) + 16 * i))
        project = pair.build()
        taken = [{f.address and int(f.address, 16) for m in project.matches for f in getattr(m, side)}
                 for side in ('older', 'newer')]
        now = [(int(r.older[0].address, 16), tuple(int(f.address, 16) for f in r.newer), r.category == 'unchanged',
                tuple(r.match_types)) for r in graph._raw_relations(raw, 'run', *taken)]
        differs = graph.entry_rule_differs(raw, project)
        assert differs == (now != list(relations_by_entry(raw, *taken))), raw
        seen.add(differs)
    assert seen == {False, True}


def test_an_old_series_with_relations_the_group_rule_drops_is_stale(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    """2200 -> 3100 is no 1:1 relation: 3100 is also claimed by 2100, which a correction or a match decides. The old
    rule recorded `ambiguous` for 2200, the current one says that the raw table tells nothing about it."""
    root = tmp_path / 's'
    root.mkdir()
    ProjectService.create(*builds[1:3], 'pair', root / 'pair-b1-b2').close()
    import_pair(root / 'pair-b1-b2', [(('g', 0x2100, 'g1'), ('g', 0x3900, 'g2'), 0.5)], matches={'address_matches': {
        '2000': [['3000', TYPES]], '2100': [['3100', TYPES], ['3900', TYPES]], '2200': [['3100', TYPES]]}})
    path = by_the_old_reader(root, builds, capsys, monkeypatch)
    assert stale(path).pairs == {1} and OLD_READER in stale(path).reasons[0]


# ---- the Series window ------------------------------------------------------------------------------------------------

def view(path):
    return vm.load_view(path, DiskPairReader(), threading.Event())


def test_the_view_names_the_reason_although_every_pair_project_is_intact(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    root = tmp_path / 's'
    pair_1_2(root, builds, {'address_matches': {'2000': [['5000', TYPES]], '3000': [['2100', TYPES]]}}, swapped=True)
    path = by_the_old_reader(root, builds, capsys, monkeypatch)
    loaded = view(path)
    assert [p.state for p in loaded.pairs] == ['ok', 'ok'] and [r.stale for r in loaded.rows] == [True]
    assert loaded.state == 'partial' and OLD_READER in loaded.message and 'pair 1→2' in loaded.message
    assert create(capsys, builds[:3], root)[0] == 0
    assert OLD_READER not in view(path).message


def test_an_empty_series_of_the_old_reader_does_not_claim_that_there_is_no_chain(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    root = tmp_path / 's'
    pair_1_2(root, builds, {'address_matches': {'3000': [['2000', TYPES]]}}, swapped=True)
    path = by_the_old_reader(root, builds, capsys, monkeypatch)
    loaded = view(path)
    assert chains(path) == [] and loaded.state == 'empty' and OLD_READER in loaded.message
    assert create(capsys, builds[:3], root)[0] == 0
    assert chains(path) == [[(0x1000, 'f'), (0x2000, 'f'), (0x3000, None)]]


def test_a_series_whose_every_pair_is_affected_is_stale_as_a_whole(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    root = tmp_path / 's'
    pair_1_2(root, builds, {'address_matches': {'2000': [['5000', TYPES]]}}, swapped=True)
    ProjectService.create(builds[1], builds[0], 'pair', root / 'pair-b0-b1').close()
    import_pair(root / 'pair-b0-b1', [(('f', 0x2000, 'v1'), ('f', 0x1000, 'v0'), 0.75)], matches={'address_matches': {}})
    with ProjectService.open(root / 'pair-b0-b1') as opened:
        opened.swap_orientation()
    path = by_the_old_reader(root, builds, capsys, monkeypatch)
    loaded = view(path)
    assert stale(path).pairs == {0, 1} and len(loaded.rows) == 1
    assert loaded.state == 'stale' and loaded.message.count(OLD_READER) == 2


def test_a_cancelled_load_reads_no_further_raw_document(builds, tmp_path, capsys, monkeypatch):  # noqa: F811
    """Each preserved raw may be 100 MiB, so an old series must notice the cancellation between two pairs."""
    root = tmp_path / 's'
    pair_1_2(root, builds, FORWARD, swapped=False)
    path = by_the_old_reader(root, builds, capsys, monkeypatch)
    cancel, read = threading.Event(), []

    def slow(target, _project):
        read.append(target.name)
        cancel.set()
        return True

    monkeypatch.setattr(store, '_read_the_same_before', slow)
    with pytest.raises(NwayError, match='PT-NWAY-CANCEL'):
        vm.load_view(path, DiskPairReader(), cancel)
    assert len(read) == 1


def test_a_reverted_event_on_an_unchanged_hop_is_named_as_an_older_result(builds, tmp_path, capsys):  # noqa: F811
    root = tmp_path / 's'
    pair_1_2(root, builds, FORWARD, swapped=False)
    path = series_of(root, builds, capsys)
    document = json.loads(path.read_text(encoding='utf-8'))
    chain = next(c for c in document['chains'] if c['edges'][-1]['category'] == 'unchanged')
    assert not stale(path).reasons
    # what the version that counted a build without stored code as a change wrote
    chain['events'].append({'kind': 'reverted', 'ordinal': 2, 'detail': 'code text equals build 0'})
    path.write_text(json.dumps(document), encoding='utf-8')
    found = stale(path)
    [reason] = found.reasons
    assert 'older version' in reason and 'reverted' in reason
    loaded = store.load(path)
    assert [found.chain_stale(c, 2) for c in loaded.chains] == [c.chain_id == chain['chain_id'] for c in loaded.chains]
    view = vm.load_view(path, DiskPairReader(), threading.Event())
    assert [r.stale for r in view.rows] == [c.chain_id == chain['chain_id'] for c in loaded.chains]
    assert create(capsys, builds[:3], root)[0] == 0 and not stale(path).reasons
