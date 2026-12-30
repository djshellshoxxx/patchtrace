"""Several functions of one build have one name, and more than one of them has a record (WB2 A1 and A3, CG-1).

The call lists of HandleA name `validate` in both builds. Which function that is, the lists do not say. The
random builds at the end check every certain statement of the call delta, the edges and the leads against the
calls that were drawn."""
from __future__ import annotations

import random

import pytest
from callgraph_cli_support import make_project, match_id, run
from callgraph_delta_support import Entries, by_label
from callgraph_graph_support import reader_for
from test_callgraph_shared_names import V1, V2, T, pair, project_input, record, snap_of

from patchtrace.callgraph.blast import entry_distance
from patchtrace.callgraph.cli import OK
from patchtrace.callgraph.delta import DeltaContext, compute_deltas, diff_types_by_match
from patchtrace.callgraph.export_json import build_export
from patchtrace.callgraph.leads import build_leads
from patchtrace.callgraph.pairing import ExtraOpinion, PairMap
from patchtrace.callgraph.panel_data import QuerySpec, load_from_input, query
from patchtrace.callgraph.project_input import (
    SHARED_NAME,
    EmittedPair,
    Entry,
    ProjectInput,
    read_project_input,
)
from patchtrace.callgraph.query import SHARED_CENTRE_NOTE
from patchtrace.callgraph.raw_matches import RawMatchesResult, parse_raw_matches
from patchtrace.callgraph.snapshot import build_snapshot
from patchtrace.callgraph.view_model import changes_view

VALIDATE = [['validate', T]]


def document(modified, added=(), deleted=(), **names) -> dict:
    table = {'HandleA': [['HandleA', T]], 'HandleB': [['HandleB', T]], **names}
    return {'old_meta': {}, 'new_meta': {},
            'functions': {'added': list(added), 'deleted': list(deleted), 'modified': modified},
            'matches': {'name_matches': table, 'address_matches': {}}}


def handlers(**changes) -> list[dict]:
    found = [pair('HandleA', 0x140001000, ['validate']),
             pair('HandleB', 0x140001200, ['validate'], **changes)]
    for item in found:
        item['diff_type'] = ['code', 'called']
    return found


def moved() -> dict:
    """The newer build adds a second `validate`, and HandleA calls that one instead of the old one."""
    both = pair('validate', V1, calling=['HandleA', 'HandleB'], new_calling=['HandleB'])
    added = [record('validate', V2, calling=['HandleA'])]
    return document([*handlers(), both], added=added, validate=VALIDATE)


def dropped() -> dict:
    """The older build has a second `validate`, called by HandleB only. HandleA calls the other one."""
    both = pair('validate', V1, calling=['HandleA'])
    deleted = [record('validate', V2, calling=['HandleB'])]
    return document([*handlers(new_called=[]), both], deleted=deleted, validate=VALIDATE)


def load(raw):
    project, data = project_input(raw)
    return load_from_input(data, project, lambda: False)


def test_a_call_that_can_have_moved_to_an_added_function_of_that_name_is_no_same_link():
    loaded = load(moved())
    delta = by_label(loaded.deltas, 'HandleA')
    assert [(c.cls, c.older_label, c.newer_label, c.reason) for c in delta.changes] == [
        ('cannot-determine', 'validate', 'validate', SHARED_NAME)]
    assert delta.downgrade == 'none'
    rows = changes_view(loaded.deltas, loaded.leads, hide_noise=True).rows
    assert 'HandleA' in {row.name for row in rows}


def test_a_call_to_one_of_two_older_functions_of_that_name_is_not_an_added_call():
    delta = by_label(compute_deltas(snap_of(dropped())), 'HandleA')
    assert {c.cls for c in delta.changes} == {'cannot-determine'}
    assert {c.reason for c in delta.changes} == {SHARED_NAME}


@pytest.mark.parametrize('make', [moved, dropped])
def test_the_command_line_reports_the_call_as_not_comparable(tmp_path, make):
    shown = run('delta', str(make_project(tmp_path / 'p', make())), '--json')
    assert shown.code == OK
    [delta] = [d for d in shown.document['result']['deltas'] if d['newer_label'] == 'HandleA']
    assert {c['cls'] for c in delta['changes']} == {'cannot-determine'} and delta['downgrade'] == 'none'


def test_two_older_functions_that_became_one_name_are_not_told_apart():
    """No `validate` changed, so none has a record. The older names differ, and HandleA can have moved."""
    raw = document(handlers(), check_a=VALIDATE, check_b=VALIDATE)
    raw['functions']['modified'][0]['old']['called'] = ['check_a']
    [change] = by_label(compute_deltas(snap_of(raw)), 'HandleA').changes
    assert (change.cls, change.older_label, change.newer_label) == ('cannot-determine', 'check_a', 'validate')


def test_a_caller_and_a_callee_that_both_share_their_names_are_not_tied(tmp_path):
    """Two `get` and two `lookup`, one record each. The lists say that some `get` calls some `lookup`."""
    raw = document([pair('get', V1, ['lookup']), pair('lookup', V2, calling=['get'])],
                   get=[['get', T]] * 2, lookup=[['lookup', T]] * 2)
    snap = snap_of(raw)
    for side in ('older', 'newer'):
        graph = snap.side(side)
        [(src, dst)] = graph.support
        assert (graph.nodes[src].kind, graph.nodes[dst].kind) == ('function', 'ambiguous')
    assert any(note.startswith('2 call claims were not attributed') for note in snap.limitations)
    assert [c.cls for c in by_label(compute_deltas(snap), 'get').changes] == ['cannot-determine']
    root = make_project(tmp_path / 'p', raw)
    shown = run('paths', str(root), '--from', 'get', '--to', 'lookup').out
    assert 'get -> lookup (ambiguous name)' in shown and 'Not found' not in shown
    callers = run('neighbours', str(root), '--match', match_id(root, 'lookup'), '--direction', 'callers',
                  '--side', 'newer')
    assert 'get ->' not in callers.out


def test_a_name_that_several_functions_can_have_is_never_only_renumbering():
    """HandleA calls the `validate` with a record in both builds. The list hides a call to the other one."""
    raw = document([*handlers(), pair('validate', V1, calling=['HandleA'])], validate=VALIDATE * 2)
    project, data = project_input(raw)
    deltas = compute_deltas(build_snapshot(data), DeltaContext(diff_types=diff_types_by_match(project)))
    delta = by_label(deltas, 'HandleA')
    assert [c.cls for c in delta.changes] == ['same-link'] and delta.downgrade == 'none'
    assert any('another one of them' in note for note in delta.limitations)


def test_the_direct_callers_of_a_lead_are_those_of_its_own_record():
    raw = document([*handlers(), pair('validate', V1, calling=['HandleA'], new_called=['log']),
                    pair('validate', V2, calling=['HandleB'], new_called=['log'])],
                   added=[record('log', 0x140005000, calling=['validate'])], validate=VALIDATE * 2)
    loaded = load(raw)
    ids = {d.match_id for d in loaded.deltas if d.newer_label == 'validate'}
    leads = [lead for lead in loaded.leads if lead.match_id in ids]
    assert len(leads) == 2 and all(lead.blast is None and lead.entry is None for lead in leads)
    rows = [row for row in changes_view(loaded.deltas, loaded.leads).rows if row.name == 'validate']
    assert [row.direct_callers for row in rows] == [1, 1]


def test_a_view_centred_on_a_name_with_two_records_says_that_its_calls_are_mixed():
    """The callers of both functions meet in one node, also when the view starts at the match of one."""
    both = [pair('validate', V1, calling=['HandleA']), pair('validate', V2, calling=['HandleB'])]
    raw = document([*handlers(), *both], validate=VALIDATE * 2)
    project, data = project_input(raw)
    loaded = load_from_input(data, project, lambda: False)
    ids = {name: next(m.id for m in project.matches if m.newer[0].name == name)
           for name in ('validate', 'HandleA')}
    found = {name: query(loaded, QuerySpec(match, 'newer', 'both', 1, True), lambda: False)
             for name, match in ids.items()}
    assert [r.name for r in found['validate'].rows] == ['HandleA', 'HandleB']
    assert SHARED_CENTRE_NOTE in found['validate'].view.limitations
    assert SHARED_CENTRE_NOTE in build_export(loaded.snapshot, ids['validate']).limitations
    assert SHARED_CENTRE_NOTE not in found['HandleA'].view.limitations


def test_an_entry_name_with_several_records_starts_no_path():
    snap = snap_of(moved())
    graph = snap.newer
    [shared] = graph.by_label['validate']
    assert entry_distance(snap, 'newer', graph.nodes[shared].id, Entries('validate')).state == 'unknown'


def test_the_export_pairs_no_function_with_an_ambiguous_name():
    raw = moved()
    project, data = project_input(raw)
    match = next(m.id for m in project.matches if m.newer and m.newer[0].name == 'HandleA')
    export = build_export(build_snapshot(data), match)
    labels = {n.id: n.label for n in (*export.older.nodes, *export.newer.nodes)}
    assert [(labels[a], labels[b]) for a, b in export.correspondence] == [('HandleA', 'HandleA')]


def test_neither_an_engine_nor_a_correction_of_one_record_decides_a_name_with_two_records():
    project, data = project_input(dropped())
    first = next(m for m in project.matches if m.older and m.newer and m.newer[0].name == 'validate')
    pairs = PairMap(data, extra=[ExtraOpinion('older', 'validate', 'secondary:x', ('validate',))])
    found = pairs.partner('older', 'validate')
    assert found.kind == 'many' and [o.via for o in found.engines] == ['secondary:x']
    first.manual = True
    corrected = PairMap(read_project_input(project, None, reader_for(dropped())))
    assert corrected.partner('older', 'validate').kind == 'unknown'


# ---- random builds: every certain statement is checked against the calls that were drawn -------------------


class World:
    """Functions (number -> name) and who calls whom per build, with Ghidriff-shaped lists of names."""

    def __init__(self, seed: int) -> None:
        rng = random.Random(seed)
        names = 'abcdefg'[:rng.randint(2, 7)]
        self.names: dict[str, dict[int, str]] = {'older': {}, 'newer': {}}
        for number in range(rng.randint(3, 8)):
            name = rng.choice(names)
            sides = rng.choices([('older', 'newer'), ('older',), ('newer',)], [8, 1, 1])[0]
            for side in sides:
                self.names[side][number] = name
            if len(sides) == 2 and rng.random() < 0.3:
                self.names['newer'][number] = rng.choice(names)
        self.calls = {side: {(a, b) for a in known for b in known if rng.random() < 0.25}
                      for side, known in self.names.items()}
        self.both = self.names['older'].keys() & self.names['newer'].keys()
        for edge in [(a, b) for a in self.both for b in self.both if rng.random() < 0.5]:  # kept calls
            (self.calls['newer'].add if edge in self.calls['older'] else self.calls['newer'].discard)(edge)
        everything = self.names['older'].keys() | self.names['newer'].keys()
        self.changed = sorted(f for f in everything if f not in self.both or rng.random() < 0.5
                              or self.callees('older', f) != self.callees('newer', f))

    def callees(self, side, function) -> set[int]:
        return {b for a, b in self.calls[side] if a == function}

    def callers(self, side, function) -> set[int]:
        return {a for a, b in self.calls[side] if b == function}

    def project(self) -> ProjectInput:
        entries, pairs, table = [], [], {}
        for number in self.changed:
            labels = {}
            for side, known in self.names.items():
                labels[side] = (known[number],) if number in known else ()
                if number in known:
                    lists = [tuple(sorted({known[f] for f in found(side, number)}))
                             for found in (self.callees, self.callers)]
                    identity = (known[number], f'{side}-{number}', str(number), number, False)
                    entries.append(Entry(side, *identity, *lists))
            kind = 'modified' if number in self.both else 'removed' if labels['older'] else 'added'
            pairs.append(EmittedPair(str(number), kind, labels['older'], labels['newer'], 'x', False))
        for number in sorted(self.both):
            table.setdefault(self.names['older'][number], []).append([self.names['newer'][number], T])
        raw = RawMatchesResult(parse_raw_matches({'name_matches': table, 'address_matches': {}}), 'ok', ())
        return ProjectInput('p', 1, 'r', '1', None, 'a', 'b', tuple(entries), tuple(pairs), 'm', raw)

    def holds(self, function: int, change) -> bool:
        """Whether some pair of really called functions with these names makes the statement true."""
        old, new = self.callees('older', function), self.callees('newer', function)
        olds = {f for f in old if self.names['older'][f] == change.older_label}
        news = {f for f in new if self.names['newer'][f] == change.newer_label}
        return {'same-link': bool(olds & news), 'removed-call': bool((olds & self.both) - new),
                'callee-deleted': bool(olds - self.both), 'added-call': bool((news & self.both) - old),
                'call-to-new-function': bool(news - self.both), 'cannot-determine': True}[change.cls]


def _record(node) -> int | None:
    return int(node.function_id.split('-')[1]) if node.function_id else None


@pytest.mark.parametrize('start', range(0, 1200, 300))
def test_certain_statements_are_true_in_random_builds(start):
    seen = set()
    for seed in range(start, start + 300):
        world = World(seed)
        snap = build_snapshot(world.project())
        deltas = compute_deltas(snap, DeltaContext(diff_types={str(f): ('called',) for f in world.changed}))
        for side in ('older', 'newer'):
            graph = snap.side(side)
            for src, dst in graph.support:
                caller, callee = _record(graph.nodes[src]), _record(graph.nodes[dst])
                if caller is not None and callee is not None:
                    assert (caller, callee) in world.calls[side], (seed, side, caller, callee)
        for delta in deltas:
            function = int(delta.match_id)
            for change in delta.changes:
                seen.add(change.cls)
                assert world.holds(function, change), (seed, change)
            if delta.downgrade == 'renumber-only':
                seen.add('renumber-only')
                assert world.callees('older', function) == world.callees('newer', function), (seed, function)
        for lead in build_leads(snap, deltas):
            if lead.blast is not None:
                callers = world.callers('newer', int(lead.match_id))
                assert lead.blast.direct_callers == len({world.names['newer'][f] for f in callers})
    assert seen == {'same-link', 'removed-call', 'callee-deleted', 'added-call', 'call-to-new-function',
                    'cannot-determine', 'renumber-only'}
