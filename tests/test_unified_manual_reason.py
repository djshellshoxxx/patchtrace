"""SPEC-31 05 s1.4: a row an analyst decided says so. Synthetic rows only; the public path runs the real correction
flow, a real local result and the real CLI over a made-up project (no engine or target binary ran)."""
from __future__ import annotations

import json

import pytest
from unified_s0_fixtures import make_project

from patchtrace import cli
from patchtrace.unified import pipeline, read_model
from patchtrace.unified.contracts import Atom
from patchtrace.unified.fusion.arbiter import decide, to_match
from patchtrace.unified.read_text import DECISION_MEANING, reason_text
from patchtrace.unified.sources import SourceGroup

OLD, NEW = 0x1000, 0x1800
GROUPS = [('split', (OLD,), (NEW, NEW + 16), 'matched'), ('merged', (OLD, OLD + 16), (NEW,), 'matched'),
          ('modified', (OLD,), (NEW, NEW + 16), 'matched'), ('ambiguous', (OLD,), (NEW,), 'ambiguous')]


def atom(old, new, source='manual', step='manual-correction', tier='M', cls='E-MANUAL', card='1:1') -> Atom:
    return Atom(source=source, step=step, tier=tier, cls=cls, cardinality=card, older_rva=old, newer_rva=new)


def record(atoms, groups=()):
    [row] = decide(atoms, groups)
    return to_match(row, {}, 'a' * 64, 'b' * 64)


def manual_group(kind, older, newer, decision) -> SourceGroup:
    return SourceGroup(kind=f'manual-{kind}', source='manual', older=older, newer=newer, decision=decision,
                       reason=f'manual-{kind}', atoms=tuple(atom(o, n, card='N:M') for o in older for n in newer))


@pytest.mark.parametrize('kind,older,newer,decision', GROUPS, ids=[g[0] for g in GROUPS])
def test_a_manual_group_row_names_the_analyst_correction(kind, older, newer, decision):
    row = record([], [manual_group(kind, older, newer, decision)])
    assert row.decision == decision and row.support == ()
    text = reason_text(row)
    assert text.startswith('Set by an analyst correction') and f'{kind} group' in text
    assert 'tier B' not in text and 'share the same evidence' not in text


@pytest.mark.parametrize('old,new,build', [(OLD, None, 'newer'), (None, NEW, 'older')], ids=['older', 'newer'])
def test_a_manual_one_sided_row_names_the_analyst_correction(old, new, build):
    row = record([atom(old, new)])
    assert row.decision in ('older-only', 'newer-only') and row.hints == ('manual-one-sided',)
    assert reason_text(row) == f'Set by an analyst correction: no counterpart in the {build} build.'


def test_automatic_rows_never_claim_an_analyst_decision():
    engine = [atom(OLD, NEW + 16 * i, 'ghidriff', 'SymbolsHash', 'A', 'E-NAME', '1:N') for i in (0, 1)]
    inferred = record([], [SourceGroup(kind='ghidriff-1n', source='ghidriff', older=(OLD,), newer=(NEW, NEW + 16),
                                       decision='ambiguous', reason='one-to-many', atoms=tuple(engine))])
    assert reason_text(inferred) == DECISION_MEANING['ambiguous']
    lone = record([atom(OLD, None, 'ghidriff', 'deleted', 'W', 'E-UNKNOWN')])
    assert reason_text(lone) == DECISION_MEANING['older-only']
    # the hint alone, without the analyst's own tier M atom in the row, is not analyst evidence
    for row, hint in ((inferred, 'manual-group:ambiguous'), (lone, 'manual-one-sided')):
        assert 'analyst' not in reason_text(row.model_copy(update={'hints': (hint,)}))


@pytest.mark.parametrize('kind', ['split', 'merged', 'ambiguous'])
def test_the_desktop_detail_and_the_reopened_cli_attribute_the_group(tmp_path, capsys, kind):
    service = make_project(tmp_path / 'project')
    try:
        first, second = [m for m in service.project.matches if m.older and m.newer][:2]
        older = [first.older[0].id] + ([second.older[0].id] if kind == 'merged' else [])
        newer = [first.newer[0].id] + ([] if kind == 'merged' else [second.newer[0].id])
        service.correct_match(first.id, older, newer, kind, 'analyst group')
        report = pipeline.run_unified(service, pipeline.UnifiedOptions(isolate=False, use_ir=False, decompile=False,
                                                                       sources=('manual',)))
        assert report.status == 'ok'
        vm = read_model.load_unified(read_model.request_from_service(service))
        [row] = vm.rows
        detail, root = read_model.row_detail(vm, row), service.root
    finally:
        service.close()
    assert cli.main(['unified', 'explain', str(root), '--row', row.row_id, '--json']) == 0
    assert json.loads(capsys.readouterr().out)['result']['detail'] == detail
    decision = next(line for line in detail.split('\n') if line.startswith('Decision:'))
    assert 'Set by an analyst correction' in decision and f'{kind} group' in decision
