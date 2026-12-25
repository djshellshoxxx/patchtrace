"""SPEC-28/C6: evidence text attributes a manual correction to the analyst, never to Ghidriff (verdicts unchanged)."""
from __future__ import annotations

import json

import pytest
from test_report2_support import FakeEvidence
from test_secondary_bindiff import build
from test_secondary_reconcile import alt, gmatch, mset, sm

from patchtrace import cli
from patchtrace.report2.sections.engine_evidence import build_engine_evidence
from patchtrace.secondary.evidence import assess_reports
from patchtrace.secondary.reconcile import reconcile
from patchtrace.service import ProjectService

LIMITATION = 'manual correction (not engine output)'
CASES = {  # status -> the secondary set that produces it for the match 0x10 > 0x20
    'agreement': mset(sm(0x10, 0x20)), 'disagreement': mset(sm(0x10, 0x30)), 'absent': mset(),
    'not-comparable': mset(),
    'alternative': mset(sm(0x10, 0x30)).model_copy(update={'alternatives': (alt('older', 0x10, 0x10, 0x20, 2),)})}


def assessed(status: str, manual: bool):
    older = ['10', '11'] if status == 'not-comparable' else '10'
    match = gmatch('m', older, '20').model_copy(update={'manual': manual})
    report = reconcile([match], CASES[status])
    assessment = assess_reports((report,))
    return report.rows[0], assessment.rows[0], build_engine_evidence(FakeEvidence(assessment)).value.rows[0]


@pytest.mark.parametrize('status', sorted(CASES))
def test_manual_rows_never_name_ghidriff_and_keep_the_verdict(status):
    plain_rec, plain, _ = assessed(status, False)
    rec, row, exported = assessed(status, True)
    texts = [rec.note, row.explanation, *row.limitations, exported.explanation, *exported.limitations,
             *(c.engine for c in exported.channels), *(c.note for c in exported.channels)]
    assert not [t for t in texts if 'ghidriff' in t.lower()]
    assert 'analyst correction' in row.explanation.lower() and row.limitations[0] == LIMITATION
    assert exported.explanation == row.explanation and LIMITATION in exported.limitations
    assert exported.channels[0].engine == 'analyst-correction'
    assert rec.manual and row.manual and not plain_rec.manual and not plain.manual
    # Attribution only: every judgement field equals the engine-paired row's.
    for name in ('verdict', 'tier', 'evidence_index', 'supporting_engines', 'contradicting_engines',
                 'missing_engines', 'alternative_ranks'):
        assert getattr(row, name) == getattr(plain, name), name


def test_engine_rows_keep_their_wording():
    _, row, exported = assessed('absent', False)
    assert row.explanation == 'Only Ghidriff has an address-comparable match; absence is not contradiction.'
    assert LIMITATION not in row.limitations
    assert (exported.channels[0].engine, exported.channels[0].note) == ('ghidriff', 'base pairing')


def test_cli_reconcile_after_a_correction_names_the_analyst(tmp_path, capsys):
    service = ProjectService.sample(tmp_path / 'case')
    try:
        sides = {a.side: a.sha256 for a in service.project.artifacts}
        target = next(m for m in service.project.matches if m.older and m.newer)
        service.correct_match(target.id, [f.id for f in target.older], [f.id for f in target.newer], 'modified',
                              'checked by hand')
        root = service.root
    finally:
        service.close()
    db = build(tmp_path / 'x.BinDiff', hashes=(sides['older'], sides['newer']))
    assert cli.main(['secondary', 'import-bindiff', str(root), str(db), '--json']) == 0
    capsys.readouterr()
    assert cli.main(['secondary', 'reconcile', str(root), '--json']) == 0
    rows = {r['match_id']: r for r in json.loads(capsys.readouterr().out)['result']['match_evidence']}
    manual = rows.pop(target.id)
    assert LIMITATION in manual['limitations'] and 'Ghidriff' not in manual['explanation']
    assert rows and not any(LIMITATION in r['limitations'] for r in rows.values())
