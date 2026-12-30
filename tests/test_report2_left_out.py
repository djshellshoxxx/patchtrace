"""A section the analyst unticked is reported as left out by choice, never as "none were fetched" (SPEC-50 amendment A-10).

Every section key goes through the real Export dialog list. The sections are fixtures; the project is synthetic."""
from __future__ import annotations

import json
import os
from dataclasses import replace

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

import pytest
from PySide6.QtCore import Qt
from test_report2_support import hostile_project, synergy_sections

from patchtrace.models import AnalysisRun
from patchtrace.report2 import adapters
from patchtrace.report2.assemble import _ABSENT
from patchtrace.report2.contracts import Series, SeriesBuild, SeriesPair, Truncated, UnifiedResult
from patchtrace.report2.export_vm import SECTION_LABELS, ExportViewModel
from patchtrace.report2.inputs import SectionInputs, SectionNote
from patchtrace.reports import export_project
from patchtrace.ui import ExportDialog

STAGED = {'name': 'zorblattproj.pdb', 'guid_age': 'A' * 33, 'sha256': 'b' * 64}
# key: (the sentence a report must hold, a fragment of the section's own data).
LEFT_OUT = {
    'engine_evidence': ('Cross-engine evidence left out by choice; the project holds 2 records.', 'rz-diff'),
    'series': ('Series context left out by choice; the project holds 2 records.', 'series label'),
    'unified_result': ('Unified result reference left out by choice; the project holds 1 record.', '9f' * 32),
    'build_facts': ('Build facts left out by choice; the project holds 1002 records.', 'company_name'),
    'symbols': ('Symbol mode left out by choice; the project holds 1 record.', 'zorblattproj'),
    'advisories': ('Advisories left out by choice; the project holds 1 record.', 'evil.example'),
    'leads': ('Leads left out by choice; the project holds 1 record.', 'Two channels agree'),
}
NOTES = tuple(SectionNote(key, f'{key}{extra}: a note about {key}') for key in LEFT_OUT for extra in ('', ' (KB context)'))


@pytest.fixture(autouse=True)
def no_artifact(tmp_path_factory, monkeypatch):
    monkeypatch.setattr('patchtrace.calibration.artifact.BUNDLED_DIR', tmp_path_factory.mktemp('nocal'))


@pytest.fixture
def full():
    """(project, sections): every optional section holds data, and every one has notes of its own."""
    project, a, b = hostile_project()
    project.runs.append(AnalysisRun(status='completed', backend='ghidriff', backend_version='1.0', settings={
        'symbol_mode': 'local', 'launcher_version': '1.2.3', 'staged_symbols': [STAGED]}))
    series = Series(builds=[SeriesBuild(ordinal=n, label=f'series label {n}', sha256=str(n) * 64) for n in (1, 2)],
                    pairs=[SeriesPair(older_ordinal=1, newer_ordinal=2, state='not_run')], gaps=[])
    unified = UnifiedResult(result_id='9f' * 32, manifest_sha256='c' * 64, status='complete', engines=['ghidriff'], stale=False)
    return project, replace(synergy_sections(a, b), symbols=None, series=series, unified_result=unified, unknowns=NOTES,
                            truncated=(Truncated(section='build_facts', omitted_count=1000),))


def written(dialog, tmp_path, fmt: str) -> str:
    out = tmp_path / f'r.{fmt}'
    export_project(dialog.project, fmt, out, **dialog.options())
    return out.read_text(encoding='utf-8')


@pytest.mark.parametrize('profile', [0, 1], ids=['local', 'share'])
@pytest.mark.parametrize('key', LEFT_OUT)
def test_an_unticked_section_is_left_out_and_said_so(qtbot, tmp_path, full, key, profile):
    project, sections = full
    dialog = ExportDialog(project, tmp_path, [], None, sections=sections)
    qtbot.addWidget(dialog)
    dialog.contract.setCurrentIndex(1)
    dialog.profile.setCurrentIndex(profile)
    sentence, data = LEFT_OUT[key]
    assert data in written(dialog, tmp_path, 'json') and _ABSENT[key] not in written(dialog, tmp_path, 'json')
    rows = {dialog.sections_list.item(i).data(Qt.ItemDataRole.UserRole): dialog.sections_list.item(i)
            for i in range(dialog.sections_list.count())}
    assert set(rows) == set(SECTION_LABELS) == set(LEFT_OUT)
    rows[key].setCheckState(Qt.CheckState.Unchecked)
    report = json.loads(written(dialog, tmp_path, 'json'))
    assert key not in report and key not in report['sections_present']
    assert sentence in report['unknowns'] and _ABSENT[key] not in report['unknowns']
    assert [note for note in report['unknowns'] if note.startswith(key)] == []  # no note about data that is not there
    assert {note for note in NOTES if not note.startswith(key)} <= set(report['unknowns'])
    assert [t['section'] for t in report['truncated']] == ([] if key == 'build_facts' else ['build_facts'])
    for fmt in ('json', 'md', 'html'):
        text = written(dialog, tmp_path, fmt)
        assert data not in text and 'left out by choice' in text


def test_a_section_without_data_keeps_its_sentence_and_its_notes(full):
    project, sections = full
    vm = ExportViewModel(project, replace(sections, advisories=None))
    vm.set_contract(1)
    vm.set_section_checked('advisories', False)
    chosen = vm.sections_for_export()
    assert chosen.excluded == () and chosen.unknowns == NOTES


def test_the_other_run_settings_stay_when_symbols_are_left_out(tmp_path, full):
    project, sections = full
    vm = ExportViewModel(project, sections)
    vm.set_contract(1)
    vm.set_section_checked('symbols', False)
    project.runs[-1].settings['ghidra_version'] = '11.3'
    out = tmp_path / 'r.json'
    export_project(project, 'json', out, **vm.export_kwargs())
    settings = [run['settings'] for run in json.loads(out.read_text(encoding='utf-8'))['analysis_runs']]
    assert {'ghidra_version': '11.3'} in settings


def test_a_note_leaves_with_its_section_by_its_field_not_by_its_text(full):
    project, sections = full
    notes = (SectionNote('advisories', 'a note that names no section'), 'a note about the whole report')
    vm = ExportViewModel(project, replace(sections, unknowns=notes))
    vm.set_contract(1)
    vm.set_section_checked('advisories', False)
    assert vm.sections_for_export().unknowns == ('a note about the whole report',)


def test_every_producer_note_carries_its_section_key():
    unknowns = adapters._Unknowns()
    assert unknowns.attempt('advisories (KB context)', lambda: 1 / 0, 'omitted') is None
    unknowns.about('leads', 'no prefix here')
    done = adapters._with_unknowns(SectionInputs(), unknowns)
    assert [(n.section, str(n)) for n in done.unknowns] == [
        ('advisories', 'advisories (KB context): producer failed (ZeroDivisionError); omitted'),
        ('leads', 'no prefix here')]
