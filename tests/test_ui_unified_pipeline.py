"""SPEC-31 U4: the Unified panel over the REAL pipeline, no fakes on the run path. A synthetic project (two tiny PEs and the
stored Ghidriff document of the S0 tests) with hand-assembled ProgramIR sidecars; the Run button prepares, executes
(worker child process, or in process when the platform forbids it) and publishes on the real code, and the panel then shows
what the product stored. Offscreen Qt. Synthetic data: nothing here is live evidence."""
from __future__ import annotations

import time
from dataclasses import replace
from types import SimpleNamespace

import pytest
from PySide6.QtWidgets import QApplication
from qt_support import settings, top_level_windows  # noqa: F401  (the fixture is used by name)
from unified_s0_fixtures import make_project
from unified_wire_support import (
    DAMAGE,
    bundle_next_to,
    damage_bundle,
    fake_backend,
    keep_same_text,
    place_gzfs,
    place_pair,
)

from patchtrace.gui.tips import register_tips
from patchtrace.ui import MainWindow
from patchtrace.unified import pipeline
from patchtrace.unified.limits import UnifiedError
from patchtrace.unified.panel import TEMPLATES, TIPS


@pytest.fixture(autouse=True)
def tips():
    register_tips(TIPS, TEMPLATES)


def wait_for(condition, seconds=60.0):
    deadline = time.monotonic() + seconds
    while not condition() and time.monotonic() < deadline:
        QApplication.processEvents()
        time.sleep(0.01)
    assert condition()


@pytest.fixture
def real(request, qtbot, tmp_path, settings):  # noqa: F811
    service = make_project(tmp_path / 'project')
    place_pair(service, scratch=tmp_path, keep_same=getattr(request, 'param', 0x77))
    window = MainWindow(service, settings, tmp_path / 'profiles')
    qtbot.addWidget(window)
    window.show()
    assert window.panels.show_panel('unified') is not None
    controller = window.panels.controller('unified')
    controller.settings.set('enabled', True)
    controller.engine_busy = lambda: False
    yield window, controller, service
    window.close()
    if window.service:
        window.service.close()
        window.service = None


def run_to_result(controller):
    controller.reload()
    wait_for(lambda: controller.vm is not None and controller.vm.state == 'U1')      # nothing stored yet
    controller.update_controls()
    assert controller.panel.run_button.isEnabled()
    controller.panel.run_button.click()
    wait_for(lambda: controller.vm is not None and controller.vm.state in ('U3', 'U4') and not controller.tasks.busy('unified-run'))


def test_run_button_publishes_a_real_result_and_the_panel_shows_it(real):
    window, controller, service = real
    before = (service.project.revision, [m.id for m in service.project.matches])
    run_to_result(controller)
    vm = controller.vm
    assert vm.rows and vm.manifest.ir_older is not None and vm.manifest.status in ('complete', 'partial')
    assert controller.panel.table.isVisible() and controller.panel.model.rowCount() >= 1
    names = {r.function_label for r in vm.rows}
    assert any('get_version' in n for n in names) and any('read_item' in n for n in names)
    changed = next(r for r in vm.rows if 'get_version' in r.function_label)
    assert changed.materiality in ('material', 'review') and changed.decision == 'matched'
    assert (service.project.revision, [m.id for m in service.project.matches]) == before    # D-02: derived, apart
    assert top_level_windows() == [window]


def test_a_row_without_a_ghidriff_match_shows_the_stored_disassembly_in_the_panel(real):
    window, controller, service = real
    run_to_result(controller)
    controller.nav = SimpleNamespace(select_match=lambda match_id, clear_filters=False: True)
    row = next(r for r in controller.vm.rows if r.ghidriff_match_id is None and 'keep_same' in r.function_label)
    code = controller.panel.code
    controller.show_row(row)
    wait_for(lambda: 'MOV' in code.view.panes['older'].toPlainText())
    older, newer = (code.view.panes[side].toPlainText() for side in ('older', 'newer'))
    assert older.splitlines()[0][:8].strip('0123456789abcdef') == '' and 'MOV' in newer
    assert code.shown_mode() == 'disassembly' and not code.view.hunks        # no decompiled text is stored yet
    assert code.status.full_text().startswith('Disassembly from ProgramIR (Ghidra')
    assert 'decompiled code unavailable for this pair' in code.status.full_text()
    assert top_level_windows() == [window]


def test_explain_on_a_matched_row_opens_the_context_preview_with_the_real_fragment(real, monkeypatch):
    window, controller, service = real
    run_to_result(controller)
    seen = []
    monkeypatch.setattr(window, 'preview_interpretation', lambda *a, notes=(): seen.append(list(notes)))
    row = next(r for r in controller.vm.rows if r.ghidriff_match_id)
    controller.nav = SimpleNamespace(select_match=lambda match_id, clear_filters=False: True)
    controller.explain(row)
    wait_for(lambda: seen)
    (title, text, omitted), = seen[0]
    assert title.startswith('Unified row') and text and isinstance(omitted, tuple)


def test_a_second_run_reuses_the_stored_result(real):
    _, controller, _ = real
    run_to_result(controller)
    first = controller.vm.result_id
    controller.panel.run_button.click()
    wait_for(lambda: not controller.tasks.busy('unified-run'))
    controller.reload()
    wait_for(lambda: controller.vm is not None and controller.vm.state in ('U3', 'U4'))
    assert controller.vm.result_id == first
    assert pipeline.recent_runs(controller.window.service)


# --- a bundled runtime that Compare would refuse -------------------------------------------------------------------------

ONE_TO_DECOMPILE = pytest.mark.parametrize('real', [0x78], indirect=True)   # a constant-only edit asks for a decompile


@pytest.fixture
def bundle(real, tmp_path, monkeypatch):
    """A bundled runtime whose paths Setup saved."""
    window, _controller, _service = real
    ref = bundle_next_to(tmp_path / 'app')
    monkeypatch.setenv('PATCHTRACE_BUNDLE_DIR', str(tmp_path / 'app'))
    for name, path in (('python', ref.python), ('ghidra', ref.ghidra), ('java_home', ref.java_home)):
        window.settings.setValue(f'backend/{name}', str(path))
    return ref


@ONE_TO_DECOMPILE
@pytest.mark.parametrize('damage', DAMAGE)
def test_a_damaged_bundle_costs_the_decompile_and_the_panel_says_why(real, bundle, damage):
    _window, controller, service = real
    place_gzfs(service)
    damage_bundle(bundle, damage)
    run_to_result(controller)
    assert controller.vm.state == 'U3' and controller.vm.rows and controller.last_error == ''
    assert f'decompile-skipped:{DAMAGE[damage].lower()}' in controller.vm.warnings
    said = controller.panel.status.full_text()
    assert DAMAGE[damage] in said and 'was not started' in said and 'extract the complete ZIP again' in said
    controller.panel.show_hidden.toggle()       # a filter keeps the notice
    assert controller.panel.status.full_text() == said
    controller._show(replace(controller.vm, state='U6', state_text='The result is stale.', stale_reason='an edit'))
    assert controller.panel.status.full_text() == 'The result is stale.'    # a new run is needed anyway


def forget_saved_paths(window) -> None:
    for name in ('python', 'ghidra', 'java_home'):
        window.settings.remove(f'backend/{name}')


@ONE_TO_DECOMPILE
@pytest.mark.parametrize('damage', ['cut-jar', 'cut-manifest', 'no-manifest', 'linked-folder'])
def test_the_panel_names_the_damaged_bundle_also_when_no_path_was_ever_saved(real, bundle, damage):
    """The full package needs no Setup, so empty paths are its normal state."""
    window, controller, service = real
    place_gzfs(service)
    forget_saved_paths(window)
    damage_bundle(bundle, damage)
    run_to_result(controller)
    assert controller.vm.state == 'U3' and controller.vm.rows and controller.last_error == ''
    assert f'decompile-skipped:{DAMAGE[damage].lower()}' in controller.vm.warnings
    said = controller.panel.status.full_text()
    assert f'{DAMAGE[damage]}: ' in said and 'was not started' in said
    assert 'extract the complete ZIP again' in said


@ONE_TO_DECOMPILE
@pytest.mark.parametrize('saved', [True, False])
def test_a_bundle_folder_that_is_gone_is_named_only_when_its_paths_were_saved(real, bundle, tmp_path, saved):
    window, controller, service = real
    place_gzfs(service)
    if not saved:
        forget_saved_paths(window)
    bundle.root.rename(tmp_path / 'aside')
    run_to_result(controller)
    said = controller.panel.status.full_text()
    if saved:
        assert 'decompile-skipped:pt-bundle-missing' in controller.vm.warnings
        assert 'PT-BUNDLE-MISSING: ' in said
    else:       # the same as a package without a bundle
        assert 'decompile-skipped:no-backend' in controller.vm.warnings and said == ''


@ONE_TO_DECOMPILE
def test_a_damaged_bundle_is_no_matter_for_a_run_without_retained_programs(real, bundle):
    _window, controller, _service = real
    damage_bundle(bundle, 'cut-jar')
    run_to_result(controller)
    assert controller.vm.state == 'U3' and 'decompile-skipped:no-gzf' in controller.vm.warnings
    assert controller.panel.status.full_text() == '' and controller.last_error == ''


@ONE_TO_DECOMPILE
def test_the_notice_about_the_bundle_ends_with_the_next_run(real, bundle, tmp_path, monkeypatch):
    window, controller, service = real
    place_gzfs(service)
    damage_bundle(bundle, 'cut-jar')
    run_to_result(controller)
    status = controller.panel.status
    wait_for(lambda: 'PT-BUNDLE-SIZE' in status.full_text())
    texts = {'older': {0x1300: keep_same_text('0x77')}, 'newer': {0x1380: keep_same_text('0x78')}}
    works = fake_backend(tmp_path, texts)
    with monkeypatch.context() as patched:
        patched.setattr(window, 'backend_config', lambda: works)
        controller.panel.run_button.click()
        wait_for(lambda: status.full_text() == '')
    assert controller.vm.state == 'U3' and not [x for x in controller.vm.warnings if 'decompile' in x]
    decompiled = controller.vm.result_id
    controller.panel.run_button.click()     # the damaged bundle again: the decompiled result stays, the panel says why
    wait_for(lambda: controller.last_error)
    assert status.full_text() == controller.last_error
    assert 'PT-BUNDLE-SIZE' in controller.last_error and 'extract the complete ZIP again' in controller.last_error
    controller.reload()
    wait_for(lambda: status.full_text() == '')
    assert controller.vm.result_id == decompiled and not [x for x in controller.vm.warnings if 'decompile' in x]


def test_a_run_that_cannot_be_prepared_says_why(real, monkeypatch):
    """The preparation runs on the task thread, and only the class of an exception crosses that boundary."""
    _window, controller, _service = real
    controller.reload()
    wait_for(lambda: controller.vm is not None and controller.vm.state == 'U1')

    def refuse(request, **_):
        raise UnifiedError('PT-UNIFIED-INPUT', 'The unified inputs are not usable', reason='sample-reason')
    monkeypatch.setattr(pipeline, 'resolve_request', refuse)
    controller.update_controls()
    controller.panel.run_button.click()
    wait_for(lambda: controller.last_error)
    assert 'PT-UNIFIED-INPUT: The unified inputs are not usable [sample-reason]' in controller.last_error
    assert controller.panel.status.full_text() == controller.last_error
