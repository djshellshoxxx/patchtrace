"""The desktop asks before a new result replaces corrections and reviews, and says where they were saved
(docs/specs/ui.md, "Replacing corrected results"; docs/specs/manual-corrections-exchange.md section 9).

Evidence class: offscreen Qt on the synthetic sample; the comparison backend is a stub that publishes a result file."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QFileDialog, QMessageBox
from qt_support import join_gui_threads, main_window, settings  # noqa: F401

from patchtrace import corrections_exchange as exchange
from patchtrace.models import AnalysisRun, uid
from patchtrace.sample import sample_diff

YES, NO = QMessageBox.StandardButton.Yes, QMessageBox.StandardButton.No
FLOWS = ['import', 'analysis']
CLOSE_FIRST = 'Close the project before you run "patchtrace corrections import".'


class Flow:
    """Both ways the desktop replaces the relations, behind one `start`."""

    def __init__(self, kind, window, qtbot, monkeypatch, tmp_path):
        self.kind, self.window, self.qtbot = kind, window, qtbot
        self.asked, self.errors, self.compared, self.answer = [], [], [], YES
        self.source = tmp_path / 'result.json'
        self.source.write_text(json.dumps(sample_diff(window.project)), encoding='utf-8')
        monkeypatch.setattr(QMessageBox, 'exec', lambda box: self.asked.append(box) or self.answer)
        monkeypatch.setattr(QFileDialog, 'getOpenFileName', lambda *args: (str(self.source), 'JSON'))
        monkeypatch.setattr('patchtrace.ui.run_comparison', self._compare)
        monkeypatch.setattr(window, 'show_error', self.errors.append)
        window.settings.setValue('backend/python', '/configured/test-python')
        window.settings.setValue('backend/ghidra', '/configured/test-ghidra')

    def _compare(self, _config, project, root, _cancel, _event):
        run_id = uid()
        raw = Path(root) / 'runs' / run_id / 'raw' / 'result.ghidriff.json'
        raw.parent.mkdir(parents=True)
        raw.write_text(json.dumps(sample_diff(project)), encoding='utf-8')
        self.compared.append(run_id)
        return raw, AnalysisRun(id=run_id, status='completed', raw_path=raw.relative_to(root).as_posix(),
                                raw_sha256=hashlib.sha256(raw.read_bytes()).hexdigest())

    def start(self):
        (self.window.import_diff if self.kind == 'import' else self.window.run_analysis)()
        self.qtbot.waitUntil(lambda: self.window.worker is None, timeout=10000)


@pytest.fixture(params=FLOWS)
def flow(request, main_window, qtbot, monkeypatch, tmp_path):  # noqa: F811
    return Flow(request.param, main_window, qtbot, monkeypatch, tmp_path)


def correct(window, reason='the analyst compared both bodies'):
    service = window.service
    read = next(m for m in service.project.matches if m.older and m.older[0].name == 'read_item')
    service.correct_match(read.id, [read.older[0].id], [read.newer[0].id], 'unchanged', reason)
    other = next(m for m in service.project.matches if m.older and m.older[0].name == 'get_version')
    service.review_match(other.id, 'accepted')
    window.refresh()


def state(project):
    return [(m.id, m.manual, m.category, m.review) for m in project.matches]


def test_a_new_result_asks_first_with_both_counts_and_no_changes_nothing(flow):
    correct(flow.window)
    before, revision, runs = state(flow.window.project), flow.window.project.revision, len(flow.window.project.runs)
    files = sorted(flow.window.service.root.rglob('*'))
    flow.answer = NO
    flow.start()
    [box] = flow.asked
    assert box.textFormat() == Qt.TextFormat.PlainText and box.defaultButton() is box.button(NO)
    assert 'Manual corrections: 1' in box.text() and 'Reviewed function matches: 1' in box.text()
    assert 'saved to a file' in box.text() and 'NOT applied to the new result' in box.text()
    assert box.button(YES).toolTip() and box.button(NO).toolTip()
    assert (state(flow.window.project), flow.window.project.revision, len(flow.window.project.runs)) == (
        before, revision, runs)
    assert not flow.compared and not flow.errors and sorted(flow.window.service.root.rglob('*')) == files


def test_an_accepted_question_saves_the_state_and_the_log_names_the_counts_and_the_file(flow):
    correct(flow.window)
    flow.start()
    project, root = flow.window.project, flow.window.service.root
    assert len(flow.asked) == 1 and not flow.errors
    assert not any(m.manual or m.review != 'unreviewed' for m in project.matches)  # saved, never applied
    path = f'runs/{project.runs[-1].id}/superseded-corrections.json'
    assert len(exchange.read_document(root / path).corrections) == 1
    [line] = [text for text in flow.window.logs.toPlainText().splitlines() if path in text]
    assert '1 manual correction(s)' in line and '1 reviewed function match(es)' in line and 'NOT applied' in line
    assert line.endswith(f'patchtrace corrections import PROJECT PROJECT/{path}')
    assert 'repeat by hand an entry that is refused alone' in line
    assert CLOSE_FIRST in flow.window.logs.toPlainText()


@pytest.mark.parametrize('capacity,said', [
    (1, 'one import takes at most 1 entries (corrections plus reviewed relations) and the file has 2'),
    (0, 'it does not accept a project snapshot over 16 MiB')])
def test_the_log_gives_no_command_that_is_refused_for_the_project_size(flow, monkeypatch, capacity, said):
    """The rule and words of `patchtrace project import-json` (manual-corrections-exchange.md section 9)."""
    correct(flow.window)
    sized = []
    monkeypatch.setattr(exchange, 'import_capacity', lambda project: sized.append(project) or capacity)
    flow.start()
    project, log = flow.window.project, flow.window.logs.toPlainText()
    path = f'runs/{project.runs[-1].id}/superseded-corrections.json'
    [line] = [text for text in log.splitlines() if path in text]
    assert not flow.errors and len(sized) == 1 and sized[0].runs[-1].id == project.runs[-1].id
    assert said in line and 'by hand' in line and 'PROJECT/' not in line
    assert (CLOSE_FIRST in log) is bool(capacity)


def test_nothing_is_asked_or_logged_when_there_is_nothing_to_lose(flow):
    flow.start()
    assert not flow.asked and not flow.errors
    assert flow.window.project.runs[-1].status == 'completed'
    assert 'superseded-corrections.json' not in flow.window.logs.toPlainText()


def test_a_cancelled_file_chooser_asks_nothing(main_window, qtbot, monkeypatch, tmp_path):  # noqa: F811
    flow = Flow('import', main_window, qtbot, monkeypatch, tmp_path)
    correct(main_window)
    monkeypatch.setattr(QFileDialog, 'getOpenFileName', lambda *args: ('', ''))
    flow.start()
    assert not flow.asked


def refuse_storage(window, monkeypatch):
    from patchtrace import service
    publish = service._publish_new

    def fail(destination, data, created, *, prefix):
        if prefix == '.corrections-':
            raise PermissionError(13, 'Permission denied')
        publish(destination, data, created, prefix=prefix)
    correct(window)
    monkeypatch.setattr(service, '_publish_new', fail)


REFUSALS = {'PT-STORAGE': refuse_storage,
            'PT-CORR-LIMIT': lambda window, _monkeypatch: correct(window, reason='x' * 40_000)}


@pytest.mark.parametrize('code', REFUSALS)
def test_a_refused_result_shows_the_reason_and_keeps_the_previous_one(flow, monkeypatch, code):
    window = flow.window
    REFUSALS[code](window, monkeypatch)
    before, runs, root = state(window.project), [r.id for r in window.project.runs], window.service.root
    directories = {p.name for p in (root / 'runs').iterdir()}
    flow.start()
    [message] = flow.errors
    assert message.startswith(code) and 'the new result was not applied' in message
    assert state(window.project) == before and not window.service._prepared
    left = {p.name for p in (root / 'runs').iterdir()} - directories
    if flow.kind == 'import':  # the source file is still there; no staged copy may look like a result
        assert [r.id for r in window.project.runs] == runs and not left
    else:  # like `patchtrace compare`: the output is kept aside and the attempt is recorded
        failed = window.project.runs[-1]
        assert failed.status == 'failed' and failed.error == message and left == {f'quarantine-{failed.id}'}
        assert (root / failed.raw_path).is_file() and failed.raw_path in window.logs.toPlainText()
        if code == 'PT-CORR-LIMIT':  # the log's advice works: remove the cause, then import the kept output
            window.undo_match_correction()
            flow.kind, flow.source = 'import', root / failed.raw_path
            flow.start()
            assert flow.errors == [message] and window.project.runs[-1].backend == 'ghidriff-import'


def test_a_result_that_did_commit_is_never_moved_to_quarantine(main_window, qtbot, monkeypatch, tmp_path):  # noqa: F811
    """The snapshot commits, then the save reports a failure: the run is a result of the project."""
    flow = Flow('analysis', main_window, qtbot, monkeypatch, tmp_path)
    store = main_window.service.store
    save = store.save

    def save_then_fail(candidate):
        save(candidate)
        raise OSError('late history failure')
    monkeypatch.setattr(store, 'save', save_then_fail)
    flow.start()
    run = main_window.project.runs[-1]
    assert flow.errors == ['late history failure'] and run.status == 'completed'
    assert listed(main_window) and listed(main_window) <= {m.id for m in main_window.project.matches}
    assert (main_window.service.root / run.raw_path).is_file()


def listed(window):
    return {window.navigator.item(n).data(Qt.ItemDataRole.UserRole) for n in range(window.navigator.count())}


def fail_after_commit(window, monkeypatch, *, reload=True):
    """The snapshot commits, then the save reports a failure; without `reload` it cannot be read back."""
    store = window.service.store
    save = store.save

    def unreadable(**_options):
        raise ValueError('PT-STORAGE: project snapshot cannot be read')

    def save_then_fail(candidate):
        save(candidate)
        if not reload:
            monkeypatch.setattr(store, 'load', unreadable)
        raise OSError('late history failure')
    monkeypatch.setattr(store, 'save', save_then_fail)


def test_a_result_that_committed_with_an_error_is_shown_and_its_saved_file_is_named(flow, monkeypatch):
    correct(flow.window)
    before = listed(flow.window)
    fail_after_commit(flow.window, monkeypatch)
    flow.start()
    project, root = flow.window.project, flow.window.service.root
    path = f'runs/{project.runs[-1].id}/superseded-corrections.json'
    assert flow.errors == ['late history failure'] and (root / path).is_file()
    [line] = [text for text in flow.window.logs.toPlainText().splitlines() if path in text]
    assert '1 manual correction(s) and 1 reviewed function match(es)' in line and 'NOT applied' in line
    assert listed(flow.window) and listed(flow.window) <= {m.id for m in project.matches}
    assert not listed(flow.window) & before


def test_an_unknown_commit_is_not_called_applied_but_the_saved_corrections_are_named(flow, monkeypatch):
    correct(flow.window)
    before = listed(flow.window)
    fail_after_commit(flow.window, monkeypatch, reload=False)
    flow.start()
    root = flow.window.service.root
    [saved] = root.glob('runs/*/superseded-corrections.json')
    log = flow.window.logs.toPlainText()
    [line] = [text for text in log.splitlines() if saved.relative_to(root).as_posix() in text]
    assert flow.errors == ['late history failure'] and listed(flow.window) == before
    assert 'It is not known whether the new result was applied' in line and 'Reopen the project' in line
    assert '1 manual correction(s) and 1 reviewed function match(es)' in line
    assert 'were replaced' not in log and 'corrections import' not in log


def test_an_unknown_commit_is_reported_when_nothing_was_corrected(flow, monkeypatch):
    fail_after_commit(flow.window, monkeypatch, reload=False)
    flow.start()
    log = flow.window.logs.toPlainText()
    assert flow.errors == ['late history failure'] and 'superseded-corrections.json' not in log
    assert 'It is not known whether the new result was applied. Reopen the project to see its state.' in log


def test_a_later_result_that_was_refused_is_not_called_unknown(flow, monkeypatch):
    """An earlier save can leave the project unreconciled; every later result is then refused before it is written."""
    fail_after_commit(flow.window, monkeypatch, reload=False)
    [first, *_] = flow.window.service.project.matches
    with pytest.raises(OSError, match='late history failure'):
        flow.window.service.review_match(first.id, 'accepted')
    flow.start()
    assert 'reopen the project' in flow.errors[-1]
    assert 'not known whether the new result was applied' not in flow.window.logs.toPlainText()


def test_a_failure_before_the_commit_names_no_saved_file(flow, monkeypatch):
    correct(flow.window)

    def refuse(_candidate):
        raise OSError('disk full')
    monkeypatch.setattr(flow.window.service.store, 'save', refuse)
    before = listed(flow.window)
    flow.start()
    assert 'superseded-corrections.json' not in flow.window.logs.toPlainText()
    assert listed(flow.window) == before
    assert not list(flow.window.service.root.glob('runs/*/superseded-corrections.json'))
