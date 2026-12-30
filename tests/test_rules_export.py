"""R5: saving an accepted rule as a `.yar` file (YRX-integration-plan section 7, "Export header"). The header is pinned by a
golden file; the hard checks, the informational warnings, the file policy (never replace, no Git tree unless told) and what
the header must not hold are pinned by tests. The rule is the real candidate of the SYNTHETIC `capa-api` pair.
"""
from __future__ import annotations

import getpass
import hashlib
import re
from pathlib import Path

import pytest
import rules_fixtures as rf
from rules_store_support import PROJECT_ID, accepted, candidate_of, engine_scan
from test_rules_matrix import World

from patchtrace.rules import export, matrix
from patchtrace.rules.contracts import Gate
from patchtrace.rules.errors import RuleError

GOLDEN = Path(__file__).resolve().parent / 'fixtures' / 'rules' / 'export' / 'export-term-v1.yar'
FINISHED = '2026-10-14T10:00:00+00:00'


@pytest.fixture(autouse=True)
def fixed_build(monkeypatch):
    monkeypatch.setattr(export, '__version__', '0.1.0')


@pytest.fixture
def bench(tmp_path):
    pytest.importorskip('yara_x', reason='YARA-X (pip install "patchtrace[rules]") is not installed')
    bench = rf.Bench(tmp_path)
    yield bench
    bench.close()


class Rule:
    def __init__(self, bench, root: Path, **kw):
        self.candidate = candidate_of(bench, 'term', name=kw.pop('name', None))
        self.decision, self.version = accepted(self.candidate, 'Terminate removed', cve=['CVE-2026-0001'], kb=['KB5034123'])
        self.world = World(bench, root)

    def grid(self, vanish: str | None = None, **kw):
        entries, _ = self.world.entries(series=self.world.series, clean_dir=self.world.clean, **kw)
        if vanish:   # gone between hashing and scanning
            (self.world.clean / vanish).unlink()
        return matrix.run_matrix(entries, [self.version], scan=engine_scan, now=lambda: FINISHED)

    def build(self, runs=(), **kw):
        return export.build(self.version, self.decision, self.candidate, list(runs), **kw)


@pytest.fixture
def rule(bench, tmp_path):
    return Rule(bench, tmp_path)


def header_of(text: str) -> list[str]:
    return text.split('\nimport "pe"\n')[0].splitlines()


def test_the_export_equals_its_golden_file(rule):
    plan = rule.build([rule.grid()], basenames={'older': 'older.dll', 'newer': 'newer.dll'})
    assert plan.text.encode('ascii') == GOLDEN.read_bytes() and plan.warnings == ()
    assert b'\r' not in GOLDEN.read_bytes() and plan.rule_name == rule.candidate.rule_name


def test_the_header_lines_say_what_the_plan_says(rule):
    lines = header_of(rule.build([rule.grid()]).text)
    assert lines[0] == '// patchtrace-rule-export/1'
    assert lines[1] == f'// Rule {rule.candidate.rule_name} version 1, label "Terminate removed"'
    assert lines[2] == '// Built by PatchTrace 0.1.0 with YARA-X 1.21.0 (BSD-3-Clause) and iced-x86 standin'
    assert lines[3] == f'// Project {PROJECT_ID}, analysis run run-1'
    assert re.fullmatch(r'// Older build sha256 [0-9a-f]{64}; newer build sha256 [0-9a-f]{64}', lines[4])
    assert lines[5] == ('// Source change: removed function at older RVA 0x104d, classed as material by the unified comparison; '
                        'function names omitted')
    assert lines[6] == f'// Accepted 2026-10-14T09:00:00+00:00. Tested {FINISHED}: 4 builds, 4 clean files, 0 unexpected matches, 0 not scanned'
    assert lines[7] == '// Advisory anchors given by the analyst and not checked by this rule: CVE-2026-0001 KB5034123'
    assert lines[8].startswith('// Origin: byte patterns copied from the analysed files') and 'licence' in lines[8]
    assert lines[9] == '// A match means a file contains this pattern. It does not show whether the file is affected by a flaw.'


def test_export_header_has_no_paths_or_names_by_default(rule, tmp_path):
    plan = rule.build([rule.grid()])
    forbidden = [str(tmp_path), tmp_path.name, getpass.getuser(), '/home', 'C:\\', 'older.dll', '0-V1']
    assert not [word for word in forbidden if word and word in plan.text]
    assert re.fullmatch(r'[\x20-\x7e\n]+', plan.text) and plan.text.endswith('\n')
    assert all(line.startswith('//') for line in header_of(plan.text))
    assert re.search(r'function_older\s+= "0x104d"', plan.text)                  # an RVA, no name


def test_the_unknown_is_not_made_up(rule):
    plan = rule.build()
    assert plan.warnings == ('not-tested',) and '// Accepted 2026-10-14T09:00:00+00:00. Not tested' in plan.text
    unvetted = rule.candidate.model_copy(update={'unvetted': True})
    line = export.header_lines(rule.version, rule.decision, unvetted, None, include_names=False, basenames={})[5]
    assert line.endswith('0x104d, confirmed as material by the analyst; function names omitted')
    for candidate in (rule.candidate, unvetted):   # neither is a review of the class by a person
        assert 'reviewed as material' not in export.header_lines(
            rule.version, rule.decision, candidate, None, include_names=False, basenames={})[5]


def test_names_are_written_only_when_asked_for(bench, tmp_path):
    named = Rule(bench, tmp_path, name='TermProc')
    assert 'TermProc' not in named.build().text and 'TermProc' not in named.version.rule_text
    asked = named.build(include_names=True)
    assert re.search(r'function_older\s+= "0x104d TermProc"', asked.text)
    assert ('// Source change: removed function at older RVA 0x104d, classed as material by the unified comparison; '
            'function names included') in asked.text


@pytest.mark.parametrize('failed', ['sep', 'compile', 'secret'], ids=['sep', 'compile', 'secret'])
def test_a_failed_hard_check_refuses_the_export(rule, failed):
    gates = tuple(Gate(gate_id=g.gate_id, state='fail', measured=1) if g.gate_id == failed else g
                  for g in rule.candidate.gates)
    broken = rule.candidate.model_copy(update={'gates': gates})
    with pytest.raises(RuleError) as caught:
        export.build(rule.version, rule.decision, broken, [])
    assert (caught.value.code, caught.value.reason) == ('PT-RULE-GATE', 'hard-gate')


def test_an_unknown_hard_check_is_not_a_pass(rule):
    gates = tuple(g for g in rule.candidate.gates if g.gate_id != 'sep')
    with pytest.raises(RuleError) as caught:
        export.build(rule.version, rule.decision, rule.candidate.model_copy(update={'gates': gates}), [])
    assert caught.value.code == 'PT-RULE-GATE'


def test_the_candidate_must_be_stored(rule):
    with pytest.raises(RuleError) as caught:
        export.build(rule.version, rule.decision, None, [])
    assert (caught.value.code, caught.value.reason) == ('PT-RULE-INTEGRITY', 'candidate-missing')


def test_secret_strings_never_exported(rule):
    secret = rule.version.rule_text.replace('  condition:', '    $s1 = "AKIAIOSFODNN7EXAMPLE" ascii\n\n  condition:', 1)
    # the candidate's checks passed once; the text that would be written is checked again
    leaking = rule.version.model_copy(update={'rule_text': secret})
    with pytest.raises(RuleError) as caught:
        export.build(leaking, rule.decision, rule.candidate, [])
    assert (caught.value.code, caught.value.reason) == ('PT-RULE-GATE', 'secret')
    assert 'AKIA' not in str(caught.value)
    fine = rule.version.rule_text.replace('  condition:', '    $s1 = "PatchTrace synthetic" ascii\n\n  condition:', 1)
    assert export.build(rule.version.model_copy(update={'rule_text': fine}), rule.decision, rule.candidate, []).text


def test_a_decision_of_another_version_is_refused(rule):
    other = rule.decision.model_copy(update={'decision_id': 'f' * 64})
    with pytest.raises(RuleError) as caught:
        export.build(rule.version, other, rule.candidate, [])
    assert caught.value.reason == 'decision-mismatch'
    rejected = rule.decision.model_copy(update={'action': 'reject'})
    with pytest.raises(RuleError):
        export.build(rule.version, rejected, rule.candidate, [])


def test_the_warnings_are_findings_not_refusals(rule, tmp_path):
    clean = rule.grid()
    assert export.warnings_for(rule.version, clean, '1.21.0') == ()
    assert export.warnings_for(rule.version, clean, '1.22.0') == ('grid-stale',)
    unread = rule.grid(vanish='1-clean-2.dll')
    assert export.warnings_for(rule.version, unread, None) == ('not-scanned',)
    assert '4 builds, 4 clean files, 0 unexpected matches, 1 not scanned' in rule.build([unread]).text
    (rule.world.clean / '1-clean-2.dll').write_bytes(rule.world.builds['clean-2'])
    flagged = rule.grid(expect={'0-clean-1.dll': 'hit'})                  # the analyst expected a match that did not come
    assert export.warnings_for(rule.version, flagged, None) == ('unexpected-results',)
    leaked = rule.grid(expect={'1-V1r.dll': 'no-hit'})
    assert export.warnings_for(rule.version, leaked, None) == ('unexpected-results',)
    assert '4 builds, 4 clean files, 1 unexpected matches, 0 not scanned' in rule.build([leaked]).text


def again(run, at: str = '2026-10-14T11:00:00+00:00', name: str = 'test-later', **update):
    return run.model_copy(update={'run_id': name, 'finished_at': at, **update})


def pair_only(rule, at: str = '2026-10-14T11:00:00+00:00'):
    entries, _ = rule.world.entries()
    return matrix.run_matrix(entries, [rule.version], scan=engine_scan, now=lambda: at)


OTHER_LINE = ('// Other stored tests of this version, not counted above: 1 unexpected matches, '
              '0 unexpected no matches')


def test_a_later_narrower_test_does_not_hide_an_unexpected_match(rule):
    leaked = rule.grid(expect={'1-V1r.dll': 'no-hit'})
    pair = pair_only(rule)
    # newest first, as the store reads them
    plan = rule.build([pair, leaked])
    assert plan.warnings == ('not-checked-on-clean-files', 'other-unexpected-results')
    lines = header_of(plan.text)
    assert '2 builds, 0 clean files, 0 unexpected matches' in lines[6] and lines[7] == OTHER_LINE
    # the cells of the older run are counted, never merged into the run the header describes
    assert rule.build([leaked]).warnings == ('unexpected-results',)
    assert not any('Other stored tests' in line for line in header_of(rule.build([leaked]).text))


def test_the_newest_scoring_of_a_file_stands(rule):
    leaked = rule.grid(expect={'1-V1r.dll': 'no-hit'})
    corrected = again(rule.grid(expect={'1-V1r.dll': 'hit'}))
    # the analyst corrected the expectation
    assert rule.build([corrected, leaked]).warnings == ()
    pair = again(pair_only(rule), '2026-10-14T12:00:00+00:00', 'test-pair')
    assert rule.build([pair, corrected, leaked]).warnings == ('not-checked-on-clean-files',)
    # the file is there, but not scored
    unset = again(rule.grid(), name='test-unset')
    assert rule.build([unset, leaked]).warnings == ('other-unexpected-results',)
    another = leaked.rules[0].model_copy(update={'rule_sha256': '9' * 64})
    foreign = leaked.model_copy(update={'rules': (another,)})
    assert rule.build([pair, foreign]).warnings == ('not-checked-on-clean-files',)


def test_a_cancelled_test_is_no_test_but_its_unexpected_match_is_said(rule):
    cancelled = rule.grid(expect={'1-V1r.dll': 'no-hit'}).model_copy(update={'status': 'cancelled'})
    plan = rule.build([cancelled])
    assert plan.warnings == ('not-tested', 'other-unexpected-results')
    lines = header_of(plan.text)
    assert lines[6].endswith('. No finished test') and lines[7] == OTHER_LINE
    newer = again(cancelled, name='test-stopped')
    assert rule.build([newer, rule.grid()]).warnings == ('other-unexpected-results',)


def test_a_grid_with_no_clean_file_read_says_so(rule):
    pair = pair_only(rule)
    assert export.warnings_for(rule.version, pair, None) == ('not-checked-on-clean-files',)
    entries, _ = rule.world.entries(clean_dir=rule.world.clean)
    for path in rule.world.clean.iterdir():
        path.unlink()
    unread = matrix.run_matrix(entries, [rule.version], scan=engine_scan, now=lambda: FINISHED)
    assert export.warnings_for(rule.version, unread, None) == ('not-scanned', 'not-checked-on-clean-files')


@pytest.mark.parametrize('action,word', [('reject', 'rejected'), ('archive', 'archived'),
                                         ('defer', 'deferred')])
def test_a_later_decision_against_the_rule_is_a_warning_and_a_header_line(rule, action, word):
    from patchtrace.rules import store
    grid, at = rule.grid(), '2026-10-15T08:00:00+00:00'
    later = store.decision_for(rule.candidate, action, at)
    plan = rule.build([grid], in_force=later)
    assert plan.warnings == (f'{word}-later',)
    lines = header_of(plan.text)
    # still true, and no longer the last word
    assert lines[6].startswith('// Accepted 2026-10-14T09:00:00+00:00. ')
    assert lines[7] == (f'// This rule was {word} on {at}, after this version was accepted; '
                        'that decision is in force')
    accepted_again = store.decision_for(rule.candidate, 'accept', at, label='Second look')
    assert rule.build([grid], in_force=accepted_again) == rule.build([grid])
    assert rule.build([grid], in_force=rule.decision) == rule.build([grid])


# finding -> the words it leaves in the header; none of them stands in an export without findings
TRACES = {
    'not-tested': 'Not tested',
    'not-scanned': '1 not scanned',
    'not-checked-on-clean-files': '0 clean files',
    'unexpected-results': '1 unexpected no matches',
    'other-unexpected-results': 'Other stored tests of this version',
    'grid-stale': 'The test ran on YARA-X 1.21.0; PatchTrace 0.1.0 uses YARA-X 1.22.0',
    'rejected-later': 'This rule was rejected on',
    'archived-later': 'This rule was archived on',
    'deferred-later': 'This rule was deferred on',
    'stored-rows-unreadable': '2 stored test or decision rows of the project could not be read'}


def test_every_finding_of_an_export_is_written_into_its_header(rule):
    """The help says so, and the file is read where nobody sees the warnings of the command."""
    from patchtrace.rules import store
    good, pair = rule.grid(), pair_only(rule)
    missed = rule.grid(expect={'0-clean-1.dll': 'hit'})
    unread = rule.grid(vanish='1-clean-2.dll')
    leaked = again(missed, '2026-10-14T08:00:00+00:00', 'test-before')
    plans = {'not-tested': rule.build(), 'not-scanned': rule.build([unread]),
             'not-checked-on-clean-files': rule.build([pair]), 'unexpected-results': rule.build([missed]),
             'other-unexpected-results': rule.build([pair, leaked]),
             'grid-stale': rule.build([good], engine_version='1.22.0'),
             'stored-rows-unreadable': rule.build([good], unreadable=2)}
    for action, word in (('reject', 'rejected'), ('archive', 'archived'), ('defer', 'deferred')):
        later = store.decision_for(rule.candidate, action, '2026-10-15T08:00:00+00:00')
        plans[f'{word}-later'] = rule.build([good], in_force=later)
    assert set(plans) == set(TRACES) == set(export.WARNINGS)
    silent = '\n'.join(header_of(rule.build([good], engine_version='1.21.0').text))
    for slug, plan in plans.items():
        assert slug in plan.warnings, slug
        assert TRACES[slug] in '\n'.join(header_of(plan.text)) and TRACES[slug] not in silent, slug


def test_a_version_whose_tests_could_not_be_read_is_not_called_untested(rule):
    line = header_of(rule.build(unreadable=1).text)[6]
    assert line.endswith('. No test of this version was found among the rows that could be read')
    assert header_of(rule.build().text)[6].endswith('. Not tested')


def test_clean_files_that_were_not_read_are_not_counted_as_checked(rule):
    """`4 clean files, 0 unexpected matches` alone reads as a check of four files."""
    entries, _ = rule.world.entries(clean_dir=rule.world.clean)
    for path in rule.world.clean.iterdir():
        path.unlink()
    unread = matrix.run_matrix(entries, [rule.version], scan=engine_scan, now=lambda: FINISHED)
    plan = rule.build([unread])
    assert plan.warnings == ('not-scanned', 'not-checked-on-clean-files')
    assert header_of(plan.text)[6].endswith('2 builds, 4 clean files, 0 unexpected matches, 4 not scanned; '
                                            'no clean file was read')


def test_every_warning_an_export_can_give_has_words(rule):
    from patchtrace.rules.actions import WARNING_WORDS
    assert set(export.WARNINGS) == set(WARNING_WORDS)


def test_only_a_finished_grid_of_this_version_counts_as_tested(rule, bench, tmp_path):
    grid = rule.grid()
    cancelled = grid.model_copy(update={'status': 'cancelled'})
    assert export.tested_run(rule.version, [cancelled]) is None
    foreign = grid.model_copy(update={'rules': (grid.rules[0].model_copy(update={'rule_sha256': '9' * 64}),)})
    assert export.tested_run(rule.version, [foreign]) is None
    assert export.tested_run(rule.version, [cancelled, grid]) == grid


def test_the_file_is_created_with_lf_line_ends_and_recorded_without_a_path(rule, tmp_path):
    plan = rule.build([rule.grid()])
    out = tmp_path / 'term.yar'
    record = export.write(plan, rule.version, out, allow_git_tree=True)
    data = out.read_bytes()
    assert data == plan.text.encode('ascii') and b'\r' not in data
    assert (record.basename, record.sha256, record.version_id) == ('term.yar', hashlib.sha256(data).hexdigest(),
                                                                 rule.version.version_id)
    assert str(tmp_path) not in record.model_dump_json() and record.warnings == ()


def test_a_file_is_never_replaced(rule, tmp_path):
    out = tmp_path / 'term.yar'
    out.write_text('mine', encoding='utf-8')
    with pytest.raises(RuleError) as caught:
        export.write(rule.build(), rule.version, out, allow_git_tree=True)
    assert (caught.value.code, caught.value.reason) == ('PT-RULE-EXPORT', 'exists') and out.read_text(encoding='utf-8') == 'mine'


@pytest.mark.parametrize('name,reason', [('term.txt', 'suffix'), ('missing/term.yar', 'no-folder')], ids=['suffix', 'folder'])
def test_the_path_policy(rule, tmp_path, name, reason):
    with pytest.raises(RuleError) as caught:
        export.write(rule.build(), rule.version, tmp_path / name, allow_git_tree=True)
    assert (caught.value.code, caught.value.reason) == ('PT-RULE-EXPORT', reason)


def test_a_name_the_record_cannot_hold_is_refused_before_any_file_is_made(rule, tmp_path):
    """#105 BUG-RULE-3: a basename over 128 characters wrote the file, then failed validation and stranded it."""
    out = tmp_path / ('n' * 150 + '.yar')
    with pytest.raises(RuleError) as caught:
        export.write(rule.build(), rule.version, out, allow_git_tree=True)
    assert (caught.value.code, caught.value.reason) == ('PT-RULE-EXPORT', 'name') and not out.exists()


def test_a_git_working_tree_needs_the_explicit_word(rule, tmp_path):
    repo = tmp_path / 'repo'
    (repo / '.git').mkdir(parents=True)
    (repo / 'sub').mkdir()
    out = repo / 'sub' / 'term.yar'
    with pytest.raises(RuleError) as caught:
        export.write(rule.build(), rule.version, out)
    assert (caught.value.code, caught.value.reason) == ('PT-RULE-EXPORT', 'git-tree') and not out.exists()
    export.write(rule.build(), rule.version, out, allow_git_tree=True)
    assert out.is_file()


def test_the_warnings_of_an_export_are_recorded(rule, tmp_path):
    plan = rule.build()
    record = export.write(plan, rule.version, tmp_path / 'term.yar', allow_git_tree=True)
    assert record.warnings == ('not-tested',)
