"""Authored coarse-report fixtures; no tests or network calls are performed by the converter."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

from tools.ci import mergify_junit as subject


class MergifyJunitTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def check(self, outcome='success', **extra):
        return {'name': 'Original check', 'outcome': outcome, **extra}

    def evidence(self, document, kind='status'):
        (self.root / 'result.json').write_text(json.dumps(document), encoding='utf-8')
        return {'path': 'result.json', 'kind': kind}

    def report(self, checks):
        raw, outcome = subject.build_report('Acceptance', checks, self.root)
        return ET.fromstring(raw) if raw else None, outcome

    def test_failed_original_step_beats_clean_json_and_keeps_failure(self):
        evidence = self.evidence({'status': 'passed'})
        report, outcome = self.report([self.check('failure', evidence=evidence)])
        self.assertEqual(outcome, 'failure')
        self.assertEqual(report.get('failures'), '1')
        self.assertIsNotNone(report.find('testcase/failure'))

    def test_blocked_and_unverified_never_become_passes(self):
        for status in ['blocked', 'warning', 'unknown', None]:
            with self.subTest(status=status):
                report, outcome = self.report([self.check(evidence=self.evidence({'status': status}))])
                self.assertEqual(outcome, 'success')
                self.assertEqual(report.get('skipped'), '1')

    def test_blocked_nonzero_keeps_original_failed_process_outcome(self):
        report, outcome = self.report([self.check('failure', evidence=self.evidence({'status': 'blocked'}))])
        self.assertEqual(outcome, 'failure')
        self.assertEqual(report.get('skipped'), '1')

    def test_structured_failure_under_successful_harness_is_unverified(self):
        report, outcome = self.report([self.check(evidence=self.evidence({'status': 'failed'}))])
        self.assertEqual(outcome, 'success')
        self.assertEqual(report.get('skipped'), '1')

    def test_missing_or_invalid_expected_evidence_cannot_verify_success(self):
        evidence = {'path': 'missing.json', 'kind': 'status'}
        self.assertEqual(self.report([self.check(evidence=evidence)])[0].get('skipped'), '1')
        (self.root / 'missing.json').write_text('{not json', encoding='utf-8')
        self.assertEqual(self.report([self.check(evidence=evidence)])[0].get('skipped'), '1')
        self.assertEqual(self.report([self.check('failure', evidence=evidence)])[0].get('failures'), '1')

    def test_only_skipped_steps_produce_no_report_even_with_stale_evidence(self):
        evidence = self.evidence({'status': 'passed'})
        for outcome in ['', 'skipped', 'cancelled']:
            with self.subTest(outcome=outcome):
                self.assertEqual(self.report([self.check(outcome, evidence=evidence)]), (None, 'success'))

    def test_partial_job_keeps_unexecuted_siblings_skipped(self):
        report, outcome = self.report([self.check(), {'name': 'Later check', 'outcome': 'skipped'}])
        self.assertEqual((report.get('tests'), report.get('skipped'), outcome), ('2', '1', 'success'))

    def test_structured_kinds_do_not_mistake_partial_evidence_for_acceptance(self):
        examples = [
            ('bundle', {'ok': True, 'dry_run': False}, 'passed'),
            ('bundle', {'ok': True, 'dry_run': True}, 'unverified'),
            ('tier-r', {'cases': [{'status': 'ok'}, {'status': 'blocked'}]}, 'blocked'),
            ('tier-r', {'cases': [{'status': 'failed'}, {'status': 'blocked'}]}, 'failed'),
            ('tier-r', {'cases': [{'status': 'findings'}]}, 'passed'),
            ('tier-r', {'cases': []}, 'unverified'),
            ('bench', {'verdict': 'insufficient-data'}, 'unverified'),
            ('bench', {'verdict': 'fail'}, 'failed'),
            ('live-pairs', {'pairs': [{'rows': []}]}, 'unverified'),
            ('live-pairs', {'pairs': [{'rows': [{}]}]}, 'passed'),
        ]
        for kind, document, expected in examples:
            with self.subTest(kind=kind, document=document):
                self.assertEqual(subject.evidence_status(self.evidence(document, kind), self.root), expected)

    def test_report_does_not_copy_sensitive_evidence_or_logs(self):
        evidence = self.evidence({'status': 'blocked', 'reason': 'secret-marker', 'token': 'private-value'})
        raw, _ = subject.build_report('A & B', [self.check(evidence=evidence)], self.root)
        self.assertNotIn(b'secret-marker', raw)
        self.assertNotIn(b'private-value', raw)
        self.assertEqual(ET.fromstring(raw).get('name'), 'A & B')

    def test_scorerun_uses_only_verified_l3_schema_and_preserves_blocked_exclusion(self):
        scenarios = [
            (['PASS'], 'passed'), (['FAIL', 'PASS'], 'failed'),
            (['BLOCKED'], 'blocked'), (['PASS', 'BLOCKED'], 'passed'),
            (['FAIL', 'BLOCKED'], 'failed'), ([], 'unverified'), (['unknown'], 'unverified'),
        ]
        for verdicts, expected in scenarios:
            with self.subTest(verdicts=verdicts):
                document = {'schema': 'rq-scorerun/1', 'layer': 'L3',
                            'rows': [{'verdict': verdict} for verdict in verdicts]}
                self.assertEqual(subject.evidence_status(self.evidence(document, 'scorerun'), self.root), expected)
        for invalid in [{'schema': 'other', 'layer': 'L3'}, {'schema': 'rq-scorerun/1', 'layer': 'L2'}]:
            invalid['rows'] = [{'verdict': 'PASS'}]
            self.assertEqual(subject.evidence_status(self.evidence(invalid, 'scorerun'), self.root), 'unverified')

    def test_evidence_reads_are_confined_and_bounded(self):
        evidence = self.evidence({'status': 'passed'})
        with patch.object(subject, 'MAX_EVIDENCE_BYTES', 2):
            self.assertEqual(subject.evidence_status(evidence, self.root), 'unverified')
        self.assertEqual(subject.evidence_status({'path': '../outside.json', 'kind': 'status'}, self.root),
                         'unverified')

    def test_excessively_nested_json_is_unverified_without_replacing_test_success(self):
        (self.root / 'result.json').write_text('[' * 2000 + '0' + ']' * 2000, encoding='utf-8')
        evidence = {'path': 'result.json', 'kind': 'status'}
        report, outcome = self.report([self.check(evidence=evidence)])
        self.assertEqual((report.get('skipped'), outcome), ('1', 'success'))

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'FIFO fixture requires a POSIX host')
    def test_fifo_is_not_opened_as_an_evidence_file(self):
        os.mkfifo(self.root / 'result.json')
        self.assertEqual(subject.evidence_status({'path': 'result.json', 'kind': 'status'}, self.root),
                         'unverified')

    def test_duplicate_labels_and_invalid_outcomes_are_rejected(self):
        with self.assertRaises(ValueError):
            subject.build_report('Acceptance', [self.check(), self.check()], self.root)
        with self.assertRaises(ValueError):
            subject.build_report('Acceptance', [self.check('perhaps')], self.root)

    def test_cli_removes_stale_report_and_publishes_no_report(self):
        output, gh_output = self.root / 'checks.xml', self.root / 'github-output'
        output.write_text('old result', encoding='utf-8')
        env = {'MERGIFY_CHECK_SUITE': 'Acceptance', 'MERGIFY_CHECKS': json.dumps([self.check('skipped')]),
               'GITHUB_OUTPUT': str(gh_output)}
        self.assertEqual(subject.main(['--output', str(output)], env), 0)
        self.assertFalse(output.exists())
        self.assertEqual(gh_output.read_text(), 'has_report=false\noutcome=success\n')

    def test_cli_writes_report_without_replacing_original_failure_outcome(self):
        output, gh_output = self.root / 'checks.xml', self.root / 'github-output'
        env = {'MERGIFY_CHECK_SUITE': 'Acceptance', 'MERGIFY_CHECKS': json.dumps([self.check('failure')]),
               'GITHUB_OUTPUT': str(gh_output)}
        self.assertEqual(subject.main(['--output', str(output)], env), 0)
        self.assertEqual(ET.parse(output).getroot().get('failures'), '1')
        self.assertEqual(gh_output.read_text(), 'has_report=true\noutcome=failure\n')


if __name__ == '__main__':
    unittest.main()
