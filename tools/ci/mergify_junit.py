"""Convert existing CI check outcomes to coarse JUnit cases; never run or upload checks."""
from __future__ import annotations

import argparse
import json
import os
import sys
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
OUTCOMES = {'', 'success', 'failure', 'skipped', 'cancelled'}
KINDS = {'status', 'bundle', 'tier-r', 'bench', 'live-pairs', 'scorerun'}


@dataclass(frozen=True)
class Case:
    name: str
    status: str
    message: str = ''
    attempted: bool = True
    gating_failure: bool = False


def _text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise ValueError(f'{field} must be a nonempty label of at most 256 characters')
    if any(ord(char) < 32 for char in value):
        raise ValueError(f'{field} must not contain control characters')
    return value


def _status(value: object) -> str:
    if value in ('passed', 'ok', 'pass'):
        return 'passed'
    if value in ('failed', 'error', 'fail', 'timeout'):
        return 'failed'
    if value in ('blocked', 'skipped'):
        return 'blocked'
    return 'unverified'


def evidence_status(spec: object, root: Path) -> str:
    """Read only the named aggregate status; arbitrary evidence is never serialized."""
    if not isinstance(spec, dict) or set(spec) != {'path', 'kind'} or spec.get('kind') not in KINDS:
        raise ValueError('evidence needs an exact path and a supported kind')
    relative = spec['path']
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise ValueError('evidence path must be relative to the checkout')
    try:
        path = (root / relative).resolve()
        path.relative_to(root.resolve())
        if not path.is_file():
            return 'unverified'
        with path.open('rb') as handle:
            raw = handle.read(MAX_EVIDENCE_BYTES + 1)
        if len(raw) > MAX_EVIDENCE_BYTES:
            return 'unverified'
        doc = json.loads(raw)
    except (OSError, ValueError, RecursionError):
        return 'unverified'
    if not isinstance(doc, dict):
        return 'unverified'
    kind = spec['kind']
    if kind == 'status':
        return _status(doc.get('status'))
    if kind == 'bundle':
        if doc.get('dry_run') is not False:
            return 'unverified'
        return 'passed' if doc.get('ok') is True else 'failed' if doc.get('ok') is False else 'unverified'
    if kind == 'bench':
        return _status(doc.get('verdict'))
    if kind == 'scorerun':
        rows = doc.get('rows')
        if doc.get('schema') != 'rq-scorerun/1' or doc.get('layer') != 'L3':
            return 'unverified'
        if not isinstance(rows, list) or not rows or any(not isinstance(row, dict) for row in rows):
            return 'unverified'
        verdicts = [row.get('verdict') for row in rows]
        if any(verdict not in ('PASS', 'FAIL', 'BLOCKED') for verdict in verdicts):
            return 'unverified'
        # The existing scorer excludes BLOCKED rows; any FAIL gates, otherwise any scored PASS succeeds.
        return 'failed' if 'FAIL' in verdicts else 'passed' if 'PASS' in verdicts else 'blocked'
    if kind == 'live-pairs':
        pairs = doc.get('pairs')
        if not isinstance(pairs, list) or not pairs:
            return 'unverified'
        return ('passed' if all(isinstance(pair, dict) and isinstance(pair.get('rows'), list)
                                and pair['rows'] for pair in pairs) else 'unverified')
    cases = doc.get('cases')
    if not isinstance(cases, list) or not cases or any(not isinstance(case, dict) for case in cases):
        return 'unverified'
    states = [_status(case.get('status')) if case.get('status') != 'findings' else 'passed' for case in cases]
    return next((state for state in ('failed', 'blocked', 'unverified') if state in states), 'passed')


def classify(check: object, root: Path) -> Case:
    if not isinstance(check, dict) or not {'name', 'outcome'} <= set(check):
        raise ValueError('every check needs a name and original step outcome')
    if set(check) - {'name', 'outcome', 'evidence'}:
        raise ValueError('unsupported check field')
    name = _text(check['name'], 'check name')
    outcome = check['outcome']
    if not isinstance(outcome, str) or outcome not in OUTCOMES:
        raise ValueError('unknown original step outcome')
    if outcome not in {'success', 'failure'}:
        return Case(name, 'skipped', 'Original check did not execute to completion.', attempted=False)
    status = evidence_status(check['evidence'], root) if 'evidence' in check else 'passed'
    gating_failure = outcome == 'failure'
    if status == 'blocked':
        return Case(name, 'skipped', 'Existing evidence marks this check blocked or skipped.',
                    gating_failure=gating_failure)
    if gating_failure:
        return Case(name, 'failed', 'Original check step failed; inspect its GitHub Actions log.',
                    gating_failure=True)
    if status != 'passed':
        return Case(name, 'skipped', 'Evidence is incomplete, unavailable, or contradicts the successful step.')
    return Case(name, 'passed')


def build_report(suite: str, checks: object, root: Path) -> tuple[bytes | None, str]:
    _text(suite, 'suite name')
    if not isinstance(checks, list) or not checks or len(checks) > 64:
        raise ValueError('checks must be a nonempty array of at most 64 original steps')
    cases = [classify(check, root) for check in checks]
    if len({case.name for case in cases}) != len(cases):
        raise ValueError('check names must be unique within the suite')
    if not any(case.attempted for case in cases):
        return None, 'success'
    element = ET.Element('testsuite', name=suite, tests=str(len(cases)),
                         failures=str(sum(case.status == 'failed' for case in cases)), errors='0',
                         skipped=str(sum(case.status == 'skipped' for case in cases)))
    properties = ET.SubElement(element, 'properties')
    ET.SubElement(properties, 'property', name='granularity', value='original-ci-check-step')
    for case in cases:
        item = ET.SubElement(element, 'testcase', classname=suite, name=case.name)
        if case.status == 'failed':
            ET.SubElement(item, 'failure', type='OriginalCheckFailure', message=case.message)
        elif case.status == 'skipped':
            ET.SubElement(item, 'skipped', message=case.message)
    ET.indent(element)
    return ET.tostring(element, encoding='utf-8', xml_declaration=True), (
        'failure' if any(case.gating_failure for case in cases) else 'success')


def main(argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    env = os.environ if environ is None else environ
    # An earlier generated file must never survive a skipped or invalid conversion.
    args.output.unlink(missing_ok=True)
    try:
        checks = json.loads(env.get('MERGIFY_CHECKS', ''))
        report, outcome = build_report(env.get('MERGIFY_CHECK_SUITE', ''), checks, Path.cwd())
    except (ValueError, TypeError) as exc:
        print(f'Invalid Mergify check configuration: {exc}', file=sys.stderr)
        return 2
    if report is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(report + b'\n')
    if env.get('GITHUB_OUTPUT'):
        with Path(env['GITHUB_OUTPUT']).open('a', encoding='utf-8') as handle:
            handle.write(f'has_report={str(report is not None).lower()}\noutcome={outcome}\n')
    print('Coarse CI check report written.' if report is not None else 'No completed check; no report to upload.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
