"""Build environment statements that must be true: a tool that ran, a missing REPRO entry, ASLR without data."""
from __future__ import annotations

import pytest
from test_buildenv_cli import doc, invoke, make_project
from test_buildenv_support import LINUX_DB, PIN, die_summary

from patchtrace.buildenv.delta import compute_delta
from patchtrace.buildenv.fingerprint import build_fingerprint, pe_build_facts
from patchtrace.buildenv.view_model import build_view
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.intelligence.tools.common import ToolManifest, ToolRun
from patchtrace.intelligence.tools.store import ToolStore
from patchtrace.service import ProjectService


def notice(older_status, newer_status):
    sides = []
    for side, status in (('older', older_status), ('newer', newer_status)):
        sha = ('a' if side == 'older' else 'b') * 64
        die = None if status is None else die_summary(side, sha, status=status)
        sides.append(build_fingerprint(sha, side, die=die))
    delta = compute_delta(*sides)
    (warning,) = [w for w in delta.preflight if w.code == 'tool-unavailable']
    return warning.summary, build_view(*sides, delta)


@pytest.mark.parametrize('statuses', [('timeout', 'timeout'), ('failed', None), ('unsupported', 'cancelled')])
def test_a_run_without_a_result_is_not_called_not_set_up(statuses):
    summary, view = notice(*statuses)
    assert 'not set up' not in summary and 'gave no result' in summary
    assert all(status in summary for status in statuses if status)
    assert 'not set up' not in view.state_text


def test_no_stored_run_does_not_claim_the_tool_is_missing():
    summary, view = notice(None, None)
    assert 'not set up' not in summary and 'no stored Detect It Easy result' in summary
    assert 'not set up' not in view.state_text


def test_an_absent_tool_is_called_not_set_up():
    assert 'not set up' in notice('absent', 'absent')[0]


def test_a_stored_failed_run_reaches_the_cli_delta(tmp_path, capsys):
    root = make_project(tmp_path)
    service = ProjectService.open(root)
    try:
        tools = ToolStore(EnrichmentStore(service.store), service.root, service.project.id, service.project.revision)
        for artifact in service.project.artifacts:
            manifest = ToolManifest(engine='diec', license='MIT', supported=True, version='3.21',
                                    executable_sha256='e' * 64, rules_sha256=LINUX_DB, rules_source='directory')
            tools.publish_run(ToolRun(
                run_id=f'run-{artifact.side}', engine='diec', side=artifact.side, input_artifact_hash=artifact.sha256,
                config_digest=PIN, cache_key=PIN, started_at='2026-10-14T00:00:00Z', elapsed=120000,
                status='timeout', error_code='PT-TOOL-TIMEOUT', error='timed out', profile='full',
                options={'argv': 'diec/1', 'mode': 'signature'}, manifest=manifest))
    finally:
        service.close()
    result = doc(invoke(capsys, 'delta', str(root), '--json')[1])['result']
    assert result['die'] == {'older': 'timeout', 'newer': 'timeout'}


def options(pe):
    return {f.key: f.value for f in pe_build_facts(pe) if f.key in ('repro', 'aslr')}


def test_a_missing_debug_directory_says_nothing_about_reproducibility(tmp_path):
    from test_intel_tools_pe import PAIRS
    from test_pe_build_facts import facts_of
    raw = facts_of(tmp_path, PAIRS['diec-toolchain']()[0])
    from patchtrace.buildenv.adapters import pe_facts_from
    base = pe_facts_from(raw)
    assert 'repro' not in options(base.model_copy(update={'debug_entry_types': (), 'repro': False}))
    assert options(base.model_copy(update={'debug_entry_types': (2,), 'repro': False}))['repro'] == 'no REPRO entry'
    assert options(base.model_copy(update={'debug_entry_types': (16,), 'repro': True}))['repro'] == 'yes'


def test_aslr_flag_without_relocation_data_is_named(tmp_path):
    from test_intel_tools_pe import PAIRS
    from test_pe_build_facts import facts_of

    from patchtrace.buildenv.adapters import pe_facts_from
    data = bytearray(PAIRS['diec-toolchain']()[0])
    e = int.from_bytes(data[0x3c:0x40], 'little')
    opt = e + 24
    data[opt + 70] |= 0x40  # DYNAMIC_BASE
    data[opt + 112 + 5 * 8:opt + 112 + 6 * 8] = bytes(8)  # no base relocation directory
    assert options(pe_facts_from(facts_of(tmp_path, bytes(data))))['aslr'] == 'flag set, no relocation data'
    data[opt + 112 + 5 * 8:opt + 112 + 6 * 8] = (0x1000).to_bytes(4, 'little') + (12).to_bytes(4, 'little')
    assert options(pe_facts_from(facts_of(tmp_path, bytes(data))))['aslr'] == 'on'
