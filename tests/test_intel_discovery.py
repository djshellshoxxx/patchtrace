"""CSAF directory discovery (SPEC-28 section C) against a FAKE Microsoft-shaped server built from SYNTHETIC
fixtures. No URL is ever constructed from a CVE; file names are hints; integrity files are checked."""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from patchtrace.intelligence.contracts import IntelError
from patchtrace.intelligence.csaf import discovery as dc
from patchtrace.intelligence.csaf import transport as tr

FIXTURES = Path(__file__).parent / 'fixtures' / 'csaf'
BASE = 'https://msrc.microsoft.com/csaf'
ADV = f'{BASE}/advisories/2099/pt-synth_cve-2099-10001.json'
VEX = f'{BASE}/vex/2099/pt-synth-vex_cve-2099-10001.json'


class Response:
    def __init__(self, status, body=b''):
        self.status, self._body, self.headers = status, body, {}

    def read(self, size):
        piece, self._body = self._body[:size], self._body[size:]
        return piece

    def close(self):
        pass


def server_routes(**overrides) -> dict[str, tuple[int, bytes]]:
    rev2 = (FIXTURES / 'synthetic-advisory-rev2.json').read_bytes()
    vex = (FIXTURES / 'synthetic-vex.json').read_bytes()
    routes = {
        f'{BASE}/provider-metadata.json': (200, (FIXTURES / 'discovery' / 'provider-metadata.json').read_bytes()),
        f'{BASE}/advisories/index.txt': (200, (FIXTURES / 'discovery' / 'index-advisories.txt').read_bytes()),
        f'{BASE}/vex/index.txt': (200, (FIXTURES / 'discovery' / 'index-vex.txt').read_bytes()),
        ADV: (200, rev2),
        f'{ADV}.sha256': (200, f'{hashlib.sha256(rev2).hexdigest()}  pt-synth_cve-2099-10001.json\n'.encode()),
        VEX: (200, vex),
    }
    routes.update(overrides)
    return routes


def client(routes: dict) -> tuple[tr.CsafTransport, list[str]]:
    calls: list[str] = []

    def opener(url, headers, timeout):
        calls.append(url)
        status, body = routes.get(url, (404, b''))
        return Response(status, body)
    return tr.CsafTransport(tr.CsafConsent.for_hosts(['msrc.microsoft.com']), opener=opener,
                            sleep=lambda s, c: None, now=lambda: datetime(2099, 3, 1, tzinfo=UTC)), calls


def test_provider_metadata_directories_and_rolie_warning():
    raw = (FIXTURES / 'discovery' / 'provider-metadata.json').read_bytes()
    directories, warnings = dc.parse_provider_metadata(raw)
    assert directories == (f'{BASE}/advisories', f'{BASE}/vex')
    assert any('ROLIE' in w for w in warnings)


def test_provider_metadata_failures():
    meta = json.loads((FIXTURES / 'discovery' / 'provider-metadata.json').read_text(encoding='utf-8'))
    rolie_only = dict(meta, distributions=[meta['distributions'][2]])
    with pytest.raises(IntelError) as info:
        dc.parse_provider_metadata(json.dumps(rolie_only).encode())
    assert info.value.code == 'PT-INTEL-UNSUPPORTED'
    foreign = dict(meta, distributions=[{'directory_url': 'https://evil.example/csaf/advisories'}])
    with pytest.raises(IntelError) as info:
        dc.parse_provider_metadata(json.dumps(foreign).encode())
    assert info.value.code == 'PT-INTEL-PROVIDER'
    invalid = {k: v for k, v in meta.items() if k != 'role'}
    with pytest.raises(IntelError, match='provider metadata is invalid'):
        dc.parse_provider_metadata(json.dumps(invalid).encode())
    with pytest.raises(IntelError) as info:
        dc.parse_provider_metadata(b'{"a": 1, "a": 2}')
    assert info.value.code == 'PT-INTEL-FORMAT'


def test_index_lines_outside_the_filename_rule_are_skipped():
    raw = (FIXTURES / 'discovery' / 'index-advisories.txt').read_bytes()
    entries, skipped = dc.parse_index(raw, f'{BASE}/advisories')
    assert skipped == 4 and len(entries) == 4
    assert all(e.url.startswith(f'{BASE}/advisories/') and '..' not in e.url for e in entries)


def test_cve_token_boundaries():
    assert dc.matches_cve('2099/pt-synth_cve-2099-10001.json', 'CVE-2099-10001')
    assert not dc.matches_cve('2099/pt-synth_cve-2099-100010.json', 'CVE-2099-10001')
    assert not dc.matches_cve('2099/pt-synth_cve-2099-1000.json', 'CVE-2099-10001')


def test_discover_selects_index_entries_only_and_never_guesses():
    transport, calls = client(server_routes())
    found = dc.discover(transport, 'CVE-2099-10001')
    assert [c.url for c in found.candidates] == [ADV, VEX]
    assert found.skipped_lines == 4 and any('skipped' in w for w in found.warnings)
    assert calls == [f'{BASE}/provider-metadata.json', f'{BASE}/advisories/index.txt', f'{BASE}/vex/index.txt']
    # The second CVE of the same document is not in any file name: honest "not found by index name".
    transport, calls = client(server_routes())
    assert dc.discover(transport, 'CVE-2099-10002').candidates == ()
    assert not any('10002' in url for url in calls)


def test_fetch_documents_checks_integrity_and_content():
    transport, _ = client(server_routes())
    found = dc.discover(transport, 'CVE-2099-10001')
    documents, warnings = dc.fetch_documents(transport, found, 'CVE-2099-10001')
    states = {d.url: d.authenticity_state for d in documents}
    assert states == {ADV: 'tls-allowlisted-host-hash-match', VEX: 'tls-allowlisted-host'}
    assert any('no .sha256 file' in w for w in warnings)
    assert all(d.report.valid for d in documents)


def test_hash_mismatch_stops_the_fetch():
    transport, _ = client(server_routes(**{f'{ADV}.sha256': (200, b'0' * 64)}))
    found = dc.discover(transport, 'CVE-2099-10001')
    with pytest.raises(IntelError) as info:
        dc.fetch_documents(transport, found, 'CVE-2099-10001')
    assert info.value.code == 'PT-INTEL-INTEGRITY'


def test_candidates_that_fail_validation_or_lack_the_cve_are_reported_and_skipped():
    other = json.loads((FIXTURES / 'synthetic-vex.json').read_text(encoding='utf-8'))
    other['vulnerabilities'][0]['cve'] = 'CVE-2099-77777'
    routes = server_routes(**{VEX: (200, json.dumps(other).encode()),
                              ADV: (200, b'{"document": {}, "document": {}}'), f'{ADV}.sha256': (404, b'')})
    transport, _ = client(routes)
    found = dc.discover(transport, 'CVE-2099-10001')
    documents, warnings = dc.fetch_documents(transport, found, 'CVE-2099-10001')
    assert documents == []
    assert any('duplicate key' in w for w in warnings) and any('does not list CVE-2099-10001' in w for w in warnings)


def fetched(routes, transport=None):
    transport = transport or client(routes)[0]
    unfetched: list[str] = []
    documents, warnings = dc.fetch_documents(transport, dc.discover(transport, 'CVE-2099-10001'), 'CVE-2099-10001',
                                             unfetched=unfetched)
    return [d.url for d in documents], warnings, unfetched


@pytest.mark.parametrize('status,code,incomplete', [
    (404, 'PT-INTEL-NOTFOUND', False), (403, 'PT-INTEL-PROVIDER', True), (503, 'PT-INTEL-NETWORK', True)])
def test_a_candidate_that_cannot_be_read_keeps_the_documents_already_received(status, code, incomplete):
    documents, warnings, unfetched = fetched(server_routes(**{VEX: (status, b'')}))
    assert documents == [ADV]
    assert any('pt-synth-vex' in w and code in w for w in warnings)
    # A 404 is a stale index line: the server has no such file. Any other failure leaves the set incomplete.
    assert unfetched == ([VEX] if incomplete else [])


def test_a_hash_file_that_cannot_be_read_is_not_a_missing_hash_file():
    documents, warnings, unfetched = fetched(server_routes(**{f'{ADV}.sha256': (503, b'')}))
    assert documents == [VEX] and unfetched == [ADV]
    assert any('pt-synth_cve' in w and '.sha256' in w and 'PT-INTEL-NETWORK' in w for w in warnings)
    assert not any('pt-synth_cve' in w and 'no .sha256 file' in w for w in warnings)


def test_nothing_accepted_keeps_the_first_error_code_and_every_reason():
    routes = server_routes(**{ADV: (403, b''), VEX: (200, b'not json')})
    with pytest.raises(IntelError) as info:
        fetched(routes)
    assert info.value.code == 'PT-INTEL-PROVIDER'
    assert 'pt-synth_cve' in info.value.message and 'HTTP 403' in info.value.message
    assert 'pt-synth-vex' in info.value.message


def test_an_integrity_mismatch_still_stops_after_a_failed_candidate():
    vex = (FIXTURES / 'synthetic-vex.json').read_bytes()
    with pytest.raises(IntelError) as info:
        fetched(server_routes(**{ADV: (404, b''), VEX: (200, vex), f'{VEX}.sha256': (200, b'0' * 64)}))
    assert info.value.code == 'PT-INTEL-INTEGRITY'


def test_an_offline_replay_says_what_the_cache_does_not_hold(tmp_path):
    cache = tr.OfflineCache(tmp_path / 'cache')
    online, _ = client(server_routes(**{f'{ADV}.sha256': (503, b''), VEX: (503, b'')}))
    online.cache = cache
    with pytest.raises(IntelError):
        fetched(None, online)
    offline = tr.CsafTransport(None, cache=cache, offline=True)
    documents, warnings, unfetched = fetched(None, offline)
    # The cache holds the document but not its hash file: "no .sha256 file" would say something about the server.
    assert documents == [ADV] and unfetched == [VEX]
    assert any('the offline cache holds no .sha256 file' in w for w in warnings)
    assert not any(': no .sha256 file' in w for w in warnings)


def test_an_unexpected_validator_failure_rejects_only_its_candidate(monkeypatch):
    """Audit C-01/C-02: one hostile candidate must never abort the batch, whatever the validator raises."""
    real = dc.load_document

    def flaky(raw, **kwargs):
        if b'"PT-SYNTH-VEX' in raw:
            raise TypeError("unhashable type: 'list'")
        return real(raw, **kwargs)
    monkeypatch.setattr(dc, 'load_document', flaky)
    transport, _ = client(server_routes())
    found = dc.discover(transport, 'CVE-2099-10001')
    documents, warnings = dc.fetch_documents(transport, found, 'CVE-2099-10001')
    assert [d.url for d in documents] == [ADV]
    assert any('pt-synth-vex' in w and 'rejected' in w and 'TypeError' in w for w in warnings)


def test_cancellation_still_stops_the_whole_fetch(monkeypatch):
    def cancelled(raw, **kwargs):
        raise IntelError('PT-INTEL-CANCEL', 'validation cancelled', recoverable=True)
    monkeypatch.setattr(dc, 'load_document', cancelled)
    transport, _ = client(server_routes())
    with pytest.raises(IntelError) as info:
        dc.fetch_documents(transport, dc.discover(transport, 'CVE-2099-10001'), 'CVE-2099-10001')
    assert info.value.code == 'PT-INTEL-CANCEL'


def test_too_many_candidates_is_a_limit():
    lines = '\n'.join(f'2099/doc{i}_cve-2099-10001.json' for i in range(dc.MAX_CANDIDATES + 1)).encode()
    transport, _ = client(server_routes(**{f'{BASE}/advisories/index.txt': (200, lines)}))
    with pytest.raises(IntelError) as info:
        dc.discover(transport, 'CVE-2099-10001')
    assert info.value.code == 'PT-INTEL-LIMIT'


def test_provider_url_override_stays_inside_the_allowlist():
    assert dc.provider_url_ok(f'{BASE}/provider-metadata.json')
    for url in ('https://evil.example/csaf/provider-metadata.json', f'{BASE}/other.json'):
        with pytest.raises(IntelError):
            dc.provider_url_ok(url)
