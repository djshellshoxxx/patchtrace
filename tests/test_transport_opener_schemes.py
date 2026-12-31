"""Default network openers refuse local files and plaintext URLs even when called directly."""
from __future__ import annotations

import urllib.request

import pytest

from patchtrace.acquisition import transport as acquisition
from patchtrace.acquisition.contracts import AcquisitionError
from patchtrace.enrichment import intelligence as enrichment
from patchtrace.enrichment.contracts import EnrichmentError
from patchtrace.intelligence.contracts import IntelError
from patchtrace.intelligence.csaf import transport as csaf
from patchtrace.kev import transport as kev
from patchtrace.kev.contracts import KevError

OPENERS = (
    ('acquisition', lambda url: acquisition.urllib_open('GET', url, {}, 1), AcquisitionError,
     'PT-ACQ-NETWORK', 'https://msdl.microsoft.com/download/symbols/test'),
    ('enrichment', lambda url: enrichment.urllib_open(url, {}, 1), EnrichmentError,
     'PT-ENRICH-NETWORK', 'https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/CVE-2024-38063'),
    ('csaf', lambda url: csaf.urllib_open(url, {}, 1), IntelError,
     'PT-INTEL-CONFIG', 'https://msrc.microsoft.com/csaf/provider-metadata.json'),
    ('kev', lambda url: kev.urllib_open(url, {}, 1), KevError,
     'PT-KEV-NETWORK', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'),
)


@pytest.mark.parametrize('_name,open_url,error,code,_valid', OPENERS, ids=[item[0] for item in OPENERS])
def test_direct_opener_refuses_local_file(tmp_path, _name, open_url, error, code, _valid):
    fixture = tmp_path / 'private-fixture'
    fixture.write_bytes(b'controlled-private-bytes')
    with pytest.raises(error) as caught:
        response = open_url(fixture.as_uri())
        response.close()
    assert caught.value.code == code


@pytest.mark.parametrize('_name,open_url,error,code,_valid', OPENERS, ids=[item[0] for item in OPENERS])
def test_direct_opener_refuses_http_before_network(monkeypatch, _name, open_url, error, code, _valid):
    def unexpected(*_handlers):
        raise AssertionError('a plaintext URL reached the network opener')

    monkeypatch.setattr(urllib.request, 'build_opener', unexpected)
    with pytest.raises(error) as caught:
        open_url('http://127.0.0.1/private-fixture')
    assert caught.value.code == code


@pytest.mark.parametrize('_name,open_url,_error,_code,valid', OPENERS, ids=[item[0] for item in OPENERS])
def test_direct_opener_dispatches_https(monkeypatch, _name, open_url, _error, _code, valid):
    class Response:
        status = code = 200
        headers = {}
        closed = False

        def close(self):
            self.closed = True

    class Opener:
        def __init__(self):
            self.urls = []
            self.response = Response()

        def open(self, request, *, timeout):
            self.urls.append((request.full_url, timeout))
            return self.response

    opener = Opener()
    monkeypatch.setattr(urllib.request, 'build_opener', lambda *_handlers: opener)
    response = open_url(valid)
    response.close()
    assert opener.urls == [(valid, 1)] and opener.response.closed


@pytest.mark.parametrize('_name,open_url,_error,_code,valid', OPENERS, ids=[item[0] for item in OPENERS])
def test_a_url_that_cannot_be_sent_is_a_connection_error(monkeypatch, _name, open_url, _error, _code, valid):
    """Every caller maps OSError to its own typed failure; UnicodeEncodeError is a ValueError and escapes."""
    monkeypatch.setattr('socket.create_connection', lambda *_a, **_k: pytest.fail('a socket was opened'))
    for path in ('/r\u00e9sum\u00e9', '/a b'):
        with pytest.raises(ConnectionError) as caught:
            open_url(valid + path)
        assert path not in str(caught.value) and caught.value.__suppress_context__
