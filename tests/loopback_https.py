"""Test-only HTTPS URL adapter for existing plaintext loopback socket probes.

These tests exercise real socket timing, proxy and redirect handling. TLS trust is
outside their scope; the handler speaks plaintext only to 127.0.0.1 in the test
process while the production opener still receives an HTTPS URL.
"""
from __future__ import annotations

import http.client
import urllib.parse
import urllib.request


def install_loopback_https(monkeypatch) -> None:
    class LoopbackHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, request):
            if urllib.parse.urlsplit(request.full_url).hostname != '127.0.0.1':
                raise AssertionError('test HTTPS adapter may only contact loopback')
            return self.do_open(http.client.HTTPConnection, request)

    monkeypatch.setattr(urllib.request, 'HTTPSHandler', LoopbackHTTPSHandler)
