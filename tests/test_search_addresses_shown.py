"""Two functions of one name are told apart by where they are, in every form of a result (WB1 section 7)."""
from __future__ import annotations

import hashlib
import io
import json

from search_builders import make_service
from test_search_cut_text import ask

from patchtrace.models import FunctionMatch, FunctionRecord
from patchtrace.search import cli
from patchtrace.search.sources.pe import PeLoader
from patchtrace.search.view_model import copy_text, detail_text, row_view


def twins(tmp_path, *addresses):
    service = make_service(tmp_path / 'project')
    for n, address in enumerate(addresses):
        record = FunctionRecord(id=f'f-twin-{n}', artifact_id='art-newer', run_id='run-1', name='TwinOpen',
                                address=address, address_space='virtual')
        service.project.matches.append(FunctionMatch(id=f'm-twin-{n}', run_id='run-1', category='added',
                                                     newer=[record]))
    return service


def base_of(service):
    artifacts = {a.side: a for a in service.project.artifacts}
    return PeLoader(service.root, artifacts).image_base('newer')


def test_same_named_functions_show_their_own_address(tmp_path):
    base = base_of(make_service(tmp_path / 'probe'))
    service = twins(tmp_path, f'{base + 0x1040:x}', f'{base + 0x1a40:x}')
    result, _ = ask(service, tmp_path, 'TwinOpen')
    for hit, rva in zip(sorted(result.hits, key=lambda h: h.evidence[0].locator.rva), (0x1040, 0x1a40), strict=True):
        where = f'rva 0x{rva:x}'
        assert where in row_view(hit).cells[3] and where in copy_text(hit)
        assert f'TwinOpen at 0x{rva:x}' in detail_text(hit)
        assert hit.expansion.counterparts[0].rva == rva
    out = io.StringIO()
    cli.main(['P', '--query', 'TwinOpen', '--cache-dir', str(tmp_path / 'cli')],
             opener=lambda _path: (service, None), stdout=out, stderr=io.StringIO())
    assert 'rva 0x1040' in out.getvalue() and 'rva 0x1a40' in out.getvalue()
    out = io.StringIO()
    cli.main(['P', '--query', 'TwinOpen', '--json', '--cache-dir', str(tmp_path / 'cli')],
             opener=lambda _path: (service, None), stdout=out, stderr=io.StringIO())
    hits = json.loads(out.getvalue())['result']['hits']
    assert sorted(h['evidence'][0]['locator']['rva'] for h in hits) == [0x1040, 0x1a40]


def test_without_an_image_base_the_recorded_address_is_shown_as_one(tmp_path):
    service = twins(tmp_path, '140001040', '140001a40')
    artifact = next(a for a in service.project.artifacts if a.side == 'newer')
    data = b'not a PE file'  # no image base can be read
    (service.root / artifact.relative_path).write_bytes(data)
    artifact.sha256, artifact.size = hashlib.sha256(data).hexdigest(), len(data)
    result, _ = ask(service, tmp_path, 'TwinOpen')
    assert sorted(h.evidence[0].locator.address for h in result.hits) == [0x140001040, 0x140001a40]
    for hit in result.hits:
        address = f'address 0x{hit.evidence[0].locator.address:x}'
        assert hit.evidence[0].locator.rva is None and address in row_view(hit).cells[3]
        assert f'TwinOpen at {address}' in detail_text(hit)
