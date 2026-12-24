"""Live proposal for the panel (`rules.live`) on the SYNTHETIC `capa-api` images: the pair comes from a project match, the
bytes and imports from the verified builds, the checks from the engine. Nothing is accepted and nothing is stored here."""
from __future__ import annotations

import hashlib
import random
import struct
from types import SimpleNamespace

import pytest
import rules_fixtures as rf
from test_rules_masks import chained_to, pe_image, runtime_function

from patchtrace.models import FunctionMatch, FunctionRecord
from patchtrace.rules import live
from patchtrace.rules.errors import RuleError


@pytest.fixture
def bench(tmp_path):
    pytest.importorskip('yara_x', reason='YARA-X (pip install "patchtrace[rules]") is not installed')
    pytest.importorskip('iced_x86')
    bench = rf.Bench(tmp_path)
    yield bench
    bench.close()


def record(side, rva, name='TerminateStub'):
    return FunctionRecord(artifact_id=side, run_id='r', name=name, address=hex(0x140000000 + rva),
                          address_space='virtual')


def project_of(match):
    return SimpleNamespace(id='proj-live', revision=3, matches=[match])


@pytest.fixture
def world(bench, tmp_path):
    paths = {}
    for side in rf.SIDES:
        paths[side] = tmp_path / f'{side}.exe'
        paths[side].write_bytes(bench.build('capa-api', side).data)
    shas = tuple(bench.build('capa-api', side).sha256 for side in rf.SIDES)
    return (paths['older'], paths['newer'], *shas)


def removed(review='accepted'):
    return FunctionMatch(run_id='run-1', older=[record('older', 0x104D)], category='removed', review=review)


def request_of(world, match=None, confirm=True):
    match = match or removed()
    return live.prepare(project_of(match), world, match.id, confirm_material=confirm)


def test_only_an_accepted_one_to_one_match_seeds_rules(world):
    for review in ('unreviewed', 'rejected', 'needs-review'):
        match = removed(review)
        with pytest.raises(RuleError) as caught:
            live.prepare(project_of(match), world, match.id)
        assert caught.value.reason == 'not-accepted'
    with pytest.raises(RuleError) as caught:
        live.prepare(project_of(removed()), world, 'nope')
    assert caught.value.reason == 'no-such-match'
    split = FunctionMatch(run_id='r', older=[record('older', 1), record('older', 2)], newer=[record('newer', 1)],
                          category='modified', review='accepted')
    with pytest.raises(RuleError) as caught:
        live.prepare(project_of(split), world, split.id)
    assert caught.value.reason == 'not-one-to-one'


def test_an_unconfirmed_change_is_refused_not_guessed_material(bench, world):
    check = rf.engine_checker({side: bench.build('capa-api', side).data for side in rf.SIDES})
    with pytest.raises(RuleError) as caught:
        live.run_proposal(request_of(world, confirm=False), checker=check)
    assert caught.value.reason == 'not-material'


def test_without_exception_data_the_bytes_are_unavailable_and_nothing_is_guessed(bench, world):
    check = rf.engine_checker({side: bench.build('capa-api', side).data for side in rf.SIDES})
    proposal = live.run_proposal(request_of(world), checker=check)
    assert proposal.candidates == () and proposal.rejected[0].reason == 'bytes-unavailable'
    assert 'Bytes are unavailable' in proposal.rejected[0].sentence()


def test_a_confirmed_change_with_a_verified_extent_yields_an_unvetted_candidate(bench, world, monkeypatch):
    from patchtrace.pe_overview.tables import PeTables
    monkeypatch.setattr(PeTables, 'function_extent', lambda self, rva: 24 if rva == 0x104D else None)  # as .pdata would
    check = rf.engine_checker({side: bench.build('capa-api', side).data for side in rf.SIDES})
    proposal = live.run_proposal(request_of(world), checker=check)
    (candidate,) = proposal.candidates
    assert candidate.direction == 'older' and candidate.unvetted
    assert (candidate.source.older.rva, candidate.source.older.size) == (0x104D, 24)
    unavailable = [c.channel for c in proposal.coverage if c.coverage.older == 'unavailable']
    assert unavailable == ['strings', 'capabilities']   # unknown is reported, never "none found"


def test_a_missing_build_is_stale_not_a_crash(world):
    older, newer, *_ = world
    older.unlink()
    with pytest.raises(RuleError) as caught:
        live.run_proposal(request_of(world))
    assert caught.value.code == 'PT-RULE-STALE'


# --- real images with exception data (synthetic code) ----------------------------------------------------

def movs(seed: int, count: int) -> bytes:
    """`count` different `mov r32, imm32` (5 bytes each)."""
    draw = random.Random(seed)
    return b''.join(bytes([0xB8 + draw.randrange(4)]) + draw.randrange(1 << 32).to_bytes(4, 'little')
                    for _ in range(count))


def propose_for(tmp_path, texts: dict, *, category='modified', chained_at=None, imports=None):
    """`live.run_proposal` over two built images whose one function is all of `.text`: one `.pdata` entry, or
    an entry up to `chained_at` and a second one chained to it."""
    from patchtrace.artifact_bytes import VerifiedArtifactReader
    from patchtrace.pe_overview.tables import PeTables
    paths, sides = {}, {}
    for side, text in texts.items():
        end, cut = 0x1000 + len(text), 0x1000 + (chained_at or len(text))
        first = runtime_function(0x1000, cut)
        pdata = first + (runtime_function(cut, end, 0x2004) if chained_at else b'')
        tables, reader, _ = pe_image(tmp_path, text=text, pdata=pdata,
                                     xdata=b'\x01\0\0\0' + chained_to(first), name=f'{side}.dll',
                                     imports=(imports or {}).get(side, {'KERNEL32.dll': ['CloseHandle']}))
        reader.close()
        paths[side] = tmp_path / f'{side}.dll'
        with VerifiedArtifactReader.open_path(paths[side]) as opened:
            base = PeTables.open(opened).overview.image_base
        sides[side] = [FunctionRecord(artifact_id=side, run_id='r', name='f', address=hex(base + 0x1000),
                                      address_space='virtual')]
    if category == 'removed':
        sides.pop('newer')
    match = FunctionMatch(run_id='run-1', category=category, review='accepted', **sides)
    shas = [hashlib.sha256(paths[side].read_bytes()).hexdigest() for side in rf.SIDES]
    request = live.prepare(project_of(match), (paths['older'], paths['newer'], *shas), match.id,
                           confirm_material=True)
    return live.run_proposal(request, checker=rf.engine_checker({side: paths[side].read_bytes()
                                                                 for side in rf.SIDES}))


def byte_coverage(proposal):
    return next(c.coverage for c in proposal.coverage if c.channel == 'bytes')


def test_a_change_in_a_chained_part_of_the_function_is_not_reported_as_no_change(bench, tmp_path):
    head, tail = movs(1, 12), movs(2, 6)
    texts = {'older': head + tail + movs(3, 5) + b'\xc3', 'newer': head + tail + movs(4, 5) + b'\xc3'}
    whole = propose_for(tmp_path, texts)
    assert {c.direction for c in whole.candidates} == set(rf.SIDES) and whole.notes == ()
    assert (byte_coverage(whole).older, byte_coverage(whole).newer) == ('complete', 'complete')
    # the same code; .pdata cuts it in two
    split = propose_for(tmp_path, texts, chained_at=len(head))
    assert split.candidates == () and split.notes == ('function-bytes-partial:2',)
    assert (byte_coverage(split).older, byte_coverage(split).newer) == ('partial', 'partial')
    for refusal in split.rejected:
        assert refusal.sentence() == (f'No feature was found for the {refusal.direction} build, but the '
                                      'bytes that were read may not be the whole function')
    assert [r.direction for r in split.rejected] == ['older', 'newer']


ODD_NAMES = {'long': ('MSVCP140.dll', '?insert@' + 'U?$pair@' * 40), 'latin-1': ('MSVCP140.dll', 'Func\xe9'),
             'space': ('A.dll', 'Get Name'), 'control-byte': ('A.dll', 'Get\x01Name'),
             'tab': ('A.dll', 'Get\tName'), 'dll-space': ('My Lib.dll', 'Plain'),
             'dll-mark': ('A?.dll', 'Plain'), 'dll-control': ('A\x7f.dll', 'Plain')}


@pytest.mark.parametrize('dll,name', ODD_NAMES.values(), ids=ODD_NAMES)
def test_an_odd_import_name_costs_the_pin_and_not_the_proposal(bench, tmp_path, dll, name):
    def text(slot: int) -> bytes:
        call = b'\xff\x15' + struct.pack('<i', slot - (0x1000 + 15 + 6))
        return movs(1, 3) + call + movs(2, 3) + b'\xc3'
    imports = {'older': {dll: [name]}}
    tables, reader, _ = pe_image(tmp_path, text=text(0x9999), imports=imports['older'], name='probe.dll')
    with reader:
        (slot,) = tables.import_slots()
    proposal = propose_for(tmp_path, {'older': text(slot), 'newer': movs(9, 8)}, imports=imports)
    # the other direction is not lost either
    assert {c.direction for c in proposal.candidates} == set(rf.SIDES)
    older = next(c for c in proposal.candidates if c.direction == 'older')
    assert [f.pins for f in older.features if f.kind == 'bytes'] == [()]
    assert proposal.notes == ('import-name-unusable:1', 'pin-name-unusable:1')
    assert name not in older.rule_text and dll not in older.rule_text
