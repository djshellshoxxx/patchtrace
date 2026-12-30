"""What `patchtrace rules` says about bytes and imports is true of what was read: a byte pattern is counted in the
executable sections only, and only the static import table is read. SYNTHETIC builds; no build is run."""
from __future__ import annotations

import re
import struct

import pefile
import pytest
import rules_fixtures as rf
from pe_builder import CODE, RDATA, PeSpec, SectionSpec, build_pe_ex
from rules_backend_support import analysed
from test_rules_backend import engine  # noqa: F401
from test_rules_live import movs
from test_rules_masks import runtime_function

from patchtrace import cli
from patchtrace.enrichment.storage import EnrichmentStore
from patchtrace.rules import view, view_model
from patchtrace.rules.store import RuleStore
from patchtrace.service import ProjectService

HEAD = movs(1, 12) + movs(2, 6)
TEXT = {'older': HEAD + movs(3, 5) + b'\xc3', 'newer': HEAD + movs(4, 5) + b'\xc3'}
OTHER = {'older': 'newer', 'newer': 'older'}


def _delay_directory(rva: int) -> bytes:
    """One delay-load descriptor of WTSAPI32.dll!WTSQueryUserToken and its terminator, placed at `rva`."""
    name, iat, names, hint = rva + 64, rva + 80, rva + 96, rva + 112
    return (struct.pack('<8I', 1, name, iat + 8, iat, names, 0, 0, 0) + bytes(32) + b'WTSAPI32.dll'.ljust(16, b'\0')
            + struct.pack('<QQ', 0x180000000 + hint, 0) + struct.pack('<QQ', hint, 0) + b'\0\0WTSQueryUserToken\0')


def _build(side: str, outside_code: bytes, delayed: bool) -> bytes:
    """A DLL with one function; `outside_code` lies in a section that is not executable."""
    text, pdata = TEXT[side], runtime_function(0x1000, 0x1000 + len(TEXT[side]))
    data = b'\x01' + bytes(15) + (_delay_directory(0x2010) if delayed else b'') + outside_code
    sections = [SectionSpec('.text', text, CODE), SectionSpec('.xdata', data, RDATA), SectionSpec('.pdata', pdata, RDATA)]
    imports = {'KERNEL32.dll': ['CloseHandle']}
    if side == 'newer':
        imports['WTSAPI32.dll'] = ['WTSQueryUserToken']
    directories = {3: (0x3000, len(pdata))} | ({13: (0x2010, 64)} if delayed else {})
    return build_pe_ex(PeSpec(pe32plus=True, kind='dll', sections=sections, imports=imports,
                              extra_directories=directories))[0]


def _proposed(tmp_path, capsys, direction: str, *, copy_in: str | None = None, delayed: bool = False):
    """Propose the rule of `direction`; `copy_in` names a build that also holds that function outside its code."""
    folder = tmp_path / 'dlls'
    folder.mkdir()
    for side in rf.SIDES:
        extra = bytes(8) + TEXT[direction] if side == copy_in else b''
        (folder / f'{side}.dll').write_bytes(_build(side, extra, delayed and side == 'older'))
    with pefile.PE(str(folder / 'older.dll')) as pe:
        base = pe.OPTIONAL_HEADER.ImageBase
        assert bool(getattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT', None)) is delayed
    service = ProjectService.create(folder / 'older.dll', folder / 'newer.dll', 'p', folder / 'case')
    shas = {a.side: a.sha256 for a in service.project.artifacts}
    function = {'name': 'f', 'fullname': 'f', 'address': f'{base + 0x1000:x}', 'code': 'int f(void) { return 1; }',
                'calling': [], 'called': [], 'sig': 'int f(void)'}
    change = {'old': function, 'new': {**function, 'code': 'int f(void) { return 2; }'}, 'diff_type': ['code'],
              'ratio': 0.9, 'match_types': ['SymbolsHash']}
    analysed(service, {'old_meta': {'Executable SHA256': shas['older']}, 'new_meta': {'Executable SHA256': shas['newer']},
                       'functions': {'added': [], 'deleted': [], 'modified': [change]},
                       'matches': {'address_matches': {}}, 'stats': {}}, folder)
    (match,) = service.project.matches
    service.review_match(match.id, 'accepted')
    service.close()
    root = str(folder / 'case')

    def run(*arguments: str) -> str:
        capsys.readouterr()
        assert cli.main(['rules', *arguments]) == 0
        return capsys.readouterr().out

    proposed = run('propose', root, '--match', match.id, '--confirm-material', '--direction', direction)
    ident = next(line.split()[0] for line in proposed.splitlines() if f' ({direction})' in line)
    shown = run('show', root, '--candidate', ident)
    with ProjectService.open(root) as opened:
        store = RuleStore(EnrichmentStore(opened.store), opened.root, opened.project.id, opened.project.revision)
        candidate = store.candidate(ident)
    return proposed, shown, candidate


@pytest.mark.parametrize('direction', ['older', 'newer'])
@pytest.mark.parametrize('copy', ['none', 'own', 'other'])
def test_no_byte_claim_is_about_more_than_the_executable_sections(tmp_path, capsys, engine, direction, copy):  # noqa: F811
    holder = {'none': None, 'own': direction, 'other': OTHER[direction]}[copy]
    proposed, shown, candidate = _proposed(tmp_path, capsys, direction, copy_in=holder)
    feature = next(f for f in candidate.features if f.kind == 'bytes')
    pattern = re.compile(b''.join(b'.' if t == '??' else re.escape(bytes.fromhex(t))
                                  for t in feature.pattern.split()), re.DOTALL)
    held = {side: len(pattern.findall((tmp_path / 'dlls' / f'{side}.dll').read_bytes())) for side in rf.SIDES}
    assert held == {direction: 2 if copy == 'own' else 1, OTHER[direction]: 1 if copy == 'other' else 0}

    line = next(text for text in shown.splitlines() if text.startswith('  [x] bytes'))
    assert line.endswith(f'({direction}-only in the executable sections)')
    for text in (proposed, shown):
        assert 'Appears in one place in the code of its own build: found once in the executable sections of its own ' \
               'build: pass' in text
        assert 'Does not match the other build: matches its own build, not the other one: pass' in text
        assert 'appear' not in text.lower().replace('appears in one place in the code', '')
    cells = {direction: '1 in code', OTHER[direction]: '0 in code'}
    assert [(row.older, row.newer) for row in view_model.feature_rows(candidate) if row.kind == 'Bytes'] == [
        (cells['older'], cells['newer'])]
    words = {direction: 'present', OTHER[direction]: 'not found in code'}
    assert [(row.older, row.newer) for row in view.feature_rows(candidate) if row.kind == 'bytes'] == [
        (words['older'], words['newer'])]
    unknown = feature.model_copy(update={'source_hits': None, 'other_hits': None})
    (row,) = view_model.feature_rows(candidate.model_copy(update={'features': (unknown,)}))
    assert {row.older, row.newer} == {'Present', 'Not found in code'}


@pytest.mark.parametrize('delayed', [False, True], ids=['static-only', 'older-delay-loads-it'])
def test_no_import_claim_is_about_more_than_the_static_table(tmp_path, capsys, engine, delayed):  # noqa: F811
    _, shown, candidate = _proposed(tmp_path, capsys, 'newer', delayed=delayed)
    assert [text for text in shown.splitlines() if '] import' in text] == [
        '  [ ] import WTSAPI32.dll!WTSQueryUserToken (newer-only in the static import table)']
    assert [(row.older, row.newer) for row in view_model.feature_rows(candidate) if row.kind == 'Import'] == [
        ('Not in the static import table', 'Present')]
    assert [(row.older, row.newer) for row in view.feature_rows(candidate) if row.kind == 'import'] == [
        ('not in the static import table', 'present')]
