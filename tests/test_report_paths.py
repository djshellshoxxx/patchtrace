"""No part of a local path reaches a report, and nothing that only looks like one is lost (SPEC-50 amendment A-8).

A generated matrix: every spelling of a path that holds names, in every surrounding text an analyst or a tool writes
around it. The names are synthetic markers, so a leak of one fragment is visible. Hermetic."""
from __future__ import annotations

import html
import json
import random
import re
import time
from types import SimpleNamespace

import pytest

from patchtrace.path_redaction import MARKER, redact_paths
from patchtrace.reports import _clean, _redact, _Verbatim, export_project
from patchtrace.sample import create_sample

# Each path names people, clients and folders with fragments that occur nowhere else in this file.
NAMES = ('Qmary', 'Qann', 'Qsmith', 'Qcontoso', "Q'Brien", 'Qbrien', 'Qcase', 'Qfiles', 'Qjones', 'Qacme', 'Qsrv', 'Qshare',
         'Qclient', 'Qnotes', 'Qlaw')
WINDOWS = {
    'plain': r'C:\Users\Qmary\Qcase\Qacme.dll', 'spaces': r'C:\Users\Qmary Qann Qsmith\Desktop\Qacme.dll',
    'onedrive': r'C:\Users\Qsmith\OneDrive - Qcontoso Ltd\Qcase Qfiles\Qclient.exe',
    'apostrophe': r"C:\Users\Q'Brien\Qacme\Qclient.dll", 'ampersand': r'D:\Qsmith & Qjones\Qcase 12\Qnotes.docx',
    'comma': r'D:\Qacme, Inc\Qcase\Qnotes.txt', 'last-spaces': r'C:\Users\Qmary\Qacme Qcase Qnotes.docx',
    'last-for': r'D:\Qcase\Qnotes for Qacme.docx', 'words': r'D:\Qnotes of the merger when Qacme failed\Qcase.dll',
    'x86': r'C:\Program Files (x86)\Qacme\Qclient.dll', 'forward': 'C:/Users/Qmary/Qcase/Qacme.dll',
    'forward-spaces': 'C:/Users/Qmary Qann/Qcase Qfiles/Qacme.dll', 'escaped': r'C:\\Users\\Qmary Qann\\Qcase\\Qacme.dll',
    'relative-drive': r'C:Qcase\Qacme.dll', 'device': r'\\?\C:\Users\Qmary Qann\Qacme.dll',
    'nt': r'\??\C:\Users\Qmary\Qacme.dll', 'long-unc': r'\\?\UNC\Qsrv\Qshare\Qcase Qfiles\Qacme.dll',
    'unc': r'\\Qsrv\Qshare\Qacme.dll', 'unc-spaces': r'\\Qsrv\Qshare$\Qsmith & Qjones\Qcase Qfiles\Qacme.dll',
    'unc-forward': '//Qsrv/Qshare/Qcase/Qacme.dll', 'rooted': r'\Users\Qmary Qann\Qacme.dll',
    'volume': r'\Device\HarddiskVolume3\Users\Qmary\Qacme.dll', 'env': r'%USERPROFILE%\Qcase Qfiles\Qacme.dll',
    'env-chain': r'%HOMEDRIVE%%HOMEPATH%\Qcase\Qacme.dll', 'powershell': r'$env:USERPROFILE\Qcase\Qacme.dll',
    'delayed': r'!CLIENT!\Qcase\Qacme.dll', 'tilde': r'~\Qcase\Qacme.dll', 'dots': r'..\Qacme\Qcase\Qclient.dll',
    'unicode': 'C:\\Users\\Qmary\\Qcase \u00c4\u00f6\u00fc\\Qacme.dll', 'short-name': r'C:\Users\QSMITH~1\Qacme.dll',
    'stream': r'C:\Users\Qmary\Qacme.dll:Zone.Identifier', 'mixed': r'C:\Users/Qmary Qann\Qcase/Qacme.dll',
}
POSIX = {
    'home': '/home/Qmary/Qcase/Qacme.so', 'mac': '/Users/Qmary/Qcase/Qacme.c',
    'mac-spaces': '/Users/Qmary Qann/Qcase Qfiles/Qacme.c', 'volumes': '/Volumes/Qacme Qcase/Qclient.c',
    'escaped-space': r'/home/Qmary/Qcase\ Qfiles/Qacme.c', 'srv': '/srv/Qacme/Qcase/Qclient.c', 'wsl': '/mnt/c/Users/Qmary/Qacme.c',
    'cygwin': '/cygdrive/c/Users/Qmary/Qacme.c', 'home-var': '$HOME/Qcase/Qacme.c', 'home-brace': '${HOME}/Qcase/Qacme.c',
    'home-make': '$(HOME)/Qcase/Qacme.c', 'tilde': '~/Qcase/Qacme.c', 'tilde-user': '~Qmary/Qcase/Qacme.c',
    'dots': '../Qacme/Qcase/Qclient.c', 'dot': './Qacme/Qclient.c', 'scp': 'Qmary@Qsrv:/home/Qmary/Qacme.c',
    'hidden': '/home/Qmary/.config/Qacme.conf', 'no-extension': '/home/Qmary/Qcase', 'user-only': '/home/Qmary',
}
URLS = {
    'file-win': 'file:///C:/Users/Qmary%20Qann/Qcase/Qacme.dll', 'file-posix': 'file:///home/Qmary/Qcase/Qacme.so',
    'file-host': 'file://Qsrv/Qshare/Qcase/Qacme.dll', 'file-short': 'file:/home/Qmary/Qacme.so',
    'file-spaces': 'file:///C:/Users/Qmary Qann/Qcase/Qacme.dll', 'file-backslash': r'file:\\Qsrv\Qshare\Qacme.dll',
    'smb': 'smb://Qsrv/Qshare/Qcase/Qacme.dll', 'sftp': 'sftp://Qsrv/home/Qmary/Qacme.c',
    'vscode': 'vscode://file/C:/Users/Qmary/Qcase/Qacme.c',
}
PATHS = {**{f'win-{k}': v for k, v in WINDOWS.items()}, **{f'posix-{k}': v for k, v in POSIX.items()},
         **{f'url-{k}': v for k, v in URLS.items()}}
# id: (text before, text after). Both must come out unchanged: a report must keep the analyst's sentence.
AROUND = {
    'alone': ('', ''), 'sentence': ('copied from ', ' because the build differs.'), 'end': ('see ', '.'),
    'parentheses': ('the older file (', ') has no symbols'), 'double': ('opened "', '" twice'), 'single': ("opened '", "' twice"),
    'backtick': ('opened `', '` twice'), 'angle': ('opened <', '> twice'), 'curly': ('opened \u201c', '\u201d twice'),
    'assignment': ('older=', ''), 'json': ('{"path": "', '", "ok": true}'), 'comma': ('files: ', ', then the newer one'),
    'colon': ('error:', ': access is denied'), 'line': ('first line\n', '\nlast line'), 'markdown': ('[file](', ')'),
    'position': ('(1):', ': error: bad token'), 'tab': ('older\t', '\tnewer'), 'pair': ('', ' and https://example.com/a/b'),
    'argument': ('--input=', ' --verbose'), 'question': ('is it ', '?'), 'semicolon': ('PATH=', ';'), 'two-paths': (r'C:\t.exe ', ''),
}
# An unquoted path with no extension ends where the sentence goes on; the words that follow a name can be part of it.
OPEN_ENDED = {'C:\\Users\\Qmary Qsmith', 'D:\\Qcase\\Qacme Qclient Ltd', r'\\Qsrv\Qshare\Qsmith & Qjones', 'C:\\Users\\Qmary',
              'D:\\Qnotes of Qacme', 'C:\\Users\\Qmary Qann Qsmith', '/Users/Qmary Qann', '/Volumes/Qacme Qcase', 'D:\\Qcase for Qacme',
              '%USERPROFILE%\\Qcase Qfiles', '~/Qcase Qfiles', 'C:\\Qcase 12'}
KEPT = [
    'fixed per https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-1234 (see also https://github.com/a/b/commit/dead)',
    'see http://example.com:8080/a/b?c=d/e#f, ftp://example.com/pub/x.zip and hxxps://bad.example/x/y.',
    'https://web.archive.org/web/2024/https://example.com/home/page', 'msrc.microsoft.com/update-guide/releaseNote/2024-Jan',
    'www.example.org/a/b.html', 'n /= 2 and m /= n', 'read/write access to TCP/IP and/or N/A', 'built with /GS /O2 /W4 /DYNAMICBASE and /guard:cf', r'the regex \bfoo\b and \d+',
    'x = a / b; /* note */ y // comment', 'a</b> closes </i>', '1/2 of 10/12/2024', 'the ratio is 3:/ or so', 'C:\\ is the drive',
    r'the text ends in \r\n or \x41', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'HKCU:\\Software\\Classes\\CLSID',
    r'\Registry\Machine\System\CurrentControlSet', r'runs as NT AUTHORITY\SYSTEM', 'a::operator/ and a::operator/=(b)',
    'std::vector<int>::~vector', '100%/50% of $5/unit', '+/- 3 bytes', 'I/O error', 'error:\\n second', 'application/json',
    'KERNEL32.DLL!CreateFileW+0x10', '~5 of 10', '.../... and ...', 'the C: drive', 's:// is no scheme', '-/-', 'a // b',
]


@pytest.fixture(autouse=True)
def no_artifact(tmp_path_factory, monkeypatch):
    monkeypatch.setattr('patchtrace.calibration.artifact.BUNDLED_DIR', tmp_path_factory.mktemp('nocal'))


def leaks(text: str) -> list[str]:
    folded = text.casefold()
    return [name for name in (*NAMES, '%20Q', 'SMITH~1') if name.casefold() in folded]


@pytest.mark.parametrize('around', AROUND.values(), ids=AROUND)
@pytest.mark.parametrize('path', PATHS.values(), ids=PATHS)
def test_every_spelling_of_a_path_is_removed_whole(path, around):
    before, after = around
    written = redact_paths(before + path + after)
    assert leaks(written) == [], written
    assert written.count(MARKER) >= 1
    if around is AROUND['two-paths']:
        assert written.startswith(MARKER)
        return
    assert written.startswith(before), written
    # `x.dll:Zone.Identifier` keeps the stream name, and a path without an extension may take the word after it along.
    tail = after if path not in (WINDOWS['stream'], POSIX['no-extension'], POSIX['user-only']) else after[-4:]
    assert written.endswith(tail), written
    assert redact_paths(written) == written


@pytest.mark.parametrize('path', PATHS.values(), ids=PATHS)
def test_a_share_report_removes_every_spelling_too(path):
    for before, after in AROUND.values():
        written = redact_paths(before + path + after, strict=True)
        assert leaks(written) == [] and MARKER in written, written


@pytest.mark.parametrize('path', sorted(OPEN_ENDED))
@pytest.mark.parametrize('after', ['', '.', ' crashes when it is loaded', ' is the older file', ', then the newer one', ' because of it',
                                   ' and then it stops', '; done', ' (older)', ' was opened by the tool'])
def test_a_folder_with_spaces_is_removed_and_the_sentence_after_it_stays(path, after):
    written = redact_paths(f'the file in {path}{after}')
    assert leaks(written) == [], written
    assert written == f'the file in {MARKER}{after}'


@pytest.mark.parametrize('text', KEPT)
def test_addresses_and_prose_stay(text):
    assert redact_paths(text) == text and _redact(text) == text
    assert redact_paths(text, strict=True) == text


@pytest.mark.parametrize('text, expected', [
    (r'https://viewer.example/?f=C:\Users\Qmary\Qacme.dll', f'https://viewer.example/?f={MARKER}'),
    ('https://viewer.example/?f=C%3A%5CUsers%5CQmary%5CQacme.dll&x=1', f'https://viewer.example/?f={MARKER}&x=1'),
    (r'dirC:\Users\Qmary\Qacme.dll ok', f'dir{MARKER} ok'), ('older/home/Qmary/Qacme.c ok', f'older{MARKER} ok'),
    (r'C:\Users\Qmary\a.dll;D:\Qcase\b.dll', f'{MARKER};{MARKER}'), ('/usr/bin:/home/Qmary/bin', f'{MARKER}:{MARKER}'),
    (r'C:\Users\Qmary\a.dll!Parse+0x10 faults', f'{MARKER}!Parse+0x10 faults'), ('/home/Qmary/a.c:12:5: error', f'{MARKER}:12:5: error'),
    ('</home/Qmary/x>', f'<{MARKER}>'), (r'"C:\t\a.dll crashes because the length is wrong"', f'"{MARKER} crashes because the length is wrong"'),
    (r'{\"path\": \"C:\\Users\\Qmary Qann\\x.dll\"}', '{\\"path\\": \\"' + MARKER + '\\"}'),
    ('user@example.com wrote /tmp/Qacme.txt', f'user@example.com wrote {MARKER}'),
])
def test_boundaries_of_a_path(text, expected):
    assert redact_paths(text) == expected


@pytest.mark.parametrize('text', [r'opened Qacme\Qcase Qfiles\Qclient.dll', r'opened Qacme Corp\Qcase\x.dll', 'opened Qacme/Qcase/Qclient.c',
                                  r'opened C:\Qcase\report about the Qacme merger', 'opened /home/Qmary/notes about the Qacme case'])
def test_a_share_report_prefers_a_lost_word_to_a_leaked_name(text):
    written = redact_paths(text, strict=True)
    assert leaks(written) == [] and written.startswith('opened ')


# Generated folder names: these fragments, joined the way people name folders.
PARTS = ['Qalpha', 'Qbravo', 'qcharlie', 'QDELTA', "Q'echo", 'Qfox-trot', 'Qgolf_1', 'Q.hotel', 'Q\u00efndia', 'qjul']
JOINS = [' ', ' & ', ' - ', ' and ', ' of ', ', ', ' for ', ' + ', ' (', ' in ']
STYLES = ['D:\\', 'C:\\Users\\', '\\\\Qalpha\\', '\\\\?\\C:\\', '%USERPROFILE%\\', 'C:/Users/', '/Users/', '/mnt/', '~/', 'file:///D:/']


def generated(rng: random.Random, extension: bool) -> str:
    root = rng.choice(STYLES)
    folders = []
    for _ in range(rng.randint(1, 4)):
        name = rng.choice(PARTS)
        for _ in range(rng.choice([0, 0, 1, 1, 2])):
            join = rng.choice(JOINS)
            name += join + rng.choice(PARTS) + (')' if join == ' (' else '')
        folders.append(name)
    path = root + ('/' if '/' in root else '\\').join(folders)
    return path + (rng.choice(['.dll', '.exe', '.docx', '.c', '.pdb', '.zip']) if extension else '')


@pytest.mark.parametrize('strict', [False, True])
def test_generated_folder_names_never_leave_a_part(strict):
    """With an extension or in a share report the end of the name is certain, so not one fragment may stay."""
    rng = random.Random(20261224)
    for _ in range(6000):
        before, after = rng.choice(list(AROUND.values()))
        text = before + generated(rng, extension=not strict or rng.random() < 0.5) + after
        written = redact_paths(text, strict=strict)
        assert [part for part in PARTS if part.casefold() in written.casefold()] == [], (text, written)
        assert strict or written.endswith(after), (text, written)


def test_code_and_evidence_keep_their_text():
    line = r'puts("C:\Users\Qmary\Qacme.dll"); // http://h/p'
    assert _clean(_Verbatim(line)) == line


HOSTILE = {'drive': ('', 'C:\\'), 'drive-word': ('', 'C:\\a '), 'glued': ('', 'a\\\\bb.dll '), 'words': ('C:\\', 'a '), 'one': ('C:\\', 'a'),
           'slashes': ('', '/'), 'backslashes': ('', '\\'), 'posix': ('', '/ab '), 'home': ('/home/', 'a b '), 'quotes': ('', "'C:\\a"),
           'percent': ('', '%a'), 'env': ('', '%a%'), 'dollar': ('', '$a'), 'tilde': ('', '~a'), 'at': ('', 'a@b:'), 'host': ('', 'a.com'),
           'dots': ('', '../'), 'parens': ('C:\\a', '('), 'closers': ('C:\\a', ')'), 'web': ('', 'http://'), 'web-drive': ('https://h/', 'C:/'),
           'letters': ('', 'a'), 'capitals': ('', 'Aa '), 'extension': ('C:\\', 'a.dll\\'), 'dash': ('', 'a-'), 'dotted': ('', 'a.'),
           'registry': ('', 'HKLM\\a '), 'file': ('', 'file:/a '), 'unc': ('', '\\\\a\\b '), 'punctuation': ('C:\\a', '.')}


@pytest.mark.parametrize('strict', [False, True])
def test_hostile_text_is_scanned_in_linear_time(strict):
    rng = random.Random(11)
    size = 1 << 18
    units = [unit for _, unit in HOSTILE.values()]
    mixed = ''.join(rng.choice(units) for _ in range(size // 2))
    for name, (head, unit) in {**HOSTILE, 'mixed': ('', mixed)}.items():
        text = (head + unit * (size // len(unit) + 1))[:size]
        began = time.perf_counter()
        redact_paths(text, strict=strict)
        assert time.perf_counter() - began < 3.0, name


@pytest.mark.parametrize('version', [1, 2])
@pytest.mark.parametrize('fmt', ['json', 'md', 'html'])
def test_a_whole_report_holds_no_path_and_keeps_its_references(tmp_path, fmt, version):
    reference = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-1234'
    with create_sample(tmp_path / 'p') as service:
        match = next(m for m in service.project.matches if m.older and m.newer)
        service.annotate(match.id, f'fixed per {reference} (see also https://example.com/a/b)')
        for path in PATHS.values():
            service.annotate(match.id, f'compared with {path} because of it')
        service.correct_match(match.id, [match.older[0].id], [match.newer[0].id], 'modified', f'see {WINDOWS["onedrive"]} "quoted"')
        out = tmp_path / f'r.{fmt}'
        export_project(service.project, fmt, out, report_version=version)
        written = out.read_text(encoding='utf-8')
        records = [json.loads(a['text']) for a in json.loads(written)['annotations'] if a['kind'] == 'match-override'] if fmt == 'json' else []
    written = html.unescape(written) if fmt == 'html' else re.sub(r'\\([^\w\s])', r'\1', html.unescape(written)) if fmt == 'md' else written
    assert leaks(written) == []
    if fmt == 'json':
        assert [record['reason'] for record in records] == [f'see {MARKER} "quoted"']  # the record stays valid JSON
    assert reference in written and 'https://example.com/a/b' in written


def test_the_error_of_a_failed_run_is_redacted_in_a_share_report(tmp_path):
    """The one path that reached a share report without any note: a tool error."""
    from patchtrace.report2.inputs import RedactionProfile
    with create_sample(tmp_path / 'p') as service:
        run = service.project.runs[0]
        run.error = r'cannot read C:\Users\Qmary Qann\Qacme Corp\x.dll'
        out = tmp_path / 'r.json'
        export_project(service.project, 'json', out, report_version=2, redaction=RedactionProfile.share())
    data = json.loads(out.read_text(encoding='utf-8'))
    assert [r['error'] for r in data['analysis_runs'] if r['error']] == [f'cannot read {MARKER}']
    assert SimpleNamespace(**data['redaction']).paths is True
