"""What of a local path may stay in a report, and what only looks like one and stays (SPEC-50 amendment A-8).

The generators do not list examples, they state the rule and compare the whole text with it:
- share: a quoted path becomes the marker, any other path takes the rest of its line with it;
- local: an unquoted path ends at the first space after its last separator, so of its last name the words after
  that space may stay.
The names are synthetic markers, or words that a list of break words or file extensions once took for the end
of a name. Hermetic."""
from __future__ import annotations

import html
import itertools
import json
import random
import re
from functools import partial
from types import SimpleNamespace

import pytest
from linear_support import assert_linear

from patchtrace.diagnostics import hide_credentials, redact_credentials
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
    'initials': r'C:\Users\Q.A. Qsmith\Desktop\Qacme.dll',
    'break-words': r'C:\Clients\Free Will of New Qacme May\Qcase.dll',
    'long-name': r'D:\Qcase of the Qacme, Qjones and Qsmith companies - Qnotes for Qlaw\Qclient.dll',
}
POSIX = {
    'home': '/home/Qmary/Qcase/Qacme.so', 'mac': '/Users/Qmary/Qcase/Qacme.c',
    'mac-spaces': '/Users/Qmary Qann/Qcase Qfiles/Qacme.c', 'volumes': '/Volumes/Qacme Qcase/Qclient.c',
    'escaped-space': r'/home/Qmary/Qcase\ Qfiles/Qacme.c', 'srv': '/srv/Qacme/Qcase/Qclient.c', 'wsl': '/mnt/c/Users/Qmary/Qacme.c',
    'cygwin': '/cygdrive/c/Users/Qmary/Qacme.c', 'home-var': '$HOME/Qcase/Qacme.c', 'home-brace': '${HOME}/Qcase/Qacme.c',
    'home-make': '$(HOME)/Qcase/Qacme.c', 'tilde': '~/Qcase/Qacme.c', 'tilde-user': '~Qmary/Qcase/Qacme.c',
    'dots': '../Qacme/Qcase/Qclient.c', 'dot': './Qacme/Qclient.c', 'scp': 'Qmary@Qsrv:/home/Qmary/Qacme.c',
    'hidden': '/home/Qmary/.config/Qacme.conf', 'no-extension': '/home/Qmary/Qcase', 'user-only': '/home/Qmary',
    'any-root': '/Qcase/Qacme Qfiles/Qclient.c', 'dots-spaces': '../Qacme Qcase/Qfiles Qlaw/Qclient.c',
}
URLS = {
    'file-win': 'file:///C:/Users/Qmary%20Qann/Qcase/Qacme.dll', 'file-posix': 'file:///home/Qmary/Qcase/Qacme.so',
    'file-host': 'file://Qsrv/Qshare/Qcase/Qacme.dll', 'file-short': 'file:/home/Qmary/Qacme.so',
    'file-spaces': 'file:///C:/Users/Qmary Qann/Qcase/Qacme.dll', 'file-backslash': r'file:\\Qsrv\Qshare\Qacme.dll',
    'smb': 'smb://Qsrv/Qshare/Qcase/Qacme.dll', 'sftp': 'sftp://Qsrv/home/Qmary/Qacme.c',
    'vscode': 'vscode://file/C:/Users/Qmary/Qcase/Qacme.c', 'git-file': 'git+file:///home/Qmary/Qacme',
    'svn-ssh': 'svn+ssh://Qmary@Qsrv/Qcase/Qacme.c', 'git-https': 'git+https://Qsrv.example/Qacme/Qcase.git',
    'rsync': 'rsync://Qsrv/Qcase',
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
# Unquoted names with spaces at the end of a path: a local report cannot know where they end.
OPEN_ENDED = {'C:\\Users\\Qmary Qsmith', 'D:\\Qcase\\Qacme Qclient Ltd', r'\\Qsrv\Qshare\Qsmith & Qjones', 'C:\\Users\\Qmary',
              'D:\\Qnotes of Qacme', 'C:\\Users\\Qmary Qann Qsmith', '/Users/Qmary Qann', '/Volumes/Qacme Qcase', 'D:\\Qcase for Qacme',
              '%USERPROFILE%\\Qcase Qfiles', '~/Qcase Qfiles', 'C:\\Qcase 12',
              'C:\\Clients\\Q.S. Qclient National', '/Qcase/Qacme legal case',
              r'..\Qacme legal case', '/Qclient/Bank of New Qacme.docx', r'C:\Users\Qann May',
              r'C:\Clients\Qnode.js Foundation'}
KEPT = [
    'fixed per https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-1234 (see also https://github.com/a/b/commit/dead)',
    'see http://example.com:8080/a/b?c=d/e#f, ftp://example.com/pub/x.zip and hxxps://bad.example/x/y.',
    'https://web.archive.org/web/2024/https://example.com/home/page', 'msrc.microsoft.com/update-guide/releaseNote/2024-Jan',
    'www.example.org/a/b.html', 'n /= 2 and m /= n', 'read/write access to TCP/IP and/or N/A', 'built with /GS /O2 /W4 /DYNAMICBASE and /guard:cf', r'the regex \bfoo\b and \d+',
    'x = a / b; /* note */ y // comment', 'a</b> closes </i>', '1/2 of 10/12/2024', 'the ratio is 3:/ or so', 'C:\\ is the drive',
    r'the text ends in \r\n or \x41', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', 'HKCU:\\Software\\Classes\\CLSID',
    r'\Registry\Machine\System\CurrentControlSet', r'sets HKLM\Software\x:y=1, then HKCR\CLSID\{0A-1B}\InprocServer32',
    r'"HKLM\\Software\\x" and HKLM:\\Software\\x and \BaseNamedObjects\Global\a:b', r'runs as NT AUTHORITY\SYSTEM', 'a::operator/ and a::operator/=(b)',
    'std::vector<int>::~vector', '100%/50% of $5/unit', '+/- 3 bytes', 'I/O error', 'error:\\n second', 'application/json',
    'KERNEL32.DLL!CreateFileW+0x10', '~5 of 10', '.../... and ...', 'the C: drive', 's:// is no scheme', '-/-', 'a // b',
    r'overflow with \x41\x41\x41\x41 in the header', r'checks the magic \x7fELF\x02\x01 first',
    r'NOP sled \x90\x90\x90 then shellcode',
    r'UTF-16 \u0041\u0042 is accepted', r'ends in \0\0', r'the string "\xff\xfe\x00\x00"',
    r'payload:\x41\x42, then \\x43\\x44',
    r'AAAA\x41\x42\x43 and \U0001F600', r'splits at \r\n\r\n.', r'error:\n', 'sled ' + r'\x90' * 300 + ' end',
    '/O1, /Zi /MD /nologo and /Qspectre', 'cmd /c dir', 'cl /fp:fast /guard:cf,ehcont /W4, /c; (/O2) "/c" `/c`',
    r'see (https://example.com/a/b) and HKLM\Software\Q x',
    'show --limit/--offset pages', 'reads `a`/`b`, \u201cx\u201d/\u201cy\u201d and `c` / `d`', 'split at `/` and `C:\\`', '`/`-separated or \u201c/\u201d-separated', '\u201cC:\\\u201d, \u2018\\\\\u2019 and \u201c~/\u201d',
    # A slash and a quoted word behind the end of another word.
    *(f'returns {word}/{quote}other thing{quote} when the and/or check fails' for quote in '"\''
      for word in ('`null`', '"null"', "'null'", '\u201cnull\u201d', '\u2018null\u2019', '\u00abnull\u00bb',
                   '(null)', '[null]', '{null}', '**null**', 'null', 'null.', '100%', '--limit', '-O2',
                   '<b>null</b>', 'x();/')),
    # Quotes that JSON or a string literal escaped.
    r'{"m":"returns \"a\"/\"b\" or `c`/\"d\" and/or e"}',
    r'{"m":"error:\"x\" failed"} and more', r'{\\"a\\": \\"b\\"} and more',
    r'the \\"word\\" here', r'{\\\"a b\\\": \\\"c\\\"} here',
    # Keys with an escape run as their value, and keys that were escaped twice.
    r'reads HKLM\Software\Qx=\x41\x42 and more',
    r"reads HKLM\Software\Qx,\x41\x42(\0\0) and '\Registry\Machine\Qx=\u0041\u0042'",
    r'reads HKLM\\\\Software\\\\Microsoft\\\\Windows and returns',
    r'reads HKLM\Qx=%d:HKLM\Software\Qy and returns',
    r'reads HKLM\Qx=%s:\Registry\Machine\Qy and returns',
    r'reads HKLM\Qx=%u:BUILTIN\Users and returns',
    r'reads HKLM\Qx=%x:\x41\x42 and returns',
    r'reads HKLM:\Qx=\x41\x42;https://example.com/a/b and returns',
    r'reads HKLM:\\Software\\Qx=https://example.com/a,\\Registry\\Machine\\Qy and returns',
    r'reads HKLM:\Qx=\x41\x42&HKLM:\Qy=\0\0:BUILTIN\Qz and returns',
    r'{"m":"HKLM:\\Run=\\x41\\x42\"x"} and more', r'reads HKLM:\Run=\x41\" and more',
    r'{\"key\": \"HKCU\\\\Software\\\\Windows NT\\\\x=1\"} and more',
    'the pattern ' + 'HKLM' + '\\' * 8 + 'Software' + '\\' * 8 + 'Qx and more',
    # The root of the second key reads as the end of a web address, of `svn+ssh:`, of a drive or of a server.
    r'reads HKLM:\Software\Qx=https://example.com/a,HKLM:\Software\Qy and returns',
    r'compares \Registry\User\Qx+HKLM:\Software\Qy and returns',
    r'opens \Driver\Q1d:\Device\Qx or \Driver\Q1d:\x41\x42 and returns',
    r'reads HKLM\HARDWARE\DEVICEMAP\SERIALCOMM\\Device\Serial0=COM1 and returns',
    r'{"m":"HKLM\\HARDWARE\\DEVICEMAP\\SERIALCOMM\\\\Device\\Serial0 is new"} and more',
    r'{"m":"HKLM\\SYSTEM\\MountedDevices\\\\DosDevices\\C: is new"} and more',
    r'reads HKLM\Software\Qx,HKLM\\\\Software\\\\Qy and returns',
    # One key or address for each line, in JSON or a string literal: no word starts between `\n` and `HKLM`.
    r'{"message": "reads HKLM:\\Software\\Qx\nHKLM:\\Software\\Qy now it works"}',
    r'printf("HKLM:\\Software\\Qx\nHKLM:\\Software\\Qy\n"); returns',
    r'{"m":"reads HKLM\\Software\\Qx\nhttps://example.com/a/b\r\nftp://example.com/x and returns"}',
    r'{"m":"reads HKLM\\Software\\Qx\\\nexample.com/home/a\tHKCU:\\Software\\Qy and returns"}',
    # Prose behind the escape: a key that ends in a separator, a quoted one in text that was escaped twice.
    r'{"m":"reads HKLM\\Software\\Qx\\\nthe and/or check of \"HKCU\\Qy\\\"\r\nit fails"}',
    r'{"m":"reads \"HKLM\\Software\\Qx\" and \'HKCU\\Qy\'.\nerror 5, HKLM:\\{0A-1B}.\r\n- it fails"}',
    r'{\"m\":\"cannot read \'HKLM:\\\\Software\\\\Qx\'\\nand/or \'HKLM\\\\Qy\\\\\'\\r\\n- it fails\"}',
    r'{"m":"reads HKLM\\Software\\Qx.\r\nHKCU\\Software\\Qy.\n\\Driver\\Qz and returns"}',
    r'reads HKLM:\Software\Qx=\x0d\x0aHKLM:\Software\Qy\000HKLM:\Software\Qz and returns',
    # A letter and a colon at the end of a line end a name and are no drive. A switch and a comment stay.
    r'{"m": "reads HKCU\\Q\\n:\nHKCU\\Qx\\Windows NT\\new"} and returns',
    r'{"m": "reads HKCU\\Q_n:\r\nHKLM\\Qy, HKCU\\QnDriveD:\nhttps://example.com/a/b and returns"}',
    r'{"m":"built HKLM\\Qx\n/GS and/or /O2, HKLM\\Qx\n// the and/or check"}',
    r'{"m":"built HKLM\\Qx\n\\\\Device\\Serial0 is new"}',
    # A quote that JSON escaped closes the quotes around a root. The next one ends the string.
    r'{"m":"cannot open \"C:\\\". The disk is full."}', r'{"m":"cannot open \"~/\". It is gone."} and more',
    r'{\"m\":\"cannot open \\\"C:\\\\\\\". The disk is full.\"}',
    # Formats with an escaped quote behind `x:`, also escaped again. No name stands behind a separator here.
    *(f'the format {before}:{quote}%s{quote}{after} is new and the and/or check fails'
      for before in ('"%s', '"error %d', '"I/O')
      for quote, line in ((r'\"', r'\n'), (r"\'", r'\r\n'), (r'\\\"', r'\\n'))
      for after in (line + '"', line * 2, line + '%d more"' if line[1] != '\\' else r'\\t\\0', '\\0')),
    'the format "%s:\\"%s\\"\\nmore: %d" is new and the and/or check fails',
]


@pytest.fixture(autouse=True)
def no_artifact(tmp_path_factory, monkeypatch):
    monkeypatch.setattr('patchtrace.calibration.artifact.BUNDLED_DIR', tmp_path_factory.mktemp('nocal'))


def leaks(text: str) -> list[str]:
    folded = text.casefold()
    return [name for name in (*NAMES, '%20Q', 'SMITH~1') if name.casefold() in folded]


def may_stay(path: str) -> str:
    """The rule for an unquoted path in a local report: of its last name the words after the first space."""
    last = re.split(r'[\\/]', path)[-1]
    return last[last.index(' '):] if ' ' in last else ''


def quoted(before: str, after: str) -> bool:
    return before[-1:] in tuple('"\'`<\u201c') and after[:1] in tuple('"\'`>\u201d')


def is_local(written: str, before: str, path: str, after: str) -> bool:
    """The text before, the marker, at most punctuation, then exactly what may stay and the text after."""
    tail = after if quoted(before, after) else may_stay(path) + after
    between = written[len(before + MARKER):len(written) - len(tail)]
    return written.startswith(before + MARKER) and written.endswith(tail) and not re.search(r'\w', between)


def in_share(before: str, after: str) -> str:
    return before + MARKER + (after if quoted(before,
                                              after) else after[after.index('\n'):] if '\n' in after else '')


@pytest.mark.parametrize('around', AROUND.values(), ids=AROUND)
@pytest.mark.parametrize('path', PATHS.values(), ids=PATHS)
def test_every_spelling_of_a_path_is_removed_whole(path, around):
    before, after = around
    written = redact_paths(before + path + after)
    if around is AROUND['two-paths']:
        before, written = '', written.removeprefix(MARKER + ' ')
    assert is_local(written, before, path, after), written
    assert set(leaks(written)) <= set(leaks('' if quoted(before, after) else may_stay(path))), written
    assert redact_paths(written) == written


@pytest.mark.parametrize('path', PATHS.values(), ids=PATHS)
def test_a_share_report_removes_every_spelling_too(path):
    for name, (before, after) in AROUND.items():
        written = redact_paths(before + path + after, strict=True)
        assert written == (MARKER if name == 'two-paths' else in_share(before, after)), written


@pytest.mark.parametrize('path', sorted(OPEN_ENDED))
@pytest.mark.parametrize('after', ['', '.', ' crashes when it is loaded', ' is the older file', ', then the newer one', ' because of it',
                                   ' and then it stops', '; done', ' (older)', ' was opened by the tool',
                                   ' FUN_140001234 overflows'])
def test_a_name_with_spaces_keeps_only_the_words_that_the_spec_names(path, after):
    written = redact_paths(f'the file in {path}{after}')
    assert is_local(written, 'the file in ', path, after), written
    assert redact_paths(f'the file in {path}{after}', strict=True) == f'the file in {MARKER}'
    assert redact_paths(f'the file in "{path}"{after}') == f'the file in "{MARKER}"{after}'


@pytest.mark.parametrize('text', KEPT)
def test_addresses_and_prose_stay(text):
    assert redact_paths(text) == text and _redact(text) == text
    assert redact_paths(text, strict=True) == text


@pytest.mark.parametrize('text, expected', [
    (r'https://viewer.example/?f=C:\Users\Qmary\Qacme.dll', f'https://viewer.example/?f={MARKER}'),
    ('https://viewer.example/?f=C%3A%5CUsers%5CQmary%5CQacme.dll&x=1', f'https://viewer.example/?f={MARKER}&x=1'),
    (r'dirC:\Users\Qmary\Qacme.dll ok', f'dir{MARKER} ok'), ('older/home/Qmary/Qacme.c ok', f'older{MARKER} ok'),
    (r'C:\Users\Qmary\a.dll;D:\Qcase\b.dll', f'{MARKER};{MARKER}'), ('/usr/bin:/home/Qmary/bin', f'{MARKER}:{MARKER}'),
    (r'C:\Users\Qmary\a.dll!Parse+0x10 faults', f'{MARKER} faults'),
    ('/home/Qmary/a.c:12:5: error', f'{MARKER}:12:5: error'),
    ('</home/Qmary/x>', f'<{MARKER}>'), (r'"C:\t\a.dll crashes because the length is wrong"', f'"{MARKER}"'),
    (r'"see C:\t\a.dll crashes because the length is wrong"',
     f'"see {MARKER} crashes because the length is wrong"'),
    (r'{\"path\": \"C:\\Users\\Qmary Qann\\x.dll\"}', '{\\"path\\": \\"' + MARKER + '\\"}'),
    ('user@example.com wrote /tmp/Qacme.txt', f'user@example.com wrote {MARKER}'),
    ('cl -I/Qcase/Qacme/include -DX=1', f'cl -I{MARKER} -DX=1'),
    (r'cl /I"C:\Qcase Qacme\inc" /GS', f'cl /I"{MARKER}" /GS'),
    (r'cl -IC:\Qcase\inc a.c', f'cl -I{MARKER} a.c'), ('cl -Lc:/Qacme/lib a.c', f'cl -L{MARKER} a.c'),
    (r'cl /IC:\Qcase\inc a.c', f'cl {MARKER} a.c'),
    (r'PATH=C:\Users\Qmary Qann;C:\Qcase', f'PATH={MARKER};{MARKER}'),
    (r'old=C:\a.dll new=C:\b.dll', f'old={MARKER}={MARKER}'),
    ('/home/Qmary Qann:/home/Qacme', f'{MARKER}:{MARKER}'), (r'C:\a.dll (C:\b.dll)', f'{MARKER} ({MARKER})'),
    (r'C:\Users\Qmary Qann=https://example.com/a', f'{MARKER}=https://example.com/a'),
    # Lines of a diff.
    ('+git+ssh://srv/Qacme/x', f'+{MARKER}'), ('-hg+http://srv/Qacme', f'-{MARKER}'),
    ('+https://[REDACTED]@srv/Qacme', '+[CREDENTIAL URL REDACTED]'),
    ('+https://example.com/a', '+https://example.com/a'),
    ('-https://example.com/a', '-https://example.com/a'),
    ('-uhttps://example.com/a', '-uhttps://example.com/a'),
    ('-https://[REDACTED]@srv/Qacme', '-[CREDENTIAL URL REDACTED]'), ('-Is:/Qacme', f'-I{MARKER}'),
    ('cannot open /Qacme twice', f'cannot open {MARKER} twice'),
    ('<b>x</b> and </Qacme case/x>', f'<b>x</b> and <{MARKER}>'), ('</Qacme//Qcase>', f'<{MARKER}>'),
    (r'</Qacme\Qcase.dll>', f'<{MARKER}>'),
    ('ld --out=/Qcase/Qacme.so ok', f'ld --out={MARKER} ok'),
    ('gcc -isystem/Qcase/inc a.c', f'gcc -isystem{MARKER} a.c'),
    ('gcc -I../Qcase/inc a.c', f'gcc -I{MARKER} a.c'), ('gcc -I$HOME/Qcase a.c', f'gcc -I{MARKER} a.c'),
    ('gcc -I~/Qcase a.c', f'gcc -I{MARKER} a.c'), ('gcc -Ic%3A%5CQcase a.c', f'gcc -I{MARKER} a.c'),
    # Stated: both separators count, so a sentence with one behind a path is lost up to it.
    (r'C:\Qcase\a.dll drops the read/write check', f'{MARKER} check'),
    ('/Qcase/a.so drops the read/write check', f'{MARKER} check'),
    ('D:/Qcase/Qacme Legal Ltd\\src\\x.c is bad', f'{MARKER} is bad'),
    (r'\\Qsrv\Qshare\First Qacme Bank//case/x.dll faults', f'{MARKER} faults'),
    ('in C:\\\u201cQcase\u201d Qacme\\x.dll now', f'in {MARKER} now'), ('/c,Qcase/x', MARKER),
    ('f=%2Fhome%2FQmary%2Fx&y=1', f'f={MARKER}'), ('see %5C%5CQsrv%5CQshare ok', f'see {MARKER} ok'),
    ('/c;Qacme', MARKER), ('cl /fo:Qcase a.c', f'cl {MARKER} a.c'),
    (r'see C:Qann Qmary\x now', f'see {MARKER} now'), (r'see C:Qann Qmary\\x now', f'see {MARKER} now'),
    (r'built in C:\Qcase\ and moved', f'built in {MARKER} and moved'),
    # Stated: a quote, `<`, `>`, `|` or the next address ends the search for the last separator.
    ('/home/Qann "Qacme" Qsmith/x.dll now', f'{MARKER} "Qacme" Qsmith/x.dll now'),
    ('/home/Qann Qacme | Qsmith/x.dll now', f'{MARKER} Qacme | Qsmith/x.dll now'),
    (r'C:\Qcase\a.dll as in https://example.com/a/b says', f'{MARKER} as in https://example.com/a/b says'),
    (r'C:\Qcase\a.dll sends \x41\x42 and HKLM\Software\X to www.example.com/a',
     MARKER + r' sends \x41\x42 and HKLM\Software\X to www.example.com/a'),
    (r"'C:\Qcase\Smiths' Bakery' twice", f"'{MARKER}' Bakery' twice"),  # a stated limit
    (r'C:\x41\x42', MARKER), (r'\\10.0.0.5\Qshare', MARKER), (r'\\xabQsrv', MARKER),
    (r'opened \x64\Qcase\a.dll ok', f'opened {MARKER} ok'),
])
def test_boundaries_of_a_path(text, expected):
    assert redact_paths(text) == expected


@pytest.mark.parametrize('text, expected', [
    (r"'C:\Qcase\Smiths' Bakery' twice", f"'{MARKER}' twice"),
    (r'cl /I"C:\Qcase Qacme\inc" /GS', f'cl /I"{MARKER}" /GS'),
    ('cl -I/Qcase/Qacme/include -DX=1', f'cl -I{MARKER}'),
    ('see https://example.com/a and /Qcase x\nnext', f'see https://example.com/a and {MARKER}\nnext'),
    (r'{"error": "cannot read C:\Qcase Qacme", "n": 1}', '{"error": "cannot read ' + MARKER),
    ('"/Qcase x" and "/Qacme y" z', f'"{MARKER}" and "{MARKER}" z'),
    ('https://viewer.example/?f=C%3A%5CQcase%5Cx&y=1 z', f'https://viewer.example/?f={MARKER}'),
])
def test_boundaries_of_a_path_in_a_share_report(text, expected):
    assert redact_paths(text, strict=True) == expected


@pytest.mark.parametrize('text', [r'opened Qacme\Qcase Qfiles\Qclient.dll', r'opened Qacme Corp\Qcase\x.dll', 'opened Qacme/Qcase/Qclient.c',
                                  r'opened C:\Qcase\report about the Qacme merger',
                                  'opened /home/Qmary/notes about the Qacme case',
                                  r'opened Qbank of New Qacme\Qcase\x.dll',
                                  'opened Qcase/Qacme Qfiles/Qclient.c', r'opened "qacme legal\Qcase x"',
                                  "opened 'the qacme legal/Qcase.docx'", r'opened Qacme\a\Qcase.dll'])
def test_a_share_report_prefers_a_lost_word_to_a_leaked_name(text):
    written = redact_paths(text, strict=True)
    assert leaks(written) == [] and written.startswith('opened ')


# --- generated paths ------------------------------------------------------------------------------------
# Words of real names. No list of break words or of file extensions can tell them from a sentence.
WORDS = (
    "Bank New York U.S. J.C. A.O. Penney Theresa May Will Read Free Windows Fix Node.js Vue.js Foundation St. "
    "Jude Dr. No One 3M Best Buy First Data H&R O'Reilly L'Oreal Jean-Luc van der Berg Contoso Ltd. (UK) "
    "Contoso_Legal contoso legal case team Yahoo! Inc Case 12 v. Acme.com Match Group Open Text 2024 Q3 "
    "\u00c4rzte Smiths' and of for the in is not crashes when \u5317\u4eac").split()
JOINS = [' '] * 8 + [' & ', ' - ', ', ', ' + ', ' \u2013 ', '  ', '.']
BACKSLASH = ['C:\\', 'd:\\', 'D:\\Clients\\', '\\\\srv\\share\\', '\\\\10.0.0.5\\', '\\\\?\\C:\\',
             '\\\\?\\UNC\\srv\\', '\\??\\C:\\', '\\Users\\',
             '%USERPROFILE%\\', '%HOMEDRIVE%%HOMEPATH%\\', '$env:TEMP\\', '!X!\\', '~\\', '..\\', '.\\',
             '..\\..\\', '\\Device\\HarddiskVolume3\\']
SLASH = ['C:/', 'd:/Clients/', '/', '/home/', '/Users/', '/work/', '/backup/', '/cases/', '/nas/', '/mnt/c/',
         '//srv/share/', '~/', '~bob/', './', '../',
         '../../', '$HOME/', '${HOME}/', '$(HOME)/', 'bob@srv:/', 'file:///home/', 'file:///C:/',
         'file://srv/', 'file:/home/', 'smb://srv/',
         'sftp://srv/', 'git+file:///home/', 'svn+ssh://bob@srv/', 'hg+http://srv/', 'rsync://srv/',
         'vscode://file/C:/']
CONTEXT = [('', ''), ('see ', ''), ('cannot read ', ' because it is locked'), ('Access is denied: ', '.'),
           ('older=', '; newer=3'), ('(1):', ': error'),
           ('copied from ', ', then opened twice'), ('(from ', ') today'), ('first line\n', '\nlast line'),
           ('see ', ' and https://example.com/a'),
           ('in ', ' FUN_140001234 overflows'), ('"', '"'), ('opened "', '" twice'), ("opened '", "' twice"),
           ('opened `', '` twice'),
           ('{"e": "cannot read ', '", "n": 1}'), ('opened <', '> twice'), ('opened \u201c', '\u201d twice'),
           ('{"p": "', '", "n": 1}'), ('cl /I"', '" /GS'), ('--out="', '" -v')]


# A path glued to a compiler or command switch.
FLAGS = ['-I', '-L', '-isystem', '--out=', '--sysroot', '-Wl,-rpath,', '-fdebug-prefix-map=', '-o']


def generated(rng: random.Random, word, root: str | None = None) -> str:
    """A root and one to four names. Each can hold spaces and start with a dot (`.ssh`), and in four of ten
    paths each separator is drawn on its own, as in `__FILE__` and PDB strings: `D:\\work\\A B C/src/x.c`."""
    def name() -> str:
        return rng.choice([''] * 6 + ['.', '.', '..']) + word() + ''.join(
            rng.choice(JOINS) + word() for _ in range(rng.choice([0, 0, 1, 1, 2, 3, 5])))
    root = root or rng.choice(BACKSLASH + SLASH)
    kinds = ['\\', '/', '\\\\', '//'] if rng.random() < .4 else ['/' if '/' in root else '\\']
    path = root + name() + ''.join(rng.choice(kinds) + name() for _ in range(rng.randint(0, 3)))
    return path + rng.choice(['', '', '.dll', '.exe', '.docx', '.c', '.tar.gz'])


@pytest.mark.parametrize('strict', [False, True], ids=['local', 'share'])
def test_what_stays_of_a_generated_path_is_exactly_what_the_rule_says(strict):
    rng = random.Random(20261224)
    for number in range(20_000):
        path = generated(rng, lambda: rng.choice(WORDS))
        before, after = rng.choice(CONTEXT)
        if before[-1:] == "'" and re.search(r"'(?!\w)", path) and not strict:
            continue  # the stated limit of single quotes
        if before[-1:] == '<' and re.fullmatch('/[^/ ]+', path):
            continue  # `</name>` reads as a closing tag, also stated
        written = redact_paths(before + path + after, strict=strict)
        if strict:
            assert written == in_share(before, after), (number, before + path + after)
        else:
            assert is_local(written, before, path, after), (number, before + path + after, written)


@pytest.mark.parametrize('strict', [False, True], ids=['local', 'share'])
def test_a_path_glued_to_a_switch_goes_from_its_root(strict):
    """Every root behind every switch. The switch stays; a scheme behind it can take letters of it along."""
    rng, made = random.Random(20261225), itertools.count()
    for root in BACKSLASH + SLASH:
        for flag in FLAGS:
            for _ in range(6):
                path = generated(rng, lambda: f'Qw{next(made)}z', root)
                after = rng.choice(['', ' parse.c', ' -DX=1'])
                written = redact_paths(f'cl {flag}{path}{after}', strict=strict)
                stays = '' if strict else may_stay(path) + after
                assert re.findall('Qw[0-9]+z', written) == re.findall('Qw[0-9]+z', stays), (flag + path, written)
                assert written.startswith('cl -') and written.endswith(stays) and MARKER in written
                assert not re.search('srv|share|bob|Users|home|clients', written, re.I), (flag + path, written)
                if re.match('file|smb|(?![a-z])', root):
                    assert (written == f'cl {flag}{MARKER}' if strict
                            else is_local(written, f'cl {flag}', path, after)), (flag + path, written)


@pytest.mark.parametrize('after, stays', [
    (' drops the read/write check', ' check'), (' and/or N/A', ''), (' n /= 2', ' 2'),
    (' reads a\\b, then more', ' then more'), (' is bad | see a/b', ' is bad | see a/b'),
    (' is bad "a/b"', ' is bad "a/b"'), (' and https://example.com/a/b is why', ' and https://example.com/a/b is why'),
    (' in ntdll/x and more text', ' and more text'),
    (' is 1 / 2 of it', ' is 1 / 2 of it'), (' -m pytest -q \\', ' -m pytest -q \\')])
def test_a_local_path_ends_at_the_first_space_after_the_last_separator_on_its_line(after, stays):
    rng, made = random.Random(after), itertools.count()
    for root in BACKSLASH + SLASH:
        path = generated(rng, lambda: f'Qw{next(made)}z', root)
        rest = after if stays == after else ''  # nothing in `after` moves the end of the path
        written = redact_paths(f'see {path}{after}\nnext/line')
        assert is_local(written, 'see ', path if rest else 'x', (rest or stays) + '\nnext/line'), (path, written)


KEYS = {'run': r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater', 'spaced': r'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion',
        'drive': r'HKLM:\SYSTEM\CurrentControlSet\Services\qx\ImagePath', 'escaped': r'HKLM\\Software\\Qx\\Path',
        'provider': r'Registry::HKEY_LOCAL_MACHINE\Software\Qx', 'native': r'\Registry\Machine\System\Qx', 'object': r'\BaseNamedObjects\Global\Qx'}


@pytest.mark.parametrize('strict', [False, True], ids=['local', 'share'])
@pytest.mark.parametrize('key', KEYS.values(), ids=KEYS)
def test_a_path_joined_to_a_registry_key_or_object_name_is_removed_and_the_key_stays(key, strict):
    rng, made = random.Random(key), itertools.count()
    for root in BACKSLASH + SLASH:
        for join in ('=', ':', ',', ';', '(', '="', "='", '=[', '->', '|', ' = ', ' '):
            path = generated(rng, lambda: f'Qw{next(made)}z', root)
            written = redact_paths(f'sets {key}{join}{path}', strict=strict)
            assert written.startswith(f'sets {key}{join}'), (key, join, path, written)
            assert re.findall('Qw[0-9]+z', written) == ([] if strict else re.findall('Qw[0-9]+z', may_stay(path))), (
                key, join, path, written)
    for root in ('C:\\', 'd:/', '\\??\\C:\\', '%APPDATA%\\', '\\\\srv\\', '~/'):  # a file name as the name of a value or an object
        path = root + 'Qmary\\Qcase\\Qacme.exe'
        written = redact_paths(f'sets {key}\\{path} to 1', strict=strict)
        assert re.fullmatch(re.escape(f'sets {key}') + r'\\?' + re.escape(MARKER) + ('' if strict else ' to 1'), written), written


def test_two_joined_keys_stay_and_a_path_behind_the_second_one_goes():
    """The root of the second key reads as a path of its own when it stands behind `:` or a comma."""
    rng, made = random.Random(20261230), itertools.count()
    keys = [*KEYS.values(), r'\Device\Serial0\Qx', r'\Driver\Qx', r'\Sessions\1\Qx', r'HKU:\S-1-5-18\Qx']
    texts = [(first, second) for first in keys for second in keys
             if first[0] != '\\' or ' ' not in second]  # an object name ends at a space
    for number in (2, 4):  # escaped once and twice
        texts += [(first.replace('\\', '\\' * number), second.replace('\\', '\\' * number))
                  for first, second in texts if first.startswith('HK') and r'\\' not in first + second]
    joins = ('=', ':', ',', ';', '(', '[', '{', "'", ',(', "=('", "','", '=@{')
    for (first, second), join in itertools.product(texts, joins):
        escapes = '=' + re.match(r'[^\\]*(\\+)', first)[1] + 'x41,\\x42\\x43'
        for middle in ('', escapes, join + first) if r'\\\\' not in first else ('',):  # 64 separators at most
            joined = f'reads {first}{middle}{join}{second}'
            for strict in (False, True):
                assert redact_paths(joined + ' and returns', strict=strict) == joined + ' and returns'
                path = generated(rng, lambda: f'Qw{next(made)}z', rng.choice(BACKSLASH + SLASH))
                written = redact_paths(f'{joined}={path} now', strict=strict)
                assert written.startswith(f'{joined}={MARKER}'), (joined, path, written)
                assert shown(written) <= shown('' if strict else may_stay(path)), (joined, path, written)


ESCAPES = ('\\n', '\\r\\n', '\\t', '\\0', '\\000', '\\x0a', '\\x0d\\x0a', '\\u0000', '\\n\\n\\t')


@pytest.mark.parametrize('number', [1, 2, 4], ids=['plain', 'escaped-once', 'escaped-twice'])
def test_keys_and_addresses_that_an_escape_joins_stay_and_a_path_behind_them_goes(number):
    """`HKLM:\\a\nHKLM:\\b` of JSON: an escape in front of a key or an address is no part of its name."""
    rng, made = random.Random(number), itertools.count()
    keys = [*KEYS.values(), r'HKU:\S-1-5-18\Qx', r'\Device\Serial0\Qx', r'BUILTIN\Users']
    keys = [key.replace('\\', '\\' * number) for key in keys if r'\\' not in key]
    webs = ['https://example.com/a/b', 'hxxps://bad.example/x', 'ftp://example.com/x', 'wss://example.com/x',
            'www.example.com/a/home/b', 'example.com/home/a']
    for first, second in itertools.product([key for key in keys if key[0] in 'HR'], keys + webs):
        for escape in ESCAPES:
            # Doubled by each escaping but the one that wrote it.
            between = escape.replace('\\', '\\' * max(number // 2, 1))
            for end in ('', '\\' * number, '='):
                joined = f'reads {first}{end}{between}{second}'
                for strict in (False, True):
                    written = redact_paths(joined + ' and returns', strict=strict)
                    assert written == joined + ' and returns', (joined, written)
                    path = generated(rng, lambda: f'Qw{next(made)}z', rng.choice(BACKSLASH + SLASH))
                    for text in ([f'{joined}={path} now'] if second not in webs else []) + [
                            f'{joined}{between}{first}={path} now']:
                        written = redact_paths(text, strict=strict)
                        assert written.startswith(joined) and MARKER in written, (text, written)
                        assert shown(written) <= shown('' if strict else may_stay(path)), (text, written)


@pytest.mark.parametrize('text, expected', [
    (r'HKLM\Qx=\Device\HarddiskVolume3\Qann Qmary\x now', rf'HKLM\Qx={MARKER} now'),
    (r'HKLM\Qx,\\Registry\Qann Qmary\x now', rf'HKLM\Qx,{MARKER} now'),  # a server: the key has one backslash
    (r'HKLM\\Qx,\\\\Registry\\Qann Qmary\\x now', rf'HKLM\\Qx,{MARKER} now'),
    (r'HKLM:\Qx,HKLM:\C:\Qann Qmary\x now', rf'HKLM:\Qx,HKLM:\{MARKER} now'),
    (r'HKLM:\Qx=https://a.org/C:/Qmary/x,HKLM:\Qy now',
     rf'HKLM:\Qx=https://a.org/{MARKER},HKLM:\Qy now'),
    (r'HKLM\Qx=C:\a\Driver\Qann Qmary\x now', rf'HKLM\Qx={MARKER} now'),
    (r'HKLM\\Qx=C:\\a\\Driver\\Qann Qmary\\x now', rf'HKLM\\Qx={MARKER} now')])
def test_a_path_that_looks_like_a_second_key_is_removed(text, expected):
    assert redact_paths(text) == expected
    assert leaks(redact_paths(text, strict=True)) == []


def escaped(text: str, times: int) -> str:
    """`text` as a log holds it that wrote it as JSON, `times` times."""
    for _ in range(times):
        text = json.dumps({'m': text})
    return text


@pytest.mark.parametrize('path', [
    '/srv/Qann Qmary/x', '//Qsrv/Qann Qmary/x', '~/Qann Qmary/x', '~Qmary/Qcase Qann/x', '$HOME/Qann Qmary/x',
    '${HOME}/Qann Qmary/x', '../Qann Qmary/x', './Qann Qmary/x', '%5C%5CQsrv/Qann Qmary/x',
    r'\\Qsrv\Qann Qmary\x', r'\\10.0.0.5\Qann Qmary\x', r'\\?\UNC\Qsrv\Qann Qmary\x', r'C:\Qann Qmary\x',
    r'%HOME%\Qann Qmary\x', '$HOME\\Qann Qmary\\x', r'..\Qann Qmary\x', r'..\..\Qann Qmary\x',
    r'\Users\Qann Qmary\x', r'\home\Qann Qmary\x', '/\u00f1Qann/Qann Qmary/x',
    '//\u00f1Qsrv/Qann Qmary/x', '../\u00f1Qann/Qann Qmary/x', r'..\new\Qann Qmary\x',
    r'$HOME\temp\Qann Qmary\x', '~/temp/Qann Qmary/x', r'..\..\..\..\..\Qann Qmary\x',
    '%TEMP%\\\u5bc6\u7801\\Qann Qmary\\x', '$env:TEMP\\\u5bc6\\Qann Qmary\\x', '..\\..\\\u5bc6\\Qann Qmary\\x',
    '~\\\u00fcber\\Qann Qmary\\x'])
@pytest.mark.parametrize('times', [1, 2, 3], ids=['escaped-once', 'escaped-twice', 'escaped-three-times'])
def test_a_path_on_the_line_behind_a_key_is_removed(path, times):
    for key in (r'HKLM\Qx', r'reads HKCU\Software\Windows NT\Qx', 'HKLM\\Qa\n\\Registry\\Machine\\Qx',
                'HKLM\\Qa\r\nHKCU\\Qx', 'cd HKLM', 'HKCU:\nx', 'HKLM\\Qa\nHKCU:',
                "'HKLM\\\\Qx'", "'HKLM\\\\\\\\Qx'", "'HKLM\\\\Qa'\nHKCU\\Qx"):  # as `repr` writes it
        # Stated: `HKLM.` is no key.
        for line in ('\n', '\r\n', '\n\n', '\t', '\n\t', '.\n')[:5 if key[-4:] in ('HKLM', 'KCU:') else 6]:
            begin, end = escaped(f'{key}{line}QEND', times).split('QEND')
            text = escaped(f'{key}{line}{path} now', times)
            # Stated: the backslash of an escaped quote is the last separator of the text.
            assert redact_paths(text) == begin + MARKER + (f' now{end}' if times == 1 else end.lstrip('\\'))
            assert redact_paths(text, strict=True) == begin + MARKER
            text = escaped(f'{key}\\{line}{path} now', times)  # the path can start at the end of the key
            assert leaks(redact_paths(text)) == leaks(redact_paths(text, strict=True)) == leaks(begin)


@pytest.mark.parametrize('path', [
    '/srv/Qann Qmary/x', '//Qsrv/Qann Qmary/x', '~/Qann Qmary/x', '~Qmary/Qann Qmary/x', '$HOME/Qann Qmary/x',
    '$env:TEMP\\Qann Qmary\\x', '../Qann Qmary/x', '..\\Qann Qmary\\x', '..\\Qa\\Qann Qmary\\x', '.\\Qann Qmary\\x',
    '\\\\Qsrv\\Qann Qmary\\x', '\\Users\\Qann Qmary\\x', 'C:\\Qann Qmary\\x', '%TEMP%\\Qann Qmary\\x'])
def test_a_path_behind_a_line_break_goes_however_often_key_break_and_path_were_escaped(path):
    """`HKLM\\Software\\n/srv/x`: this key does not tell what `\\n` is, so it can be a line break."""
    def literal(text: str, times: int) -> str:
        return text if times == 0 else literal(json.dumps(text)[1:-1], times - 1)
    for key, line, times in itertools.product(range(4), (1, 2), range(3)):
        for name in ('HKLM\\Software\\Qx', "'HKLM\\Software\\Qx'", 'HKLM\\Qx.', '\\Registry\\Machine\\Qx'):
            begin = f'reads {literal(name, key)}'
            text = begin + literal('\n', line) + literal(f'{path} now', times)
            for strict in (False, True):
                written = redact_paths(text, strict=strict)
                assert leaks(written) == [] and (written.startswith(begin) or name[0] == '\\'), (text, written)


@pytest.mark.parametrize('times', [1, 2], ids=['escaped-once', 'escaped-twice'])
@pytest.mark.parametrize('word', [
    '$items', '$_', '${items}', '$(items)', '$env:TEMP', '%PATH%', '%PATH%%TEMP%', '!items!', '~', '~adm',
    '..', './', '../', '~/', '$items/', '%PATH%/', '..\\', '$items\\', '%PATH%\\', '../..', '..\\..',
    'word', '-', '---', '...', '/GS', '/W4', '/guard:cf', '/s', '/GS,', '/O2.', "/W4',", 'x:\n/GS',
    'x=/GS', 'x=$items', 'x=%PATH%', 'x=', 'x,', 'x:\nword', 'x=\nword', 'x,\n..', "'$items'"])
def test_a_root_or_a_word_alone_on_the_line_behind_a_key_stays(word, times):
    """`$items\\nThe` of JSON: this backslash starts the next line break and separates no folder."""
    for key in ('HKLM\\Software\\Qx', 'HKLM\\Qx\\', 'HKLM\\Qa\n\\Registry\\Machine\\Qx', 'HKLM', 'HKCU:',
                'HKLM\\Qa\nHKEY_USERS', "'HKLM\\\\Software\\\\Qx'"):
        for line in ('\n', '\r\n'):
            for after in ('The next line checks the read/write access', 'the and/or check',
                          '\ttemp and/or new',
                          'HKCU\\Software\\Qy is new and/or old', ''):
                text = escaped(f'uses {key}{line}{word}{line}{after}', times)
                assert redact_paths(text) == text and redact_paths(text, strict=True) == text


@pytest.mark.parametrize('times', [1, 2], ids=['escaped-once', 'escaped-twice'])
@pytest.mark.parametrize('name', [
    'tests\\test_reg.py:5: RuntimeError', 'CONTOSO\\bob has no rights.', 'src\\main.c(3): error C2065:',
    '(src\\main.c)', '%1\\main.c', '[a]\\main.c', 'x_\\main.c', '\u00fc\\main.c', 'a\\new\\main.c', '.a\\main.c'])
def test_a_relative_name_on_the_line_behind_a_key_stays_in_a_local_report(name, times):
    """The key and the line break tell that `\\\\` is one separator, so `tests\\\\test_reg.py` names no server."""
    name = name.split()[0] if times == 2 else name  # stated: behind a space `\\\\nCheck` can name a server
    for key in ('HKLM\\Software\\Qx', "'HKLM\\\\Software\\\\Qx'", 'HKLM\\Qa\nHKCU\\Qx', 'cd HKLM'):
        for line in ('\n', '\r\n', '\n\n'):
            text = escaped(f'cannot open {key}{line}{name}\nCheck the read/write list', times)
            assert redact_paths(text) == text
            assert MARKER in redact_paths(text, strict=True)


@pytest.mark.parametrize('text', [
    '%TEMP%\nThe next line and/or more', '$HOME\nthe next line and/or more',
    '%TEMP%\\\nThe and/or check',
    'x,\nword\nthe and/or check', 'sum:\nword\n\nThe and/or check', '[a-z]/\nthe and/or check',
    'Qx\\\u00fcber\\Qy and/or more', 'C:/\nThe and/or check',
    '\n/GS" and/or more', '\n/guard:cf" and/or more', "\n/W4' and/or more", '\n/O2.", the and/or check'])
def test_what_a_key_holds_at_the_end_of_an_escaped_line_stays(text):
    for times in (1, 2):
        for key in ('HKLM\\Qx=', 'HKLM\\Qx') if text[0] == '\n' else ('HKLM\\Qx=',):
            written = escaped(f'sets {key}{text}', times)
            assert redact_paths(written) == written and redact_paths(written, strict=True) == written


@pytest.mark.parametrize('word', ['$items', '%PATH%', '..', 'x=$items', '/GS', 'x,\nword', ''])
@pytest.mark.parametrize('key', ['HKLM', 'HKCU:', 'HKLM\\Qx', 'HKLM\\Qa\\'])
def test_a_line_behind_a_key_in_escaped_quotes_stays(key, word):
    """`print('sets \\'HKLM\\'\\n$items')`: this backslash escapes the quote and separates no two names."""
    text = f"sets '{key}'\n{word}\nThe next line checks the read/write access"
    for _ in range(2):
        text = 'print(\'' + text.replace('\\', '\\\\').replace("'", "\\'").replace('\n', '\\n') + '\')'
        assert redact_paths(text) == text and redact_paths(text, strict=True) == text


@pytest.mark.parametrize('word', ['$items', '%PATH%', '..', 'x=$items', '/GS', 'x,\nword', ''])
@pytest.mark.parametrize('key', ['HKLM', 'HKCU:', 'HKLM\\Qx', 'HKLM\\Qa\\'])
def test_a_line_behind_a_key_in_quotes_that_only_the_last_literal_escaped_stays(key, word):
    """`repr` of JSON: one backslash in front of a quote, two in front of the `n` of a line break."""
    for end in ('', '.'):
        text = f"sets '{key}'{end}\n{word}\nThe next line checks the read/write access"
        for written in (repr(json.dumps(text)), repr(repr(text))):
            assert "\\'" in written and '\\\\n' in written
            assert redact_paths(written) == written and redact_paths(written, strict=True) == written


def test_a_key_behind_an_escaped_line_break_stays_and_a_path_in_it_goes():
    """`it\\nHKLM\\\\Software` of JSON: the hive is a word of its own. Stated: `share` takes the line."""
    for key in ('HKLM\\Software\\Qx', 'HKCU\\Qx', 'HKLM:\\Qx'):
        text = escaped(f'reads it\n{key} is new.\nCheck the log', 1)
        assert redact_paths(text) == text
        assert redact_paths(escaped(f'reads it\n{key}=C:\\Qann Qmary\\x is new', 1)) == text.replace(
            ' is new.\\nCheck the log', f'={MARKER} is new')


@pytest.mark.parametrize('text', [
    r'HKLM\Qx=\Users\Qann Qmary\x', r'HKLM\Qx=\Qsrv\Qann Qmary\x', r"'HKLM',\home\Qann Qmary\x"])
def test_a_path_that_is_joined_to_a_key_goes_however_often_the_text_was_escaped(text):
    for times in (0, 1, 2, 3):
        written = escaped(f'sets {text} now'.replace('\\\\', '\\'), times)
        assert leaks(redact_paths(written)) == leaks(redact_paths(written, strict=True)) == []


@pytest.mark.parametrize('text', [
    'reads HKLM\\Software\\\u00dcber\\Qx and/or more', 'reads HKLM\\\u00dcber\\Version and/or more',
    'reads HKLM\\\u00dcber:\nword\nthe and/or more', 'reads HKLM\\Software\\\u5bc6\u7801 and/or more',
    'reads HKLM\\Software\\Qx\\\n"the" and/or more', "reads 'HKLM\\Software\\Qx'.\nword\nthe and/or more"])
def test_a_letter_that_is_not_ascii_starts_no_path_in_a_key(text):
    """ASCII JSON writes it as `\\u00dc`, behind the separator of the key: `Software\\\\\\u00dcber`."""
    for times in (1, 2):
        written = escaped(text, times)
        assert redact_paths(written) == written and redact_paths(written, strict=True) == written


@pytest.mark.parametrize('text, expected', [
    (r'HKLM\\Qx=\new\Qann Qmary\x now', rf'HKLM\\Qx={MARKER} now'),
    (r'HKLM\\Qx=%TEMP%\new\Qann Qmary\x now', rf'HKLM\\Qx={MARKER} now'),
    (r'HKLM\\\\Qx=%TEMP%\\new\\Qann Qmary\\x now', rf'HKLM\\\\Qx={MARKER} now'),
    (r'HKLM\\\\Qx=\\nas01\\temp\\Qann Qmary\\x now', rf'HKLM\\\\Qx={MARKER} now'),
    (r'HKLM\\Qx=\nas01\temp\Qann Qmary\x now', rf'HKLM\\Qx={MARKER} now')])
def test_a_path_with_fewer_backslashes_than_its_key_is_removed(text, expected):
    """Its `\\n` and `\\t` start folder names. The number of backslashes tells, or one that starts no escape."""
    assert redact_paths(text) == expected
    assert redact_paths(text, strict=True) == expected.removesuffix(' now')


@pytest.mark.parametrize('label', ['token: ', 'token=', 'token = "', "token='", 'api_key=', 'password: ', 'secret = ', '--token ', 'bearer ',
                                   'authorization: ', 'Authorization: Bearer ', 'Cookie: a=', 'Cookie: a=b; c=', 'password=x;token: '])
@pytest.mark.parametrize('strict', [False, True], ids=['local', 'share'])
def test_no_part_of_a_path_behind_a_credential_label_stays(label, strict):
    """The credential rule takes one word. It must not take the start of a path and leave the rest."""
    rng, made = random.Random(label), itertools.count()
    quote = label[-1] if label[-1] in '"\'' else ''
    for root in BACKSLASH + SLASH:
        for after in ('', ' now'):
            path = generated(rng, lambda: f'Qw{next(made)}z', root)
            written = _redact(f'uses {label}{path}{quote}{after}', strict=strict)
            stays = '' if strict or quote else may_stay(path)
            assert set(re.findall('Qw[0-9]+z', written)) <= set(re.findall('Qw[0-9]+z', stays)), (label + path, written)
            assert written.startswith('uses ') and 'REDACTED]' in written
            if not strict or quote:
                assert written.endswith(after)


def shown(text: str) -> set[str]:
    """The generated words in `text`."""
    return set(re.findall(r'(?i)qw[0-9]+z', text))


@pytest.mark.parametrize('label', ['password=', 'token: ', '--password ', 'api_key = ', 'Cookie: a=',
                                   'Authorization: Bearer '])
def test_a_quoted_credential_ends_at_its_quote_and_the_path_behind_it_is_removed(label):
    rng, made = random.Random(label), itertools.count()

    def word() -> str:
        return f'Qw{next(made)}z'
    for quote in '"\'':
        for value in ('Summer2024', 'ab+/cd', 'my /pass word1'):
            for words in (' as ', ' & ', ' for ', ', then ', ': ', ' or in '):
                for root in ('', *BACKSLASH, *SLASH):
                    path = generated(rng, word, root) if root else rng.choice(
                        [f'{word()}\\{word()}.{word()}', f'{word()} {word()}\\x.dll', f'{word()}/{word()}.c'])
                    text = f'login with {label}{quote}{value}{quote}{words}{path}'
                    written = _redact(text, strict=True)
                    end = re.escape(f'[REDACTED]{words}[') + r'(?:PATH|CREDENTIAL URL) REDACTED\]\Z'
                    assert written.startswith('login with ') and re.search(end, written), (text, written)
                    written = _redact(text)
                    assert not root or shown(written) <= shown(may_stay(path)), (text, written)
                    assert f'[REDACTED]{words}' in written, (text, written)


@pytest.mark.parametrize('join', ['=', '(', '[', '{', ':', ',', ';', "'", '"', '="', "=('"])
def test_a_path_directly_behind_the_path_in_a_credential_value_is_removed(join):
    rng, made = random.Random(join), itertools.count()
    for label in ('token: ', 'token=', 'password=', '--token ', 'Cookie: a=', 'bearer '):
        for first in ('C:\\', '/run/', '~/', '..\\', '\\\\srv\\'):
            for root in BACKSLASH + SLASH:
                path = generated(rng, lambda: f'Qw{next(made)}z', root)
                text = f'{label}{first}Qmary Qann{first[-1]}x{join}{path}'
                written = _redact(text)
                assert shown(written) <= shown(may_stay(path)) and leaks(written) == [], (text, written)
                written = _redact(text, strict=True)
                assert leaks(written) == [] and not shown(written), (text, written)


@pytest.mark.parametrize('text, local, share', [
    (r"{'token':'ab+/cd','path':'C:\Users\Qmary Qann'}",
     "{'token':[REDACTED],'path':'[PATH REDACTED]'}", None),
    (r'{"password":"ab+/cd","path":"/home/Qmary Qann"}', '{"[REDACTED],"path":"[PATH REDACTED]"}', None),
    (r'token: C:\Qann Qmary\x(\Users\Qann Qmary\x) ok',
     'token: [REDACTED][PATH REDACTED]) ok', 'token: [REDACTED]'),
    (r'token="C:\Users\"Qann Qmary"\x" ok', 'token=[REDACTED]" ok', None),
    ("--token '/a/b'~bob/Qcase Qacme/x ok",
     '--token [REDACTED][PATH REDACTED] ok', '--token [REDACTED][PATH REDACTED]'),
    (r'token="abc"\Users\Qann Qmary\x ok',
     'token=[REDACTED][PATH REDACTED] ok', 'token=[REDACTED][PATH REDACTED]'),
    (r'\Qcase\password=hunter2 Qann Qmary\x.dll ok', '[PATH REDACTED] ok', '[PATH REDACTED]'),
    ("password='Summer2024' as Qcase\\Qann.Qmary fails",
     '[REDACTED] as Qcase\\Qann.Qmary fails', '[REDACTED] as [PATH REDACTED]'),
    # Stated: the `/` of a hidden value does not lengthen the path in front of it.
    ('see /home/Qann Qmary token=ab/cd now', 'see [PATH REDACTED] Qmary token=[REDACTED] now',
     'see [PATH REDACTED]'),
    (r'C:\Qcase\a.dll drops the token: ab/cd now', '[PATH REDACTED] drops the token: [REDACTED] now',
     '[PATH REDACTED]'),
    # The value takes the word behind the line break as well. Stated: `share` reads a folder `.\\nCheck`, and
    # a drive alone on that line is the root of a path. A variable alone on it is none.
    (r'password=Summer2024!.\nCheck the read/write access', '[REDACTED] the read/write access', '[REDACTED]'),
    (r'password=Summer2024!\nretry\nCheck the read/write access', '[REDACTED] the read/write access',
     '[REDACTED]'),
    (r'password=Summer2024\nC:\nCheck the read/write access', '[REDACTED] access', '[REDACTED]'),
    (r'password=Summer2024\n%PATH%\nCheck the read/write access', '[REDACTED] the read/write access',
     '[REDACTED]'),
])
def test_boundaries_of_a_path_that_touches_a_credential(text, local, share):
    assert _redact(text) == local and _redact(text, strict=True) == (share or local)


@pytest.mark.parametrize('value', ["'Summer2024'", r'\"Summer2024\"'])
@pytest.mark.parametrize('line', [r'\n', r'\r\n'])
@pytest.mark.parametrize('sentence, written', [
    (r'Check the read/write permissions of HKLM\\Software\\Qx now', None),
    (r'Open \"the\tlist\" of 1/2 and/or \u0041 now', None),
    (r'Check the and/or list.\n\nThen see D:\\Qann Qmary\\x now',
     rf'Check the and/or list.\n\nThen see {MARKER} now'),
    (r'\n- 1/2 of it failed, \"3/4\" did not', None), (r'\t(\"or\" the and/or check)', None),
    (r'\t# the and/or list', None), ('`the` and/or [list]', None), ('-- the and/or list', None),
    ('<b>the</b> and/or list', None), ('{the and/or list}', None),
    (r'C:\\Qann Qmary\\x now', f'{MARKER} now')])
def test_the_sentence_behind_a_hidden_value_and_an_escaped_line_break_stays(value, line, sentence, written):
    """`password='x'.\\nCheck it` of JSON: the full stop ends a sentence, `.\\` is no root there."""
    for label in ('password=', 'token: ', 'api_key = '):
        text = f'{{"m":"login with {label}{value}.{line}{sentence}"}}'
        kept = 'token: ' if label[0] == 't' else ''
        assert _redact(text) == f'{{"m":"login with {kept}[REDACTED].{line}{written or sentence}"}}'
        assert _redact(text, strict=True).removesuffix('"}') == f'{{"m":"login with {kept}[REDACTED]{MARKER}'


@pytest.mark.parametrize('times', [1, 2], ids=['escaped-once', 'escaped-twice'])
@pytest.mark.parametrize('path', [
    '/srv/Qann Qmary/x', '//Qsrv/Qann Qmary/x', '~Qmary/Qann Qmary/x', '../Qann Qmary/x', r'$env:TEMP\Qann Qmary\x',
    r'\\Qsrv\Qann Qmary\x', r'C:\Qann Qmary\x', r'..\Qann Qmary\x', r'\Users\Qann Qmary\x'])
def test_an_address_that_held_a_credential_ends_at_an_escaped_line_break(path, times):
    for key in ('', 'HKLM\\Qx\n', "'HKLM\\\\Qx'\n"):
        for line in ('\n', '\r\n', '\n\n\t'):
            begin, end = escaped(f'sees {key}https://bob:x1y2@h/x?a=b{line}QEND', times).split('QEND')
            text = escaped(f'sees {key}https://bob:x1y2@h/x?a=b{line}{path} now', times)
            begin = begin.replace('https://bob:x1y2@h/x?a=b', '[CREDENTIAL URL REDACTED]')
            assert _redact(text) == begin + MARKER + (f' now{end}' if times == 1 else end.lstrip('\\'))
            assert leaks(_redact(text, strict=True)) == leaks(begin)
            text = escaped(f'sees {key}https://bob:x1y2@h/x?a=b{line}Check the read/write access', times)
            assert _redact(text) == begin + f'Check the read/write access{end}'


@pytest.mark.parametrize('times', [0, 1, 2], ids=['plain', 'escaped-once', 'escaped-twice'])
@pytest.mark.parametrize('key', [r'HKLM\Qx', r'BUILTIN\Qx', r'\Driver\Qx', r'\Registry\Machine\Qx', r'\BaseNamedObjects\Qx'])
def test_a_path_that_is_joined_to_a_key_behind_a_value_goes_as_a_whole(key, times):
    for line in ('\n', '.\n', ';'):
        for path in (r'C:\Qann Qmary\x', r'%TEMP%\Qann Qmary\x', r'\\Qsrv\Qann Qmary\x'):
            for strict in (False, True):
                shown = _redact(escaped(f'password=x1{line}{key}={path} now', times), strict=strict)
                assert not leaks(shown), shown


@pytest.mark.parametrize('sentence', [
    # A row of dashes, a number, a mark behind a dash.
    '---\nCheck the read/write access', '---', '-', '-----------\n| a | the and/or b |',
    '|---|---|\n| the | and/or |',
    '---PROMPT---\nthe and/or list', '-1 is the read/write result', '-1.5 and/or more',
    ') -> None: the and/or check', '-> the and/or check',
    '-(the) and/or more', '-"the" and/or more', '--- a\n+++ b\nand/or more', '-\t the and/or',
    # Letters and marks that ASCII JSON writes as codes.
    '\u00dcberpr\u00fcfe den read/write Zugriff', '\u5bc6\u7801 and/or', '\u8bf7\u68c0\u67e5\u3002',
    '\u2022 the and/or list',
    '\u201cthe\u201d and/or more', '\u2013 \u00e9t\u00e9 and/or', '-\u00e9t\u00e9 and/or',
    # Nothing behind it.
    '', '\n', '"', '}'])
def test_more_sentences_behind_a_hidden_value_and_an_escaped_line_break_stay(sentence):
    for line in ('.\n', '.\r\n', '.\n\n'):
        text = escaped(f"login with password='Summer2024'{line}{sentence}", 1)
        assert _redact(text) == text.replace("password='Summer2024'", '[REDACTED]')


@pytest.mark.parametrize('sentence', [
    '(see the read/write access)', '# the and/or list', '* the and/or list', '`the` and/or list',
    ' the and/or list', '\n(see the and/or list)', '\u00dcber read/write', '\u2022 the and/or',
    '|---|---|\n(the and/or)'])
def test_a_sentence_that_a_mark_opens_stays_in_text_that_was_escaped_twice(sentence):
    for line in ('.\n', '.\r\n', '.\n\n'):
        text = escaped(f"login with password='Summer2024'{line}{sentence}", 2)
        assert _redact(text) == redact_paths(redact_credentials(text, '[REDACTED]', style='prose')), text
        if sentence[0] not in ' \u00dc':
            assert _redact(text) == text.replace("password='Summer2024'", '[REDACTED]')


@pytest.mark.parametrize('sentence', ['Check the read/write access', '(see the read/write access)',
                                      '\u00dcber the and/or'])
def test_a_sentence_behind_a_hidden_value_and_an_escaped_tab_stays(sentence):
    text = escaped(f"login with password='Summer2024'.\t{sentence}", 1)
    assert _redact(text) == text.replace("password='Summer2024'", '[REDACTED]')
    text = r"login with password='Summer2024'.\temp\readme.txt now"
    assert _redact(text) == f'login with [REDACTED]{MARKER} now'


@pytest.mark.parametrize('sentence', [
    'retry\nfailed to start and/or stop', 'ok\n\nThe next and/or line', '404\r\nthe and/or line',
    '---\nThe and/or line', '--flag\nthe and/or line', '-v\t1/2', '$items\n1/2', '$_\n~/',
    'a.b-c\tthe\tand/or', 'f\u00fcr den read/write Zugriff', 'Pr\u00fcfe den read/write Zugriff',
    'x\u2013y and/or', 'n\nthe and/or', 'a\tb\tthe and/or', 'retry\nsee "the" 1/2'])
def test_a_word_alone_on_the_line_behind_a_hidden_value_stays(sentence):
    """`password='x'\\nretry\\nfailed` of JSON is no path `\\nretry\\nfailed`."""
    for value in ("password='Summer2024'", 'token: "Summer2024"', "api_key = 'Summer2024'"):
        for line in ('\n', '\r\n', '\n\n'):
            for text in (escaped(f'login with {value}{line}{sentence}', 1),
                         f'log("{escaped(f"login with {value}{line}{sentence}", 1)[7:-2]}");'):
                assert _redact(text) == redact_paths(redact_credentials(text, '[REDACTED]', style='prose'))
                assert 'REDACTED]\\' in _redact(text) and MARKER not in _redact(text)
    text = escaped("login with password='Summer2024'\nretry\nfailed to start and/or stop", 1)
    assert _redact(text, strict=True) == '{"m": "login with [REDACTED]'  # stated: `share` takes the line


@pytest.mark.parametrize('times, line', [
    (1, '.\n'), (1, '.\r\n'), (1, '!.\n\n'), (2, '\n'), (2, '\r\n'), (2, '\n\n'), (2, '.\n'), (2, ',\r\n'),
    (2, '!\n')])
@pytest.mark.parametrize('sentence', [
    'The next line checks the read/write access', '(see the read/write access)', '# the and/or list',
    'The\nnext and/or line', '\u00dcber den read/write Zugriff', '- 1/2 of it', '--- the and/or list'])
def test_the_line_behind_a_value_without_quotes_stays(sentence, times, line):
    """The value takes the word behind the line break as well. `.\\n` and, in text escaped twice, `\\\\n` in
    it are the end of a sentence or a line and not the root of a path."""
    for label in ('password=', 'token: ', '--token ', 'api_key = '):
        for value in ('x1', 'Summer2024'):
            text = escaped(f'login with {label}{value}{line}{sentence}', times)
            written = _redact(text)
            assert written == redact_paths(redact_credentials(text, '[REDACTED]', style='prose')), text
            assert written.endswith(sentence[-8:] + ('"}' if times == 1 else '\\"}"}')), text
    if times == 2:
        for word in ('retry', '$items', '--flag', '-v', '..', '/GS', 'Pr\u00fcfe', 'Gr\u00f6\u00dfe'):
            text = escaped(f'login with password=x1{line}{word}\n{sentence}', 2)
            assert _redact(text) == redact_paths(redact_credentials(text, '[REDACTED]', style='prose')), text
    if sentence[0] != '-':  # stated: a tab and a dash can start the name of a folder
        text = escaped(f'login with password=x1\t{sentence}', 2)
        assert _redact(text) == redact_paths(redact_credentials(text, '[REDACTED]', style='prose')), text


@pytest.mark.parametrize('text', [
    r'password=x1\\nas01\Qann Qmary\x', r'token: \\nas01\temp\Qann Qmary\x', r'token: .\notes\Qann Qmary\x',
    r'{"m": "token: \\nas01\\Qann Qmary\\x"}', r'{"m": "token: \\\\nas01\\temp files\\Qann\\x"}',
    r'token: \\nas01\new files\Qann', r'token: .\new files\net\Qann', r'{"m": "token: .\\new files\\Qann"}',
    r'password=x1!.\notes\Qann Qmary\x', r'password=x1!.\n/srv/Qann Qmary/x', r'password=x1\\nas01\new\Qann',
    r'password=x1\\nas01/new/Qann Qmary/x', r'password=x1.\\nas01/new/Qann Qmary/x',
    r'password=x1\\nC:\\\\Qann Qmary\\\\x', r'password=x1\\n~/Qann Qmary/x',
    r'password=x1.\nC:\\Qann Qmary\\x'])
def test_a_path_in_a_value_without_quotes_or_behind_its_line_goes(text):
    for after in ('', ' now', r'\"}"}'):
        assert leaks(_redact(text + after)) == [] and leaks(_redact(text + after, strict=True)) == []


def test_a_word_behind_a_hidden_value_and_an_escaped_tab_stays_unless_it_can_be_a_folder():
    text = escaped("login with password='Summer2024'\tRetry\tthe and/or line", 1)
    assert _redact(text) == text.replace("password='Summer2024'", '[REDACTED]')
    for path in (r'\temp\new\Qann.txt', r'\temp\readme.txt', r'\t1\new\net.txt', r'\notes\Qann Qmary\x',
                 r'\new\Qann\x', r'\Users\Qann Qmary\x', r'\nas01\temp\Qann\x'):
        text = f"login with password='Summer2024'{path} now"
        assert _redact(text) == f'login with [REDACTED]{MARKER} now'
    text = r"password='Summer2024'\new\net.txt now"
    assert _redact(text) == r'[REDACTED]\new\net.txt now'  # stated: nothing tells it from a line of its own


def test_a_key_on_the_line_behind_a_hidden_value_keeps_its_start():
    text = escaped("uses password='Summer2024'\nHKLM\\Software\\Qx and more", 1)
    assert _redact(text) == redact_paths(redact_credentials(text, '[REDACTED]', style='prose'))
    assert _redact(text).startswith('{"m": "uses [REDACTED]\\nHKLM')


@pytest.mark.parametrize('text, times', [
    # A label without a value: the rule for credentials takes the next word.
    ('Password:\nPermission denied, please try again.\nConnection closed by 10.0.0.1 port 22\n', 1),
    ('password=\nretry\nfailed to start and/or stop', 1), ('api_key: \nThe next and/or line', 2),
    ('[sudo] password:\nSorry, try again.\n[sudo] password:\nsudo: 1 incorrect attempt\nThe scan ended', 1),
    # A line break in front of the label.
    ('The settings:\npassword: x1 was rejected.\nCheck the log and ask for help', 1),
    ('user=bob\npassword=x1 was rejected. Check the log and ask for help', 2),
    ('user=bob\nAuthorization: Bearer x1y2z3 was rejected. Check the log and ask for help', 2),
    ('Login data:\r\napi_key: x1y2\r\nuser: bob\r\nThe scan ended', 1),
    ('\u5bc6\u7801password="x1" is wrong', 1),
    # A value that ends in a mark, one that a word with a colon or a key follows, two full stops.
    ('Authorization: Basic dXNlcjpwYXNzMQ==\nThe server replied 401 and/or closed it', 2),
    ('token=QUJDRA==\nretry\nfailed to start and/or stop', 1),
    ('password=x1\nError:\nThe service did not start.\nCheck the log', 1),
    ('password=x1\nHKLM\\Software\\Qx is new.\nCheck the log', 1),
    ("password='x1'..\nCheck the and/or list", 1), ('password=x1\nThe next line and more', 3),
    # A value that ends in a `/`, as each cookie for a whole site does.
    ('HTTP/1.1 302 Found\r\nSet-Cookie: PHPSESSID=abc123; path=/\r\nLocation: login.php\r\nContent-Length: 0\r\n\r\n'
     'The scan service asked for a login. Check the account.\r\n', 1),
    ('Set-Cookie: sid=abc123; Path=/\nThe scan ended', 2)])
def test_words_around_a_hidden_value_in_escaped_text_stay(text, times):
    """Whatever stands at the line break: its backslash starts no path, so the text keeps what it keeps
    without the search for paths in hidden values."""
    text = escaped(text, times)
    written = _redact(text)
    assert written == redact_paths(redact_credentials(text, '[REDACTED]', style='prose'))
    assert MARKER not in written and written.endswith(text[-9:])


@pytest.mark.parametrize('path', [
    '/srv/Qann Qmary/x', '//Qsrv/Qann Qmary/x', '~/Qann Qmary/x', '$HOME/Qann Qmary/x',
    '${HOME}/Qann Qmary/x', '../Qann Qmary/x', './Qann/x', '/\'Qann Qmary\'/x', '-I/srv/Qann Qmary/x',
    '--out=/srv/Qann Qmary/x',
    '</srv/Qann Qmary/x>', '%5C%5CQsrv%5CQann', 'C%3A%5CQann%5Cx', '%2Fhome%2FQann',
    r'\\\\Qsrv\\Qann Qmary\\x', r'C:Qann\\x', r'c:\\Qann Qmary\\x', 'C:/Qann Qmary/x',
    r'%APPDATA%\\Qann Qmary\\x', r'..\\Qann Qmary\\x', 'file:///Qann Qmary/x', 'Qann@Qsrv:/srv/Qmary Qann/x'])
@pytest.mark.parametrize('value', ["login with password='Summer2024'.", 'Set-Cookie: sid=Summer2024; path=/'], ids=['password', 'cookie'])
def test_a_path_on_the_line_behind_a_hidden_value_is_removed(value, path):
    for line in (r'\n', r'\r\n', r'\n\n', r'\n\t', r'\n\"', r'\t', r'\n---\n', r'\n- ', r'\n-(',
                 r'\n\u2022 ', r'\n\u201c', r'\n---'):
        text = f'{{"m":"{value}{line}{path}'
        for after in (' now"}', '"}', r'\nCheck the disk"}'):
            assert leaks(_redact(text + after)) == [] and leaks(_redact(text + after, strict=True)) == []


@pytest.mark.parametrize('path', [r'.\Qcase\Qnotes.txt', r'.\notes\Qann Qmary\x.txt',
                                  r'.\new files\Qann\Qmary.txt',
                                  r'.\r\n\Qann\Qmary.txt', r'.\n\Qcase', r'..\notes\new\Qann.txt'])
def test_a_relative_path_beside_a_hidden_value_is_removed(path):
    """In escaped text no single backslash stands before a `Q`, so this `\\n` starts the name of a folder."""
    for value in ("'Summer2024'", '"Summer2024"'):
        for after in (' now', '', '\nCheck the read/write permissions'):
            text = f'login with password={value}{path}{after}'
            assert _redact(text) == f'login with [REDACTED]{MARKER}{after}'
            written = _redact(f'login with password={value}{path}{after}', strict=True)
            assert written == f'login with [REDACTED]{MARKER}' + after * (after[:1] == '\n')


def test_a_relative_path_that_reads_as_escapes_beside_a_hidden_value_is_removed_in_a_share_report_only():
    text = r'password="Summer2024".\new files\net.txt now'
    assert _redact(text) == r'[REDACTED].\new files\net.txt now'  # stated: nothing tells it from a sentence
    assert _redact(text, strict=True) == f'[REDACTED]{MARKER}'


def test_a_path_in_a_value_shows_nothing_that_the_two_rule_sets_hide_one_after_the_other():
    """The rest of such a path is taken out of what the credential rules leave. Nothing comes back."""
    rng = random.Random(20261227)
    labels = ['token: ', 'token=', "password='", 'api_key="', '--token ', 'bearer ', 'Authorization: Bearer ',
              'Cookie: a=', 'https://bob:', '&sig=', 'x']
    apart = [' '] * 6 + ['\n', ', ', ': ', '; ', ' (', ') ', '"', "'", ' "', '" ', " '", "' ", '<',
                         '>', '|', '`', '=', '=(', '[', '{', '-', '@', '%', '\\"', '/"', "\\'"]

    def part(number: int) -> str:
        before = rng.choice([labels, BACKSLASH + SLASH, apart, apart])
        return f'{rng.choice(before)}{rng.choice("Qq")}w{number}z' + rng.choice(['', '', '', ' ', '\\', '/'])
    for _ in range(30_000):
        text = ''.join(map(part, range(rng.randint(2, 7))))
        clean, left = hide_credentials(text, '[REDACTED]', style='prose')
        assert clean == redact_credentials(text, '[REDACTED]', style='prose')
        markers, done, seen = [], 0, 0
        for place, origin, size in left:
            assert clean[place:place + size] == text[origin:origin + size] and origin >= seen
            markers.append(clean[done:place])
            done, seen = place + size, origin + size
        assert set(''.join(markers).split('[REDACTED]')) <= {''} and done == len(clean) and seen == len(text)
        for strict in (False, True):
            written = _redact(text, strict=strict)
            assert shown(written) <= shown(redact_paths(clean, strict=strict)), (text, clean, written)


@pytest.mark.parametrize('text, hidden', [
    (r'C:\my docs\token: hunter2secret', 'hunter2secret'), (r'token: C:\my docs\token: hunter2secret', 'hunter2secret'),
    (r'token: C:\my docs\x --password hunter2secret', 'hunter2secret'),
    (r'authorization: C:\my docs\Cookie: a=hunter2secret', 'hunter2secret'), ("password='correct horse /battery hunter2secret' x", 'hunter2secret'),
    ("..\\Qmary/ hunter2secret token=Qw3z/ 'Qw4z/", 'hunter2secret'), ("C:\\x 'hunter2secretpassword='Qw3z) y/", 'hunter2secret'),
    ('token: C:/my docs/--token hunter2secret  x', 'hunter2secret'), ('Cookie: a=bC:/x y Cookie: a=c/; hunter2secret', 'hunter2secret'),
    ('token: C:/my docs/password=ab\\--token hunter2secret', 'hunter2secret'),
    ('token: C:/my docs/api_key: ab/Cookie: a=hunter2secret', 'hunter2secret'),
    ('token: "abc"/qw2z \'hunter2secret\\', 'hunter2secret'), ('--password abC:/x/Cookie: a=hunter2secret', 'hunter2secret'), ('api_key=/srv/a b/password=hunter2secret now', 'hunter2secret'),
    ('https://bob:hunter2secret@srv/Qacme case/x', 'hunter2secret'), ('ssh://bob:hunter2secret@srv/Qacme case/x', 'hunter2secret')])
def test_a_path_does_not_hide_a_credential_label_from_its_rule(text, hidden):
    assert hidden not in _redact(text) and hidden not in _redact(text, strict=True)


@pytest.mark.parametrize('strict', [False, True], ids=['local', 'share'])
def test_a_quoted_folder_name_inside_a_path_is_a_part_of_it(strict):
    """`cd C:\\"Contoso Ltd"\\x`: the shells need the quotes only around the name with the space."""
    rng, made = random.Random(20261226), itertools.count()

    def name() -> str:
        words = ' '.join(f'Qw{next(made)}z' for _ in range(rng.randint(1, 4)))
        quote = rng.choice('"\'') if ' ' in words else rng.choice(['"', "'", ''])
        return quote + words + quote
    for root in BACKSLASH + SLASH:
        for _ in range(20):
            separator = '\\' if '\\' in root else '/'
            path = root + ''.join(name() + separator for _ in range(rng.randint(1, 4))) + 'x.dll'
            for before, after in (('copy to ', ' now'), ('older=', '; newer=3'), ('(from ', ') today')):
                written = redact_paths(before + path + after, strict=strict)
                assert written == before + MARKER + ('' if strict else after), (before + path + after, written)
            last = root + name()
            written = redact_paths(f'copy to {last} now', strict=strict)
            assert written == f'copy to {MARKER}' + ('' if strict else ' now'), (last, written)
            for after in ('&&dir', '>out.txt', '|more', '] now', '} now', '<in.txt', ')'):
                written = redact_paths(f'copy to {last}{after}', strict=strict)
                assert written.startswith(f'copy to {MARKER}') and 'z' not in written, (last, after, written)


@pytest.mark.parametrize('text, expected', [
    ('copy /"Qcase Qacme" now', f'copy {MARKER} now'),
    *((f'the file {before}{path}{after} now', f'the file {before}{MARKER}{after} now')
      for before, after in ('``', '\u201c\u201d', '\u2018\u2019', '\u00ab\u00bb')
      for path in ('C:/"Qann, Qmary"', '~/Qx/"Qann Qmary"', 'C:\\"Qann Qmary"')),
    ("copy 'C:/\"Qann, Qmary\"' now", f"copy '{MARKER}' now"),
    ("sh -c \"cat ~/'Qann Qmary'\" now", f'sh -c "cat {MARKER}" now'),
    ('see \u2018/"Qann Qmary"/x now', f'see \u2018{MARKER} now'),
    (r'{"m":"cd C:\\Qx\\\"Qann Qmary\""}', f'{{"m":"cd {MARKER}"}}'),
    (r'cd C:\\Qx\\\"Qann Qmary\" now', f'cd {MARKER} now'),
    (r'{"m":"cd /home/\"Qann Qmary\""}', f'{{"m":"cd {MARKER}"}}'),
    (r'cd C:\\\\Qx\\\\\\\"Qann Qmary\\\" now', f'cd {MARKER} now'),
    (r'cd /home/\\\"Qann Qmary\\\" now', f'cd {MARKER} now'),
    ('cl -I/"Qcase Qacme"/x a.c', f'cl -I{MARKER} a.c'),
    ('reads HKLM\\Qx of `/Qann/` now', f'reads HKLM\\Qx of `{MARKER}` now'),
    ('reads HKLM\\Qx of \u201cC:\\Qann\\\u201d now', f'reads HKLM\\Qx of \u201c{MARKER}\u201d now'),
    # The path before the name holds another separator than the one in front of the quote.
    (r'{"m":"see C:/Qann/x -> D:\\\"Qann Qmary\": no"}', f'{{"m":"see {MARKER} -> {MARKER}: no"}}'),
    (r'{"m":"{\"m\":\"see\\nC:\\\\\\\"Qann Qmary\\\"\"}"}', f'{{"m":"{{\\"m\\":\\"see{MARKER}"}}"}}'),
    # The next quote ends the string, and `\n` behind that is no part of a path.
    (r'"open \"/Qann/x.dll\". It failed."\n', rf'"open \"{MARKER}\". It failed."\n'),
    (r'"open \"/Qann/x.dll\", 5(s). \"1. A\"\n"', rf'"open \"{MARKER}\", 5(s). \"1. A\"\n"'),
    (r'see C:\\a\\x.dll (\"word\") now', f'see {MARKER}"word\\") now'),
    ("copy 'Qcase Qacme'\\Qann Qmary\\x.dll now", f"copy 'Qcase Qacme'{MARKER} now")])
def test_boundaries_of_a_quoted_name(text, expected):
    assert redact_paths(text) == expected
    assert leaks(redact_paths(text, strict=True)) == []


def around_path(text: str, level: int, quote: str = '"') -> tuple[str, str]:
    """What stands before and behind `PATH` in `text` after JSON, C or Python escaped it `level` times."""
    for _ in range(level):  # JSON leaves a single quote, C and Python escape the one around the string
        text = quote + text.replace('\\', '\\\\').replace(quote, '\\' + quote) + quote
    begin, end = text.split('PATH')
    return begin, end


@pytest.mark.parametrize('level', [1, 2], ids=['once', 'twice'])
@pytest.mark.parametrize('quote', ['"', "'"])
def test_the_sentence_behind_a_path_in_escaped_quotes_stays(quote, level):
    """`"open \"C:\\a.dll\". It failed."`: the last quote ends the string and closes no folder name."""
    rng, made = random.Random(level), itertools.count()
    for root in BACKSLASH + SLASH:
        separator = '\\' if '\\' in root else '/'
        for behind in ('. Access is denied.', '.', ', then it stops.', '%d of $x.', '~5 (of 6)', ' now', '',
                       's are (a) gone, ok;', '(1). The value is new.', ': no such file', '. It fails, x',
                       '. Access is denied.}'):
            for last in ('', separator):
                path = generated(rng, lambda: f'Qw{next(made)}z', root) + last
                inner = path.replace('\\', '\\' * 2 ** level)
                begin, end = around_path(f'cannot open {quote}PATH{quote}{behind}', level, quote)
                # Stated: a letter behind `'` makes it an apostrophe, and `share` takes the last one.
                profiles = (False, True) if quote == '"' else () if behind[:1] == 's' else (False,)
                for strict in profiles if root[0] != '.' or level == 1 else ():  # `..\\\\x` has no root
                    written = redact_paths(begin + inner + end, strict=strict)
                    assert written == begin + MARKER + end, (path, written)
                if quote == '"':  # the path starts behind another word
                    begin, end = around_path(f'he said {quote}see PATH{quote}{behind}', level)
                    written = redact_paths(begin + inner + end)
                    assert written.endswith(end.lstrip('\\')), (path, written)
                    assert shown(written) <= shown(may_stay(path)), (path, written)


@pytest.mark.parametrize('level', [0, 1, 2])
def test_a_quoted_name_in_text_that_was_escaped_is_a_part_of_the_path(level):
    """The backslashes that escape a quote come on top of a whole separator, or stand behind a `/`."""
    made = itertools.count()

    def word() -> str:
        return f'Qw{next(made)}z'
    for root in BACKSLASH + SLASH:
        separator = '\\' if '\\' in root else '/'
        for behind in ('. Access is denied.', '', ' now', ', then', '%d'):
            for tail in (f'{separator}x.dll', f'{separator}"{word()}"{separator}x', '')[:3 if level else 2]:
                path = f'{root}{word()} {word()}{separator}"{word()} {word()}"{tail}'
                inner = path
                for _ in range(level):
                    inner = json.dumps(inner)[1:-1]
                begin, end = around_path(f'open "PATH"{behind}', level)
                written = redact_paths(begin + inner + end)
                text = begin + inner + end
                assert written.endswith(end.lstrip('\\') if root[0] == '.' else end), (text, written)
                assert not shown(written) and not shown(redact_paths(text, strict=True)), (text, written)
                begin, end = around_path(f'open PATH{behind}', level)
                if tail or behind != '%d':  # a letter or a `%` behind the quote: a stated limit
                    text = begin + inner + end
                    assert not shown(redact_paths(text) + redact_paths(text, strict=True)), text


@pytest.mark.parametrize('stop', ['|', '`', '|"Qx y"\\|'])
def test_the_words_behind_the_first_stop_after_a_path_stay(stop):
    """The last separator before the `|` counts, not one in the sentence behind it."""
    first = 'C:\\Qann Qmary\\' + ('"Qx|y"\\' if '"' in stop else '') + 'x.txt' + stop[0]
    assert redact_paths(f'type {first}find the and/or part') == f'type {MARKER} the and/or part'


@pytest.mark.parametrize('text, local, share', [
    # The quote behind a separator opens a name, or it closes the quotes around the path.
    (r'copy C:\"Qcase Qacme"\Qx\x.dll or "D:\y" now', f'copy {MARKER}"{MARKER}" now', f'copy {MARKER}'),
    (r'{"m": "in C:\\\"Qcase Qacme\"\\x.dll now"}', f'{{"m": "in {MARKER}"}}', f'{{"m": "in {MARKER}'),
    ("see '.\\'Qann Qmary'\\Qcase Qacme\\, now", f"see '{MARKER}'\\Qcase Qacme\\, now", f"see '{MARKER}"),
    ('see "C:/Qann Qmary sftp://srv/\'x\'/"Qcase Qacme"/\' now', f'see "{MARKER}\' now', f'see "{MARKER}'),
    ("see /Users/Qann Qmary  ${HOME}/'Qcase Qacme'/x now", f'see {MARKER} now', f'see {MARKER}'),
    # A path is joined to the registry key, or it is a part of the key.
    (r"HKU\Qx, x ; ../../Qann'/Qmary\\?\C:\Qcase\'/Qacme now",
     rf'HKU\Qx, x ; {MARKER} now', rf'HKU\Qx, x ; {MARKER}'),
])
def test_what_either_reading_of_an_ambiguous_text_finds_goes(text, local, share):
    """Before the names in quotes only the second reading existed. Nothing that it hid comes back."""
    assert redact_paths(text) == local and redact_paths(text, strict=True) == share


@pytest.mark.parametrize('text', [
    'https://a.org/x?f=file:///home/Qmary/y', 'https://a.org/x?f=file%3A%2F%2F%2Fhome%2FQmary', 'http://localhost:8080/?p=~/Qacme/y',
    'https://a.org/x,/home/Qmary/y', '(https://a.org/x),/home/Qmary/y', 'a.com/C:/Users/Qmary/x', 'https://a.org/x?f=%7E%2FQacme'])
def test_a_home_directory_in_a_web_address_is_removed(text):
    for strict in (False, True):
        written = redact_paths(text, strict=strict)
        assert leaks(written) == [] and MARKER in written and ('a.org' in written or 'localhost' in written or 'a.com' in written)


def base_rule(text: str) -> str:
    """The two path patterns of commit 101c85b2. They ate web addresses too. No removed path may come back."""
    text = re.sub(r'(?i)(?:[a-z]:[\\/]|\\\\)[^\s<>"\']*(?:[ \t]+[^\s<>"\'\\/]*[\\/][^\s<>"\']*)*', MARKER,
                  text)
    return re.sub(r'(?<![\w:/<])/(?:[^\s/<>"\']+/)*[^\s<>"\']+', MARKER, text)


def test_a_local_report_removes_every_word_that_the_old_patterns_removed():
    rng = random.Random(1015)
    glued = ['HKLM\\a\\b=C:\\', 'HKCU\\a:/', '\\BaseNamedObjects\\C:\\', 'HKLM\\a=\\\\', '\\', '/', '\\\\', '//', '-I/', '-LC:\\', '/IC:\\', 'x\\', 'x/', 'C:\\ ', 'x../', ')/', '\\/',
             '/-', '/_', './.', '../.', '.\\.', '..\\.', './..', 'x./.', '-I//', '-L//', '/.', '\\\\.', 'C:\\.',
             '\\\\\u2018', 'C:\\\u201c', '/(', '/)', '/]', '/}', '/=', '/:', '/;', '/,', '/?', '/*', '/|', '/&', 'C:\\|', '\\\\|', '/~', '/#']
    apart = [' '] * 4 + ['  ', '\t', '\n', ', ', ': ', '; ', ' (', ' "', '" ', ' <', '> ', '=', ';', ' new=',
             '|', '(', ',', ':', '-', '+']
    between = [' '] * 6 + ['\t', '  ', '.', ', ', ': ', '; ', ' (', ') ', "'", '"', ' "', '" ', ' <', '> ',
                           '|', '`', '=', '-', ' - ', '\n', '\u00a0', ',', '!', '+']
    for _ in range(40_000):
        text = ''.join(rng.choice([rng.choice(apart) + rng.choice([*BACKSLASH, *SLASH, 'a:/', '1:\\']),
                                   rng.choice(glued), rng.choice(between)])
                       + f'{rng.choice("Qq")}a{n}' for n in range(rng.randint(1, 5)))
        written = redact_paths(text)
        assert set(re.findall(r'(?i)qa[0-9]', written)) <= set(re.findall(r'(?i)qa[0-9]',
                                                                          base_rule(text))), (text, written)


def test_code_and_evidence_keep_their_text():
    line = r'puts("C:\Users\Qmary\Qacme.dll"); // http://h/p'
    assert _clean(_Verbatim(line)) == line


# name: (head, unit) or (head, unit, tail): the head, then the unit again and again, then the tail.
HOSTILE = {'drive': ('', 'C:\\'), 'drive-word': ('', 'C:\\a '), 'glued': ('', 'a\\\\bb.dll '), 'words': ('C:\\', 'a '), 'one': ('C:\\', 'a'),
           'slashes': ('', '/'), 'backslashes': ('', '\\'), 'posix': ('', '/ab '), 'home': ('/home/', 'a b '), 'quotes': ('', "'C:\\a"),
           'percent': ('', '%a'), 'env': ('', '%a%'), 'dollar': ('', '$a'), 'tilde': ('', '~a'), 'at': ('', 'a@b:'), 'host': ('', 'a.com'),
           'dots': ('', '../'), 'parens': ('C:\\a', '('), 'closers': ('C:\\a', ')'), 'web': ('', 'http://'), 'web-drive': ('https://h/', 'C:/'),
           'letters': ('', 'a'), 'capitals': ('', 'Aa '), 'extension': ('C:\\', 'a.dll\\'), 'dash': ('', 'a-'), 'dotted': ('', 'a.'),
           'registry': ('', 'HKLM\\a '), 'file': ('', 'file:/a '), 'unc': ('', '\\\\a\\b '),
           'punctuation': ('C:\\a', '.'),
           'escapes': ('', '\\x41'), 'escapes-word': ('a', '\\x41'), 'escapes-double': ('', '\\\\x41'),
           'escapes-tail': ('', '\\x41' + 'b' * 64),
           'escape-path': ('', '\\x41 '), 'single': ('', "'C:\\a' "), 'opened': ('', "'C:\\a "),
           'angle': ('', '<C:\\a '), 'flag': ('', '-a'),
           'flag-path': ('', '-I/a '), 'relative': ('', 'a/b '), 'relative-file': ('', 'a/b.c '),
           'names': ('', 'Aa of '), 'name-path': ('', 'Aa b\\cc '),
           'commas': ('C:\\a', ',b'), 'positions': ('C:\\a', ':1'), 'plus': ('', 'a+'),
           'switch': ('', '/GS '), 'spaces': ('C:\\a', ' '),
           'chain': ('"', '/a/"b "'), 'chain-drive': ('"', 'C:\\"b*"'),
           'chain-unc': ('"', '\\\\a\\"b*"'), 'chain-dots': ('"', './a/"b "'),
           'chain-single': ("'", "/a/'b '"), 'chain-word': ('', "C:\\'b' "),
           'chain-both': ('\u2018', "/a/'b*'\"c\""), 'quoted-name': ('C:\\', '"a b"\\'),
           'key-join': ('HKLM\\a', '=b'), 'key-escapes': ('HKLM\\a', '=\\x41\\x42'),
           'key-twice': ('', 'HKLM\\\\\\\\a'), 'keys': ('', 'HKLM:\\a,'),
           'key-object': ('HKLM\\a', '=\\Driver'), 'key-web': ('', 'HKLM:\\a=https://h/,'),
           'quoted-escaped': ('', 'C:\\\\\\"b*\\"'), 'quoted-format': ('"', '%s:\\"%s\\"\\n'),
           'key-line': ('', 'HKLM:\\\\a\\n'), 'key-lines': ('HKLM\\a', '=\\nHKLM\\b'),
           'key-stop': ('HKLM\\\\a', "'.\\n-"), 'key-odd': ('HKLM\\\\a', '=\\\\\\n'),
           'encoded': ('', '%5C%5Ca '), 'name-twice': ("'C:/", "a'\\\\'b'"),
           'name-odd': ('"', '\\"C:\\\\a\\\\\\"b" '), 'name-slash': ('"', '/a\\"b" '),
           'name-chain': ('\\"/', 'a\\"b\\"/'), 'name-escaped': ('\\"C:\\\\', '"a b"../"a b"%a%\\\\"\u2018'),
           'space-path': ('', 'C:\\a  '), 'parenthesis': ('', "('a"), 'lines': ('', 'C:\\a b\n'),
           # Two alternatives of a repeated group matched the same text: twice the time for each escape.
           # The first one fails after half a minute, the second one would not end.
           'escapes-capital': ('', '\\U0001F600' * 14 + '\\" '),
           'escapes-many': ('', '\\U0001F600' * 31 + '\\" '),
           # A search that began again at every hit and ran to what stands at the end.
           'login-drive': ('', 'https://b:c@h/a,', ',C:/a/b'),
           'hidden-drive': ('', 'https://[REDACTED]@h/a,', ',C:/a/b'),
           'encoded-digits': ('', '111%5C%5C%5C '), 'encoded-stop': ('', '111%5C%5C%5C ', '|/a'),
           'encoded-alone': ('', '111%5C%5C%5C ', ' /|/a'),
           'value-lines': ('', "password='x'.\\nA b/c ", '\\Q'),
           # An address was matched to its end again behind each path in it.
           'web-paths': ('HKLM\\a password=x1 ', 'ws://C:/;'),
           'web-homes': ('HKLM\\a password=x1 ', 'ws://=~/;'),
           # What stands on the line behind a key, and what opens a sentence behind a value.
           'line-alone': ('HKLM\\\\a', '\\n$a'), 'line-equals': ('HKLM\\\\a', '=$a\\nb', '\\Q'),
           'line-keys': ('', 'HKLM\\\\a=%a%\\nb ', '\\Q'), 'line-dots': ('HKLM\\\\a\\n', '..\\\\'),
           'line-servers': ('HKLM\\\\a', '\\n\\\\\\\\a'), 'line-run': ('HKLM\\\\a\\n', '\\'),
           'line-letters': ('HKLM\\\\a', '\\\\\\u00fcb'), 'line-encoded': ('HKLM\\\\a\\n', '%5C%5C\\n'),
           'line-stop': ('HKLM\\\\\\\\a', "'.\\\\nb\\\\nc=$a\\\\n", '\\Q x'),
           'value-dashes': ("password='x'.\\n", '-'), 'value-marks': ("password='x'.\\n", '\\u2022'),
           'value-items': ('', "password='x'.\\n-"), 'value-rows': ('', "password='x'.\\n--\\n(\\n", '\\Q'),
           'value-host': ('', "password='x'.\\na-a-a@"), 'value-words': ('', "password='x'.\\n---a-a-a"),
           'value-drive': ('', "password='x'.\\na:b b b "),
           'value-keys': ('', "HKLM\\\\a=$a\\npassword='x'.\\n", '\\Q'),
           # A switch alone on its line, a root without a name, and line breaks in a value without quotes.
           'line-switch': ('HKLM\\\\a', '\\n/GS'), 'line-switches': ('HKLM', '\\n/guard:a,a.'),
           'line-hive': ('', 'HKLM\\n$a\\n'), 'line-hives': ('', "HKLM\\\\n$a\\\\n'", '\\Q'),
           'line-quoted': ('', "\\'HKLM\\'\\n=\\na"),
           'value-word': ('', "password='x'\\nb\\nc "), 'value-breaks': ('password=x', '\\\\n', 'a b/c'),
           'value-break': ('password=x', '\\\\n-' + '(' * 70, 'a b/c'),
           'value-stops': ('password=x', '!.\\n(', 'a b/c'),
           'value-rooted': ('password=x', '\\\\n', '/a b/c'),
           'value-marked': ('password=x', '!\\na\\nb', '\\Q a'),
           'value-tabs': ('', 'password=x\\\\n\\\\t- '),
           # Copies of the text with its escapes resolved, for each number of backslashes.
           'view-key': ('', 'HKLM\\\\\\\\A\\\\nfoo '), 'view-odd': ('', 'HKLM\\\\n\\q '),
           'view-line': ('HKLM\\\\A', '\\nfoo'), 'view-codes': ('HKLM', '\\u00fc'),
           'view-marks': ('HKLM\\n', '\\u2022'), 'view-dashes': ('HKLM\\\\n', '-'),
           'view-run': ('HKLM\\n', '\\' * 6), 'view-quotes': ("'", 'HKLM\'\\\\n"'),
           'view-env': ('', 'HKLM\\n%A%' + '\\' * 8), 'view-values': ('', 'password=x1\\\\\\\\nThe '),
           'view-dots': ('password=x1', '.\\n'), 'view-hives': ('', '\\nHKLM\\\\'),
           'view-mixed': ('', '\\nHKLM\\\\A\\nb=\\\\nas01/x\\u00fc'),
           # A key that was escaped more often or less often than the text, and the end of an address.
           'view-names': ('HKLM\\\\A\\n', 'b\\\\c'), 'view-repr': ('', "'HKLM\\\\\\\\A'\\nb\\\\c "),
           'break-home': ('HKLM\\S\\Q', '\\n~a'), 'break-servers': ('HKLM\\S\\Q', '\\n\\\\\\\\a'),
           'login-lines': ('', 'https://[REDACTED]@h/x\\n'), 'login-line': ('https://[REDACTED]@h/x', '\\na', '\\Q'),
           'login-keys': ('', 'https://[REDACTED]@h/x\\nHKLM\\\\a\\n')}


def hostile(size: int, head: str, unit: str, tail: str = '') -> str:
    return (head + unit * (size // len(unit) + 1))[:size - len(tail)] + tail


@pytest.mark.parametrize('strict', [False, True])
def test_hostile_text_is_scanned_in_linear_time(strict):
    rng = random.Random(11)
    size = 1 << 18
    units = [case[1] for case in HOSTILE.values()]
    mixed = ''.join(rng.choice(units) for _ in range(size // 2))
    for name, case in {**HOSTILE, 'mixed': ('', mixed)}.items():
        assert_linear(partial(redact_paths, strict=strict), lambda n, case=case: hostile(n, *case), size, 3.0, name)


@pytest.mark.parametrize('strict', [False, True])
def test_hostile_text_with_credentials_is_redacted_in_linear_time(strict):
    """One hit for each credential rule, then paths; and a hit before each path."""
    hits = ('https://bob:x1y2@h/ Authorization: Basic x1y2 Cookie: a=x1y2 --token x1y2 ?sig=x1y2 sk-x1y2x1y2 '
            'eyJa.eyJb.c password=x1y2 bearer x1y2z3w4 ')
    size = 1 << 17
    for name, (head, unit, *tail) in HOSTILE.items():
        for case in ((hits + head, unit, *tail), (head, 'token: ' + unit, *tail)):
            assert_linear(partial(_redact, strict=strict), lambda n, case=case: hostile(n, *case), size, 3.0,
                          (name, case[1][:40]))


def plain(written: str, fmt: str) -> str:
    """The text of a report without the escapes of its format."""
    if fmt == 'json':
        return written
    return html.unescape(written) if fmt == 'html' else re.sub(r'\\([^\w\s])', r'\1', html.unescape(written))


@pytest.mark.parametrize('kind', ['v1', 'v2', 'share'])
@pytest.mark.parametrize('fmt', ['json', 'md', 'html'])
def test_a_whole_report_keeps_no_word_of_a_path_that_the_rule_removes(tmp_path, fmt, kind):
    """Generated paths in every free text of a project. Each word of a path is unique, so it can be found."""
    from patchtrace.report2.inputs import RedactionProfile
    reference = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-1234'
    rng, made, gone, kept = random.Random(f'{fmt}{kind}'), itertools.count(), set(), set()

    def text() -> str:
        words = []
        path = generated(rng, lambda: words.append(f'{rng.choice("Qq")}w{next(made)}z') or words[-1])
        glued = [(f'built with cl {flag}', ' parse.c') for flag in FLAGS]
        before, after = rng.choice([c for c in CONTEXT if c[0][-1:] != "'"] + glued)
        stays = set() if kind == 'share' or quoted(before,
                                                   after) else set(re.findall(r'(?i)qw[0-9]+z',
                                                                              may_stay(path)))
        gone.update(set(words) - stays)
        kept.update(stays)
        return before + path + after
    with create_sample(tmp_path / 'p') as service:
        match = next(m for m in service.project.matches if m.older and m.newer)
        for _ in range(60):
            service.annotate(match.id, f'fixed per {reference} (see also https://example.com/a/b): ' + text())
        service.correct_match(match.id, [match.older[0].id], [match.newer[0].id], 'modified', text())
        project = service.project.model_copy(deep=True)
    project.runs[0].error = text()
    finding = project.interpretations[0].findings[0]
    finding.summary, finding.fix_purpose, finding.analyst_conclusion = text(), text(), 'closed'
    finding.hypothesis = finding.hypothesis.model_copy(update={
        'explanation': text(), 'unknowns': [text() for _ in range(20)],
        'verification': [text() for _ in range(20)]})
    options = {} if kind == 'v1' else {'report_version': 2,
                                       'redaction': RedactionProfile.share() if kind == 'share' else None}
    out = tmp_path / f'r.{fmt}'
    export_project(project, fmt, out, **options)
    found = set(re.findall(r'(?i)qw[0-9]+z', plain(out.read_text(encoding='utf-8'), fmt)))
    assert found & gone == set() and found <= kept
    if kind != 'share':
        assert found == kept and kept
        assert reference in plain(out.read_text(encoding='utf-8'), fmt)
    if fmt == 'json' and kind != 'share':
        notes = json.loads(out.read_text(encoding='utf-8'))['annotations']
        records = [note['text'] for note in notes if note['kind'] == 'match-override']
        assert len(records) == 1 and MARKER in json.loads(records[0])['reason']  # the record stays valid JSON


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
