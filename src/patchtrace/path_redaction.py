"""Remove local paths from report text (SPEC-50 amendment A-8). Pure, no Qt.

A path in prose has no end marker, and no list of words or file extensions can tell where a name ends
(`U.S. Bank`, `Theresa May`, `Node.js Foundation`). So only the start of a path is a pattern (`_ROOTS`). Its
end is a rule:

- share: a quoted path ends at its closing quote, any other path at the end of its line.
- local: a quoted path ends at its closing quote. Any other path ends at the first space after the last `\\` or
  `/` on the line that comes before a quote, `<`, `>`, `|` and the start of the next path or address. One that
  stands alone between spaces does not count.

In both, quotes that a shell needs around one folder name (`C:\\"Contoso Ltd"\\x`) are a part of the path.

Web addresses, registry keys, object manager names and runs of byte or character escapes are not paths. A path
inside or joined to one of the first three is.

Linear on any input: repeats are bounded or possessive, two alternatives of a repeated group never match the
same text, and what is searched ahead is remembered (`_Ahead`), so no search starts again at each path."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Collection, Iterator
from functools import cache

MARKER = '[PATH REDACTED]'
LOGIN_MARKER = '[CREDENTIAL URL REDACTED]'

Pieces = list[tuple[int, int, int]]  # see `diagnostics.hide_credentials`

_LINE = '\\n\\r\\x0b\\x0c\\x1c-\\x1e\\x85\\u2028\\u2029'
_OPEN = r'(?![`\u2018\u2019\u201c\u201d\u00ab\u00bb](?!\w))'  # `C:\` in quotes has no name behind it
# Quotes around one name of a path, directly behind a separator: `"Contoso Ltd"` of `C:\"Contoso Ltd"\x`. The
# number of backslashes before each quote counts, with those that escape it: (opening, closing). Behind a `/`
# both have the same number. A separator has 1, 2 or 4: `C:\\\"Contoso Ltd\"\\x` in text escaped once.
_PAIRS = ((1, 0), (2, 0), (2, 1), (3, 1), (4, 0), (4, 3), (5, 1), (7, 3))


def _quoted() -> Iterator[str]:
    for quote, other in ('"', "'"), ("'", '"'):
        for before, closing in [*((rf'/\\{{{count}}}', count) for count in (0, 1, 3)),
                                *((rf'[^\\/]\\{{{opening}}}', closing) for opening, closing in _PAIRS)]:
            yield (rf'(?<={before}){quote}(?=[.$~%(]{{0,4}}\w)[^{quote}{_LINE}]{{1,255}}+'
                   rf'(?<=[^\\]\\{{{closing}}}){quote}'
                   rf'(?=[\s,;:.)\]}}&|<>\\/`\u2019\u201d\u00bb{other}{'"' * (closing > 0)}]|\Z)')


_QUOTED = '(?:' + '|'.join(_quoted()) + ')'  # what a name can look like; whether it is one says `_Line.name`
# A root counts only when a name follows it: `C:\ is the drive` stays.
_NEXT = rf'(?:{_OPEN}(?=[^\s<>"\'\\/])|(?={_QUOTED}))'
_NEAR = rf'{_OPEN}(?=[^\s<>"\'\\/]|[ \t]{{1,4}}[^\s<>"\'\\/]{{1,255}}[\\/])'  # `C:\ Contoso\x`
_NEAR_DRIVE = rf'(?:{_NEAR}|(?={_QUOTED}))'  # not behind `\\` alone: `\\"word\\"` is escaped twice
# After a slash, which prose uses too: a letter or a digit before the next space, not `n /= 2`, `../..`, and no
# quote directly behind it (`a`/`b`).
_NAME = r'(?![`\u2018\u2019\u201c\u201d\u00ab\u00bb])(?=[^\s\w<>"\']{0,8}\w)'
_WEB_START = r'(?:h(?:tt|xx)ps?|(?<![a-z])(?:ftps?|wss?|git))(?:\[:\]|:)//'
_HOST_START = (r'(?<![\w.@\\/%-])(?:[a-z0-9-]{1,63}\.){1,8}(?:com|org|net|io|gov|mil|edu|int|dev|app|info'
               r'|eu|uk|de|fr|nl|ch|at|us|ca|au|jp|cn|ru|in|br|it|es|pl|se|no|example|invalid|test)'
               r'(?::[0-9]{1,5})?/(?!/)')
_LONGEST = 8192  # characters of an address behind its start
_WEB, _HOST = (start + rf'''[^\s<>"'`|\\\u201c\u201d]{{0,{_LONGEST}}}'''
               for start in (_WEB_START, _HOST_START))
_SPACED_KEYS = (r'(?:Windows[ ](?:NT|Defender|Script[ ]Host|Error[ ]Reporting)|(?:User[ ])?Shell[ ]Folders|Control[ ]Panel|Session[ ]Manager'
                r'|Internet[ ](?:Settings|Explorer)|Image[ ]File[ ]Execution[ ]Options|Memory[ ]Management|Microsoft[ ]SDKs)')
_HIVE = r'\b(?:HK(?:LM|CU|CR|U|CC|EY_[A-Z_]{4,24})|Registry::[A-Z_]{4,24}):?'
_OBJECT = (r'(?:Registry|BaseNamedObjects|KernelObjects|ObjectTypes|Driver|FileSystem|Callback|Sessions'
           r'|RPC[ ]Control|Device(?!\\+(?:Harddisk|Mup|LanmanRedirector|CdRom|Floppy)))')
_ACCOUNT = r'(?:NT[ ]AUTHORITY|NT[ ]SERVICE|BUILTIN|Window[ ]Manager)'
_REGISTRY = (rf'{_HIVE}(?:\\(?:{_SPACED_KEYS}(?=[\\\s]|$)|[^\s\\<>"|`]{{0,256}})){{1,64}}'
             rf'|(?<![\w\\])\\{_OBJECT}\\[^\s<>"|`]{{0,1024}}'
             rf'|\b{_ACCOUNT}\\\w{{1,64}}')
_KEY_HEADS = ''.join(rf'(?<!{head})' for head in (
    'HKLM', 'HKCU', 'HKCR', 'HKCC', 'HKU', 'HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER', 'HKEY_CLASSES_ROOT',
    'HKEY_USERS', 'HKEY_CURRENT_CONFIG', 'NT[ ]AUTHORITY', 'NT[ ]SERVICE', 'BUILTIN', 'Window[ ]Manager'))
# `\x41\x42`, `\u0041`, `\0\0`, `\r\n`: every backslash of the word starts an escape. One alone counts with
# nothing glued to it. `\\10.0.0.5\x` and `\\a-server` are no escapes. Only one alternative can match a code.
_CODED = r'(?:x[0-9a-f]{2}|(?-i:u)[0-9a-f]{4}|(?-i:U)[0-9a-f]{8})'
_SHORT = r'(?:[0-7]{1,3}|[abefnrtv])(?![\w$-]|\.\w)'
_BEHIND_ESCAPE = r'[^\s\\/]{0,64}+'
_ESCAPE = rf'\\{{1,2}}(?:{_CODED}|{_SHORT}){_BEHIND_ESCAPE}'
_ESCAPES = (rf'(?:(?:{_ESCAPE}){{2,32}}+(?!\\)|(?:{_ESCAPE}){{32}}'
            rf'|\\{{1,2}}(?:{_CODED}(?![\w$-]|\.\w)|{_SHORT})(?!\\))')
# In a registry key also before an escaped quote (`\\x41\"`), and only up to what is joined to the run.
_ESCAPES_IN_KEY = (_ESCAPES.replace(r'(?!\\)', r'(?!\\(?!["\']))')
                   .replace(_BEHIND_ESCAPE, r'[\w.$-]{0,64}+'))
# Command switches of the Microsoft tools. Closed, because every other `/word` can be a folder.
_SWITCH_NAME = (
    r'(?:[a-z?](?![.:])|(?:o[12dxtisy]|w(?:[0-4x]|all)|[fg][a-z]|mdd?|mtd?|ldd?|z[i7]|eh[a-z]{1,3}'
    r'|nologo|sdl)-?|(?:fp|guard|dynamicbase|nxcompat|integritycheck|safeseh|highentropyva|cetcompat|ltcg'
    r'|opt|debug|release|optimize|analyze|permissive|brepro|qspectre|kernel)(?::[\w,]{1,32}|-)?)')
_BEHIND_SWITCH = r'[,;:.)\]}\'`|]{0,4}'
_SWITCH = rf'{_SWITCH_NAME}(?="|{_BEHIND_SWITCH}(?:\s|\Z))'
_DRIVE = r'[a-z]:'
# What `redact_credentials` leaves of `https://bob:pw@host/x`.
_LOGIN = r'(?<![a-z0-9])[a-z][a-z0-9+.-]{0,30}://\[REDACTED\]@'
# Addresses of files and hosts. The `//` of any other scheme counts too (`shared`), only its name stays.
_SCHEME = (r'(?:(?:[a-z][a-z0-9.-]{0,30}(?:\+[a-z0-9.-]{1,30}){1,4}|file|smb|cifs|nfs|afp|ssh|sftp|scp|davs?'
           r'|rsync|svn|tftp|ldaps?|s3|vscode):[\\/]{1,5})')
# name: (what may not stand before it, the root). Behind a switch the first part does not count, see `_FLAG`.
_FORMS = {
    'url': (r'(?<![a-z0-9])', rf'{_SCHEME}(?:{_DRIVE}[\\/]{{1,4}})?{_NEXT}'),
    'scp': (r'(?<![\w.@-])', r'[\w.-]{1,64}@[\w.-]{1,255}:(?=[~/]|[\w.-]{1,128}/)'),
    'encoded': (r'(?<![a-z])', r'(?:[a-z](?::|%3A)(?:%5C|%2F)|file(?::|%3A)%2F|(?:%5C){2}|%2F(?:home|Users)%2F)'),
    # `\\server`, `\\?\C:\`, `\??\C:\`
    'unc': ('', rf'(?:\\{{2,8}}(?:[?.]\\{{1,4}})?|\\\?\?\\)(?:{_DRIVE}\\{{1,4}})?{_NEAR}'),
    'drive': (r'(?:(?<![a-z])|(?<=(?-i:[a-z0-9_]))(?=(?-i:[A-Z])))', rf'{_DRIVE}\\{{1,8}}{_NEAR_DRIVE}'),
    'slashed': (r'(?<![a-z])', rf'{_DRIVE}/{{1,4}}{_NEAR_DRIVE}'),
    'relative': (r'(?<![\w.\\/])', rf'{_DRIVE}(?=[\w.$~-][\w.$~ -]{{0,64}}\\[\w.$~-])'),
    'glued': (r'(?<=[a-z]{2}:)', rf'\\{_NEAR}'),  # `error:\Users\x`
    'shared': (r'(?<![/\w])', rf'/{{2,8}}{_NAME}'),  # also what follows the colon of any other scheme
    'rooted': (r'(?<![\w\\/.%)\]}])', r'\\(?=(?:Users|home)\\'
               r'|(?:[a-z$][\w$.~-]{1,64}|(?-i:[A-Z])[\w$.~-][\w $.~()&\'+,-]{0,64})'
               r'\\{1,2}[\w.$~-]{2})'),
    'env': (r'(?<![\\/])', rf'(?:(?:%[a-z_][\w()]{{0,64}}%){{1,4}}|![a-z_]\w{{0,64}}!)[\\/]{{1,4}}{_NEXT}'),
    'variable': (r'(?<![\w\\/])', r'\$(?:env:[a-z_]\w{0,64}|\{(?:env:)?[a-z_][\w()]{0,64}\}|\([a-z_]\w{0,64}\)'
                 rf'|[a-z_]\w{{0,64}})[\\/]{{1,4}}{_NEXT}'),
    'home': (r'(?<![\w\\/~)\]])', rf'~(?:[a-z_][\w.-]{{0,64}})?[\\/]{{1,4}}{_NEXT}'),
    'dots': (r'(?<![\w\\/.)\]])', rf'\.{{1,2}}[\\/](?:\.{{1,2}}[\\/]){{0,32}}(?:{_NAME}|(?={_QUOTED}))'),
    # `</home/x>`, but not `</b>`
    'tag': (r'(?<=<)', rf'/(?=[^/<>{_LINE}]{{1,255}}/{{1,8}}[^/<>]|[^/<> {_LINE}]{{1,255}}[ \\][^<>])'),
    'user': (r'(?<![/<])', rf'(?-i:/(?:home|Users)/){_NEXT}'),
    # A name in quotes counts only where a word starts: `null`/"empty", (a)/'b'
    'posix': (r'(?<![\w/<])(?<![0-9]%)', rf'/(?:(?!{_SWITCH}){_NAME}'
              rf'|(?<![^\s=:,;(\[{{|&@\u2018\u201c\u00ab]/)(?={_QUOTED}))'),
}
_ROOTS = {name: before + form for name, (before, form) in _FORMS.items()}
# A path that is joined to a registry key or an object name: `...\Run\x=C:\y`, `...\Layers\C:\y`. A backslash is
# the separator of the key itself, so a root that starts with one counts only behind other punctuation.
_JOINTS = "=:,;([{'"
_JOINT = f'(?<=[{re.escape(_JOINTS)}])'
# Directly behind an escape a word can start: `HKLM\\a\nHKLM\\b`, `HKLM\\a=\x0d\x0ahttps://h/x`.
_CODES = ('(?-i:[abefnrtv])', '[0-7]', '[0-7]{2}', '[0-7]{3}', '(?-i:x)[0-9a-f]{2}', '(?-i:u)[0-9a-f]{4}',
          '(?-i:U)[0-9a-f]{8}')
_BEHIND_CODE, _CODE = '|'.join(rf'(?<=\\{code})' for code in _CODES), f'(?:{"|".join(reversed(_CODES))})'


# How ASCII JSON writes what is not ASCII: `\u2022`, a mark, and `\u00fc`, a letter.
_MARK_CODE = r'(?-i:u)(?:00[0-9ab][0-9a-f]|2[0-9a-f]{3}|30[0-2][0-9a-f]|f[ef][0-9a-f]{2})'
_LETTER_CODE = rf'(?!{_MARK_CODE})(?-i:u)[0-9a-f]{{4}}'


def _behind_codes(pattern: str) -> str:
    """`pattern` of a key or an address, which can start there as well."""
    for start in (r'\b', '(?<![a-z])', r'(?<![\w.@\\/%-])'):
        pattern = pattern.replace(start, f'(?:{start}|{_BEHIND_CODE})', 1)
    return pattern


_WEB_IN_KEY, _HIVE_IN_KEY = f'{_behind_codes(_WEB)}|{_behind_codes(_HOST)}', _behind_codes(_HIVE)
_CODES_BEFORE = (rf'(?:\\{{1,8}}{_CODE}){{1,16}}'
                 rf'(?=(?:{_HIVE_IN_KEY}|\\+{_OBJECT}|{_ACCOUNT})\\|{_WEB_IN_KEY})')
# The `d:` of `\Driver\e1d:\Device\x` or of `HKLM\x=%d:HKLM\y` ends a name or a format and is no drive, and so
# does any letter with a colon at the end of a line, before the next key: `HKLM\\n:\nHKLM\\b`.
_NO_DRIVE = (rf'(?!(?<=[0-9%])[a-z]:(?:\\+{_OBJECT}\\|{_ESCAPES_IN_KEY}'
             rf'|(?:{_HIVE}|{_ACCOUNT})\\)'
             rf'|[a-z]:(?:\\{{1,8}}{_CODE}){{1,16}}(?:(?:{_HIVE_IN_KEY}|{_ACCOUNT})\\|{_WEB_IN_KEY}))')
_IN_KEY = re.compile('(?i)' + '|'.join([
    f'(?P<codes>(?:(?<![=:,;([{{])[.])?{_CODES_BEFORE})',  # `HKLM\\a.\nHKLM\\b`: the end of a sentence
    f'(?P<web>{_WEB_IN_KEY})', rf'\\\?\?\\{_NEAR}',
    # Behind the escape of a line break or a tab: `HKLM\\a\n/srv/x`, `HKLM\\a\n\\\\nas01\\x`; not `\n/* x`.
    *(rf'(?<=\\[nrt])(?!/++(?!\\{{1,4}}{_LETTER_CODE})[^\w.$~%-]){_FORMS[name][1]}'
      for name in ('encoded', 'shared', 'variable', 'home', 'dots', 'posix')),
    rf'(?<=\\[nrt])\.{{1,2}}(?:\\{{2,4}}\.{{1,2}}){{1,32}}\\{{2,4}}{_NEAR}',
    rf'(?<=[nrt])(?P<line>\\{{2,}}+){_NEAR}',
    rf'(?<!\\)(?P<server>\\{{3,}}+){_NEAR}',
    rf"(?<=\\)(?:{_FORMS['env'][1]}|{_FORMS['home'][1]})", rf'{_JOINT}(?P<escape>{_ESCAPES_IN_KEY})',
    *((_JOINT if name in ('unc', 'rooted') else _NO_DRIVE * (name in ('drive', 'relative')) + before) + form
      for name, (before, form) in _FORMS.items() if name not in ('glued', 'tag'))]))
_KEY_HEAD = re.compile(r'[^\\]*(\\+)')
# The root of a key that is joined to another one: `HKLM:\a,HKLM:\b`, `\Registry\a;\Registry\b`.
_NEXT_KEY = re.compile(rf'(?i)(?:{_HIVE_IN_KEY}|(?<!\\)(?P<before>\\+){_OBJECT})(?P<between>\\+)')
# Where a root of `_IN_KEY` can be, to try only there.
_MAY_START = re.compile(rf'(?<![A-Za-z])|(?=\W)|(?=[A-Z]:)|(?i:{_BEHIND_CODE})')
# The `nb` of `a\\\nb`.
_ESCAPED_WORD = re.compile(rf'(?i)(?:{_CODE}\\{{1,8}}){{0,16}}{_CODE}[\w.$-]{{0,64}}+')
_HOME = re.compile(r'(?i)(?:Users|home)\\')
# A root without a name, up to the escape of the next line break or tab: `$items\n`, `..\\..\n`, `~/\r`; or a
# switch, also up to that of a quote: `/GS\n`, `/guard:cf.\n`, `/W4\"`.
_ALONE = re.compile(r'[^\s\\/]{0,300}+(?:[\\/]{1,8}+\.{1,2}(?=[\\/])){0,32}+/*+(?P<run>\\++)[nrt]')
_SWITCH_ALONE = re.compile(rf'/(?i:{_SWITCH_NAME}){_BEHIND_SWITCH}+(?P<run>\\++)(?:[nrt]|(?P<quote>["\']))')
# `-I/home/x`, `--sysroot~/x`: the switch stays, the path starts behind it. `/IC:\x` is a word that starts
# with a slash. `--limit/--offset` are two switches. The `s:/` of `-https://x`, a removed line of a diff, is no drive.
_FLAG = (r'(?<![\w-])-{1,2}(?=[a-z])(?:(?!(?:h(?:tt|xx)ps?|ftps?|wss?|git)://)[\w-]){1,41}?'
         rf'(?=/{{1,8}}(?!-){_NAME}|/{_QUOTED}[\\/]|(?:file|smb):[\\/]|'
         + '|'.join(form for name, (_, form) in _FORMS.items()
                    if name not in ('url', 'glued', 'tag', 'user', 'posix')) + ')')
_BEHIND_FLAG = re.compile(r'(?i)[a-z]{1,8}:[\\/]+|(?s:.)')
# A relative path has no root. In a share report it starts with the capitalised words before its first
# separator (`Bank of New York\case\x`), in quotes at the opening quote.
_HEAD = (r'(?:(?<=["\'`\u201c\u2018<\u00ab])(?=\S)'
         r'[^"\'`\u201c\u201d\u00ab\u00bb<>\\/$%~!{@' + _LINE + r']{1,200}+(?<=[\w.&+-])'
         r"(?<![^\w.]\.)(?<![^\w.]\.\.)"
         r"|(?<![\w\\/.])(?:(?-i:[A-Z])[\w.&',-]{0,63}[ ](?:(?:[&+-]|(?-i:[a-z]{1,3}))[ ]){0,2}){0,5}"
         r"[\w.$&+~@-][\w.$&'+~()@-]{0,127}+)")
_SHARE_ROOTS = {
    'chain': rf'{_HEAD}{_KEY_HEADS}(?!{_ESCAPES})\\{{1,2}}(?=[\w.$~%-]{{2}}|\w\\)',
    'slashes': rf'{_HEAD}/(?=[\w.$~@%-])',  # counts only when a file with an extension follows, see `_FILE`
}


def _compile(first: dict[str, str], roots: dict[str, str]) -> re.Pattern:
    return re.compile('(?i)' + '|'.join(f'(?P<{name}>{form})' for name, form in {**first, **roots}.items()))


_ADDRESS = re.compile(f'(?i){_WEB}|{_HOST}')
# Of an address only the start: `_Line` finds its end, once for all paths in it.
_FIRST = {'login': _LOGIN, 'web': f'{_WEB_START}|{_HOST_START}', 'registry': _REGISTRY, 'escape': _ESCAPES,
          'flag': _FLAG}
_START = {False: _compile(_FIRST, _ROOTS), True: _compile(_FIRST, {**_ROOTS, **_SHARE_ROOTS})}
# `\d` of `C:\"a b"\d` starts nothing.
_NOT_IN_NAMES = r'''(?<![\w.)!&+-]["'\u2019])(?<![\w.)!&+-]\\["'])(?<![\w.)!&+-]\\{3}["'])'''
# Where a local path ends at the latest: the next thing with a start of its own. A host name without a scheme
# does not count, because `Contoso Acme.com/x` is a folder name as well.
_CUT = re.compile(r'(?i)(?<![^\s"\'`(\[{<>=:,;|\u2018\u2019\u201c\u201d\u00ab\u00bb])'
                  r'(?<![\\/][a-z]:)' + _NOT_IN_NAMES + '(?:'
                  + '|'.join([_LOGIN, _WEB_START, r'www\.', _REGISTRY, _ESCAPES,
                              *(rf'(?<!:){form}' if name == 'rooted' else form
                                for name, form in _ROOTS.items() if name != 'glued')]) + ')')
_IS_WEB = re.compile(r'(?i)(?:h(?:tt|xx)ps?|ftps?|wss?|git)://')
_WEB_END, _LOGIN_END = re.compile(r'''[\s<>"'`|\\\u201c\u201d]'''), re.compile(r'[\s<>"\']')
_LOCAL_IN_WEB = re.compile(r'(?i)(?<![a-z])[a-z](?::|%3A)(?:[\\/]|%5C|%2F)'
                           r'|(?<==)(?:~|%7E|file(?::|%3A))(?:/|%2F)'
                           r'|(?<=[=,;()])(?:/|%2F)(?:home|Users)(?:/|%2F)')
_FILE = re.compile(rf'(?i)(?P<web>{_WEB}|{_HOST})'
                   r'|(?<=[^\s/<])/[^\s/\\<>"|]{0,128}\.[0-9]?[a-z][a-z0-9]{0,7}(?![\w-])')
_PARAMETER = re.compile(r'[^\s&#;<>"\']*')
_END_OF_LINE = re.compile(f'[{_LINE}]')
_STOP = re.compile(rf'[{_LINE}<>"`|\u201c\u201d\u00ab\u00bb]')  # no name goes on behind one of these
_SPACE, _GOES_ON = re.compile(r'\s'), re.compile(r'[\w\\/~]|\.{1,2}[\\/]')  # behind a closing quote
# A word up to a quote that can open a name, see `_Line.word`. The second one is for paths with `/`: `a\ b/c`.
_WORD = re.compile(rf'''(?:[^ \t<>"'{_LINE}]|(?<![\\/])')*+''')
_SLASH_WORD = re.compile(rf'''(?:\\[ ](?=\S)|[^ \t<>"'{_LINE}]|(?<![\\/])')*+''')
_NAME_IN_QUOTES = re.compile(_QUOTED)
_AMBIGUOUS = re.compile(rf'(?i){_REGISTRY}|(?<=[\\/]){_QUOTED}')


@cache
def _reading(wide: bool, pattern: re.Pattern) -> re.Pattern:
    """Two things are ambiguous. A quote behind a separator opens a name of the path, or it closes the quotes
    around the path. A registry key ends where a path is joined to it, or that is a part of the key. A wrong
    guess moves the start of the paths behind it. So a text that is `_AMBIGUOUS` is read twice, `wide` with
    the first meanings and with the second ones, and what either reading finds goes. In any other text the
    second ones are the only ones."""
    return pattern if wide else re.compile(
        pattern.pattern.replace(_QUOTED, '(?!)').replace(_NOT_IN_NAMES, r"(?<!\w['\u2019])"))


_LEAD = re.compile(r'[ \t]{0,4}')  # of `C:\ Contoso\x`, see `_NEAR`
_SPACES = re.compile(r'[ \t]+(?![\\/](?:[ \t]|\Z))(?=[^\s<>"\\/]*+[\\/])')
# The word right before the next path or address: ` Lee` of `C:\Users\Ann Lee;D:\x`.
_GLUED = re.compile(r'''[ \t]+[^\s<>"'\\/]*\w(?=[^\s\w<>"'\\/]*\Z)''')
_LAST = re.compile(r'(?s).*(?:(?<![ \t])[\\/]|[\\/](?![ \t]|\Z))')  # not one that stands alone, as in `1 / 2`
_COUNTS = re.compile(rf'(?<![ \t])[\\/]|[\\/](?![ \t]|{_STOP.pattern}|\Z)')  # a separator that `_LAST` finds


def _sentence_end(escape: str, stop: str = r'\.') -> str:
    # Behind a dash or two a letter can be a switch: `-I/srv/x`, `--out=/srv/x`.
    mark = (rf'{escape}[nrt]|{escape}{_MARK_CODE}|\\(?:\\\\)?["\']|-++(?![a-z/~$%.!])'
            r'|-{3,}+(?=[a-z][\w-]{0,64}+(?![/=:~$%.!]))|[^\w\\/~$%.!-]')
    return (rf'{stop}(?:{escape}r)?{escape}(?-i:[nr]|t(?![a-z0-9_.-]))(?:{mark})*+'
            rf'(?=\w|{escape}{_LETTER_CODE}|\Z)'
            rf"(?!{_FORMS['encoded'][1]}|{_FORMS['scp'][1]}|{_DRIVE}[\w.$~-])(?:{escape}{_LETTER_CODE})?")


def _word_alone(escape: str) -> str:
    return (rf'(?:{escape}(?-i:[nr])(?=\\)){{0,8}}+{escape}(?-i:[nr]|t(?![a-z0-9_.-]))'
            rf'[\w$.~-]{{1,64}}+(?:(?={escape}(?-i:[nrt]))|(?:{escape}{_CODED}\w{{0,64}}+){{1,16}}+)')


# `password='x'.\nCheck it` of JSON: a full stop, a line break and a word that is no root, also behind a
# bracket, a list mark or a row of dashes; or nothing more. A tab counts only without a small letter behind it
# (`.\temp`). With a single backslash that starts no escape on the same line, as in `.\notes\Ann`, the text is
# not escaped and `.\` is a root. Without a full stop a registry key counts, `password='x'\nHKLM\\a`, and a
# word up to the next escape, which is no folder of a rooted path: `password='x'\nretry\nfailed`,
# `\nPr\u00fcfe`. Escaped twice, `\\nas01/x` is a server.
_SENTENCE_END = re.compile(rf"(?i){_sentence_end(r'\\')}|{_sentence_end(r'\\\\')}"
                           rf'|\\[nrt](?=(?:{_HIVE_IN_KEY})\\)'
                           rf"|{_word_alone(r'\\')}"
                           rf"|(?P<twice>(?<![\"'])(?!\.?\\\\[\w$.~-]{{1,64}}+/)"
                           rf"(?:{_word_alone(r'\\\\')}|{_sentence_end(r'\\\\', '')}))")
# The same in a value without quotes, which takes the next word as well: `password=x1!.\nThe`,
# `password=x1\\nThe`. Not at its start, where a path can be the value: `token: \\nas01\x`.
_BREAK_IN_VALUE = re.compile(r'(?<=[^\s=:\\])(\.?)\\{1,2}[nrt]')
_NO_ESCAPE, _NO_ESCAPE_TWICE = (  # in text that was escaped once, twice
    re.compile(rf'(?i)(?<!\\)(?:\\{{{2 * count}}})*+\\{{{count}}}(?!{_CODE}|["\'/\\])') for count in (1, 2))
_ONCE = re.compile(r'(?<!\\)(?:\\\\)*+\\(?!["\'\\])')  # an escape that no text holds that was escaped twice
_POSITION = re.compile(r'(?::[0-9]{1,7}){1,3}\Z')
_CLOSERS = {'"': '"', '`': '`', '<': '>', '\u201c': '\u201d', '\u00ab': '\u00bb',
            "'": "['\u2019](?!\\w)", '\u2018': "['\u2019](?!\\w)"}
_BRACKETS = {')': '(', ']': '[', '}': '{'}
_RUN, _SEPARATOR = re.compile(r'\\{0,64}'), re.compile(rf'(?i)/|\\{{1,8}}(?!{_SHORT})')


class _Ahead:
    """The first match at or after a position. Remembered, so that many paths on one line scan it only once."""

    def __init__(self, pattern: re.Pattern, text: str):
        self.pattern, self.text, self.asked, self.found = pattern, text, 0, -1

    def __call__(self, position: int) -> int:
        if not self.asked <= position <= self.found:
            match = self.pattern.search(self.text, position)
            while match and match.groupdict().get('web'):
                match = self.pattern.search(self.text, match.end())
            self.asked, self.found = position, match.start() if match else len(self.text)
        return self.found


class _Line:
    """What lies ahead on the line of a path."""

    def __init__(self, text: str, wide: bool):
        self.text, self.wide, self.begin, self.escaped = text, wide, 0, 0
        self.end, self.stop = _Ahead(_END_OF_LINE, text), _Ahead(_STOP, text)
        self.cut, self.file = _Ahead(_reading(wide, _CUT), text), _Ahead(_FILE, text)
        self.web, self.login = _Ahead(_WEB_END, text), _Ahead(_LOGIN_END, text)
        self.no_escape, self.no_escape_twice = _Ahead(_NO_ESCAPE, text), _Ahead(_NO_ESCAPE_TWICE, text)
        self.once = _Ahead(_ONCE, text)
        self.local, self.counts = _Ahead(_LOCAL_IN_WEB, text), _Ahead(_COUNTS, text)
        self.closers = {opener: _Ahead(re.compile(closer), text) for opener, closer in _CLOSERS.items()}
        self.behind_names: dict[tuple[int, int, int], int] = {}
        self.last_name = -1, 0  # its end and its level
        self.before = {'"': 0, "'": 0}  # the backslashes that escape the last quote in front of the path

    def start(self, begin: int) -> None:
        """The path to look at. `escaped` backslashes escape the quote directly in front of it."""
        for quote in self.before:
            if (last := self.text.rfind(quote, self.begin, begin)) >= 0:
                self.before[quote] = self.backslashes(last)
        self.begin, self.last_name = begin, (-1, 0)
        self.escaped = self.backslashes(begin - 1) if self.text[begin - 1:begin] in ('"', "'") else 0

    def backslashes(self, at: int) -> int:
        """How many stand before `at`, up to 8."""
        before = self.text[max(at - 8, 0):at]
        return len(before) - len(before.rstrip('\\'))

    def break_before(self, at: int) -> int:
        """The backslashes of the escape of a line break or a tab that ends at `at`, else 0. In front of them
        can stand the separator that ends a key: `HKLM\\\\a\\\\\\n`."""
        count = self.backslashes(at - 1) if self.text[at - 1:at] in ('n', 'r', 't') else 0
        return {1: 1, 2: 2, 3: 1, 4: 4, 6: 2}.get(count, 0)

    def is_escaped(self, at: int, between: int) -> bool:
        """Whether the text was escaped once or twice: a key has two or four backslashes `between` two names,
        and on the rest of the line half as many always start an escape."""
        ahead = {2: self.no_escape, 4: self.no_escape_twice}.get(between)
        return ahead is not None and ahead(at) >= self.end(at)

    def goes_on(self, begin: int, body: int) -> int:
        """Where the text goes on behind a hidden value or a line break in one at `begin`, when the root there
        up to `body` is none, else 0."""
        found, stop = _SENTENCE_END.match(self.text, begin), min(self.end(body), self.cut(body + 1))
        return found.end() if found and self.no_escape(begin) >= stop and (
            not found['twice'] or self.once(begin) >= stop) else 0

    def levels(self, begin: int, at: int, backslashes: str) -> list[tuple[int, bool]]:
        """How many backslashes separate two names of the key on this line whose root ends in `backslashes` at
        `at`, and whether that text was escaped. Behind a root alone they can escape a line break or a quote
        (`cd HKLM:\\n`, `\\'HKLM\\'\\n`), and a separator would have more. Then this is the second level."""
        between, count, behind = _between(backslashes), len(backslashes), self.text[at:at + 1]
        levels = [(between, self.is_escaped(begin, between))]
        more = 2 * count if behind in ('n', 'r', 't') else count + 1 if behind in ('"', "'") else 0
        if more != between and self.is_escaped(begin, more) and (
                more == 2 or self.once(begin) >= self.end(begin)):
            levels.append((more, True))
        return levels

    def level(self, at: int) -> int:
        """How often the text was escaped, as the last separator before the quote at `at` tells. A `/` does
        not tell. Then it is a guess, below 0: as often as the last quote in front of the path."""
        own = self.backslashes(at)
        first = max(self.begin, at - own - 512)  # a name is not as long
        before = max(self.text.rfind(separator, first, at - own) for separator in '\\/')
        end, level = self.last_name
        if before < end <= at:
            return level  # `\\"a b\"\\\"c d\"`: the last one escapes a quote
        if before >= 0 and self.text[before] == '/':
            return -self.before[self.text[at]].bit_length()
        count = self.backslashes(before + 1) if before >= 0 else own
        if before >= 0 and before + 1 - count <= self.begin and count > 1:
            count //= 2  # of `\\\\server`
        # Directly behind an escaped quote the text was escaped, whatever the path looks like.
        return max(count.bit_length() - 1, self.escaped.bit_length() if count < 2 or before < 0 else 0)

    def name(self, at: int, end: int | None = None) -> int:
        """The end of the name in quotes that opens at `at`, else -1. In escaped text a quote can close those
        around the path, and the next one ends the text: `"open \\"C:\\\\a.dll\\". It failed."`. Such a quote
        has only the backslashes that escape it: 1, 3 or 7."""
        found = self.wide and (_NAME_IN_QUOTES.match(self.text, at) if end is None else
                               _NAME_IN_QUOTES.match(self.text, at, end))
        if not found:
            return -1
        own, level = self.backslashes(at), self.level(at)
        if own % 2 and own.bit_length() <= abs(level) and self.text[at - own - 1] != '/' and not (
                level < 0 and _SEPARATOR.match(self.text, found.end())):  # `\"D:/a\"b c"\x\"`
            return -1
        self.last_name = found.end(), level
        return found.end()

    def word(self, pattern: re.Pattern, at: int, cut: int) -> tuple[int, int]:
        """The end of the word at `at`, and of the last name in quotes in it, else -1."""
        last = -1
        while True:
            at = pattern.match(self.text, at, cut).end()
            quote = self.text[at:at + 1] if at < cut else ''
            if quote in ('"', "'") and (end := self.name(at, cut)) > 0:
                at = last = end
            elif quote == "'":
                at += 1
            else:
                return at, last

    def closing(self, begin: int, last: bool) -> int:
        """The closing quote of a path that starts right behind an opening one, else -1. A single quote is an
        apostrophe too (`'C:\\Smiths' Bakery'`): with `last` the last one of the line counts, so that no
        part of the name can stay."""
        opener = self.text[begin - 1:begin]
        if opener not in self.closers or not opener:
            return -1
        end, found = self.end(begin), self.closers[opener](begin)
        passed = []  # the quotes before each name in quotes: the paths between them need not walk again
        while self.wide and found < end and self.text[found] in self.before and self.text[found - 1] in '\\/':
            place = found, self.level(found), self.escaped
            if place in self.behind_names:
                found = self.behind_names[place]
                break
            name = self.name(found)
            if name < 0:
                break
            passed.append(place)
            found = self.closers[opener](name)
        self.behind_names.update(dict.fromkeys(passed, found))
        if found >= end:
            return -1
        if last and opener in "'\u2018":
            found = [m.start() for m in self.closers[opener].pattern.finditer(self.text, found, end)][-1]
        return max(begin, found - min(self.escaped, self.backslashes(found)))


def _trimmed(text: str, start: int, end: int) -> int:
    """Leave the punctuation of the sentence: `(C:\\Program Files (x86)).` loses `).`, not the balanced bracket."""
    counts = {closer: text.count(closer, start, end) - text.count(opener, start, end)
              for closer, opener in _BRACKETS.items()}
    while end > start:
        last = text[end - 1]
        if counts.get(last, 0) > 0:
            counts[last] -= 1
        elif last not in '.,;:!?*|`\'\u2019\u2018\u201d\u00bb' and not last.isspace():
            break
        end -= 1
    return end


def _local_end(text: str, begin: int, body: int, line: _Line) -> int:
    """The first space after the last separator, and after each next word that holds one."""
    cut = max(line.cut(body + 1), body + 1)
    word = _SLASH_WORD if '/' in text[begin:body] else _WORD
    end, name = line.word(word, _LEAD.match(text, body).end(), cut)
    at = end
    while line.counts(at) < (stop := min(line.stop(at), cut)) and (last := _LAST.match(text, at, stop)):
        end, name = line.word(word, last.end(), cut)
        if name < 0:
            break
        at = name  # a stop inside a name in quotes does not count
    while spaces := _SPACES.match(text, end, cut):
        end, name = line.word(word, spaces.end(), cut)
    if cut < len(text) and (glued := _GLUED.match(text, end, cut)):
        return glued.end()
    if text[end - 1] != "'" or name != end:
        end = _trimmed(text, body, end)  # else the quote belongs to the last name
    position = _POSITION.search(text, max(body, end - 24), end)
    return position.start() if position else end


def _between(backslashes: str) -> int:
    """How many separate two names, from those behind the root of a key. An escape adds half as many:
    `HKLM\\\\\\u00dcber`."""
    count = len(backslashes)
    return {3: 2, 6: 4}.get(count, count)


def _is_server(text: str, at: int, backslashes: str, between: int) -> bool:
    """`\\\\server` in a key that has `between` backslashes between two names. Twice as many behind a name are
    the separator of the key and the first one of a `\\name`: `SERIALCOMM\\\\Device\\Serial0`."""
    count = len(backslashes)
    return count > between and (count != 2 * between or text[at - 1] in _JOINTS)


def _is_escape(text: str, at: int, between: int, escaped: bool) -> bool:
    """In `escaped` text an escape has half of the backslashes of a separator: `Foo\\\\\\nbar` has both. With
    a separator behind the word it is a path after all (`\\\\nas01\\share`), with a line break it is none."""
    count = _RUN.match(text, at).end() - at
    word = _ESCAPED_WORD.match(text, at + count)
    if 2 * (count % between) != between or not word:
        return False
    if count > between and text[at + count] in 'uUx':  # a letter: `HKLM\\\\Software\\\\\\u00dcber`
        return True
    behind = _RUN.match(text, word.end()).end()
    more, last = behind - word.end(), text[behind:behind + 1]
    return (not more or more in (1, between - 1) and last in ('"', "'")
            or last in ('n', 'r', 't') and (count > between and 2 * (more % between) == between
                                            or 2 * more == between and escaped))


def _starts_line(text: str, at: int, end: int, line: _Line) -> bool:
    """`\\\\server` or `\\Users\\` directly behind the escape of a line break or a tab, escaped as often."""
    escape, count = line.break_before(at), end - at
    return escape > 0 and (count == 4 * escape or count == 2 * escape and _HOME.match(text, end) is not None)


def _stands_alone(text: str, found: re.Match, between: int, escaped: bool, line: _Line) -> int:
    """The end of the escape of a line break or a tab directly behind a root without a name or a switch, else
    0: `HKLM\\\\a\\n$items\\nThe`, `HKLM\\\\a=%TEMP%\\nThe`, `HKLM\\\\a\\n/GS\\nThe`."""
    at = found.start()
    switch = _SWITCH_ALONE.match(text, at)
    alone = switch or (_ALONE.match(text, at) if text[at] in '$~.%!/' else None)
    if not alone or not switch and text[found.end():alone.start('run')].strip('\\/.'):
        return 0
    run = len(alone['run'])
    if run not in (1, between - 1) if switch and switch['quote'] else 2 * (run % between) != between:
        return 0
    return alone.end() if escaped or line.break_before(at) else 0


def _joined(text: str, begin: int, end: int, line: _Line) -> re.Match | None:
    """The first path in the registry key or object name at `begin` or in a key that is joined to it, or the
    first web address there that has a path in it."""
    head = _KEY_HEAD.match(text, begin)
    at, levels = head.end(), line.levels(begin, head.end(), head[1])
    for place in _MAY_START.finditer(text, at, end):
        start = place.start()
        if not at <= start < end:
            continue
        key, found = _NEXT_KEY.match(text, start), None
        if not key or _is_server(text, start, key['before'] or '', levels[0][0]):
            found = _IN_KEY.match(text, start)
            # `https://h/x,HKLM:\y`: the root of a key inside that of a path or in what an escape run holds
            # (`\x0d\x0aHKLM:\y`) is no part of it
            key = found and _NEXT_KEY.search(text, start, found.end() + 2)
        web = found and found.lastgroup == 'web'
        if web and _LOCAL_IN_WEB.search(text, start, key.start() if key else found.end() + 1):
            return found
        if key:
            key = _NEXT_KEY.match(text, key.start())
            at, levels = key.end(), line.levels(begin, key.end(), key['between'])
        elif web or found and found.lastgroup in ('codes', 'escape'):
            at = found.end()
        elif any(_is_escape(text, start + (text[start] == '.' and text[start - 1] not in '=:,;([{'), *level)
                 for level in levels):
            continue  # `'HKLM\\\\\\\\a'\\\\nbar`, and behind a full stop: `'HKLM\\\\a'.\nbar`
        elif found and (alone := max(_stands_alone(text, found, *level, line) for level in levels)):
            at = alone
        elif found and (found.lastgroup not in ('line', 'server')
                        or _is_server(text, start, found[found.lastgroup], levels[0][0])
                        or found.lastgroup == 'line' and _starts_line(text, start, found.end(), line)):
            return found
    return None


def _spans(text: str, strict: bool, wide: bool,
           ends: Collection[int] = frozenset()) -> Iterator[tuple[int, int, int, str]]:
    """Begin, end of the root, end and kind of each path in one reading (see `_reading`). At one of `ends` a
    sentence or a line can end, see `_SENTENCE_END`."""
    if '\\' not in text and '/' not in text and '%' not in text:
        return
    start, line = _reading(wide, _START[strict]), _Line(text, wide)
    at = 0
    while match := start.search(text, at):
        begin, body = match.span()
        kind = match.lastgroup
        if kind == 'login':
            if _IS_WEB.match(text, begin) and line.local(body) >= line.login(body):
                at = max(_trimmed(text, body, line.login(body)), body)
                yield begin, body, at, kind
                continue
        elif kind == 'web':
            end = min(line.web(body), body + _LONGEST)
            if line.local(begin) >= end:
                at = end
                continue
            local = _LOCAL_IN_WEB.match(text, line.local(begin))
            begin, body = local.span()
            if '%' in local.group() and not strict:  # an encoded path is one parameter of the address
                at = _PARAMETER.match(text, body).end()
                yield begin, body, at, kind
                continue
        elif kind == 'registry':
            found = _joined(text, begin, body, line) if wide else None
            if not found or found.lastgroup == 'web':  # the address has its own rule
                at = found.start() if found else body
                continue
            begin, body = found.span()
        elif kind == 'escape':
            at = body
            continue
        elif kind == 'flag':
            begin, body = body, _BEHIND_FLAG.match(text, body).end()
        elif kind == 'slashes' and line.file(begin) >= line.end(begin):
            at = begin + 1  # not behind it: a root can start inside, as in `($HOME/x`
            continue
        elif begin in ends and (behind := line.goes_on(begin, body)):
            at = behind
            continue
        line.start(begin)
        if text[body:body + 1] in ('"', "'") and wide and line.name(body) < 0:
            at = begin + 1  # not a name: `\"C:\\\". It is full."`
            continue
        at = line.closing(begin, strict)
        if at < body:  # none, or one inside the root: `'Contoso' as legal\\x`
            at = max(line.end(body) if strict else _local_end(text, begin, body, line), body)
        yield begin, body, at, kind


Path = tuple[int, int, str]  # begin, end, what stands for it


def _merged(paths: list[Path]) -> list[Path]:
    """In order and without overlaps. What stands for a path stands for those that begin inside it as well."""
    merged: list[Path] = []
    for begin, end, shown in sorted(paths, key=lambda path: path[0]):
        if merged and begin < merged[-1][1]:
            merged[-1] = merged[-1][0], max(end, merged[-1][1]), merged[-1][2]
        else:
            merged.append((begin, end, shown))
    return merged


def _behind_values(source: str, left: Pieces, known: list[Path], strict: bool, marker: str) -> Iterator[Path]:
    """The paths of `source` that the text without credentials does not show, because a hidden value holds the
    root or stands beside it: the rest of each in that text. `left` is what that text holds of `source`,
    `known` are the paths that it shows."""
    origins, begins = [origin for _, origin, _ in left], [begin for begin, _, _ in known]

    def find(at: int) -> tuple[int, int]:
        """The place of a character of `source`. Of a hidden one the first place behind the value, and the
        origin of that."""
        index = bisect_right(origins, at) - 1
        if index >= 0 and at - origins[index] < left[index][2]:
            return left[index][0] + at - origins[index], at
        return left[index + 1][:2]

    def covered(place: int, at: int) -> str:
        """What stands for the known path that begins up to `at` and holds `place`."""
        index = bisect_right(begins, at) - 1
        return known[index][2] if index >= 0 and known[index][1] > place else ''
    ends = set()  # behind each value and in one; `share` takes the line
    if not strict:
        ends.update(origins, *(found.span(1) for found in _BREAK_IN_VALUE.finditer(source)
                               if find(found.start())[1] > found.start()))
        ends.discard(0)
    for begin, root, end, kind in _spans(source, strict, _AMBIGUOUS.search(source) is not None, ends):
        place, origin = find(begin)
        separator, behind = find(root - 1)
        if behind >= root:  # the value holds the last separator of the root, and it ends at `behind`
            place, origin = separator, behind
        elif origin > begin and _SPACE.search(source, origin, root):
            continue  # `password=x as legal\y`: that text shows `legal\`
        last, shown = find(end - 1)
        if origin > begin:
            quote = source[origin - 1]
            closed = (quote in '"\'' and not _GOES_ON.match(source, origin)  # the value ends with its quotes,
                      and source.rfind(quote, 0, origin - 1) < root)         # and the path in them as well
            if end > origin and not closed and covered(place, place) != LOGIN_MARKER:
                yield place, last + (shown == end - 1), ''  # the marker of the value stands before it
        elif kind not in _SHARE_ROOTS and not covered(place, separator):
            yield place, last + (shown == end - 1), marker


def redact_paths(text: str, marker: str = MARKER, *, strict: bool = False,
                 credentials: tuple[str, Pieces] | None = None) -> str:
    """`text` with `marker` for every local path and `LOGIN_MARKER` for an address that held a credential.

    `strict` is for a report that leaves the analyst's hands: an unquoted path takes the rest of its line, and
    relative paths with separators (`Contoso\\case\\x.dll`, `src/net/x.c`) go as well.

    `credentials` is the text before `diagnostics.hide_credentials` and what that function left of it. A
    hidden value is one word, which can be the start of a path (`token: C:\\Users\\Ann Lee\\x`). The rest of
    such a path goes as well. This only ever adds to what goes: a path that `text` shows is found
    there."""
    paths = _merged([(begin, end, LOGIN_MARKER if kind == 'login' else marker)
                     for wide in ((True, False) if _AMBIGUOUS.search(text) else (False,))
                     for begin, _, end, kind in _spans(text, strict, wide)])
    if credentials:
        paths = _merged(paths + list(_behind_values(*credentials, paths, strict, marker)))
    out: list[str] = []
    done = 0
    for begin, end, shown in paths:
        out += text[done:begin], shown
        done = end
    return ''.join(out) + text[done:] if out else text


def rewrite_addresses(text: str, rewrite) -> str:
    """`text` with `rewrite(address)` in place of every web address; the punctuation after one stays outside."""
    if '/' not in text:
        return text

    def replace(match: re.Match) -> str:
        end = _trimmed(text, match.start(), match.end())
        return rewrite(text[match.start():end]) + text[end:match.end()]
    return _ADDRESS.sub(replace, text)
