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

Linear on any input: repeats are bounded or possessive, and what is searched ahead is remembered."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterator
from functools import cache

MARKER = '[PATH REDACTED]'
LOGIN_MARKER = '[CREDENTIAL URL REDACTED]'

Pieces = list[tuple[int, int, int]]  # see `diagnostics.hide_credentials`

_LINE = '\\n\\r\\x0b\\x0c\\x1c-\\x1e\\x85\\u2028\\u2029'
_OPEN = r'(?![`\u2018\u2019\u201c\u201d\u00ab\u00bb](?!\w))'  # `C:\` in quotes has no name behind it
# Quotes around one name of a path, directly behind a separator: `"Contoso Ltd"` of `C:\"Contoso Ltd"\x`. A
# closing quote with backslashes before it can be an escaped quote of the text (`(\"word\")`, `%s:\"%s\"\n`).
# Then those before the opening quote belong to it as well, and a separator needs at least one more of them,
# or a `/` before them: `C:\\Users\\\"Ann Lee\"`, `/home/\"Ann Lee\"`.
def _quoted(quote: str) -> Iterator[str]:
    name = rf'{quote}[\w.$~%(][^{quote}{_LINE}]{{0,254}}'
    yield rf'{name}(?<!\\){quote}(?=[\s,;:.)\]}}&|<>\\/]|\Z)'
    for count, more in ((1, 2), (3, 4)):  # escaped once, twice
        yield (rf'(?:(?<=\\{{{more}}})|(?<=/\\{{{count}}})){name}(?<=\\{{{count}}})(?<!\\{{{more}}}){quote}'
               r'(?=[\s,;:.)\]}&|<>\\/"]|\Z)')


_QUOTED = '(?:' + '|'.join((*_quoted('"'), *_quoted("'"))) + ')'
# A root counts only when a name follows it: `C:\ is the drive` stays.
_NEXT = rf'(?:{_OPEN}(?=[^\s<>"\'\\/])|(?={_QUOTED}))'
_NEAR = rf'{_OPEN}(?=[^\s<>"\'\\/]|[ \t]{{1,4}}[^\s<>"\'\\/]{{1,255}}[\\/])'  # `C:\ Contoso\x`
_NEAR_DRIVE = rf'(?:{_NEAR}|(?={_QUOTED}))'  # not behind `\\` alone: `\\"word\\"` is escaped twice
# After a slash, which prose uses too: a letter or a digit before the next space, not `n /= 2`, `../..`, and no
# quote directly behind it (`a`/`b`).
_NAME = r'(?![`\u2018\u2019\u201c\u201d\u00ab\u00bb])(?=[^\s\w<>"\']{0,8}\w)'
_WEB = r'''(?:h(?:tt|xx)ps?|(?<![a-z])(?:ftps?|wss?|git))(?:\[:\]|:)//[^\s<>"'`|\\\u201c\u201d]{0,8192}'''
_HOST = (r'(?<![\w.@\\/%-])(?:[a-z0-9-]{1,63}\.){1,8}(?:com|org|net|io|gov|mil|edu|int|dev|app|info|eu|uk|de|fr|nl|ch|at|us|ca|au|jp|cn|ru'
         r'''|in|br|it|es|pl|se|no|example|invalid|test)(?::[0-9]{1,5})?/(?!/)[^\s<>"'`|\\\u201c\u201d]{0,8192}''')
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
# nothing glued to it. `\\10.0.0.5\x` and `\\a-server` are no escapes.
_CODED = r'(?:x[0-9a-f]{2}|u[0-9a-f]{4}|(?-i:U)[0-9a-f]{8})'
_SHORT = r'(?:[0-7]{1,3}|[abefnrtv])(?![\w$-]|\.\w)'
_BEHIND_ESCAPE = r'[^\s\\/]{0,64}+'
_ESCAPE = rf'\\{{1,2}}(?:{_CODED}|{_SHORT}){_BEHIND_ESCAPE}'
_ESCAPES = (rf'(?:(?:{_ESCAPE}){{2,32}}+(?!\\)|(?:{_ESCAPE}){{32}}'
            rf'|\\{{1,2}}(?:{_CODED}(?![\w$-]|\.\w)|{_SHORT})(?!\\))')
# In a registry key also before an escaped quote (`\\x41\"`), and only up to what is joined to the run.
_ESCAPES_IN_KEY = (_ESCAPES.replace(r'(?!\\)', r'(?!\\(?!["\']))')
                   .replace(_BEHIND_ESCAPE, r'[\w.$-]{0,64}+'))
# Command switches of the Microsoft tools. Closed, because every other `/word` can be a folder.
_SWITCH = (r'(?:[a-z?](?![.:])|(?:o[12dxtisy]|w(?:[0-4x]|all)|[fg][a-z]|mdd?|mtd?|ldd?|z[i7]|eh[a-z]{1,3}|nologo'
           r'|sdl)-?'
           r'|(?:fp|guard|dynamicbase|nxcompat|integritycheck|safeseh|highentropyva|cetcompat|ltcg|opt|debug|release'
           r'|optimize|analyze|permissive|brepro|qspectre|kernel)(?::[\w,]{1,32}|-)?)'
           r'(?="|[,;:.)\]}\'`|]{0,4}(?:\s|\Z))')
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
# The `d:` of `\Driver\e1d:\Device\x` or of `HKLM\x=%d:HKLM\y` ends a name or a format and is no drive.
_NO_DRIVE = (rf'(?!(?<=[0-9%])[a-z]:(?:\\+{_OBJECT}\\|{_ESCAPES_IN_KEY}'
             rf'|(?:{_HIVE}|{_ACCOUNT})\\))')
# Directly behind an escape a word can start: `HKLM\\a\nHKLM\\b`, `HKLM\\a=\x0d\x0ahttps://h/x`.
_CODES = ('(?-i:[abefnrtv])', '[0-7]', '[0-7]{2}', '[0-7]{3}', '(?-i:x)[0-9a-f]{2}', '(?-i:u)[0-9a-f]{4}',
          '(?-i:U)[0-9a-f]{8}')
_BEHIND_CODE, _CODE = '|'.join(rf'(?<=\\{code})' for code in _CODES), f'(?:{"|".join(reversed(_CODES))})'


def _behind_codes(pattern: str) -> str:
    """`pattern` of a key or an address, which can start there as well."""
    for start in (r'\b', '(?<![a-z])', r'(?<![\w.@\\/%-])'):
        pattern = pattern.replace(start, f'(?:{start}|{_BEHIND_CODE})', 1)
    return pattern


_WEB_IN_KEY, _HIVE_IN_KEY = f'{_behind_codes(_WEB)}|{_behind_codes(_HOST)}', _behind_codes(_HIVE)
_CODES_BEFORE = (rf'(?:\\{{1,8}}{_CODE}){{1,16}}'
                 rf'(?=(?:{_HIVE_IN_KEY}|\\+{_OBJECT}|{_ACCOUNT})\\|{_WEB_IN_KEY})')
_IN_KEY = re.compile('(?i)' + '|'.join([
    f'(?P<codes>(?:(?<![=:,;([{{])[.])?{_CODES_BEFORE})',  # `HKLM\\a.\nHKLM\\b`: the end of a sentence
    f'(?P<web>{_WEB_IN_KEY})', rf'\\\?\?\\{_NEAR}', rf'(?<!\\)(?P<server>\\{{3,}}+){_NEAR}',
    rf"(?<=\\)(?:{_FORMS['env'][1]}|{_FORMS['home'][1]})", rf'{_JOINT}(?P<escape>{_ESCAPES_IN_KEY})',
    *((_JOINT if name in ('unc', 'rooted') else _NO_DRIVE * (name in ('drive', 'relative')) + before) + form
      for name, (before, form) in _FORMS.items() if name not in ('glued', 'tag'))]))
_KEY_HEAD = re.compile(r'[^\\]*(\\+)')
# The root of a key that is joined to another one: `HKLM:\a,HKLM:\b`, `\Registry\a;\Registry\b`.
_NEXT_KEY = re.compile(rf'(?i)(?:{_HIVE_IN_KEY}|(?<!\\)(?P<before>\\+){_OBJECT})(?P<between>\\+)')
# Where a root of `_IN_KEY` can be, to try only there.
_MAY_START = re.compile(rf'(?<![A-Za-z])|(?=\W)|(?=[A-Z]:)|(?i:{_BEHIND_CODE})')
# Behind the backslashes of `a\\\nb`. With one more separator (`\\nas01\share`) it is a server after all.
_ENDS_IN_ESCAPE = re.compile(rf'(?i)(?:{_CODE}\\{{1,8}}){{0,16}}{_CODE}[\w.$-]{{0,64}}+(?!\\(?!["\']))')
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
_FIRST = {'login': _LOGIN, 'web': f'{_WEB}|{_HOST}', 'registry': _REGISTRY, 'escape': _ESCAPES, 'flag': _FLAG}
_START = {False: _compile(_FIRST, _ROOTS), True: _compile(_FIRST, {**_ROOTS, **_SHARE_ROOTS})}
_NOT_IN_NAMES = r'''(?<![\w.)!&+-]["'\u2019])(?<![\w.)!&+-]\\["'])'''  # `\d` of `C:\"a b"\d` starts nothing
# Where a local path ends at the latest: the next thing with a start of its own. A host name without a scheme
# does not count, because `Contoso Acme.com/x` is a folder name as well.
_CUT = re.compile(r'(?i)(?<![^\s"\'`(\[{<>=:,;|\u2018\u2019\u201c\u201d\u00ab\u00bb])'
                  r'(?<![\\/][a-z]:)' + _NOT_IN_NAMES + '(?:'
                  + '|'.join([_LOGIN, _WEB, r'www\.', _REGISTRY, _ESCAPES,
                              *(rf'(?<!:){form}' if name == 'rooted' else form
                                for name, form in _ROOTS.items() if name != 'glued')]) + ')')
_WHOLE_WEB = re.compile(r'(?i)(?:h(?:tt|xx)ps?|ftps?|wss?|git)://[^\s<>"\']*')
_LOCAL_IN_WEB = re.compile(r'(?i)(?<![a-z])[a-z](?::|%3A)(?:[\\/]|%5C|%2F)'
                           r'|(?<==)(?:~|%7E|file(?::|%3A))(?:/|%2F)'
                           r'|(?<=[=,;()])(?:/|%2F)(?:home|Users)(?:/|%2F)')
_FILE = re.compile(rf'(?i)(?P<web>{_WEB}|{_HOST})'
                   r'|(?<=[^\s/<])/[^\s/\\<>"|]{0,128}\.[0-9]?[a-z][a-z0-9]{0,7}(?![\w-])')
_PARAMETER = re.compile(r'[^\s&#;<>"\']*')
_END_OF_LINE = re.compile(f'[{_LINE}]')
_STOP = re.compile(rf'[{_LINE}<>"`|\u201c\u201d\u00ab\u00bb]')  # no name goes on behind one of these
_SPACE, _GOES_ON = re.compile(r'\s'), re.compile(r'[\w\\/~]|\.{1,2}[\\/]')  # behind a closing quote
_WORD = re.compile(rf'(?:(?<=[\\/]){_QUOTED}|[^ \t<>"{_LINE}])*+')
_SLASH_WORD = re.compile(rf'(?:(?<=[\\/]){_QUOTED}|\\[ ](?=\S)|[^ \t<>"{_LINE}])*+')  # `a\ b/c`
_NAME_IN_QUOTES = re.compile(rf'(?<=[\\/]){_QUOTED}')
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
_POSITION = re.compile(r'(?::[0-9]{1,7}){1,3}\Z')
_CLOSERS = {'"': '"', '`': '`', '<': '>', '\u201c': '\u201d', '\u00ab': '\u00bb',
            "'": "['\u2019](?!\\w)", '\u2018': "['\u2019](?!\\w)"}
_PAIRS = {')': '(', ']': '[', '}': '{'}
_RUN = re.compile(r'\\{0,64}')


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
        self.text, self.wide = text, wide
        self.name, self.word = _reading(wide, _NAME_IN_QUOTES), _reading(wide, _WORD)
        self.slash_word = _reading(wide, _SLASH_WORD)
        self.end, self.stop = _Ahead(_END_OF_LINE, text), _Ahead(_STOP, text)
        self.cut, self.file = _Ahead(_reading(wide, _CUT), text), _Ahead(_FILE, text)
        self.closers = {opener: _Ahead(re.compile(closer), text) for opener, closer in _CLOSERS.items()}
        self.behind_names: dict[int, int] = {}

    def closing(self, begin: int, last: bool) -> int:
        """The closing quote of a path that starts right behind an opening one, else -1. A single quote is an
        apostrophe too (`'C:\\Smiths' Bakery'`): with `last` the last one of the line counts, so that no
        part of the name can stay."""
        opener = self.text[begin - 1:begin]
        if opener not in self.closers or not opener:
            return -1
        end, found = self.end(begin), self.closers[opener](begin)
        passed = []  # the quotes before each name in quotes: the paths between them need not walk again
        while found < end and found not in self.behind_names and self.text[found - 1] in '\\/' and (
                name := self.name.match(self.text, found)):
            passed.append(found)
            found = self.closers[opener](name.end())
        found = self.behind_names.get(found, found)
        self.behind_names.update(dict.fromkeys(passed, found))
        if found >= end:
            return -1
        if last and opener in "'\u2018":
            found = [m.start() for m in self.closers[opener].pattern.finditer(self.text, found, end)][-1]
        escaped = self.text[begin - 2:begin - 1] == '\\' == self.text[found - 1]
        return max(begin, found - escaped)


def _trimmed(text: str, start: int, end: int) -> int:
    """Leave the punctuation of the sentence: `(C:\\Program Files (x86)).` loses `).`, not the balanced bracket."""
    counts = {closer: text.count(closer, start, end) - text.count(opener, start, end) for closer, opener in _PAIRS.items()}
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
    word = line.slash_word if '/' in text[begin:body] else line.word
    end = word.match(text, _LEAD.match(text, body).end(), cut).end()
    at = end
    while last := _LAST.match(text, at, min(line.stop(at), cut)):
        end = word.match(text, last.end(), cut).end()
        names = [name.end() for name in line.name.finditer(text, last.end() - 1, end)]
        if not names:
            break
        at = names[-1]  # a stop inside a name in quotes does not count
    while spaces := _SPACES.match(text, end, cut):
        end = word.match(text, spaces.end(), cut).end()
    if cut < len(text) and (glued := _GLUED.match(text, end, cut)):
        return glued.end()
    if not line.wide or text[end - 1] != "'" or text[body:end].count("'") % 2:
        end = _trimmed(text, body, end)  # else the quote belongs to the last name
    position = _POSITION.search(text, max(body, end - 24), end)
    return position.start() if position else end


def _is_server(text: str, at: int, backslashes: str, between: int) -> bool:
    """`\\\\server` in a key that has `between` backslashes between two names. Twice as many behind a name are
    the separator of the key and the first one of a `\\name`: `SERIALCOMM\\\\Device\\Serial0`."""
    count = len(backslashes)
    return count > between and (count != 2 * between or text[at - 1] in _JOINTS)


def _is_escape(text: str, at: int, between: int) -> bool:
    """In escaped text an escape has half of the backslashes of a separator: `Foo\\\\\\nbar` has both."""
    count = _RUN.match(text, at).end() - at
    return 2 * (count % between) == between and _ENDS_IN_ESCAPE.match(text, at + count) is not None


def _joined(text: str, begin: int, end: int) -> re.Match | None:
    """The first path in the registry key or object name at `begin` or in a key that is joined to it, or the
    first web address there that has a path in it."""
    head = _KEY_HEAD.match(text, begin)
    at, between = head.end(), len(head[1])
    for place in _MAY_START.finditer(text, at, end):
        start = place.start()
        if not at <= start < end:
            continue
        key, found = _NEXT_KEY.match(text, start), None
        if not key or _is_server(text, start, key['before'] or '', between):
            found = _IN_KEY.match(text, start)
            # `https://h/x,HKLM:\y`: the root of a key inside that of a path or in what an escape run holds
            # (`\x0d\x0aHKLM:\y`) is no part of it
            key = found and _NEXT_KEY.search(text, start, found.end() + 2)
        web = found and found.lastgroup == 'web'
        if web and _LOCAL_IN_WEB.search(text, start, key.start() if key else found.end() + 1):
            return found
        if key:
            key = _NEXT_KEY.match(text, key.start())
            at, between = key.end(), len(key['between'])
        elif web or found and found.lastgroup in ('codes', 'escape'):
            at = found.end()
        elif _is_escape(text, start + (text[start] == '.' and text[start - 1] not in '=:,;([{'), between):
            continue  # `'HKLM\\\\\\\\a'\\\\nbar`, and behind a full stop: `'HKLM\\\\a'.\nbar`
        elif found and (found.lastgroup != 'server' or _is_server(text, start, found['server'], between)):
            return found
    return None


def _spans(text: str, strict: bool, wide: bool) -> Iterator[tuple[int, int, int, str]]:
    """Begin, end of the root, end and kind of each path in one reading (see `_reading`)."""
    if '\\' not in text and '/' not in text and '%' not in text:
        return
    start, line = _reading(wide, _START[strict]), _Line(text, wide)
    at = 0
    while match := start.search(text, at):
        begin, body = match.span()
        kind = match.lastgroup
        if kind == 'login':
            address = _WHOLE_WEB.match(text, begin)
            if address and not _LOCAL_IN_WEB.search(text, body, address.end()):
                at = max(_trimmed(text, body, address.end()), body)
                yield begin, body, at, kind
                continue
        elif kind == 'web':
            local = _LOCAL_IN_WEB.search(text, begin, body + 1)  # the address ends before a backslash
            if not local:
                at = body
                continue
            begin, body = local.span()
            if '%' in local.group() and not strict:  # an encoded path is one parameter of the address
                at = _PARAMETER.match(text, body).end()
                yield begin, body, at, kind
                continue
        elif kind == 'registry':
            found = _joined(text, begin, body) if wide else None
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
    for begin, root, end, kind in _spans(source, strict, _AMBIGUOUS.search(source) is not None):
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
