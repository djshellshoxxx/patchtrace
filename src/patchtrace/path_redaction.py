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
from collections.abc import Iterator

MARKER = '[PATH REDACTED]'
LOGIN_MARKER = '[CREDENTIAL URL REDACTED]'

_LINE = '\\n\\r\\x0b\\x0c\\x1c-\\x1e\\x85\\u2028\\u2029'
_OPEN = r'(?![`\u2018\u2019\u201c\u201d\u00ab\u00bb](?!\w))'  # `C:\` in quotes has no name behind it
# Quotes around one name of a path, directly behind a separator: `"Contoso Ltd"` of `C:\"Contoso Ltd"\x`.
_QUOTED = '(?:' + '|'.join(rf'{q}[\w.$~%(][^{q}{_LINE}]{{0,254}}{q}(?=[\\/\s,;:.)]|\Z)' for q in '"\'') + ')'
# A root counts only when a name follows it: `C:\ is the drive` stays.
_NEXT = rf'(?:{_OPEN}(?=[^\s<>"\'\\/])|(?={_QUOTED}))'
_NEAR = rf'(?:{_OPEN}(?=[^\s<>"\'\\/]|[ \t]{{1,4}}[^\s<>"\'\\/]{{1,255}}[\\/])|(?={_QUOTED}))'  # `C:\ Contoso\x`
# After a slash, which prose uses too: a letter or a digit before the next space, not `n /= 2`, `../..`, and no
# quote directly behind it (`a`/`b`).
_NAME = (r'(?:(?![`\u2018\u2019\u201c\u201d\u00ab\u00bb])(?=[^\s\w<>"\']{0,8}\w)'
         rf'|(?<!["\']/)(?<!["\']//)(?={_QUOTED}))')  # not `"a"/"b"`
_WEB = r'''(?:h(?:tt|xx)ps?|(?<![a-z])(?:ftps?|wss?|git))(?:\[:\]|:)//[^\s<>"'`|\\\u201c\u201d]{0,8192}'''
_HOST = (r'(?<![\w.@\\/%-])(?:[a-z0-9-]{1,63}\.){1,8}(?:com|org|net|io|gov|mil|edu|int|dev|app|info|eu|uk|de|fr|nl|ch|at|us|ca|au|jp|cn|ru'
         r'''|in|br|it|es|pl|se|no|example|invalid|test)(?::[0-9]{1,5})?/(?!/)[^\s<>"'`|\\\u201c\u201d]{0,8192}''')
_SPACED_KEYS = (r'(?:Windows[ ](?:NT|Defender|Script[ ]Host|Error[ ]Reporting)|(?:User[ ])?Shell[ ]Folders|Control[ ]Panel|Session[ ]Manager'
                r'|Internet[ ](?:Settings|Explorer)|Image[ ]File[ ]Execution[ ]Options|Memory[ ]Management|Microsoft[ ]SDKs)')
_REGISTRY = (rf'\b(?:HK(?:LM|CU|CR|U|CC|EY_[A-Z_]{{4,24}})|Registry::[A-Z_]{{4,24}}):?'
             rf'(?:\\(?:{_SPACED_KEYS}(?=[\\\s]|$)|[^\s\\<>"|`]{{0,256}})){{1,64}}'
             r'|(?<![\w\\])\\(?:Registry|BaseNamedObjects|KernelObjects|ObjectTypes|Driver|FileSystem|Callback|Sessions|RPC[ ]Control'
             r'|Device(?!\\+(?:Harddisk|Mup|LanmanRedirector|CdRom|Floppy)))\\[^\s<>"|`]{0,1024}'
             r'|\b(?:NT[ ]AUTHORITY|NT[ ]SERVICE|BUILTIN|Window[ ]Manager)\\\w{1,64}')
_KEY_HEADS = ''.join(rf'(?<!{head})' for head in (
    'HKLM', 'HKCU', 'HKCR', 'HKCC', 'HKU', 'HKEY_LOCAL_MACHINE', 'HKEY_CURRENT_USER', 'HKEY_CLASSES_ROOT',
    'HKEY_USERS', 'HKEY_CURRENT_CONFIG', 'NT[ ]AUTHORITY', 'NT[ ]SERVICE', 'BUILTIN', 'Window[ ]Manager'))
# `\x41\x42`, `\u0041`, `\0\0`, `\r\n`: every backslash of the word starts an escape. One alone counts with
# nothing glued to it. `\\10.0.0.5\x` and `\\a-server` are no escapes.
_CODED = r'(?:x[0-9a-f]{2}|u[0-9a-f]{4}|(?-i:U)[0-9a-f]{8})'
_SHORT = r'(?:[0-7]{1,3}|[abefnrtv])(?![\w$-]|\.\w)'
_ESCAPE = rf'\\{{1,2}}(?:{_CODED}|{_SHORT})[^\s\\/]{{0,64}}+'
_ESCAPES = (rf'(?:(?:{_ESCAPE}){{2,32}}+(?!\\)|(?:{_ESCAPE}){{32}}'
            rf'|\\{{1,2}}(?:{_CODED}(?![\w$-]|\.\w)|{_SHORT})(?!\\))')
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
    'drive': (r'(?:(?<![a-z])|(?<=(?-i:[a-z0-9_]))(?=(?-i:[A-Z])))', rf'{_DRIVE}\\{{1,8}}{_NEAR}'),
    'slashed': (r'(?<![a-z])', rf'{_DRIVE}/{{1,4}}{_NEAR}'),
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
    'dots': (r'(?<![\w\\/.)\]])', rf'\.{{1,2}}[\\/](?:\.{{1,2}}[\\/]){{0,32}}{_NAME}'),
    # `</home/x>`, but not `</b>`
    'tag': (r'(?<=<)', rf'/(?=[^/<>{_LINE}]{{1,255}}/{{1,8}}[^/<>]|[^/<> {_LINE}]{{1,255}}[ \\][^<>])'),
    'user': (r'(?<![/<])', rf'(?-i:/(?:home|Users)/){_NEXT}'),
    'posix': (r'(?<![\w/<])(?<![0-9]%)', rf'/(?!{_SWITCH}){_NAME}'),
}
_ROOTS = {name: before + form for name, (before, form) in _FORMS.items()}
# A path that is joined to a registry key or an object name: `...\Run\x=C:\y`, `...\Layers\C:\y`. A backslash is
# the separator of the key itself, so a root that starts with one counts only behind other punctuation.
_IN_KEY = re.compile('(?i)' + '|'.join([
    f'(?P<web>{_WEB}|{_HOST})', r'(?:\\\?\?\\|\\{3,8})' + _NEAR,
    rf"(?<=\\)(?:{_FORMS['env'][1]}|{_FORMS['home'][1]})",
    *(r"(?<=[=:,;(\[{'])" + form if name in ('unc', 'rooted') else before + form
      for name, (before, form) in _FORMS.items() if name not in ('glued', 'tag'))]))
_KEY_HEAD = re.compile(r'[^\\]*\\+')
_MAY_START = re.compile(r'(?<![A-Za-z])|(?=\W)|(?=[A-Z]:)')  # where a root of `_IN_KEY` can be, to try only there
# `-I/home/x`, `--sysroot~/x`: the switch stays, the path starts behind it. `/IC:\x` is a word that starts
# with a slash. `--limit/--offset` are two switches. The `s:/` of `-https://x`, a removed line of a diff, is no drive.
_FLAG = (r'(?<![\w-])-{1,2}(?=[a-z])(?:(?!(?:h(?:tt|xx)ps?|ftps?|wss?|git)://)[\w-]){1,41}?'
         rf'(?=/{{1,8}}(?!-){_NAME}|(?:file|smb):[\\/]|'
         + '|'.join(form for name, (_, form) in _FORMS.items()
                    if name not in ('url', 'glued', 'tag', 'user', 'posix')) + ')')
_BEHIND_FLAG = re.compile(r'(?i)[a-z]{1,8}:[\\/]+|(?s:.)')
# A relative path has no root. In a share report it starts with the capitalised words before its first
# separator (`Bank of New York\case\x`), in quotes at the opening quote.
_HEAD = (r'(?:(?<=["\'`\u201c\u2018<\u00ab])(?=\S)'
         r'[^"\'`\u201c\u201d\u00ab\u00bb<>\\/$%~!{@' + _LINE + r']{1,200}+(?<=[\w.&+-])'
         r"(?<![^\w.]\.)(?<![^\w.]\.\.)"
         r"|(?<![\w\\/.])(?:(?-i:[A-Z])[\w.&',-]{0,63}[ ](?:(?:[&+-]|(?-i:[a-z]{1,3}))[ ]){0,2}){0,5}"
         r"[\w.$&+~@-][\w.$&'+~()@-]{0,127})")
_SHARE_ROOTS = {
    'chain': rf'{_HEAD}{_KEY_HEADS}(?!{_ESCAPES})\\{{1,2}}(?=[\w.$~%-]{{2}}|\w\\)',
    'slashes': rf'{_HEAD}/(?=[\w.$~@%-])',  # counts only when a file with an extension follows, see `_FILE`
}


def _compile(first: dict[str, str], roots: dict[str, str]) -> re.Pattern:
    return re.compile('(?i)' + '|'.join(f'(?P<{name}>{form})' for name, form in {**first, **roots}.items()))


_ADDRESS = re.compile(f'(?i){_WEB}|{_HOST}')
_FIRST = {'login': _LOGIN, 'web': f'{_WEB}|{_HOST}', 'registry': _REGISTRY, 'escape': _ESCAPES, 'flag': _FLAG}
_START = {False: _compile(_FIRST, _ROOTS), True: _compile(_FIRST, {**_ROOTS, **_SHARE_ROOTS})}
# Where a local path ends at the latest: the next thing with a start of its own. A host name without a scheme
# does not count, because `Contoso Acme.com/x` is a folder name as well.
_CUT = re.compile(r'(?i)(?<![^\s"\'`(\[{<>=:,;|\u2018\u2019\u201c\u201d\u00ab\u00bb])'
                  r'(?<![\\/][a-z]:)(?<![\w.)!&+-]["\'\u2019])(?:'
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
_NAME_IN_QUOTES = re.compile(_QUOTED)
_WORD = {False: re.compile(rf'(?:(?<=[\\/]){_QUOTED}|[^ \t<>"{_LINE}])*+'),
         True: re.compile(rf'(?:(?<=[\\/]){_QUOTED}|\\[ ](?=\S)|[^ \t<>"{_LINE}])*+')}  # a slash path: `a\ b/c`
_LEAD = re.compile(r'[ \t]{0,4}')  # of `C:\ Contoso\x`, see `_NEAR`
_SPACES = re.compile(r'[ \t]+(?![\\/](?:[ \t]|\Z))(?=[^\s<>"\\/]*+[\\/])')
# The word right before the next path or address: ` Lee` of `C:\Users\Ann Lee;D:\x`.
_GLUED = re.compile(r'''[ \t]+[^\s<>"'\\/]*\w(?=[^\s\w<>"'\\/]*\Z)''')
_LAST = re.compile(r'(?s).*(?:(?<![ \t])[\\/]|[\\/](?![ \t]|\Z))')  # not one that stands alone, as in `1 / 2`
_POSITION = re.compile(r'(?::[0-9]{1,7}){1,3}\Z')
_CLOSERS = {'"': '"', '`': '`', '<': '>', '\u201c': '\u201d', '\u00ab': '\u00bb',
            "'": "['\u2019](?!\\w)", '\u2018': "['\u2019](?!\\w)"}
_PAIRS = {')': '(', ']': '[', '}': '{'}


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

    def __init__(self, text: str):
        self.text = text
        self.end, self.stop = _Ahead(_END_OF_LINE, text), _Ahead(_STOP, text)
        self.cut, self.file = _Ahead(_CUT, text), _Ahead(_FILE, text)
        self.closers = {opener: _Ahead(re.compile(closer), text) for opener, closer in _CLOSERS.items()}

    def closing(self, begin: int, last: bool) -> int:
        """The closing quote of a path that starts right behind an opening one, else -1. A single quote is an
        apostrophe too (`'C:\\Smiths' Bakery'`): with `last` the last one of the line counts, so that no
        part of the name can stay."""
        opener = self.text[begin - 1:begin]
        if opener not in self.closers or not opener:
            return -1
        end, found = self.end(begin), self.closers[opener](begin)
        while found < end and self.text[found - 1] in '\\/' and (name := _NAME_IN_QUOTES.match(self.text, found)):
            found = self.closers[opener](name.end())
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
    word = _WORD['/' in text[begin:body]]
    end = word.match(text, _LEAD.match(text, body).end(), cut).end()
    while last := _LAST.match(text, end, min(line.stop(end), cut)):  # again behind a name in quotes
        end = word.match(text, last.end(), cut).end()
    while spaces := _SPACES.match(text, end, cut):
        end = word.match(text, spaces.end(), cut).end()
    if cut < len(text) and (glued := _GLUED.match(text, end, cut)):
        return glued.end()
    if text[end - 1] != "'" or text[body:end].count("'") % 2:  # the quote behind the last name belongs to it
        end = _trimmed(text, body, end)
    position = _POSITION.search(text, max(body, end - 24), end)
    return position.start() if position else end


def _joined(text: str, begin: int, end: int) -> re.Match | None:
    """The first path or web address in the registry key or object name at `begin`."""
    places = _MAY_START.finditer(text, _KEY_HEAD.match(text, begin).end(), end)
    return next(filter(None, (_IN_KEY.match(text, place.start()) for place in places if place.start() < end)), None)


def path_spans(text: str, *, strict: bool = False) -> Iterator[tuple[int, int, bool]]:
    """Begin and end of what `redact_paths` replaces, and whether it is an address that held a credential."""
    if '\\' not in text and '/' not in text and '%' not in text:
        return
    start, line = _START[strict], _Line(text)
    at = 0
    while match := start.search(text, at):
        begin, body = match.span()
        kind = match.lastgroup
        if kind == 'login':
            address = _WHOLE_WEB.match(text, begin)
            if address and not _LOCAL_IN_WEB.search(text, body, address.end()):
                at = max(_trimmed(text, body, address.end()), body)
                yield begin, at, True
                continue
        elif kind == 'web':
            local = _LOCAL_IN_WEB.search(text, begin, body + 1)  # the address ends before a backslash
            if not local:
                at = body
                continue
            begin, body = local.span()
            if '%' in local.group() and not strict:  # an encoded path is one parameter of the address
                at = _PARAMETER.match(text, body).end()
                yield begin, at, False
                continue
        elif kind == 'registry':
            found = _joined(text, begin, body)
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
        end = line.closing(begin, strict)
        if end < 0:
            end = line.end(body) if strict else _local_end(text, begin, body, line)
        at = max(end, body)
        yield begin, at, kind == 'login'


def redact_paths(text: str, marker: str = MARKER, *, strict: bool = False) -> str:
    """`text` with `marker` for every local path and `LOGIN_MARKER` for an address that held a credential.

    `strict` is for a report that leaves the analyst's hands: an unquoted path takes the rest of its line, and
    relative paths with separators (`Contoso\\case\\x.dll`, `src/net/x.c`) go as well."""
    out: list[str] = []
    done = 0
    for begin, end, login in path_spans(text, strict=strict):
        out += text[done:begin], LOGIN_MARKER if login else marker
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
