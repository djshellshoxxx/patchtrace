"""Remove local paths from report text without leaving a part of a name behind (SPEC-50 amendment A-8). Pure, no Qt.

A path in prose has no end marker: `C:\\Users\\Mary Ann\\x.dll crashes` and `D:\\Cases\\Contoso Ltd` both go on after a
space. So the start of a path is a pattern (`_START`) and its end is decided step by step (`_end`): a closing quote, a
known file extension, a later separator on the same line, or the words that can still belong to a folder name. In
doubt a word too many goes, because a word too few can be the name of a client. Web addresses, registry keys and object
manager names are no paths and stay.

Linear on any input: every pattern has bounded or possessive repeats, and every look ahead covers a bounded number of
bounded words."""
from __future__ import annotations

import re

MARKER = '[PATH REDACTED]'

_EXTENSIONS = (
    'exe dll sys drv ocx cpl scr msi msp msu msix cab mui efi pdb lib obj a o so dylib ko elf bin rom '
    'c cc cpp cxx h hh hpp hxx inl rs go py pyc js ts cs vb java class jar asm s idl def rc res pl rb lua sh bat cmd ps1 psm1 vbs '
    'manifest inf cat ini cfg conf config json jsonl xml xsd yaml yml toml md rst txt log csv tsv html htm mht pdf doc docx '
    'docm xls xlsx xlsm ppt pptx rtf odt ods eml msg pst ost one zip 7z rar gz tgz tar bz2 xz iso img vhd vhdx vmdk ova wim dat '
    'db sqlite sqlite3 mdb accdb gzf gpr rep i64 idb bndb bindiff binexport diff patch dmp mdmp hdmp core etl evtx evt reg lnk '
    'url tmp bak old orig png jpg jpeg gif bmp svg ico tif tiff pcap pcapng key pem crt cer pfx p12 sln csproj vcxproj nupkg whl '
    'ipynb yar yara sarif'
).split()
_KNOWN = '(?:' + '|'.join(sorted(_EXTENSIONS, key=len, reverse=True)) + ')'
_FILE_END = re.compile(rf'(?i)\.{_KNOWN}(?:\.[0-9]{{1,6}}){{0,4}}(?![\w\\/-]|\.\w)')

# Words that never belong to a folder name when nothing else says so: the sentence goes on with them.
_BREAK = frozenset('''
    is was are were be been being has have had having does did do done can could will would shall should may might must not never
    because then when while where which who that this these those but so if unless until since although though however or nor
    also only still again already here there it its they them we i you he she as than via per about before after during
    against without within into onto over under between through crash crashes crashed fail fails failed fault faults faulted
    load loads loaded loading call calls called return returns returned contain contains contained show shows showed shown
    open opens opened close closes closed read reads write writes written wrote run runs ran running exit exits exited hang
    hangs stop stops stopped start starts started use uses used using need needs needed add adds added remove removes removed
    change changes changed differ differs match matches matched miss misses missing exist exists existed get gets got give
    gives given keep keeps kept look looks looked make makes made see sees saw seen say says said come comes came go goes
    went work works worked trigger triggers triggered cause causes caused validate validates validated check checks checked
    leak leaks leaked overflow overflows free frees freed allocate allocates allocated copy copies copied install installs
    installed import imports imported export exports exported build builds built compile compiles compiled patch patched
    patches fix fixes fixed report reports reported replace replaces replaced update updates updated twice once instead
    today yesterday now next first last both all any some each every no none same different successfully correctly
    older newer old new original default empty full whole deleted missing vulnerable unpatched fixed debug release'''.split())
_LINK = frozenset('and of for the a an in on at to from by with de la le du des da do van von der den und et e y & + - \u2013 \u2014'.split())
# Capitalised words of a sentence about Windows software that are no person, client or folder.
_PRODUCT = re.compile(r'(?i)(?:windows|microsoft|linux|macos|ghidra|bindiff|ida|win(?:32|64|11|10|7)|x(?:64|86)|(?:cve|cwe|kb)-?[0-9].*)\Z')
_IDIOM = re.compile(r'(?i)(?:and/or|n/a|i/o|tcp/ip|read/write|r/w|client/server|input/output|on/off|yes/no|true/false|w/o?|s/he'
                    r'|either/or|before/after|old(?:er)?/new(?:er)?|[0-9.,]+/.*|[a-z]/[a-z])\Z')

_SEP = r'[\\/]'
_NAME = r'[^\s\\/<>"|`:*?\u201c\u201d]'  # a character that a file name can start with
_BOUNDARY = r'(?<![^\s"\'`(\[{<>=:,;|\u2018\u2019\u201c\u201d\u00ab\u00bb])'
_WEB = r'''(?:h(?:tt|xx)ps?|ftps?|wss?|git)(?:\[:\]|:)//[^\s<>"'`|\\\u201c\u201d]{0,8192}'''
_HOST = (r'(?<![\w.@\\/%-])(?:[a-z0-9-]{1,63}\.){1,8}(?:com|org|net|io|gov|mil|edu|int|dev|app|info|eu|uk|de|fr|nl|ch|at|us|ca|au|jp|cn|ru'
         r'''|in|br|it|es|pl|se|no|example|invalid|test)(?::[0-9]{1,5})?/(?!/)[^\s<>"'`|\\\u201c\u201d]{0,8192}''')
_SPACED_KEYS = (r'(?:Windows[ ](?:NT|Defender|Script[ ]Host|Error[ ]Reporting)|(?:User[ ])?Shell[ ]Folders|Control[ ]Panel|Session[ ]Manager'
                r'|Internet[ ](?:Settings|Explorer)|Image[ ]File[ ]Execution[ ]Options|Memory[ ]Management|Microsoft[ ]SDKs)')
_REGISTRY = (rf'\b(?:HK(?:LM|CU|CR|U|CC|EY_[A-Z_]{{4,24}})|Registry::[A-Z_]{{4,24}}):?'
             rf'(?:\\(?:{_SPACED_KEYS}(?=[\\\s]|$)|[^\s\\<>"|`]{{0,256}})){{1,64}}'
             r'|(?<![\w\\])\\(?:Registry|BaseNamedObjects|KernelObjects|ObjectTypes|Driver|FileSystem|Callback|Sessions|RPC[ ]Control'
             r'|Device(?!\\+(?:Harddisk|Mup|LanmanRedirector|CdRom|Floppy)))\\[^\s<>"|`]{0,1024}'
             r'|\b(?:NT[ ]AUTHORITY|NT[ ]SERVICE|BUILTIN|Window[ ]Manager)\\\w{1,64}')
_DRIVE = r'[a-z]:'
_ROOTS = {  # name: (pattern of the root, True when a folder with spaces is likely after it)
    'url': rf'(?<![a-z0-9+.-])(?:file|smb|cifs|nfs|afp|ssh|sftp|scp|davs?):{_SEP}{{1,5}}(?:{_DRIVE}{_SEP}{{1,4}})?(?={_NAME})',
    'scp': r'(?<![\w.@-])[\w.-]{1,64}@[\w.-]{1,255}:(?=[~/])/?',
    'encoded': r'(?<![a-z])[a-z](?::|%3A)(?:%5C|%2F)',
    'device': rf'(?:\\{{2,8}}[?.]|\\\?\?)\\{{1,4}}(?:UNC\\{{1,4}}|{_DRIVE}\\{{1,4}})?(?={_NAME})',
    'unc': rf'\\{{2,8}}(?={_NAME})',
    'drive': rf'(?:(?<![a-z])|(?<=(?-i:[a-z0-9_]))(?=(?-i:[A-Z]))){_DRIVE}\\{{1,8}}(?={_NAME})',
    # `error:\\Users\\x`, but not the escape in `error:\\nnext line`
    'glued': rf'(?<=[a-z]{{2}}:)\\{{1,8}}(?![nrt0"\'](?![^\s\\]{{0,64}}\\{{1,2}}[\w.$~-]{{2}}))(?={_NAME})',
    'slashed': rf'(?<![a-z]){_DRIVE}/{{1,4}}(?={_NAME})',
    'relative': rf'(?<![\w.\\/]){_DRIVE}(?=[\w.$~-]{{1,64}}\\)',
    'shared': rf'(?<![/\w])//(?=[\w.$-]{{1,128}}/{_NAME})',
    'rooted': r'(?<![\w\\/.%)\]}])\\(?=(?:Users|home)\\|[a-z$][\w $.~-]{2,64}\\{1,2}[\w.$~-]{2})',
    'env': rf'(?<![\\/])(?:(?:%[a-z_][\w()]{{0,64}}%){{1,4}}|![a-z_]\w{{0,64}}!){_SEP}{{1,4}}(?={_NAME})',
    'variable': rf'(?<![\w\\/])\$(?:env:[a-z_]\w{{0,64}}|\{{(?:env:)?[a-z_][\w()]{{0,64}}\}}|\([a-z_]\w{{0,64}}\)|[a-z_]\w{{0,64}}){_SEP}{{1,4}}(?={_NAME})',
    'home': rf'(?<![\w\\/~)\]])~(?:[a-z_][\w.-]{{0,64}})?{_SEP}{{1,4}}(?={_NAME})',
    'dots': rf'(?<![\w\\/.)\]])\.{{1,2}}{_SEP}(?:\.{{1,2}}{_SEP}){{0,32}}(?=[\w$~@+-])',
    'tag': r'(?<=<)/(?=[^\s/<>]{1,255}/[^\s/<>])',
    'user': r'(?-i:(?:(?<=[\w.)\]}-])|(?<![\w/<]))/(?:home|Users)/)(?=[^\s/<>"\'])',
    'posix': r'(?<![\w/<.\\])/(?![a-z0-9]{1,2}-?(?![\w/.-])|(?-i:[A-Z]{1,16}-?)(?![\w/.-])|(?:guard|dynamicbase|nxcompat|integritycheck|safeseh|highentropyva|cetcompat|debug'
             r'|release|optimize|analyze|permissive)(?![\w/.-]))(?=[\w.$@+~])',
}
_STRICT_ROOTS = {
    # `Contoso Corp\Case\x`: the capitalised words before the first separator belong to the folder.
    'chain': r'(?<![\w\\/.])(?:(?-i:[A-Z])[\w.&\'-]{0,63}[ ]){0,3}[\w.$&\'+~()-]{1,128}\\{1,2}(?=[\w.$~-]{2})',
    'source': rf'(?<![\w\\/.])(?=(?:[\w.+@~-]{{1,128}}+/){{1,32}}+[\w.+@~-]{{0,128}}\.{_KNOWN}(?![\w-]))',
}
_CUT_FREE = ('encoded', 'unc', 'drive', 'glued', 'user', 'posix')  # glued spellings: a start of a path, but no proof that the last one ended
_SPACED = {'url', 'device', 'unc', 'drive', 'glued', 'slashed', 'relative', 'shared', 'rooted', 'env', 'variable', 'home', 'user', 'chain'}
_SPACED_POSIX = re.compile(r'/(?:Volumes|mnt|media|cygdrive|srv|opt|data|private|run/media)/')


def _compile(roots: dict[str, str]) -> re.Pattern:
    named = '|'.join(f'(?P<{name}>{pattern})' for name, pattern in roots.items())
    return re.compile(f'(?i)(?P<web>{_WEB}|{_HOST})|(?P<registry>{_REGISTRY})|{named}')


_ADDRESS = re.compile(f'(?i){_WEB}|{_HOST}')
_START = {False: _compile(_ROOTS), True: _compile({**_ROOTS, **_STRICT_ROOTS})}
_CUT = _compile({**{k: v for k, v in _ROOTS.items() if k not in _CUT_FREE}, **{k: _BOUNDARY + _ROOTS[k] for k in _CUT_FREE}})
_LOCAL_IN_WEB = re.compile(r'(?i)(?<![a-z])[a-z](?::|%3A)(?:[\\/]|%5C|%2F)')
_HARD = re.compile(r'[\x00-\x1f\x7f\x85\u2028\u2029<>"|`\u201c\u201d\u00ab\u00bb]')
_TOKEN = re.compile(r'(?:\\[ ](?=\S)|\S)*+')
_WORD = re.compile(r'([^\S\r\n]{1,8})(\S{1,128})')
_TO_BACKSLASH = re.compile(r'(?:[^\S\r\n]{1,8}[^\s\\]{1,64}+(?=\s)){0,7}[^\S\r\n]{1,8}[^\s\\]{0,64}+\\')
_CLOSERS = {'"': '"', '`': '`', '<': '>', '\u201c': '\u201d', '\u00ab': '\u00bb'}
_SINGLE = re.compile("['\u2019](?!\\w)")
_PAIRS = {')': '(', ']': '[', '}': '{'}


class _Ahead:
    """The first match at or after a position. Remembered, so that many paths on one line scan it only once."""

    def __init__(self, pattern: re.Pattern, text: str):
        self.pattern, self.text, self.asked, self.found = pattern, text, 0, -1

    def __call__(self, position: int) -> int:
        if not self.asked <= position <= self.found:
            match = self.pattern.search(self.text, position)
            self.asked, self.found = position, match.start() if match else len(self.text)
        return self.found


def _trimmed(text: str, start: int, end: int) -> int:
    """Leave the punctuation of the sentence: `(C:\\Program Files (x86)).` loses `).`, not the balanced bracket."""
    counts = {closer: text.count(closer, start, end) - text.count(opener, start, end) for closer, opener in _PAIRS.items()}
    while end > start:
        last = text[end - 1]
        if counts.get(last, 0) > 0:
            counts[last] -= 1
        elif last not in '.,;:!?*\'\u2019\u2018' and not last.isspace():
            break
        end -= 1
    return end


def _core(word: str) -> str:
    return word.strip('.,;:!?()[]{}\'"\u2019\u2018*')


def _ends_clause(word: str, comma: bool = True) -> bool:
    core = word.rstrip('\'\u2019*')
    if core[-1:] in (',;:!?' if comma else ';:!?'):
        return True
    if core[-1:] in ')]}':
        return core.count(core[-1]) > core.count(_PAIRS[core[-1]])
    return core[-1:] == '.' and len(core) > 5  # `J.`, `St.`, `Inc.` and `Corp.` end no sentence


def _balanced(text: str) -> bool:
    return all(text.count(opener) == text.count(closer) for closer, opener in _PAIRS.items())


def _to_slash(text: str, at: int, limit: int, spaced: bool) -> int:
    """End of the word that carries the next `/` when the words before it can be a folder name, else -1."""
    first = at
    for _ in range(6):
        word = _WORD.match(text, at, limit)
        if not word:
            return -1
        value, core = word[2], _core(word[2])
        if '/' in value:
            end = word.start(2) + value.index('/') + 1
            return end if value[0] != '/' and not _IDIOM.match(core) and _balanced(text[first:end]) else -1
        if core.casefold() in _BREAK or (value[0] in '([{' and not spaced) or _ends_clause(value, comma=not spaced):
            return -1
        at = word.end()
    return -1


def _to_file(text: str, at: int, limit: int) -> int:
    """End of the word with a known extension that finishes a name with spaces (`Report for Contoso.docx`), else -1."""
    first = at
    for _ in range(6):
        word = _WORD.match(text, at, limit)
        if not word or _core(word[2]).casefold() in _BREAK or word[2].startswith('--'):
            return -1
        found = _FILE_END.search(text, word.start(2), word.end())
        if found:
            return found.end() if _balanced(text[first:found.end()]) else -1
        if _ends_clause(word[2], comma=False):
            return -1
        at = word.end()
    return -1


def _more_words(text: str, at: int, limit: int, spaced: bool) -> int:
    """End of the words after an extensionless path that can still be its last folder: names, and a few plain words."""
    end, plain, links, symbol, clause = at, 0, 0, False, text[at - 1:at] == ','
    while end - at < 512:
        word = _WORD.match(text, at, limit)
        if not word:
            break
        value, core = word[2], _core(word[2])
        folded = core.casefold()
        if value in _LINK or folded in _LINK:
            links, symbol = links + 1, not core.isalpha()
            if links > 2 or clause or _ends_clause(value):
                break
        elif not core or folded in _BREAK or _PRODUCT.match(core) or _IDIOM.match(core) or value[0] in '-[{' or value[0] == '(' and ')' not in value:
            break
        elif core == core.lower() and core != core.upper():
            plain += 1
            if clause or links and not symbol or plain > 3 or not spaced:
                break
            links, end = 0, word.end()
        else:
            links, end = 0, word.end()
        at, clause = word.end(), value[-1:] == ','
        if _ends_clause(value, comma=False):
            break
    return end


def _end(text: str, start: int, body: int, limit: int, spaced: bool, strict: bool) -> int:
    """Where the path that starts at `start` ends. `limit` is the next hard end: quote, line end, or the next path."""
    opener = text[start - 1] if start else ''
    closed = -1
    if opener in ("'", '\u2018'):
        found = _SINGLE.search(text, body, min(limit, body + 1024))
        closed = found.start() if found else -1
    elif opener and text[limit:limit + 1] == _CLOSERS.get(opener):
        closed = limit - 1 if text[start - 2:start - 1] == '\\' and text[limit - 1] == '\\' else limit  # an escaped quote
    elif opener == '(' and text[start - 2:start - 1] == ']':  # the target of a Markdown link
        found = re.compile(r'[^()\r\n]{0,512}(?:\([^()\r\n]{0,512}\)[^()\r\n]{0,512}){0,8}(?=\))').match(text, body, limit + 1)
        closed = found.end() if found else -1
    if closed >= 0:
        early = _FILE_END.search(text, body, min(closed, body + 1024))
        if not early or len(text[early.end():closed].split()) <= 3 or '\\' in text[early.end():closed]:
            return closed
        limit = closed
    at = body
    while True:
        token = _TOKEN.match(text, at, limit).end()
        last = max(text.rfind('\\', at, token), text.rfind('/', at, token), at - 1) + 1
        found = _FILE_END.search(text, last, token)
        if found:
            ahead = _TO_BACKSLASH.match(text, found.end(), limit) if found.end() == token else None
            words = ahead and [_core(w).casefold() for w in ahead.group().split()]
            if not words or not strict and (len(words) > 2 or any(w in _BREAK or w in _LINK for w in words)):
                return found.end()
            at = ahead.end()
            continue
        if token >= limit:
            return token
        ahead = _TO_BACKSLASH.match(text, token, limit)
        if ahead:
            at = ahead.end()
            continue
        if strict and spaced:
            return limit
        if _ends_clause(text[last:token], comma=not spaced):
            return token
        slash = _to_slash(text, token, limit, spaced) if '/' in text[start:token] else -1
        if slash >= 0:
            at = slash
            continue
        name = _to_file(text, token, limit)
        return name if name >= 0 else _more_words(text, token, limit, spaced)


def redact_paths(text: str, marker: str = MARKER, *, strict: bool = False) -> str:
    """`text` with every local path replaced by `marker`.

    `strict` is for a report that leaves the analyst's hands: an unquoted path without a file extension then takes the
    rest of its line, and relative paths with separators (`Contoso\\case\\x.dll`, `src/net/x.c`) go as well."""
    if '\\' not in text and '/' not in text and '%' not in text:
        return text
    start, cut, hard = _START[strict], _Ahead(_CUT, text), _Ahead(_HARD, text)
    out: list[str] = []
    done = at = 0
    while match := start.search(text, at):
        begin, body = match.span()
        if match['web'] is not None:
            local = _LOCAL_IN_WEB.search(text, begin + 8, body + 1)  # the address ends before a backslash
            if not local:
                at = body
                continue
            begin, body = local.span()
            if '%' in local.group():  # an encoded path is one parameter of the address
                end = re.compile(r'[^\s&#;<>"\']*').match(text, body).end()
                out += text[done:begin], marker
                done = at = end
                continue
        elif match['registry'] is not None:
            at = body
            continue
        spaced = match.lastgroup in _SPACED or bool(_SPACED_POSIX.match(text, begin))
        limit = min(hard(body), max(cut(body + 1), body + 1))
        end = _trimmed(text, body, _end(text, begin, body, limit, spaced, strict))
        out += text[done:begin], marker
        done = at = max(end, body)
    return ''.join(out) + text[done:] if out else text


def rewrite_addresses(text: str, rewrite) -> str:
    """`text` with `rewrite(address)` in place of every web address; the punctuation after one stays outside."""
    if '/' not in text:
        return text

    def replace(match: re.Match) -> str:
        end = _trimmed(text, match.start(), match.end())
        return rewrite(text[match.start():end]) + text[end:match.end()]
    return _ADDRESS.sub(replace, text)
