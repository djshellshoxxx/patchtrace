"""Small diagnostic summaries and bounded log redaction; never dump environment."""
from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Callable, Iterable
from functools import lru_cache, partial

PathSpans = Callable[[str], Iterable[tuple[int, int, bool]]]  # `path_redaction.path_spans`

# `passwd` counts behind `-`, `_` or a marker only, because `/etc/passwd: x` is a file.
_ASSIGNMENT = re.compile(
    r'''(?ix)(authorization["']?\s*[:=]\s*["']?\s*(?:(?:bearer|basic)\s+)?|
    (?:api[_-]?key|access[_-]?key|secret[_-]?key|token|password|(?<=[]_-])passwd|secret)["']?\s*(?:=>|[:=])\s*)
    (?:"[^"\n]*"|'[^'\n]*'|[^\s,;"']+)'''
)
# Conservative bare credential shapes: GitHub (classic and fine-grained), AWS access key IDs, bearer, sk- keys, Slack.
_BARE_TOKENS = re.compile(
    r'\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b|\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9_-]{8,}'
    r'|\bxox[abprs]-[A-Za-z0-9-]{10,}'
)
# Whole header value: schemes such as Token/ApiKey/Digest would otherwise leave the secret visible.
_AUTH_HEADER = re.compile(r'(?i)(\bauthorization["\']?\s*[:=]\s*)[^\r\n]+')
# Same for Cookie and Set-Cookie: every pair is a credential and the attributes after them say nothing worth keeping.
_COOKIE_HEADER = re.compile(r'(?i)(cookie["\']?[ \t]{0,8}:[ \t]{0,64})[^\r\n]+')
_BEARER = re.compile(r'\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}', re.IGNORECASE)
# '://' is the anchor: a pattern that began with the scheme rescanned a long run of letters from every offset (quadratic).
# Greedy to the last '@' before the path: unencoded '@' in a password must not
# leave its tail visible, and proxy schemes such as socks5:// carry credentials too.
_URL_AUTH = re.compile(r'(://)[^/\s]*@')
# Azure SAS signature, percent-encoded base64 in a query string (after the ';' of '&amp;' too). The other SAS fields,
# version, permissions and expiry, are not secret. A '?', '&' or ';' lead keeps 'sig=15' in prose alone.
_SAS_SIGNATURE = re.compile(r'(?i)([?&;]sig=)[^&;#\s"\'<>)]++')
# `--password x`, `--github-token x` and the list form `'--token', 'x'` that str(CalledProcessError) prints. The keyword
# ends the flag, so `--token-file x` and `--max-tokens 5` stay. Neither a sign (`--token : x` is an assignment) nor the
# next such flag is a value. The lookbehind gives a run of dashes one attempt, not one per dash. An unquoted value runs
# to whitespace, commas included, so a finished `[redacted]` from an earlier pass is skipped (not one with text glued to
# it); a quote that never closes hides the rest.
_SECRET_FLAG = r'--[a-z0-9_-]{0,24}?(?:api[_-]?key|access[_-]?key|secret[_-]?key|token|password|passwd|secret)["\']?'
_ARGV_SECRET = re.compile(
    rf'''(?ix)(?<![\w-])({_SECRET_FLAG}(?:[ \t]{{1,16}}(?![:=])|[ \t]{{0,16}},[ \t]{{0,16}}))
    (?!["']?{_SECRET_FLAG}[ \t,:=])(?:"[^"\r\n]*+"|'[^'\r\n]*+'|(?!\[redacted\](?:[\s,"']|\Z))[^\s"']++|["'][^\r\n]*+)'''
)
# header.payload.signature, each base64url, header and payload starting '{"'. The lookbehind gives a run of 'eyJ' one
# attempt, not one per offset, yet admits an escaped delimiter ('%3DeyJ'); the caps sit far above any real segment.
_JWT = re.compile(
    r'(?:(?<![A-Za-z0-9_-])|(?<=%[0-9A-Fa-f]{2}))'
    r'eyJ[A-Za-z0-9_-]{1,8192}+\.eyJ[A-Za-z0-9_-]{1,65536}+\.[A-Za-z0-9_-]{0,8192}+'
)


# --- the narrower forms for report text -----------------------------------------------------------------
# A log line can lose its tail without harm, so its header rules hide the rest of the line. A report is prose
# about code: "Missing stack cookie: the patched function ..." and `token = OpenProcessToken(hProc)` must
# survive. So a report hides the value and leaves the words after it, and what may stay is a closed list of
# forms (`_stays`).
# A value without quotes; a comma or semicolon inside belongs to it.
_RUN = r'''[^\s,;"']++(?:[,;][^\s,;"']++)*+'''
_OPEN = r'''(?![\s,;)+\]}]|\Z)'''  # behind a quote: it opens a value and does not close `"Cookie: sid="`
_QUOTED = rf'''(?:\\{{1,3}}"[^"\r\n]*"|\\{{1,3}}'[^'\r\n]*'|"{_OPEN}[^"\r\n]*"|'{_OPEN}[^'\r\n]*')'''
# Conversions only: `%s`, `sid=%s`, `%s&token=%s\n`. Evidence, not a secret. `%Summer2024!` and `%2F` are not.
_CONVERSION = (r'%[-+ #0]{0,4}[0-9*]{0,4}(?:\.[0-9*]{0,4})?(?:I64|I32|hh|ll|[hlwjzt])?'
               r'(?-i:[diouxXcCsSpnZeEfgG])')
_PLACEHOLDER = re.compile(rf'''[\s"'\\]*(?:(?:basic|bearer|token|api-?key)\s{{1,16}})?
    (?:[\w.-]{{1,64}}=[\\"']{{0,4}})?{_CONVERSION}(?:[\\"']{{0,4}}[&|:;,/. -]{{0,2}}
    (?:[\w.-]{{1,64}}=[\\"']{{0,4}})?{_CONVERSION}){{0,8}}(?:\\[nrt0]|[\s"'`\\.,;:!)@&]){{0,8}}\Z''',
    re.X | re.I)
# Words after a scheme that make a sentence of it: "bearer tokens are checked", not `bearer token-0a1b2c`.
_NO_VALUE = (r'(?!(?:tokens?|auth[a-z]*|credentials?|schemes?|headers?|certificates?|capabilit[a-z]+|values?'
             r'|keys?|and|or|is|was|are|were|in|on|for|with|without|of|to|the|a|an|must|can|may|not|has|have)'
             r'[.,;:!?)]{0,3}(?:\s|\Z))')
_PAIR = rf'''[^\s=;,"']{{1,256}}=(?:{_QUOTED}|[^\s;,"']++)'''
_TOOL_NAMES = r'(?:CVE-|CWE-|KB[0-9]|(?:FUN|SUB|LAB|DAT|PTR|LOC|THUNK)_)'
_AUTH_VALUE = re.compile(
    rf'''(?ix)(authorization(?:\\{{0,3}}["'])?\s{{0,16}}[:=]\s{{0,16}}(?:\\{{0,3}}["'])?)(?:
    (?:digest|oauth|hawk|aws4-hmac-sha256)\s{{1,16}}(?=\S{{0,256}}=)[^\r\n]+
    |[a-z][\w-]{{0,30}}\s{{1,16}}(?=[\w-]{{1,64}}=\\{{0,3}}["'](?!%)){_PAIR}(?:[,;]?[ \t]{{0,8}}{_PAIR})*+
    |(?:basic|bearer|token|api-?key|negotiate|ntlm)\s{{1,16}}(?![\w-]{{1,64}}=\\{{0,3}}["']%){_NO_VALUE}
        (?:{_QUOTED}|{_RUN})
    |[a-z][\w-]{{0,30}}\s{{1,16}}(?!{_TOOL_NAMES}|0x|\S{{0,16}}://)(?=[^\s,;"']{{0,256}}[0-9])
        (?=[^\s,;"'%]{{8}}){_RUN})'''
)
# Pairs separated by `;`, by `,` or by nothing but a space.
_COOKIE_PAIRS = re.compile(
    rf'''(?ix)(cookie(?:\\{{0,3}}["'])?[ \t]{{0,8}}:[ \t]{{0,64}}(?:\\{{0,3}}["'])?)
    (?:{_PAIR}|(?!0x|[a-z]{{0,5}}_|%)(?=[^\s=;,"']{{0,256}}[0-9])[^\s=;,"']{{6,256}}(?![^\s;,"']))
    (?:[;,]?[ \t]{{0,8}}{_PAIR}
    |;[ \t]{{0,8}}(?:secure|httponly|partitioned|(?=[^\s=;,"']{{0,256}}[0-9])[^\s=;,"']{{1,256}})
        (?![^\s;,"']))*+'''
)
_BEARER_VALUE = re.compile(
    rf'''(?ix)(\b(?:bearer\s{{1,16}}){{1,4}}
    (?:tokens?[ ]{{1,4}}(?=[^\s,;"']{{0,256}}[0-9])(?=[^\s,;"']{{8}})(?!CVE-|CWE-))?){_NO_VALUE}
    (?:{_QUOTED}|(?=[a-z0-9._~+/%-]|(?!=\w{{1,64}}\()[^\s,;"']{{1,256}}[0-9]){_RUN})'''
)
_KEY = (r'(?:api[_-]?key|access[_-]?key|secret[_-]?key|access[_-]?token|password|(?<=[]_-])passwd|secret|token'
        r'|authorization)')
_LABEL = re.compile(
    rf'''(?ix)(?P<key>{_KEY})(?P<close>\\{{0,3}}["'])?(?P<before>\s{{0,16}})
    (?P<sign>=>|={{2,8}}|:=|[:=])(?P<after>\s{{0,16}})'''
)
_ENDS_IN_LABEL = re.compile(rf'(?i)(?:(?P<flag>(?<=[,;])--)?{_KEY}["\']?(?P<sign>[:=]{{1,2}})?'
                            r'|(?P<bearer>\bbearer))\Z')
_FLAG_BEFORE = re.compile(r'(?i)(?<![\w-])--[a-z0-9_-]{0,24}\Z')  # `--db-` of `--db-password`
# Where another value begins: `C:\\x\\Cookie: a=b`, `C:\\x --token y`, `C:\\x\\token: y`, `C:\\x bearer y`.
_NEW_VALUE = re.compile(rf'''(?ix)(?:cookie["']?[ \t]{{0,8}}:|(?<![\w-]){_SECRET_FLAG}[ \t,]
    |{_KEY}(?:\\{{0,3}}["'])?\s{{0,16}}[:=]|\bbearer\s)''')
_OPENS_VALUE = re.compile(rf'(?i)(?:(?<![\w-]){_SECRET_FLAG}|cookie["\']?:)\Z')
_SIGN = re.compile(r'''["']?\s{0,16}[:=]''')
_ASSIGNED = re.compile(rf'''
    (?P<quoted>(?:L|u8|u)?(?:"(?:[^"\\\r\n]|\\[^\r\n])*+"|"[^"\r\n]*"|'[^'\r\n]*'|{_QUOTED}))
    |(?:["']{{1,3}}[ ]{{0,2}})?(?P<bare>{_RUN})''', re.X)
# `access_token: Bearer x`; the parameters of `Token token="x"` have a label of their own.
_SCHEME = re.compile(rf'''(?ix)(?:basic|bearer|token|api-?key|negotiate|ntlm)\s{{1,16}}(?![\s:=])
    (?![\w-]{{1,64}}=\\{{0,3}}["']){_NO_VALUE}''')
_CODE_RUN = re.compile(r'''[^\s,;"'()]*+(?:\([^\s,;"'()]*+\)[^\s,;"'()]*+)*+''')  # not the `)` of `(token=x)`
# A call whose name reads like an API: `OpenProcessToken(`, `std::move(`, `strtok(`, not `Winter(2024)`.
_API_CALL = re.compile(r'(?:[a-z]{1,32}|(?=\w{0,64}(?:[a-z][A-Z]|_[A-Za-z]|::))[A-Za-z_]\w{0,64})'
                       r'(?:(?:::|\.|->)\w{1,64}){0,8}\(')
_CONSTANT = re.compile(r'(?i)(?:0x[0-9a-f]{1,16}|[0-9]{1,5}|NULL|nullptr|none|true|false)[ul]{0,3}(?![\w-])')
_TOOL_NAME = re.compile(_TOOL_NAMES, re.I)
_SENTENCE = re.compile(r'''[A-Za-z]{1,32},?[ ]{1,2}["'`\\%A-Za-z]''')
_LITERAL_SENTENCE = re.compile(r'[a-z]{1,32} [a-z]')  # `"Invalid password: access denied"` in code
_OPEN_SINGLE = re.compile(r"'[\w.&?=-]{0,64}\Z")  # before the label of `'password=' + x`
_QUOTE_ENDS = re.compile(r'''["'](?![^\W_])''')  # the last quote of `"password="`
_WORD_CHARACTER = re.compile(r'\w')
_PAIRS = {')': '(', ']': '[', '}': '{'}
# What a decompiler or disassembler writes behind a name: its own names, a cast, a dereference, a keyword.
_C_VALUE = re.compile(
    r'''(?x)(?:[*&]{0,2}(?:(?:param|local|extraout|unaff|DAT|PTR|FUN|LAB|SUB|sub|loc|[a-z]{0,3}Stack)_\w
        |in_[A-Z]|[su]_[\w%]{1,256}_[0-9a-f]{8,16}\b|[a-z]{1,4}Var[0-9]+\b|Stack\[)
        |[*&]{1,2}[A-Za-z_(](?![^\s;]{0,256}\*(?:\s|\Z))|\([\w ]{1,64}[ ]?\*{0,3}\)[\w*&(]
        |(?:return|goto|break|continue|if|for|while|do|switch|case|default|sizeof|NULL|nullptr|true|false)\b
        |-?(?:0x[0-9a-fA-F]+|[0-9]+)[uUlL]{0,3}[ ]{0,2}[;,)&|?])'''
)
_C_CALL = re.compile(r'[A-Za-z_][\w:.>-]{0,128}\('
                     r'(?:[^\r\n]{0,400};|[^)\r\n]{0,400}[(,][ ]{0,8}(?:[\r\n]|\Z))')
_C_STATEMENT = re.compile(r'''[A-Za-z_~!-][^;"'\r\n]{0,200}(?:;|[ ][-+*|&^<>?=]{1,2}[ ]?(?:[\r\n]|\Z))''')
_C_ASSIGNED = re.compile(r'[A-Za-z_][\w.\[\]>-]{0,64}[ ]{0,2}=(?!=)')  # `token: puVar1 = ...`, a jump label
_C_CONDITION = re.compile(r'\b(?:if|while|for|return|switch|assert)\b|&&|\|\||\?')


def _context(text: str, at: int) -> tuple[str, bool, bool]:
    """The line up to `at` (at most 512 characters); whether that is in a string literal; or in a comment."""
    line = text[max(text.rfind('\n', max(at - 512, 0), at) + 1, at - 512, 0):at]
    literal = bool(line.replace('\\"', '').count('"') % 2)
    comment = re.search(r'(?<!:)//|/\*(?!.*\*/)|\A\s*\*\s', line)
    return line, literal, bool(comment) and not literal


def _reads_as_c(text: str, sign: str, spaced: bool, at: int, line: str) -> bool:
    """Code outside a literal and a comment, where `password = param_2;` is an assignment and not a secret."""
    if _C_VALUE.match(text, at) or _API_CALL.match(text, at) or (spaced and _C_CALL.match(text, at)):
        return True
    if sign == ':':  # a jump label, or the end of `a ? token : b;`
        return bool(_C_ASSIGNED.match(text, at) or ('?' in line and _C_STATEMENT.match(text, at)))
    return bool(spaced and sign == '=' and _C_STATEMENT.match(text, at))


def _stays(text: str, label: re.Match, at: int, end: int, code: bool, literal: bool, line: str) -> bool:
    """The forms that only name a credential (SPEC-50 A-7). The value without quotes is `text[at:end]`."""
    key, sign, spaced = label['key'].lower(), label['sign'], bool(label['before'] or label['after'])
    if sign[:2] == '==' and (label['before'] and label['after'] or code and _C_CONDITION.search(line)):
        return True
    if _FLAG_BEFORE.search(line):  # `--token : x` names no variable and starts no sentence
        return False
    if (code and _reads_as_c(text, sign, spaced, at, line)
            or literal and sign == ':' and _LITERAL_SENTENCE.match(text, at)):
        return True
    if key not in ('secret', 'token', 'authorization'):
        return False
    if _API_CALL.match(text, at, end):
        return True
    return key != 'secret' and bool(_CONSTANT.match(text, at, end) or _TOOL_NAME.match(text, at)
                                    or sign == ':' and _SENTENCE.match(text, at))


def _without_closers(text: str, first: int, end: int) -> int:
    """Leave up to four brackets or backticks that close the text around the value: ``(`password=x`)``."""
    for last in text[end - 1:max(end - 5, first):-1]:
        if last != '`' and not (last in _PAIRS and text.count(last, first, end) > text.count(_PAIRS[last],
                                                                                             first, end)):
            break
        end -= 1
    return end


def _next_label(text: str, first: int, end: int) -> re.Match | None:
    """Of `password=a;token: b` the first value is `a;token:`. Its label must stay in force, or `b` stays."""
    label = _ENDS_IN_LABEL.search(text, max(end - 32, first), end)
    return label if label and (label['flag'] or label['sign'] or label['bearer'] or _SIGN.match(text, end)) else None


def _value_end(text: str, label: re.Match) -> int:
    """Where the value behind a label of `_NEW_VALUE` ends, or a label that ends this value begins."""
    ends = [found.end() for rule in (_COOKIE_PAIRS, _ARGV_SECRET, _BEARER_VALUE, _AUTH_VALUE)
            if (found := rule.match(text, label.start()))]
    assigned = _LABEL.match(text, label.start())
    if assigned and (found := _ASSIGNED.match(text, assigned.end())):
        ends.append(found.end())
    end = max(ends, default=label.end())
    following = _next_label(text, label.end(), end) or _OPENS_VALUE.search(text, max(end - 48, label.end()), end)
    return following.start() if following else end


class _Paths:
    """The paths in one text, found when a value is hidden. A rule takes one word as the value, which is only the start
    of `C:\\Users\\Ann Lee\\x`; without its start nothing would recognise the rest as a path."""

    def __init__(self, text: str, find: PathSpans | None):
        self._text, self._find, self._spans = text, find, None

    def end(self, start: int, end: int, at: int) -> int:
        """`end` of what is hidden from `start` on, or the end of a path that starts there and goes on. The value of a
        label inside such a path, from `at` on, is hidden with it, also where it ends behind the path. A path that
        starts before `start` keeps its root, so the path rules see it."""
        if self._find is None:
            return end
        if self._spans is None:
            self._spans = [span[:2] for span in self._find(self._text)]
        while (before := bisect_left(self._spans, (end,)) - 1) >= 0:
            first, last = self._spans[before]
            if first < start or last <= end:
                break
            end = last
            while (label := _NEW_VALUE.search(self._text, at, end + 64)) and label.start() < end:  # 64: ends behind it
                at = max(_value_end(self._text, label), label.start() + 1)
                end = max(end, at)
            at = max(at, end)
        return end


def _hide_assigned(text: str, marker: str, style: str, find: PathSpans | None) -> str:
    """The values of `password=...`, `token: ...` and the like."""
    out: list[str] = []
    paths = _Paths(text, find)
    done = at = run = 0  # `run` is the end of the last value without quotes: the labels inside share it
    while label := _LABEL.search(text, at):
        at = label.end()
        scheme = _SCHEME.match(text, at)
        found = None if at < run else (scheme and _ASSIGNED.match(text,
                                                                  scheme.end())) or _ASSIGNED.match(text, at)
        if not found and at >= run:
            continue
        quoted = found and found['quoted']
        first = at if not found else found.start() if quoted else found.start('bare')
        end = found.end() if found else run
        run = run if quoted else end
        line, literal, comment = _context(text, label.start())
        literal = literal and label['close'] != '"'  # `{"token": "x"}`
        code = style == 'code' and not literal and not comment
        if found and _QUOTE_ENDS.match(text, found.start()) and (
                literal and text[found.start()] == '"' or text[found.start()] == "'"
                and not label['close'] and _OPEN_SINGLE.search(line)):
            continue  # the quote ends the text around the label
        if _PLACEHOLDER.match(text, first, end):
            continue
        if text.startswith(marker, first) and not _WORD_CHARACTER.search(text, first + len(marker), end):
            continue
        if quoted:
            if not quoted.strip('Lu8\\"\'') or (code and quoted[0] == "'" and len(quoted) < 4):
                continue
        elif _stays(text, label, first, end, code, style == 'code' and literal, line):
            continue
        else:
            run_end = _CODE_RUN.match(text, first).end() if code else first
            end = run_end if run_end > first else end  # `(x` without its closing bracket goes whole
            end = _without_closers(text, first, end)
        start = at if label['key'].lower() == 'token' else label.start()
        next_label = _next_label(text, first, end)
        path_end = paths.end(start, end, next_label.start() if next_label else end)
        if path_end > end:
            next_label, end = None, path_end
        elif next_label and next_label['bearer']:
            end = next_label.start()  # `_BEARER_VALUE` hides what follows
        if start >= done and end > first:
            out += text[done:start], marker
        done, at = end, next_label.start() if next_label and not next_label['bearer'] else max(end, at)
    return ''.join(out) + text[done:] if out else text


# One list per kind of text, in the order the rules run; `\1` keeps the label.
_SHAPES = ((_ARGV_SECRET, r'\1{}'), (_SAS_SIGNATURE, r'\1{}'), (_BARE_TOKENS, '{}'), (_JWT, '{}'))
_REPORT = ((_URL_AUTH, r'\1{}@'), (_AUTH_VALUE, '{}'), (_COOKIE_PAIRS, r'\1{}'), *_SHAPES,
           (_hide_assigned, ''),
           (_BEARER_VALUE, '{}'))
_RULES = {
    'log': ((_URL_AUTH, r'\1{}@'), (_AUTH_HEADER, r'\1{}'), (_COOKIE_HEADER, r'\1{}'), (_ASSIGNMENT, r'\1{}'),
            (_ARGV_SECRET, r'\1{}'), (_SAS_SIGNATURE, r'\1{}'), (_BEARER, r'\1{}'), (_BARE_TOKENS, '{}'), (_JWT, '{}')),
    'prose': _REPORT, 'code': _REPORT,
}
_CLOSING_QUOTE = re.compile(r'''["'](?:[\s,;)+]|\Z)''')  # code only: the quote ends the literal `"--token "`


@lru_cache(maxsize=8)
def _replacements(marker: str, style: str) -> tuple:
    if style == 'log':
        return tuple((pattern, template.format(marker)) for pattern, template in _RULES[style])
    return tuple(partial(rule, marker=marker, style=style) if callable(rule) else
                 partial(_hide_shape, rule, template.format(marker), style) for rule, template in _RULES[style])


def _hide_shape(pattern: re.Pattern, replacement: str, style: str, text: str, *, find: PathSpans | None) -> str:
    """The values that one pattern finds."""
    out: list[str] = []
    paths = _Paths(text, None if pattern is _URL_AUTH else find)  # the path rules know an address with a login
    done = at = 0
    while match := pattern.search(text, at):
        shown, label = _hide(replacement, style, match)
        at = match.end()
        if shown != match.group():
            path_end = paths.end(match.start(), at, label.start() if label else at)
            out += text[done:match.start()], shown, label.group() if label and path_end == at else ''
            done = at = path_end
    return ''.join(out) + text[done:] if out else text


def _hide(replacement: str, style: str, match: re.Match) -> tuple[str, re.Match | None]:
    """What stands for the match, and the label at its end that must stay in force."""
    label = next((g for g in match.groups() if g is not None), '')
    value = match.group()[len(label):]
    keep = _PLACEHOLDER.match(value) or (style == 'code' and _CLOSING_QUOTE.match(value))
    if keep:
        return match.group(), None
    label = _next_label(match.string, match.end() - len(value), match.end())
    return match.expand(replacement), label


def redact_credentials(text: str, marker: str = '[redacted]', *, style: str = 'log',
                       paths: PathSpans | None = None) -> str:
    """The one credential rule set, for `analysis.log`, terminal errors and exported reports.

    `style` names the kind of text. 'log' hides whole header values. 'prose' (report text) and 'code'
    (decompiled code and evidence) hide the value alone and keep a closed list of forms that only name a
    credential: a printf placeholder, a call, a comparison, a sentence, and in code a C statement. The bare
    shapes (URL userinfo, `--password x`, SAS signatures, GitHub, AWS, `sk-`, Slack, JWT) are the same for all
    three. With `paths`, a function that finds the paths of a text, a value that starts a path ends with the
    path ('prose' and 'code' only). Linear on any input: each pattern has a literal or lookbehind anchor and bounded or
    possessive repeats, which tests/test_redaction_coverage.py and tests/test_report_credentials.py check."""
    for rule in _replacements(marker, style):
        text = rule[0].sub(rule[1], text) if style == 'log' else rule(text, find=paths)
    return text


def redact_log(text: str, limit: int = 2 * 1024 * 1024) -> str:
    """Hide credentials, then keep the last `limit` characters (last, so a secret is never cut before it is matched)."""
    if limit < 1:
        raise ValueError('log tail limit must be positive')
    return redact_credentials(text)[-limit:]


def diagnose(config):
    """Public convenience alias, with backend import deferred to avoid a cycle."""
    from .backend import diagnose as backend_diagnose
    return backend_diagnose(config)


def describe_backend_exit(returncode: int, log_tail: str) -> str:
    """Return fixed recovery hints for recognizable native process failures.

    Never interpolate untrusted output into UI errors, reports or telemetry.
    The separately saved bounded analysis.log remains the authoritative trace.
    """
    log = log_tail[-(2 * 1024 * 1024):].casefold()
    if 'path element starting with' in log and 'not permitted' in log:
        hint = ('Ghidra rejected a dot-prefixed path component; use a project and '
                'temporary directory without hidden path components')
    elif 'symbols are disabled, but the symbol is already downloaded' in log:
        hint = ('Ghidriff found a matching PDB in a local symbol location while symbol lookup is '
                'disabled (cached-symbol conflict); PatchTrace isolates Ghidra settings per run, so check '
                'for a PDB beside the analysed binary or enable symbol lookup in Setup')
    elif ('unsupportedclassversionerror' in log or 'class file version' in log
          or 'compiled by a more recent version of the java runtime' in log):
        hint = 'JDK is incompatible with Ghidra or one of its plugins; check the supported Java version'
    elif ("no module named 'ghidriff'" in log or 'no module named ghidriff' in log):
        hint = 'Ghidriff installation is missing from the selected external Python environment'
    elif ('outofmemoryerror' in log or 'java heap space' in log
          or 'gc overhead limit exceeded' in log or 'memoryerror' in log):
        hint = 'Ghidra ran out of memory; check available RAM and Ghidriff JVM settings'
    elif ('no space left on device' in log or 'not enough space on the disk' in log
          or 'disk full' in log):
        hint = 'Insufficient disk space for Ghidra analysis; free space on workspace and project drives'
    elif ('accessdeniedexception' in log or 'permission denied' in log
          or 'access is denied' in log):
        hint = 'Filesystem permissions or locks prevent Ghidra analysis; check writable paths'
    else:
        return f'PT-BACKEND: ghidriff exited with code {returncode}; inspect analysis.log'
    return f'PT-BACKEND: ghidriff exited with code {returncode}; {hint}; inspect analysis.log'
