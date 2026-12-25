"""Small diagnostic summaries and bounded log redaction; never dump environment."""
from __future__ import annotations

import re
from functools import lru_cache, partial

_ASSIGNMENT = re.compile(
    r'''(?ix)(authorization["']?\s*[:=]\s*["']?\s*(?:(?:bearer|basic)\s+)?|
    (?:api[_-]?key|access[_-]?key|secret[_-]?key|token|password|secret)["']?\s*[:=]\s*)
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
# ends the flag, so `--token-file x` and `--max-tokens 5` stay (`--token=x` is an assignment). The lookbehind gives a
# run of dashes one attempt, not one per dash. An unquoted value runs to whitespace, commas included, so a finished
# `[redacted]` from an earlier pass is skipped (not one with text glued to it); a quote that never closes hides the rest.
_ARGV_SECRET = re.compile(
    r'''(?ix)(?<![\w-])(--[a-z0-9_-]{0,24}?(?:api[_-]?key|access[_-]?key|secret[_-]?key|token|password|passwd|secret)
    ["']?(?:[ \t]{1,16}|[ \t]{0,16},[ \t]{0,16}))
    (?:"[^"\r\n]*+"|'[^'\r\n]*+'|(?!\[redacted\](?:[\s,"']|\Z))[^\s"']++|["'][^\r\n]*+)'''
)
# header.payload.signature, each base64url, header and payload starting '{"'. The lookbehind gives a run of 'eyJ' one
# attempt, not one per offset, yet admits an escaped delimiter ('%3DeyJ'); the caps sit far above any real segment.
_JWT = re.compile(
    r'(?:(?<![A-Za-z0-9_-])|(?<=%[0-9A-Fa-f]{2}))'
    r'eyJ[A-Za-z0-9_-]{1,8192}+\.eyJ[A-Za-z0-9_-]{1,65536}+\.[A-Za-z0-9_-]{0,8192}+'
)


# --- the narrower forms for report text -----------------------------------------------------------------------------
# A log line can lose its tail without harm, so its header rules hide the rest of the line. A report is prose about code:
# "Missing stack cookie: the patched function ..." and `token = OpenProcessToken(hProc)` must survive, so there a header or
# an assignment counts only with a value that has the shape of one. Group 1 is the label, the rest of a match the value.
_AUTH_VALUE = re.compile(
    r'''(?ix)(\bauthorization["']?\s{0,16}[:=]\s{0,16}["']?)(?:
    (?:digest|oauth|hawk|aws4-hmac-sha256)\s{1,16}(?=\S{0,256}=)[^\r\n]+
    |(?:basic|bearer|token|api-?key|negotiate|ntlm)\s{1,16}(?!tokens?\b|%)[^\s,;"']+
    |(?!cve-|cwe-)(?=[^\s,;"']{0,256}[0-9])[^\s,;"'%]{16,}
    |[a-z][\w-]{0,30}\s{1,16}(?=[^\s,;"']{0,256}[0-9])[^\s,;"'%]{20,})'''
)
_COOKIE_PAIRS = re.compile(
    r'''(?ix)(cookie["']?[ \t]{0,8}:[ \t]{0,64}["']?)
    (?=[^\s=;,"']{1,256}=)[^\s;,"']++(?:;[ \t]{0,8}[^\s=;,"']{1,256}(?:=[^\s;"']*+)?)*+'''
)
_BEARER_VALUE = re.compile(
    r'''(?ix)(\bbearer\s{1,16})(?!(?:tokens?|auth\w*|credentials?|schemes?|headers?|certificates?|capabilit\w+|values?|keys?
    |and|or|is|was|are|were|in|on|for|with|without|of|to|the|a|an|must|can|may|not|has|have)\b)[a-z0-9._~+/-][^\s,;"']*'''
)
_KEYS = r'(?:api[_-]?key|access[_-]?key|secret[_-]?key|access[_-]?token|password|secret)'
_NOT_A_CALL = r'(?![a-z_][\w:]{0,128}[ ]?\()'  # `token = OpenProcessToken(...)` names a function, not a secret
_PROSE_ASSIGNMENT = re.compile(
    rf'''(?ix)({_KEYS}["']?\s{{0,16}}[:=](?!=)\s{{0,16}}){_NOT_A_CALL}
    (?:"[^"\r\n]*"|'[^'\r\n]*'|["']?[^\s,;"']++(?:[,;][^\s,;"']++)*+)'''
)
# In a report about Windows code "token" is an access token far more often than a credential: a bare value needs
# `token=value` without a space, quotes, or the length of a real one.
_PROSE_TOKEN = re.compile(
    rf'''(?ix)(token["']?(?:=(?!=)(?=[^\s"']){_NOT_A_CALL}(?!(?:0x[0-9a-f]+|[0-9]+)\b)
    |\s{{0,16}}[:=](?!=)\s{{0,16}}(?=["']|[^\s,;"'()]{{16}}){_NOT_A_CALL}(?=["']|[^\s,;"']{{0,256}}[0-9])))
    (?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s,;"']+)'''
)
# Code: a string literal, a value inside a literal (its closing quote follows), or `key=value` without a space, which a
# decompiler never prints for an assignment. The first character keeps `L"token=",L"..."` from pairing the wrong quotes.
_CODE_ASSIGNMENT = re.compile(
    rf'''(?ix)((?:{_KEYS}|token)["']?\s{{0,16}}(?:==?|:)\s{{0,16}})
    (?:(?:L|u8|u)?"(?![\s,;)+])[^"\r\n]+"|'(?![\s,;)+])[^'\r\n]{{2,}}'|[^\s,;"'()]++(?=["']))
    |((?:{_KEYS}|token)=)(?![=>*&]|param_|local_)[^\s,;"'()]++(?!\()'''
)
# `password=%s` in a format string is evidence, not a secret (`%2F` is percent-encoding, so it does not count).
_PLACEHOLDER = re.compile(r'''(?:[^=\s"']{1,64}=)?["']?%(?![0-9A-Fa-f]{2})[-+ #0-9.*]{0,8}[hlwI]{0,2}[A-Za-z]''')
_CLOSING_QUOTE = re.compile(r'''["'](?:[\s,;)+]|\Z)''')  # code only: the quote ends the literal `"--token "`

# One list per kind of text, in the order the rules run; `\1` keeps the label.
_SHAPES = ((_ARGV_SECRET, r'\1{}'), (_SAS_SIGNATURE, r'\1{}'), (_BARE_TOKENS, '{}'), (_JWT, '{}'))
_RULES = {
    'log': ((_URL_AUTH, r'\1{}@'), (_AUTH_HEADER, r'\1{}'), (_COOKIE_HEADER, r'\1{}'), (_ASSIGNMENT, r'\1{}'),
            (_ARGV_SECRET, r'\1{}'), (_SAS_SIGNATURE, r'\1{}'), (_BEARER, r'\1{}'), (_BARE_TOKENS, '{}'), (_JWT, '{}')),
    'prose': ((_URL_AUTH, r'\1{}@'), (_AUTH_VALUE, '{}'), (_COOKIE_PAIRS, r'\1{}'), (_PROSE_ASSIGNMENT, '{}'),
              (_PROSE_TOKEN, r'\1{}'), (_BEARER_VALUE, '{}'), *_SHAPES),
    'code': ((_URL_AUTH, r'\1{}@'), (_AUTH_VALUE, '{}'), (_COOKIE_PAIRS, r'\1{}'), (_CODE_ASSIGNMENT, '{}'),
             (_BEARER_VALUE, '{}'), *_SHAPES),
}


@lru_cache(maxsize=8)
def _replacements(marker: str, style: str) -> tuple:
    templates = [(pattern, template.format(marker)) for pattern, template in _RULES[style]]
    if style == 'log':
        return tuple(templates)
    return tuple((pattern, partial(_hide, replacement, style)) for pattern, replacement in templates)


def _hide(replacement: str, style: str, match: re.Match) -> str:
    label = next((g for g in match.groups() if g is not None), '')
    value = match.group()[len(label):]
    keep = _PLACEHOLDER.match(value) or (style == 'code' and _CLOSING_QUOTE.match(value))
    return match.group() if keep else match.expand(replacement)


def redact_credentials(text: str, marker: str = '[redacted]', *, style: str = 'log') -> str:
    """The one credential rule set, for `analysis.log`, terminal errors and exported reports.

    `style` names the kind of text. 'log' hides whole header values. 'prose' (report text) and 'code' (decompiled code
    and evidence, which otherwise stays byte for byte) need a value with the shape of a credential and leave a printf
    placeholder alone. The bare shapes (URL userinfo, `--password x`, SAS signatures, GitHub, AWS, `sk-`, Slack, JWT)
    are the same patterns for all three. Linear on any input: each pattern has a literal or lookbehind anchor and no
    nested quantifier; tests/test_redaction_coverage.py and tests/test_report_credentials.py run hostile inputs."""
    for pattern, replacement in _replacements(marker, style):
        text = pattern.sub(replacement, text)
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
