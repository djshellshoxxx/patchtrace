"""Text normalisation for names, queries and indexed display text (WB1 section 6, 7).

`fold` is for names only (compat forms, case); `sanitize_text` escapes what must never reach an index or a UI
verbatim. Its rules equal `intelligence.tools.common.display_text` (a test cross-checks them), except that code
and multi-line text may keep real newlines.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable
from itertools import product
from math import prod

from patchtrace.search.errors import SearchError

_INVISIBLE = frozenset({'Cc', 'Cf', 'Cs', 'Co', 'Cn', 'Zl', 'Zp'})
_ESCAPES = {'\n': '\\n', '\t': '\\t', '\r': '\\r'}
# In the full-text tables only, a control or format character is written as a run of control characters that hold its
# code point. The tokenizer takes the run as a gap between words (`<tab>Show` would otherwise be the word `tShow`),
# and `restore_separators` gets the escaped form back for display. Sanitised text holds no control characters, so the
# run is unambiguous. A newline kept by `multiline` stays itself.
_MARK = '\x1f'
_DIGIT = 0x0e  # the hex digits 0..15 of a code point are the characters 0x0e..0x1d
_MARKED = re.compile('\x1f([\x0e-\x1d]*)\x1f')
_GAP = _MARK * 2  # a run without digits: a gap between words that a result does not show
# An escape that is written as such in the text (FLOSS display values, string literals in decompiled code).
_WRITTEN = re.compile(r'\\(?:[ntr]|x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8})')
# In a query: in any letter case, because `\netdriver` is typed for `\NetDriver` and the other way round. `\u000e0041`
# can be the eight-digit form, or the four-digit one before a word (`_ways`): a text may hold `\u000aAdded` as such.
_TYPED = re.compile(r'\\(?i:(?-i:U)[0-9a-f]{8}|u00(?:0[1-9a-f]|10)[0-9a-f]{4}|[ntr]|x[0-9a-f]{2}|u[0-9a-f]{4})')
# The last one, typed in part.
_CUT = re.compile(r'\\(?i:(?-i:U)[0-9a-f]{0,7}|u00(?:0[1-9a-f]|10)[0-9a-f]{1,3}|x[0-9a-f]?|u[0-9a-f]{0,3})$')
_TYPED_CUT = re.compile(f'{_CUT.pattern}|{_TYPED.pattern}')
_READ_ALL_WAYS = 256  # spellings of one word or phrase: eight escapes, each also read as plain text
_PATH_START = re.compile(r'[\W_]*\\([ntrNTR])[^\\]{1,3}\\*')
_CODE = re.compile(r'\b(?i:x[0-9a-f]{2}|u[0-9a-f]{4}|u[0-9a-f]{8})\b')
_ESCAPE_WORD = '\ue001'  # stands for the backslash of an escape in `shown_copy`; no other text holds this character
# Between two copies of one text (`text_copies`, `shown_copy`): a token of a private-use character.
# Indexed text and queries never hold one, so no phrase crosses it, and `hit_part` cuts a snippet there.
COPY_BREAK = '\x1e\ue000\x1e'
_BREAK = re.compile('[\x1e\ue000]+')
_AUTO_NAME = re.compile(r'(?:thunk_)?(?:FUN|LAB|DAT|PTR|SUB|sub|loc|off|unk)_[0-9a-fA-F]{4,}')


def nfc(text: str) -> str:
    return unicodedata.normalize('NFC', text)


def fold(text: str) -> str:
    """NFKC + casefold: the stored and queried form of a name."""
    return unicodedata.normalize('NFKC', text).casefold()


def is_auto_name(name: str) -> bool:
    """Ghidra/IDA placeholder names (`FUN_140001a40`, `sub_401000`, `LAB_...`): ranked last, never fuzzy."""
    return _AUTO_NAME.fullmatch(name) is not None


def sanitize_text(value: str, limit: int, *, multiline: bool = False) -> str:
    """Plain-text rendering of untrusted text: control, format (bidi, zero-width), surrogate, private-use and
    unassigned characters are escaped and the result is capped at `limit` characters. STX and ETX (the snippet
    markers) are control characters, so they never occur in sanitised text."""
    return sanitize_bounded(value, limit, multiline=multiline)[0]


def sanitize_bounded(value: str, limit: int, *, multiline: bool = False,
                     separators: bool = False) -> tuple[str, bool]:
    """`sanitize_text`, and whether the cap cut the text. `separators` (index text) writes what would be escaped as
    a word separator, see `restore_separators`; the cap counts the escaped form, so it cuts at the same place."""
    out: list[str] = []
    size = 0
    for char in value:
        if char == ' ' or unicodedata.category(char) not in _INVISIBLE or (multiline and char == '\n'):
            piece = char
        elif char in _ESCAPES:
            piece = _ESCAPES[char]
        elif ord(char) < 0x100:
            piece = f'\\x{ord(char):02x}'
        elif ord(char) < 0x10000:
            piece = f'\\u{ord(char):04x}'
        else:
            piece = f'\\U{ord(char):08x}'
        if size + len(piece) > limit - 3:
            out.append('...')
            return ''.join(out), True
        out.append(_mark(ord(char)) if separators and piece != char else piece)
        size += len(piece)
    return ''.join(out), False


def _mark(code: int) -> str:
    return _MARK + ''.join(chr(_DIGIT + int(digit, 16)) for digit in f'{code:x}') + _MARK


def _unmark(match: re.Match[str]) -> str:
    if not match[1]:
        return ''
    code = int(''.join(f'{ord(char) - _DIGIT:x}' for char in match[1]), 16)
    return sanitize_text(chr(code), 16) if code <= 0x10FFFF else match[0]


def restore_separators(text: str) -> str:
    return _MARKED.sub(_unmark, text).replace(_ESCAPE_WORD, '\\')


def _written_mark(match: re.Match[str]) -> str:
    written = match[0]
    code = ord({'n': '\n', 't': '\t', 'r': '\r'}[written[1]]) if len(written) == 2 else int(written[2:], 16)
    # Only where the mark is restored to the same text: `\x41` is written out, not an escape of this index.
    return _mark(code) if code <= 0x10FFFF and sanitize_text(chr(code), 16) == written else written


def _as_words(text: str) -> str:
    return _WRITTEN.sub(_written_mark, text) if '\\' in text else text


def _by_line(text: str, readings: Callable[[str], list[str]]) -> list[str]:
    """Copies of only the lines that a reading changes, marked as cut from more text: code is long."""
    lines = text.split('\n') if '\\' in text else []
    return [('…' if i else '') + copy.strip(' ') + ('…' if i < len(lines) - 1 else '')
            for i, line in enumerate(lines) for copy in readings(line)]


def text_copies(text: str) -> list[str]:
    r'''A sanitised string or note with each written escape as a separator, where that differs, so that the word
    after one is found. The copy stands beside the text, never in place of it: `C:\new` is a path.'''
    copy = _as_words(text)
    return [copy] if copy != text else []


def code_copies(text: str) -> list[str]:
    return _by_line(text, text_copies)


def _as_shown(text: str) -> list[str]:
    shown = restore_separators(text)
    copy = _WRITTEN.sub(_escape_word, shown)
    return [copy] if copy != shown else []


def shown_copy(text: str) -> list[str]:
    r'''A string or note as a result shows it, where that holds an escape, so that what is copied from a result is
    found. Each escape is a word of its own that only `typed_as_shown` makes: `\nopen` does not hold `nopen`.'''
    return _as_shown(text.replace('\n', '\\n'))


def shown_code(text: str) -> list[str]:
    """`shown_copy` for code, where a result shows a line break as a space: only the lines with an escape are
    copied, unless the code holds a control character itself."""
    return _as_shown(text) if _MARK in text else _by_line(text, _as_shown)


def _escape_word(match: re.Match[str]) -> str:
    return _as_escape(match[0])


def _as_escape(written: str) -> str:
    return _GAP + _ESCAPE_WORD + written.removeprefix('\\') + _GAP


def _ways(typed: str) -> list[str]:
    """One escape of a query as every text that it can stand for: the escape first, itself last."""
    short = [_as_escape(typed[:6]) + typed[6:]] if typed[:2] in ('\\u', '\\U') and len(typed) > 6 else []
    return [_as_escape(typed), *short, typed]


def typed_as_shown(text: str, *, prefix: bool = False) -> list[str]:
    r"""Query text for the column of `shown_copy`: every way to read it with one or more escapes. Empty when
    it holds nothing that a result writes for a control character: an escape or, without any, the code alone
    (`x1b`). In `Key:\tSystem\netdriver` the tab is an escape and `\n` begins a path part, so each may also be
    plain text; with more than `_READ_ALL_WAYS` readings it is read as a result writes it. `prefix`: the last may
    be typed in part."""
    pattern = _CODE if '\\' not in text else _TYPED_CUT if prefix else _TYPED
    ways = [_ways(found) for found in pattern.findall(text)]
    if prod(map(len, ways)) > _READ_ALL_WAYS:
        exact = _WRITTEN if '\\' in text else _CODE
        starts = [text, _CUT.sub(_escape_word, text)] if prefix else [text]
        return [t for t in dict.fromkeys(exact.sub(_escape_word, start) for start in starts) if t != text]
    readings = []
    for chosen in list(product(*ways))[:-1]:
        words = iter(chosen)
        readings.append(pattern.sub(lambda _match, words=words: next(words), text))
    return list(dict.fromkeys(readings))


def path_start_letter(text: str) -> str:
    r"""The n, t or r of one short path part such as `\nt` or `..\temp\`, or ''. Typed without `*` it is not
    completed after a shown `\n`, `\t` or `\r`: `\nt` would bring every text with a line break before a word
    with t. With four characters after the letter hardly any word begins so: `\tExpo` is a shown text."""
    part = _PATH_START.fullmatch(text)
    return part[1].lower() if part else ''


ONLY_WHOLE = re.compile(r'in text where \\[ntr] is shown for a real [a-z ]+, type ".*?\*" to find longer words')


def only_whole(word: str) -> str:
    """What to type where the last word of a query is not completed, see `path_start_letter`; else ''. Always of the
    form `ONLY_WHOLE`: the panel takes it out of the reading of the query."""
    letter = path_start_letter(word)
    name = {'n': 'line break', 't': 'tab', 'r': 'carriage return'}.get(letter)
    return f'in text where \\{letter} is shown for a real {name}, type "{word}*" to find longer words' if name else ''


def hit_part(snippet: str) -> str:
    '''The part of a raw snippet that comes from one copy: the first with the most highlights.'''
    return max(_BREAK.split(snippet), key=lambda part: part.count('\x02'))


def query_error(message: str) -> SearchError:
    return SearchError('PT-SEARCH-QUERY', message, recoverable=True)


def clean_query_text(text: str) -> str:
    """NFC text with runs of whitespace collapsed; refuses what cannot be searched or safely shown."""
    try:
        text.encode('utf-8')
    except UnicodeEncodeError:
        raise query_error('the query contains an unpaired surrogate') from None
    for char in text:
        if unicodedata.category(char) in _INVISIBLE and char not in '\t\n\r':
            raise query_error(f'the query contains a control or invisible character (U+{ord(char):04X})')
    return ' '.join(nfc(text).split())
