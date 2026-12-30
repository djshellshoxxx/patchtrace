"""Text normalisation for names, queries and indexed display text (WB1 section 6, 7).

`fold` is for names only (compat forms, case); `sanitize_text` escapes what must never reach an index or a UI
verbatim. Its rules equal `intelligence.tools.common.display_text` (a test cross-checks them), except that code
and multi-line text may keep real newlines.
"""
from __future__ import annotations

import re
import unicodedata

from patchtrace.search.errors import SearchError

_INVISIBLE = frozenset({'Cc', 'Cf', 'Cs', 'Co', 'Cn', 'Zl', 'Zp'})
_ESCAPES = {'\n': '\\n', '\t': '\\t', '\r': '\\r'}
# In the full-text tables only, a control or format character is written as a run of control characters that hold its
# code point. The tokenizer takes the run as a gap between words (`<tab>Show` would otherwise be the word `tShow`),
# and `restore_separators` gets the escaped form back for display. Sanitised text holds no control characters, so the
# run is unambiguous. A newline kept by `multiline` stays itself.
_MARK = '\x1f'
_DIGIT = 0x0e  # the hex digits 0..15 of a code point are the characters 0x0e..0x1d
_MARKED = re.compile('\x1f([\x0e-\x1d]+)\x1f')
# An escape that is written as such in the text (FLOSS display values, string literals in decompiled code).
_WRITTEN = re.compile(r'\\(?:[ntr]|x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8})')
# Between two copies of one text (`text_copies`, `code_copies`): a token of a private-use character. Indexed
# text and queries never hold one, so no phrase crosses it, and `hit_part` cuts a snippet there.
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
    code = int(''.join(f'{ord(char) - _DIGIT:x}' for char in match[1]), 16)
    return sanitize_text(chr(code), 16) if code <= 0x10FFFF else match[0]


def restore_separators(text: str) -> str:
    return _MARKED.sub(_unmark, text)


def _written_mark(match: re.Match[str]) -> str:
    written = match[0]
    code = ord({'n': '\n', 't': '\t', 'r': '\r'}[written[1]]) if len(written) == 2 else int(written[2:], 16)
    # Only where the mark is restored to the same text: `\x41` is written out, not an escape of this index.
    return _mark(code) if code <= 0x10FFFF and sanitize_text(chr(code), 16) == written else written


def _as_words(text: str) -> str:
    return _WRITTEN.sub(_written_mark, text) if '\\' in text else text


def text_copies(text: str) -> list[str]:
    '''Other readings of a sanitised string or note, each a whole copy where it differs from `text`: as a
    result shows it, so that shown text is found as it stands, and with each written escape as a separator, so
    that the word after it is found. They stand beside the text, never in place of it: `C:\new` is a path.'''
    shown = restore_separators(text).replace('\n', '\\n')
    return [copy for copy in (shown, _as_words(text)) if copy != text]


def code_copies(text: str) -> list[str]:
    '''`text_copies` for code, which is long: only the lines that hold a written escape are copied for their
    words, marked as cut from more text. A line break stays itself: a result shows it as a space.'''
    shown, lines = restore_separators(text), text.split('\n') if '\\' in text else []
    copies = [shown] if shown != text else []
    for i, line in enumerate(lines):
        if (copy := _as_words(line)) != line:
            copies.append(('…' if i else '') + copy.strip(' ') + ('…' if i < len(lines) - 1 else ''))
    return copies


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
