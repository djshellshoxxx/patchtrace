"""The one rule for characters that untrusted text may not carry into a stored or displayed field: control (C0, DEL and
C1), format (bidirectional, zero-width, byte order mark, soft hyphen, tag), surrogate and line or paragraph separator
(U+2028, U+2029: Qt breaks a one-line label at them) code points. Each sink picks
its own replacement: `pe_overview` a `?`, `intelligence.tools.process.sanitize` a space. Sinks that clean whole
texts (stored stderr, advisory text, PE resource strings) call `replace_hostile`, the same rule in one pass."""
from __future__ import annotations

import unicodedata

_HOSTILE = frozenset({'Cc', 'Cf', 'Cs', 'Zl', 'Zp'})
# Unicode's default-ignorable code points of other categories: a renderer draws nothing for them. Variation
# selectors, fillers, the combining grapheme joiner, and code points reserved for more of this kind. Last, what a Qt
# text view turns into something else: the noncharacters U+FDD0 to U+FDEF (two of them are its frame marks and become
# a line break) and the object replacement character, which it draws as an object that is not there.
_BLANK = ((0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x2065, 0x2065),
          (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0xE0000, 0xE0FFF),
          (0xFDD0, 0xFDEF), (0xFFFC, 0xFFFC))


def is_hostile(char: str) -> bool:
    return unicodedata.category(char) in _HOSTILE


def is_hidden(char: str) -> bool:
    """A character that a reader of a text view cannot see: a hostile or another default-ignorable one."""
    return is_hostile(char) or any(first <= ord(char) <= last for first, last in _BLANK)


def _spelled(char: str) -> str:
    code = ord(char)
    return f'\\x{code:02x}' if code < 0x100 else (f'\\u{code:04x}' if code < 0x10000 else f'\\U{code:08x}')


def escape_hidden(text: str, keep: str = '\n\t') -> tuple[str, dict[str, int]]:
    """`text` with every hidden character spelled out as `escape_text` does, and the number of each spelling.
    The characters in `keep` pass and are not counted."""
    hidden = {char: _spelled(char) for char in set(text) if char not in keep and is_hidden(char)}
    counts = {spelling: text.count(char) for char, spelling in sorted(hidden.items())}
    return text.translate({ord(char): spelling for char, spelling in hidden.items()}), counts


def exact_text(text: str) -> tuple[str, str]:
    """`text` for a view that must hide nothing, such as the preview of what is sent, and the sentence about
    the characters that it spells out ('' when there are none). What is sent is `text`, not this spelling."""
    shown, counts = escape_hidden(text)
    total = sum(counts.values())
    if not total:
        return shown, ''
    first = next(iter(counts))
    if total == 1:
        return shown, f'1 invisible or control character is shown as {first}; the original character is sent.'
    return shown, (f'{total:,} invisible or control characters are shown as escapes such as {first}; '
                   'the original characters are sent.')


def escape_text(text: str, keep: str = '') -> str:
    """Visible `\\xNN`, `\\uNNNN` or `\\UNNNNNNNN` spelling of every hostile character, for text a person reads in a
    terminal or an export; characters listed in `keep` (for example a newline the renderer itself wrote) pass."""
    return ''.join(char if char in keep or not is_hostile(char) else _spelled(char) for char in text)


def replace_hostile(text: str, replacement: str = '', keep: str = '') -> str:
    """`text` with every hostile character replaced by `replacement` (removed by default), one replacement per
    character; the characters in `keep` (a newline or a tab a sink shows on purpose) pass. The rule is asked once per
    distinct character and the text is rewritten by one `str.translate`, so the cost stays linear and in C instead of
    one Python call per character of a megabyte of stderr."""
    if text.isprintable():  # no control, format, surrogate or separator character at all
        return text
    hostile = [ord(char) for char in set(text) if char not in keep and is_hostile(char)]
    return text.translate(dict.fromkeys(hostile, replacement or None)) if hostile else text
