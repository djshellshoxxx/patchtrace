"""The strings delta of an ordered pair of tables (spec WB3 s7, WB3-S5). Pure: no Qt, no I/O.

Identity is the value hash alone, so a string that moved is "in both" and a layout shift adds nothing. What each
side lacks is only claimed where the basis says that type was read completely on both sides (`basis.py`);
otherwise the row says `indeterminate`. Emulation-derived strings keep their heuristic note. Function links come
from `links.py` and are attached, never inferred here; ranking is `rank.py`; edited pairs are `edits.py`.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, replace

from ..enrichment.identity import domain_id
from ..intelligence.tools.normalize import FunctionPairing
from ..pe_overview.models import SectionInfo
from . import rank
from .basis import EMULATION_TYPES, BasisVerdict, compare_bases
from .contracts import (
    ChangeStatus,
    EditRef,
    PairingInfo,
    Side,
    SideObservation,
    StringChange,
    StringLink,
    StringsDelta,
)
from .cues import CueContext, cues_for, secret_kind
from .edits import Candidate, EditPair, pair_edits
from .limits import MAX_CHANGE_LINKS, MAX_CHANGE_OFFSETS, MAX_DELTA_ROWS, NONE_U32
from .links import LinkResult, display_links
from .regions import REGION_RESOURCE, region_for_rva
from .table import CONFIDENCE, ENCODINGS, FLAG_SECRET, TYPES, StringRow, StringTable, shortened

EMULATION_NOTE = 'Found by emulation only: emulation can miss strings, so absence is not evidence.'
_IN_WORD = 'The {other} build holds this text as the end of a longer word.'
IN_WORD_NOTES = frozenset(_IN_WORD.format(other=side) for side in ('older', 'newer'))  # anchors skip these rows
# the spellings `display_text` writes for a character it does not show as itself
_ESCAPE = re.compile(r'\\(?:[tnr]|x[0-9a-f]{2}|u[0-9a-f]{4}|U[0-9a-f]{8})')
_EMULATION = frozenset(TYPES.index(t) for t in EMULATION_TYPES)
_STATIC = frozenset(TYPES.index(t) for t in ('static', 'language'))

Groups = dict[bytes, list[StringRow]]


@dataclass
class _Entry:
    sha: bytes
    older: list[StringRow]
    newer: list[StringRow]
    status: ChangeStatus
    relocated: bool = False
    edit_of: EditPair | None = None
    elsewhere: str | None = None  # `inside-longer` or `first-letter`: the other build may hold the text
    in_word: bool = False  # `inside-longer`, and every longer text found only ends a longer name with it
    held: tuple[tuple[Side, bool], ...] = ()  # edited rows: (half that the other build holds, in_word)
    recased: tuple[Side, ...] = ()  # claimed, but the other build's wide string differs in the first letter's case


def _group(table: StringTable, verdict: BasisVerdict) -> tuple[Groups, int]:
    """Rows of the readable types at or above the harmonized length, by value hash; and the rows left out."""
    readable = {TYPES.index(t) for t in verdict.readable_types}
    minimum = verdict.harmonized.min_length
    groups: Groups = defaultdict(list)
    left_out = 0
    for row in table:
        if row.type in readable and row.length >= minimum:
            groups[row.value_sha256].append(row)
        elif row.type not in readable:
            left_out += 1
    return groups, left_out


def _location(rows: Sequence[StringRow]) -> set[int]:
    return {r.rva if r.rva != NONE_U32 else r.offset for r in rows} - {NONE_U32}


def _classify(sha: bytes, older: list[StringRow], newer: list[StringRow], verdict: BasisVerdict) -> _Entry:
    if older and newer:
        same = {r.encoding for r in older} == {r.encoding for r in newer}
        moved = bool(_location(older) and _location(newer) and _location(older) != _location(newer))
        return _Entry(sha, older, newer, 'both' if same else 'representation-changed', relocated=moved)
    rows = older or newer
    unsure = {TYPES[r.type] for r in rows} & verdict.indeterminate
    side = 'only-older' if older else 'only-newer'
    return _Entry(sha, older, newer, 'indeterminate' if unsure else side)


def _function_keys(rows: Sequence[StringRow], links: LinkResult, side: Side) -> frozenset[str]:
    found = links.complete((side, rows[0].value_sha256))
    return frozenset(link.function.match_id for link in found if link.function.match_id)


def _pair_edits(entries: Sequence[_Entry], links: LinkResult) -> tuple[dict[bytes, _Entry], tuple[str, ...]]:
    """Merge each only-older/only-newer edit pair into one `edited` entry keyed by the newer value hash."""
    olds = [Candidate(e.sha, e.older[0].display, _function_keys(e.older, links, 'older'))
            for e in entries if e.status == 'only-older']
    news = [Candidate(e.sha, e.newer[0].display, _function_keys(e.newer, links, 'newer'))
            for e in entries if e.status == 'only-newer']
    result = pair_edits(olds, news)
    by_sha = {e.sha: e for e in entries}
    merged: dict[bytes, _Entry] = {}
    for pair in result.pairs:
        old, new = by_sha[pair.older], by_sha[pair.newer]
        halves: tuple[tuple[Side, _Entry], ...] = (('older', old), ('newer', new))
        held = tuple((side, half.in_word) for side, half in halves if half.elsewhere)
        merged[pair.older] = merged[pair.newer] = _Entry(
            pair.newer, old.older, new.newer, 'edited', edit_of=pair, held=held, recased=old.recased + new.recased,
            elsewhere='inside-longer' if held else None)
    return merged, result.notes


def _observation(rows: Sequence[StringRow], side: Side, region_of: Callable[[Side, int], str | None]
                 ) -> SideObservation | None:
    if not rows:
        return None
    rvas = sorted({r.rva for r in rows} - {NONE_U32})
    return SideObservation(
        types=tuple(t for t in TYPES if any(TYPES[r.type] == t for r in rows)),
        encodings=tuple(e for e in ENCODINGS if any(ENCODINGS[r.encoding] == e for r in rows)),
        offsets=tuple(sorted({r.offset for r in rows} - {NONE_U32})[:MAX_CHANGE_OFFSETS]),
        rvas=tuple(rvas[:MAX_CHANGE_OFFSETS]), region=region_of(side, rvas[0]) if rvas else None)


def _display(row: StringRow) -> str:
    kind = secret_kind(row.display)
    if row.flags & FLAG_SECRET or kind:
        return f'[redacted {kind or "secret"}]'
    return row.display


def _links(entry: _Entry, links: LinkResult) -> tuple[tuple[StringLink, ...], tuple[StringLink, ...]]:
    """The complete (older, newer) links of one entry."""
    older_sha = entry.edit_of.older if entry.edit_of else entry.sha
    return links.complete(('older', older_sha)), links.complete(('newer', entry.sha))


_OTHER: dict[str, Side] = {'only-older': 'newer', 'only-newer': 'older'}
_WIDE = ENCODINGS.index('UTF-16LE')


def _whole(row: StringRow) -> bool:
    return row.type in _STATIC and len(row.display) >= row.length  # a cut display has lost its end


def _tails(needles: set[str], texts: set[tuple[str, int]]) -> dict[str, bool]:
    """needle -> True when some longer text ends in it at a word boundary, or it has a space; False when it only
    ends longer names. Needles that end no text are absent. Linear: each text is cut once per needle length.
    A text comes with how much longer its display is than its row's length, which only escapes make it: the
    character before a tail may be an escaped one, which ends a word, and the spelling of an escape is not a tail."""
    lengths: dict[str, set[int]] = defaultdict(set)
    for needle in needles:
        lengths[needle[-1:]].add(len(needle))
    ordered = {last: sorted(found) for last, found in lengths.items()}
    out: dict[str, bool] = {}
    for text, extra in texts:
        spans = [match.span() for match in _ESCAPE.finditer(text)] if extra else []
        edges = {edge for span in spans for edge in span}  # an escaped character ends a word before and after it
        # a typed backslash can look like an escape; only when the lengths add up is every one of them real
        inside: set[int] = set()
        if spans and sum(end - start - 1 for start, end in spans) == extra:
            inside = {i for start, end in spans for i in range(start + 1, end)}
        for length in ordered.get(text[-1:], ()):
            if length >= len(text):
                break
            start = len(text) - length
            tail = text[start:]
            if tail in needles and start not in inside:
                out[tail] = out.get(tail, False) or ' ' in tail or start in edges or not text[start - 1].isalnum()
    return out


def _mark_tails(entries: Sequence[_Entry], groups: Mapping[str, Groups], links: LinkResult) -> None:
    """A one-sided static string that the other build holds as the end of a longer one (tail merging by the linker,
    which leaves no string of its own to find there). The other build's decompiled code decides when it can: it
    holds the text (not one-sided), or the functions that use it do not (the claim stands, and is noted). Without
    that, a tail at a word boundary is not claimed for one side; one that only ends a longer name keeps its claim,
    and is noted too."""
    needles: dict[tuple[str, int], dict[str, list[_Entry]]] = defaultdict(lambda: defaultdict(list))
    for entry in entries:
        if entry.status in _OTHER:
            for encoding, text in sorted({(r.encoding, r.display) for r in entry.older or entry.newer if _whole(r)}):
                needles[_OTHER[entry.status], encoding][text].append(entry)
    for (other, encoding), wanted in needles.items():
        texts = {(r.display, len(r.display) - r.length) for found in groups[other].values() for r in found
                 if r.encoding == encoding and _whole(r)}
        code = (links.code or {}).get(other)
        for text, boundary in _tails(set(wanted), texts).items():
            for entry in wanted[text]:
                side: Side = 'older' if entry.older else 'newer'
                users = (link.function.match_id for link in links.complete((side, entry.sha)))
                if code is not None and code.holds(encoding == _WIDE, entry.sha):
                    entry.status, entry.elsewhere, entry.in_word = 'indeterminate', 'inside-longer', False
                elif boundary:
                    entry.elsewhere, entry.in_word = 'inside-longer', False
                    if code is None or not code.shows_no_use(users, encoding == _WIDE, text):
                        entry.status = 'indeterminate'
                elif entry.elsewhere is None:
                    entry.elsewhere, entry.in_word = 'inside-longer', True


def _mark_first_letters(entries: Sequence[_Entry], groups: Mapping[str, Groups], links: LinkResult,
                        region_of: Callable[[Side, int], str | None],
                        after_text: Mapping[str, Collection[int]]) -> None:
    """A wide string whose first letter can be the end of a text too short to have a row. When the two builds agree
    without that letter, and the code does not show that the letter belongs to the string, neither side is claimed.
    Resource strings are stored with a length, not after other text, so they keep their first letter. So does a row
    with no printable byte before it (`after_text`) whose build also holds the shorter text on a row of its own.
    A change of the first letter's case keeps its claims when neither build has a printable byte before the row,
    and the shorter text has no row of its own there and is in neither build's code; the rows are noted."""
    plain: dict[str, set[bytes]] = {'older': set(), 'newer': set()}
    short: dict[str, set[bytes]] = {'older': set(), 'newer': set()}
    own: dict[tuple[str, bytes], tuple[bytes, str]] = {}  # (shorter value, first letter)
    # by shorter value, the first letters of the rows with nothing printable before them; and the other rows
    letters: dict[str, dict[bytes, set[str]]] = {'older': defaultdict(set), 'newer': defaultdict(set)}
    loose: dict[str, set[bytes]] = {'older': set(), 'newer': set()}
    for side, found in groups.items():
        code = (links.code or {}).get(side)
        behind = after_text.get(side)
        rows_of = [(sha, row) for sha, rows in found.items() for row in rows
                   if row.encoding == _WIDE and row.type in _STATIC
                   and not (row.rva != NONE_U32 and region_of(side, row.rva) == REGION_RESOURCE)]
        plain[side] = {sha for sha, _ in rows_of}
        for sha, row in rows_of:
            cut = shortened(row)
            if cut is None or (code is not None and code.holds(True, sha)):
                continue
            apart = behind is not None and CONFIDENCE[row.confidence] == 'verified-bytes' and row.offset not in behind
            if apart:
                letters[side][cut.value_sha256].add(row.display[0])
            else:
                loose[side].add(cut.value_sha256)
            if not (apart and cut.value_sha256 in plain[side]):
                short[side].add(cut.value_sha256)
                own[side, sha] = cut.value_sha256, row.display[0]
    codes = tuple((links.code or {}).values())

    def case_change(side: str, other: str, value: bytes, letter: str) -> bool:
        partners = letters[other].get(value, ())
        return (bool(partners) and all(p != letter and p.swapcase() == letter for p in partners)
                and value not in loose[side] and value not in loose[other] and value not in plain[other]
                and not any(found.holds(True, value) for found in codes))
    for entry in entries:
        if entry.status not in _OTHER:
            continue
        other = _OTHER[entry.status]
        side = 'older' if entry.older else 'newer'
        code = (links.code or {}).get(side)
        if code is not None and code.holds(True, entry.sha):
            continue
        cut_value, letter = own.get((side, entry.sha), (None, ''))
        partly = cut_value is not None and (cut_value in plain[other] or cut_value in short[other])
        recased = partly and case_change(side, other, cut_value, letter)
        if partly and not recased or entry.sha in plain[side] and entry.sha in short[other]:
            entry.status, entry.elsewhere = 'indeterminate', 'first-letter'
        elif recased:
            entry.recased = (side,)


def _recased_notes(entry: _Entry) -> list[str]:
    notes = []
    for half in entry.recased:
        other = 'newer' if half == 'older' else 'older'
        said = (f'The {half} text of this edit differs from a wide string in the {other} build only in the case of '
                'its first letter.' if entry.edit_of else
                f'Only the case of the first letter differs from a wide string in the {other} build.')
        notes.append(f'{said} That letter can also be a one-letter text stored before the rest of the string.')
    return notes


def _notes(entry: _Entry) -> list[str]:
    if entry.elsewhere is None:
        return []
    if entry.edit_of:  # say only where the bytes are: the code check was made for a one-sided claim
        return [f'The {"newer" if half == "older" else "older"} build holds the {half} text of this edit as the end '
                f'of a longer {"word" if in_word else "string"}.' for half, in_word in entry.held]
    this, other = ('newer', 'older') if entry.newer else ('older', 'newer')
    unsure = f'so it is not established that only the {this} build has this text.'
    if entry.elsewhere == 'first-letter':
        return [f'A wide string in the {other} build differs from this one only by a first letter, which can be the '
                f'end of the text stored before it, {unsure}']
    if entry.in_word:
        return [_IN_WORD.format(other=other)]
    held = f'The {other} build holds this text as the end of a longer string'
    if entry.status == 'indeterminate':
        return [f'{held}, {unsure}']
    return [f'{held}. The decompiled code of the {other} build shows no use of the text on its own by the functions '
            'that use it here.']


def _change(entry: _Entry, links: LinkResult, contexts: Mapping[Side, CueContext],
            region_of: Callable[[Side, int], str | None]) -> StringChange:
    rows = entry.newer or entry.older
    pair = entry.edit_of
    side: Side = 'newer' if entry.newer else 'older'
    older = _observation(entry.older, 'older', region_of)
    newer = _observation(entry.newer, 'newer', region_of)
    region = (newer or older).region
    context = replace(contexts.get(side, CueContext()), region=region)
    display = _display(rows[0])
    lookalike = bool(pair and pair.lookalike)
    cues = cues_for(rows[0].display, context, lookalike=lookalike)
    before, after = _links(entry, links)
    found = (*before, *after)
    listed, unlisted = display_links(before, after)
    emulation = any(r.type in _EMULATION for r in rows) and entry.status != 'both'
    tier, reasons = rank.review_tier(entry.status, cues, found, emulation=emulation, lookalike=lookalike,
                                     format_spec=bool(pair and pair.format_spec), elsewhere=entry.elsewhere,
                                     recased=bool(entry.recased))
    notes = [*([EMULATION_NOTE] if emulation else []), *_notes(entry), *_recased_notes(entry)]
    edit = EditRef(of=pair.older.hex(), kind=pair.kind) if pair else None
    ident = domain_id('strings.change', 1, {'value': entry.sha.hex(), 'of': pair.older.hex() if pair else None})
    return StringChange(
        id=ident, value_sha256=entry.sha.hex(), display=display, length=rows[0].length, status=entry.status,
        older=older, newer=newer, links=listed, unlisted_functions=unlisted, cues=cues, review_tier=tier, reasons=reasons, notes=tuple(notes),
        edit=edit, lookalike_of=pair.older.hex() if lookalike else None)


def compute_delta(older: StringTable, newer: StringTable, *, pairing: FunctionPairing,
                  links: LinkResult | None = None, contexts: Mapping[Side, CueContext] | None = None,
                  sections: Mapping[Side, Sequence[SectionInfo]] | None = None,
                  after_text: Mapping[str, Collection[int]] | None = None) -> StringsDelta:
    """`older` and `newer` must be tables of those sides (`PT-STR-STALE` otherwise). `contexts` carry each build's
    imports and the project's anchors for the cues; `sections` give the region of a string's RVA; `after_text` the
    offsets per side with a printable byte before them (a side without an entry is unknown)."""
    verdict = compare_bases(older.basis, newer.basis)
    digests = {'older_basis_digest': older.basis.digest(), 'newer_basis_digest': newer.basis.digest()}
    link_map = links or LinkResult({})
    pairing_notes = [*pairing.notes, *link_map.notes]
    pairing_info = PairingInfo(available=pairing.available, notes=tuple(n[:256] for n in pairing_notes))
    if not verdict.comparable:
        return StringsDelta(**digests, comparable=False, basis_notes=verdict.block_reasons, pairing=pairing_info)
    old_groups, old_left = _group(older, verdict)
    new_groups, new_left = _group(newer, verdict)
    entries = [_classify(sha, old_groups.get(sha, []), new_groups.get(sha, []), verdict)
               for sha in sorted(old_groups.keys() | new_groups.keys())]
    groups = {'older': old_groups, 'newer': new_groups}
    _mark_tails(entries, groups, link_map)  # before pairing: an unchanged string must not become half of an edit
    def region_of(side: Side, rva: int) -> str | None:
        return region_for_rva(rva, sections[side]) if sections and side in sections else None
    _mark_first_letters(entries, groups, link_map, region_of, after_text or {})
    merged, edit_notes = _pair_edits(entries, link_map)
    final = [e for e in entries if e.sha not in merged]
    final += {id(e): e for e in merged.values()}.values()
    changes = [_change(e, link_map, contexts or {}, region_of) for e in final
               if e.status != 'both' or (e.relocated and any(_links(e, link_map)))]
    changes.sort(key=rank.sort_key)
    counts = _counts(final, old_left + new_left)
    over = sum(1 for change in changes if change.unlisted_functions)
    if over:
        note = (f'{over} strings are used by more functions than the {MAX_CHANGE_LINKS} links listed per row; '
                'review order and the function filter use all of them')
        pairing_info = PairingInfo(available=pairing.available, notes=(*pairing_info.notes, note))
    return StringsDelta(
        **digests, comparable=True, harmonized=verdict.harmonized,
        basis_notes=tuple(n[:256] for n in (*verdict.notes, *edit_notes)), counts=counts,
        changes=tuple(changes[:MAX_DELTA_ROWS]), truncated=len(changes) > MAX_DELTA_ROWS, pairing=pairing_info)


def _counts(entries: Sequence[_Entry], left_out: int) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for entry in entries:
        counts[entry.status] += 1
        counts['relocated'] += entry.relocated
    counts['not-compared-rows'] = left_out
    return dict(sorted(counts.items()))
