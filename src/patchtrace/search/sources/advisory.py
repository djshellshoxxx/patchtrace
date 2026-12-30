"""Groups `adv` (stored CSAF advisories) and `cve` (CVE snapshot descriptions) (WB1 section 7).

Both stores are read through ports (`AdvisoryStore.advisories()` has the `AdvisoryPort` shape), once, on the GUI
thread. Every revision stays indexed: a superseded advisory or an older snapshot is flagged in `extra`, never
dropped. Vendor and database text is an untrusted claim: tags are stripped, each document is capped at 64 KiB (a
cut document says so, and KB ids are read before the cut), and the wording stays "advisory text" (no causation is
implied). KB and CWE ids become their own documents.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Any, Protocol

from patchtrace.enrichment.cve import superseded
from patchtrace.search.segment import SegmentDoc
from patchtrace.search.sources.base import SourceSpec, skipped

ADV_KINDS = ('advisory', 'cwe', 'kb')
CVE_KINDS = ('cve', 'cwe')
TABLE_SETS = ('text',)
# 2: a cut document and an advisory that was not read are marked, KB ids come from the whole text, and only markup
# is removed, not every text between angle brackets; 3: only tags that HTML knows and that work as markup;
# 4: cut lists are marked, and 'older snapshot' goes by provider times
ADVISORY_VERSION = 4
MAX_TEXT_BYTES = 64 * 1024
EXTRA_CHARS = 200
NO_ADVISORIES = 'Advisories are not available for this project.'
NO_SNAPSHOTS = 'CVE records are not available for this project.'
CUT_LISTS = 'At least one CVE record does not hold, or may not hold, every product, CWE or reference of its provider.'
# Markup is a comment, a declaration, or a tag of a known element that works as markup: it has attributes, or the
# text has its other half (`<b>` and `</b>`), or the element never has one (`<br>`). `o:p` is Office markup. All
# else is text. That includes the bare tag that a text is about: `a crafted <iframe> element`, `copy <dir>`; and
# `< 1.5 and >`, `<https://...>`, `<KB5012345>`, `if (a<b && c>0)`, `vector<Token>`.
_ELEMENTS = frozenset(
    'a abbr acronym address applet area article aside audio b base basefont bdi bdo big blockquote body '
    'br button canvas caption center cite code col colgroup data datalist dd del details dfn dialog dir '
    'div dl dt em embed fieldset figcaption figure font footer form frame frameset h1 h2 h3 h4 h5 h6 '
    'head header hgroup hr html i iframe img input ins kbd label legend li link main map mark math menu '
    'meta meter nav nobr noframes noscript object ol optgroup option output p param picture portal pre '
    'progress q rp rt ruby s samp script search section select slot small source span strike strong '
    'style sub summary sup svg table tbody td template textarea tfoot th thead time title tr track tt u '
    'ul var video wbr'.split())
_VOID = frozenset(('br', 'hr', 'wbr'))
_TAG = re.compile(r'<[!?][^<>]{0,2000}>|<(?P<end>/?)(?P<name>[a-z]{1,16}[1-6]?|[ovw]:[a-z]{1,16})'
                  r'(?P<attributes>[\s/]+[a-z][\w:-]*\s*=[^<>]{0,2000})?\s*/?>', re.IGNORECASE)
_KB = re.compile(r'\bKB[0-9]{6,8}\b', re.IGNORECASE)


class AdvisoryPort(Protocol):
    def advisories(self) -> tuple[Sequence[Any], Sequence[str]]:
        """Every stored advisory (`.source`, `.facts`, `.superseded`) and the warnings for unusable ones."""


class CveSnapshotPort(Protocol):
    def snapshots(self) -> Sequence[Any]:
        """Every stored `CveSnapshot` row."""


def _paired_tags(text: str) -> set[int]:
    """Where the start and end tags that belong together stand: an end tag closes the last open one of its name."""
    paired: set[int] = set()
    opened: dict[str, list[int]] = {}
    for tag in _TAG.finditer(text):
        if tag['name'] and not tag['end']:
            opened.setdefault(tag['name'].lower(), []).append(tag.start())
        elif tag['name'] and opened.get(tag['name'].lower()):
            paired |= {opened[tag['name'].lower()].pop(), tag.start()}
    return paired


def _capped(text: str) -> tuple[str, bool]:
    """Markup removed (never rendered or executed) and the text cut to 64 KiB on a character boundary; whether it
    was cut."""
    paired = _paired_tags(text)

    def shown(tag: re.Match[str]) -> str:
        name = (tag['name'] or '').lower()
        markup = (not name or ':' in name or name in _VOID
                  or name in _ELEMENTS and (tag['attributes'] or tag.start() in paired))
        return ' ' if markup else tag[0]

    stripped = _TAG.sub(shown, text).encode('utf-8')
    return stripped[:MAX_TEXT_BYTES].decode('utf-8', 'ignore'), len(stripped) > MAX_TEXT_BYTES


def plain(text: str) -> str:
    return _capped(text)[0]


def _join(parts: Iterable[str | None]) -> str:
    return '\n'.join(part for part in parts if part)


def _extra(*parts: str) -> str:
    return '; '.join(part for part in parts if part)[:EXTRA_CHARS]


# ------------------------------------------------------------------------------------------------ advisories

def _vulnerability_text(vuln: Any) -> Iterable[str | None]:
    yield vuln.cve
    yield vuln.title
    for note in vuln.notes:
        yield note.title
        yield note.text
    for fix in vuln.remediations:
        yield fix.details
        yield fix.url
    if vuln.cwe:
        yield f'{vuln.cwe.id} {vuln.cwe.name}'


def _advisory_text(facts: Any) -> str:
    parts: list[str | None] = [facts.title]
    for note in facts.document_notes:
        parts += [note.title, note.text]
    for vuln in facts.vulnerabilities:
        parts.extend(_vulnerability_text(vuln))
    parts.extend(product.name for product in facts.products)
    return _join(parts)


def _kb_ids(text: str) -> tuple[str, ...]:
    return tuple(sorted({match.upper() for match in _KB.findall(text)}))


def _advisory_rows(advisories: Sequence[Any]) -> list[tuple]:
    rows = []
    for item in advisories:
        facts = item.facts
        cves = ' '.join(facts.cves())
        text = _advisory_text(facts)
        rows.append((facts.facts_id, facts.tracking_id, facts.revision, bool(item.superseded), cves,
                     item.source.retrieved_at, plain(facts.title), *_capped(text), _kb_ids(text),
                     tuple(sorted((v.cwe.id, v.cwe.name) for v in facts.vulnerabilities if v.cwe))))
    return sorted(rows)


def _advisory_docs(rows: list[tuple]) -> Iterable[SegmentDoc]:
    ref = 0
    cwes: dict[str, str] = {}
    kbs: dict[str, str] = {}
    for _, tracking, revision, replaced, cves, retrieved, title, text, cut, named, refs in rows:
        extra = _extra('superseded' if replaced else '', f'{tracking} r{revision}', cves, f'retrieved {retrieved}')
        yield SegmentDoc('advisory', None, tracking[:64], title, ref, extra=extra, text_title=title, text_body=text,
                         cut=cut)
        ref += 1
        cwes.update({ident: name for ident, name in refs})
        for kb in named:
            kbs.setdefault(kb, f'{tracking} r{revision}')
    for ident, name in sorted(cwes.items()):
        yield SegmentDoc('cwe', None, ident, f'{ident} {name}'[:200], ref, extra='named by an advisory',
                         text_title=ident, text_body=plain(name))
        ref += 1
    for kb, where in sorted(kbs.items()):
        yield SegmentDoc('kb', None, kb, kb, ref, extra=_extra('named by', where), text_title=kb, text_body=where)
        ref += 1


def _advisory_spec(port: AdvisoryPort) -> SourceSpec:
    advisories, warnings = port.advisories()
    rows = _advisory_rows(advisories)
    reason = (f'{len(warnings)} advisory file(s) or stored record(s) could not be used; an advisory may be missing.'
              if warnings else '')
    inputs = {'facts': [(row[0], row[3], row[5]) for row in rows], 'unusable': len(warnings),
              'version': ADVISORY_VERSION}
    return SourceSpec('adv', ADV_KINDS, TABLE_SETS, None, inputs, lambda: _advisory_docs(rows), reason=reason,
                      partial=bool(warnings))


# ------------------------------------------------------------------------------------------------ snapshots

def _snapshot_rows(snapshots: Sequence[Any]) -> list[tuple]:
    rows = []
    for snap, old in zip(snapshots, superseded(snapshots), strict=True):
        descriptions = tuple(f'{d.source}: {d.text}' for d in snap.descriptions)
        listed = tuple(f'{v.source}: {v.value}' for v in (*snap.products, *snap.advisories))
        rows.append((snap.snapshot_id, snap.cve_id, snap.retrieved_at, old, bool(snap.conflicts),
                     tuple(sorted(snap.response_digests)), descriptions, listed,
                     tuple(sorted({(c.value, c.source) for c in snap.cwes})), bool(snap.list_cuts())))
    return sorted(rows)


def _snapshot_docs(rows: list[tuple]) -> Iterable[SegmentDoc]:
    ref = 0
    cwes: dict[str, str] = {}
    for _, cve, retrieved, old, conflict, providers, descriptions, listed, refs, cut in rows:
        extra = _extra('older snapshot' if old else '', 'sources conflict' if conflict else '', f'retrieved {retrieved}',
                       ' '.join(providers))
        shown = f'{cve} {descriptions[0].partition(": ")[2]}' if descriptions else cve
        body, shortened = _capped(_join((*descriptions, *listed)))
        yield SegmentDoc('cve', None, cve, shown[:200], ref, extra=extra, text_title=cve, text_body=body,
                         cut=cut or shortened)
        ref += 1
        for ident, source in refs:
            cwes.setdefault(ident, source)
    for ident, source in sorted(cwes.items()):
        yield SegmentDoc('cwe', None, ident[:64], ident, ref, extra=f'listed by {source}', text_title=ident)
        ref += 1


def _snapshot_spec(port: CveSnapshotPort) -> SourceSpec:
    rows = _snapshot_rows(port.snapshots())
    cut = any(row[-1] for row in rows)
    inputs = {'snapshots': [(row[0], row[2], row[3], row[-1]) for row in rows], 'version': ADVISORY_VERSION}
    return SourceSpec('cve', CVE_KINDS, TABLE_SETS, None, inputs, lambda: _snapshot_docs(rows),
                      reason=CUT_LISTS if cut else '', partial=cut)


def advisory_specs(advisories: AdvisoryPort | None, snapshots: CveSnapshotPort | None) -> tuple[SourceSpec, ...]:
    """The `adv` and `cve` groups. Call on the GUI thread; a missing port reports its group `unavailable`."""
    return (skipped('adv', ADV_KINDS, None, 'unavailable', NO_ADVISORIES) if advisories is None
            else _advisory_spec(advisories),
            skipped('cve', CVE_KINDS, None, 'unavailable', NO_SNAPSHOTS) if snapshots is None
            else _snapshot_spec(snapshots))
