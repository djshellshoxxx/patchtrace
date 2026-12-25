"""`StringSource` and `CapabilitySource` over the SPEC-29 older/newer tool deltas (YRX-integration-plan sections 4 and 7).

Strings (FLOSS delta). Only *static* strings that one build has and the other lacks (`added`, `removed`, or
`indeterminate` when a truncated list cannot tell) are offered, once for each encoding: the same text as ASCII
and as UTF-16LE is two patterns, and one that both builds hold is still offered in an encoding that only one
of them has (`representation-changed`). The delta carries an escaped, bounded display form that must never
seed a pattern, so the exact bytes are re-read from the verified artifact at the recorded file offset and
checked against the tool's own string hash; bytes that cannot be re-read or do not match are left empty
("unverified"), and a string that looks like a secret never has its bytes read at all. Decoded, stack and
language strings are not file bytes and are not offered. Every link is file-level: a decoded RIP-relative
target equal to the string's RVA (`xref`) needs the decoder (R4).

Capabilities (capa delta). Only `newly-introduced` and `removed-with-code` capabilities with a match in the
*pair's own function* are offered; `newly-detectable`, unlocalized and unchanged ones are ignored. One is
offered only when capa evaluated the function of the other build: what it skipped as library code or does not
list says nothing. The normalised evidence keeps call site addresses but not the API names capa matched, so
the names are read from the stored raw capa document (`capa_api_names`) and resolved against the build's own
import table: a name capa spells without the A/W suffix (`GetEnvironmentVariable`) resolves only when exactly
one of the exact name, `A` or `W` is imported, and only to an import the build really has. These gates are
therefore capa's spelling checked against the table, not a decoded call; call pins (R4) are exact.

Unknown is not a negative vote: a delta that cannot be compared, or has no function pairing, makes the channel
`unavailable`, which is different from a complete channel that found nothing. Evidence that was cut at a
limit, and a function of the pair that capa did not evaluate, make the channel `partial` for that build: more
may have been there.
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from typing import Protocol

from pydantic import ValidationError

from ...artifact_bytes import ArtifactBytesError
from ...intelligence.tools import capa
from ...intelligence.tools.capa_pairs import not_evaluated
from ...intelligence.tools.common import DEFAULT_LIMITS as TOOL_LIMITS
from ...intelligence.tools.common import LOCALIZED, EvidenceLink, ToolError, ToolEvidenceSet, load_json_strict
from ...intelligence.tools.delta import (
    MAX_LOCATIONS,
    MAX_STRING_CHANGES,
    CapabilityChange,
    StringChange,
    ToolDelta,
)
from ..contracts import ApiRef, FunctionRef, PairSource, Side, writable_import
from ..errors import RuleError
from ..limits import DEFAULT_LIMITS
from ..ports import (
    CapabilityChannel,
    CapabilityObservation,
    Coverage,
    ImportEntry,
    ImportSource,
    ImportTable,
    StringChannel,
    StringObservation,
)

SIDES: tuple[Side, ...] = ('older', 'newer')
_OPPOSITE: dict[Side, Side] = {'older': 'newer', 'newer': 'older'}
# FLOSS encoding -> (encoding in a rule, bytes per character). UTF-8 strings are language strings: not offered.
_ENCODINGS = {'ASCII': ('ascii', 1), 'UTF-16LE': ('wide', 2)}
# A string longer than a text pattern may be is read only this far: enough for the feature builder to see it is too long.
READ_CAP = 2 * (DEFAULT_LIMITS.text_pattern_bytes + 1)
_UNAVAILABLE = Coverage('unavailable', 'unavailable')


class ByteReader(Protocol):
    """The part of `VerifiedArtifactReader` the adapter needs."""

    @property
    def sha256(self) -> str: ...

    def read(self, offset: int, length: int, *, clip: bool = True) -> bytes: ...


def _hash(pair: PairSource, side: Side) -> str:
    return pair.older_sha256 if side == 'older' else pair.newer_sha256


def _stale(what: str) -> RuleError:
    return RuleError('PT-RULE-STALE', f'The {what} belongs to another file than the pair', reason='artifact-moved')


def _check_links(pair: PairSource, side: Side, links: tuple[EvidenceLink, ...]) -> None:
    if any(link.artifact_sha256 != _hash(pair, side) for link in links):
        raise _stale(f'{side} tool evidence')


def _check_sets(pair: PairSource, evidence: Mapping[Side, ToolEvidenceSet]) -> None:
    for side, found in evidence.items():
        if found.artifact_sha256 != _hash(pair, side):
            raise _stale(f'{side} tool evidence')


def _coverage(delta: ToolDelta, evidence: Mapping[Side, ToolEvidenceSet]) -> Coverage:
    """What a comparable delta read of each build. A side whose evidence was cut is `partial`. Both are when the list of
    changes itself was cut, or when the delta says that something was and no set tells which."""
    cut = {side: side in evidence and evidence[side].truncated for side in SIDES}
    listed = delta.truncated and (len(delta.strings) >= MAX_STRING_CHANGES or not any(cut.values()))
    return Coverage(*('partial' if listed or cut[side] or (delta.truncated and side not in evidence) else 'complete'
                      for side in SIDES))


# --- strings ---------------------------------------------------------------------------------------------------------

def _text_hash(data: bytes, encoding: str) -> str | None:
    try:
        text = data.decode('ascii' if encoding == 'ascii' else 'utf-16-le')
    except UnicodeDecodeError:
        return None
    return hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()


class FlossStrings:
    """`StringSource` over a FLOSS `ToolDelta`; `readers` maps a side to the verified artifact of that build.
    `evidence` (the normalised sets per side) says which build a cut delta was cut in and where a string is in
    each encoding. Without it the places of the delta are tried in each encoding it names; the bytes tell."""

    def __init__(self, delta: ToolDelta | None, readers: Mapping[Side, ByteReader], *,
                 evidence: Mapping[Side, ToolEvidenceSet] | None = None):
        self._delta = delta
        self._readers = readers
        self._evidence = evidence or {}
        changed = {change.value_hash for change in delta.strings} if delta is not None else set()
        self._places: dict[Side, dict[str, dict[str, list[EvidenceLink]]]] = {
            side: defaultdict(lambda: defaultdict(list)) for side in self._evidence}
        for side, found in self._evidence.items():
            for item in found.strings:
                if item.type == 'static' and item.value_hash in changed:
                    self._places[side][item.value_hash][item.encoding].append(item.source_location)

    def strings(self, pair: PairSource) -> StringChannel:
        delta = self._delta
        if delta is None:
            return StringChannel(_UNAVAILABLE)
        if delta.engine != 'floss':
            raise RuleError('PT-RULE-INPUT', 'The string delta is not a FLOSS delta', reason='wrong-engine')
        for side, reader in self._readers.items():
            if reader.sha256 != _hash(pair, side):
                raise _stale(f'{side} artifact')
        _check_sets(pair, self._evidence)
        if not delta.comparable:
            return StringChannel(_UNAVAILABLE)
        coverage = _coverage(delta, self._evidence)
        return StringChannel(coverage, tuple(item for change in delta.strings if change.change != 'unchanged'
                                             for item in self._observe(pair, change, coverage)))

    def _observe(self, pair: PairSource, change: StringChange, coverage: Coverage) -> list[StringObservation]:
        """One observation for each encoding that only one build has. The same text in another encoding is
        another pattern; whether a build that was cut has it is not known."""
        found = []
        for side in SIDES:
            other = _OPPOSITE[side]
            _check_links(pair, side, getattr(change, side))
            there = {'ASCII' if name == 'UTF-8' else name for name in getattr(change, f'{other}_encodings')}
            known = change.change in ('added', 'removed') or (change.change == 'representation-changed'
                                                              and getattr(coverage, other) == 'complete')
            items = [self._one(change, side, f'{side}-only' if known else 'unknown', encoding, places)
                     for encoding, places in sorted(self._static(change, side).items())
                     if encoding in _ENCODINGS and encoding not in there]
            if change.secret_kind or side not in self._evidence:   # one string, however many were tried
                items = [item for item in items if item.data] or items[:1]
            found += items
        return found

    def _static(self, change: StringChange, side: Side) -> Mapping[str, Sequence[EvidenceLink]]:
        """FLOSS encoding -> the places where the build holds the static string in it."""
        if side in self._evidence:
            return self._places[side].get(change.value_hash, {})
        links = getattr(change, side) if 'static' in getattr(change, f'{side}_types') else ()
        return dict.fromkeys(getattr(change, f'{side}_encodings'), links) if links else {}

    def _one(self, change: StringChange, side: Side, separation: str, encoding: str,
             links: Sequence[EvidenceLink]) -> StringObservation:
        name, width = _ENCODINGS[encoding]
        located = sorted((link for link in links if link.file_offset is not None),
                         key=lambda link: link.file_offset)[:MAX_LOCATIONS]
        place, data = (located or links)[0], b''
        for link in () if change.secret_kind else located:
            if data := self._reread(side, link.file_offset, change.length * width, name, change.value_hash):
                place = link
                break
        return StringObservation(side=side, value_sha256=change.value_hash, data=data, encoding=name,
                                 offset=place.file_offset or 0, evidence_run_id=place.tool_run_id,
                                 linked_by='file-level', separation=separation, secret_kind=change.secret_kind)

    def _reread(self, side: Side, offset: int, wanted: int, encoding: str, value_hash: str) -> bytes:
        reader = self._readers.get(side)
        if reader is None:
            return b''
        try:
            data = reader.read(offset, min(wanted, READ_CAP), clip=False)
        except ArtifactBytesError:
            return b''
        if wanted <= READ_CAP and _text_hash(data, encoding) != value_hash:
            return b''   # the artifact does not hold what the tool said it holds
        return data


# --- capabilities ----------------------------------------------------------------------------------------------------

# change -> (the build that has the capability, the one classification that is offered)
_SOUGHT: dict[str, tuple[Side, str]] = {
    'added': ('newer', 'newly-introduced'), 'removed': ('older', 'removed-with-code')}


def capa_api_names(raw: bytes) -> dict[tuple[str, int], tuple[str, ...]]:
    """(rule id, function RVA) -> the API names capa matched there, from a stored raw capa document. Only matches whose
    function capa itself names (function scope, or a basic block of a function in its layout) are listed."""
    try:
        document = capa.ResultDocument.model_validate(load_json_strict(
            raw, max_bytes=TOOL_LIMITS['capa'].stdout_bytes, max_depth=TOOL_LIMITS['capa'].json_depth))
    except (ToolError, ValidationError):
        raise RuleError('PT-RULE-INTEGRITY', 'The stored capa output cannot be read', reason='capa-document') from None
    analysis = document.meta.analysis
    base = analysis.base_address.value
    if analysis.base_address.type != 'absolute' or not isinstance(base, int):
        return {}
    owner = {block.address.value: function.address.value for function in analysis.layout.functions
             for block in function.matched_basic_blocks}
    found: dict[tuple[str, int], set[str]] = defaultdict(set)
    for name, rule in document.rules.items():
        if rule.meta.is_subscope_rule:
            continue
        scope = rule.meta.scopes.static
        for address, match in rule.matches:
            if address.type != 'absolute' or not isinstance(address.value, int):
                continue
            function = address.value if scope == 'function' else owner.get(address.value) if scope == 'basic block' \
                else None
            if function is not None and 0 <= function - base < 2**32:
                found[(name, function - base)].update(_api_features(match))
    return {key: tuple(sorted(names)) for key, names in found.items() if names}


def _api_features(match: capa.Match) -> set[str]:
    names: set[str] = set()
    stack = [match]
    while stack:
        node = stack.pop()
        if node.success:
            feature = node.node.feature if node.node.type == 'feature' else None
            if feature and feature.get('type') == 'api' and isinstance(feature.get('api'), str):
                names.add(feature['api'][:256])
            stack.extend(node.children)
    return names


def _function(pair: PairSource, side: Side) -> FunctionRef | None:
    return pair.older if side == 'older' else pair.newer


def _function_id(function: FunctionRef) -> str:
    return f'rva:0x{function.rva:x}'


def _dll_stem(dll: str) -> str:
    return dll.lower().rpartition('.')[0] or dll.lower()


def _imported(spelling: str, table: ImportTable) -> ImportEntry | None:
    """capa's spelling of an API (`CreateFile`, `kernel32.CreateFile`) -> the import the build really has, or `None`.
    The exact name wins; otherwise exactly one of the `A` and `W` variants must be imported. Anything ambiguous is no
    gate: a wrong gate is worse than a missing one."""
    stem, _, name = spelling.rpartition('.')
    wanted = {name, name + 'A', name + 'W'}
    matches = [entry for entry in table.entries
               if entry.name in wanted and (not stem or _dll_stem(entry.dll) == stem.lower())]
    exact = [entry for entry in matches if entry.name == name]
    pool = {(entry.dll.lower(), entry.name): entry for entry in exact or matches}
    return next(iter(pool.values())) if len(pool) == 1 else None


def _gates_of(spellings: Iterable[str], table: ImportTable) -> tuple[tuple[ApiRef, ...], int]:
    """The gates of the APIs a build really imports, and how many of them a rule cannot name."""
    found = {(entry.dll, entry.name) for spelling in spellings
             if (entry := _imported(spelling, table)) is not None}
    named = sorted(item for item in found if writable_import(*item))
    return tuple(ApiRef(dll=dll, name=name) for dll, name in named), len(found) - len(named)


def resolve_api(spelling: str, table: ImportTable) -> ApiRef | None:
    """The one gate of `_gates_of` for one spelling."""
    return next(iter(_gates_of([spelling], table)[0]), None)


class CapaCapabilities:
    """`CapabilitySource` over a capa `ToolDelta`.

    `evidence` (the normalised sets per side) says which functions capa evaluated, which build a cut delta was
    cut in, and where a rule matched beyond the places that the delta shows; it also has the ATT&CK ids, which
    the delta does not keep. `apis` maps a side to `capa_api_names` of that side's raw capa document;
    `imports` resolves those names against the real import tables. Each is optional. Without the sets nobody
    can say what capa evaluated: a build that has the function is `partial`, and a capability is offered only
    when the other build has no such function. Without the other two it is offered with fewer attributes.
    `unchanged_known` is `FunctionPairing.unchanged_known`: without the pairs of the unchanged functions a
    capability that also matches in one of them is not classified, so it is not offered and the channel is
    `partial`."""

    def __init__(self, delta: ToolDelta | None, *, evidence: Mapping[Side, ToolEvidenceSet] | None = None,
                 apis: Mapping[Side, Mapping[tuple[str, int], tuple[str, ...]]] | None = None,
                 imports: ImportSource | None = None, unchanged_known: bool = True):
        self._delta = delta
        self._evidence = evidence or {}
        self._apis = apis or {}
        self._imports = imports
        self._unchanged_known = unchanged_known
        self._places = {
            side: frozenset((item.kind, item.rule_id, item.scope, item.location.function_id)
                            for item in found.capabilities if item.location.attribution in LOCALIZED)
            for side, found in self._evidence.items()}

    def unread(self, pair: PairSource) -> dict[Side, str]:
        """The builds whose function of the pair capa is not known to have evaluated, and why
        (`capa_pairs.not_evaluated`, or `no-evidence` without the set): what is not listed there is unknown. A
        build without the function is not among them."""
        found = {}
        for side in SIDES:
            function, evidence = _function(pair, side), self._evidence.get(side)
            if function is not None:
                found[side] = 'no-evidence' if evidence is None else not_evaluated(evidence, function.rva)
        return {side: reason for side, reason in found.items() if reason is not None}

    def capabilities(self, pair: PairSource) -> CapabilityChannel:
        delta = self._delta
        if delta is None:
            return CapabilityChannel(_UNAVAILABLE)
        if delta.engine != 'capa':
            raise RuleError('PT-RULE-INPUT', 'The capability delta is not a capa delta', reason='wrong-engine')
        _check_sets(pair, self._evidence)
        unread = self.unread(pair)
        # A row without coverage compares nothing, as in `capa_pairs`.
        if not delta.comparable or delta.pairing != 'available' or 'no-coverage' in unread.values():
            return CapabilityChannel(_UNAVAILABLE)
        partial = set(unread) if self._unchanged_known else set(SIDES)
        items = []
        for change in delta.capabilities:
            side, classification = _SOUGHT.get(change.change, (None, None))
            if (change.kind != 'capability' or change.classification != classification
                    or _function(pair, side) is None):
                continue
            _check_links(pair, side, getattr(change, side))
            mine = self._in_function(pair, side, change)
            if mine is None:
                partial.add(side)
            elif mine and _OPPOSITE[side] not in unread:
                items.append(self._observation(pair, side, change))
        cut = _coverage(delta, self._evidence)
        coverage = Coverage(*('partial' if side in partial else getattr(cut, side) for side in SIDES))
        return CapabilityChannel(coverage, tuple(items))

    def _in_function(self, pair: PairSource, side: Side, change: CapabilityChange) -> bool | None:
        """Whether the change is one of the pair's own function. The delta shows the first places of a change;
        past those the evidence sets answer, for both functions of the pair (`None`: they are not there)."""
        links = getattr(change, side)
        own, other = _function(pair, side), _function(pair, _OPPOSITE[side])
        if any(link.function_id == _function_id(own) for link in links):
            return True
        if getattr(change, f'{side}_matches') <= len(links):
            return False
        rule = change.kind, change.rule_id, change.scope

        def holds(where: Side, function: FunctionRef | None) -> bool | None:
            if function is None:
                return False
            return (*rule, _function_id(function)) in self._places[where] if where in self._places else None
        found = holds(side, own), holds(_OPPOSITE[side], other)
        return None if None in found else found == (True, False)

    def _observation(self, pair: PairSource, side: Side, change: CapabilityChange) -> CapabilityObservation:
        function = _function(pair, side)
        gates, unusable = self._gates(pair, side, change.rule_id, function.rva)
        return CapabilityObservation(
            rule_id=change.rule_id, namespace=change.namespace,
            attack=self._attack(side, change.rule_id, _function_id(function)),
            classification=change.classification, api_gates=gates, unusable_gates=unusable)

    def _attack(self, side: Side, rule_id: str, function_id: str) -> tuple[str, ...]:
        evidence = self._evidence.get(side)
        ids = {tag for item in (evidence.capabilities if evidence else ()) for tag in item.attack
               if item.rule_id == rule_id and item.location.function_id == function_id}
        return tuple(sorted(ids))

    def _gates(self, pair: PairSource, side: Side, rule_id: str, function_rva: int
               ) -> tuple[tuple[ApiRef, ...], int]:
        names = self._apis.get(side, {}).get((rule_id, function_rva), ())
        table = self._imports.imports(pair, side) if self._imports is not None and names else None
        return ((), 0) if table is None else _gates_of(names, table)
