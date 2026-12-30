"""Caller-side inputs of a v2 export: the redaction profile and the prebuilt optional sections (SPEC-50 7.6, 8)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from ..secondary.evidence import MatchEvidence
from .contracts import (
    Advisory,
    BuildFact,
    EngineEvidence,
    Lead,
    Series,
    Symbols,
    Truncated,
    UnifiedResult,
)

UrlMode = Literal['text', 'defanged', 'removed']


@dataclass(frozen=True)
class RedactionProfile:
    """`share` forces code off, notes off and web addresses defanged; `local` keeps the caller's choices."""
    name: Literal['local', 'share', 'custom'] = 'local'
    urls: UrlMode = 'text'
    include_ordinal_index: bool = False

    @classmethod
    def share(cls, include_ordinal_index: bool = False) -> RedactionProfile:
        return cls('share', 'defanged', include_ordinal_index)

    def effective(self, include_code: bool, include_notes: bool) -> tuple[bool, bool]:
        return (False, False) if self.name == 'share' else (include_code, include_notes)


class SectionNote(str):
    """A line of `unknowns` that is about one optional section: `section` is its key, and the line leaves the report
    with it. It is the line's text itself, so whoever only reads `unknowns` needs no change."""
    section: str

    def __new__(cls, section: str, line: str) -> SectionNote:
        note = super().__new__(cls, line)
        note.section = section
        return note

    def __getnewargs__(self) -> tuple[str, str]:
        return self.section, str(self)


@dataclass(frozen=True)
class SectionInputs:
    """Sections built by `report2.sections.*` (each `None` when its producer is absent) plus their notes.

    `excluded` names the sections that hold data but that the analyst left out, each with its number of stored
    records: only this tells "left out by choice" from "there is none". `evidence_rows` are all rows behind
    `engine_evidence`, before its cap, so that the exporter can filter by the selected matches first."""
    engine_evidence: EngineEvidence | None = None
    series: Series | None = None
    unified_result: UnifiedResult | None = None
    build_facts: tuple[BuildFact, ...] | None = None
    symbols: Symbols | None = None
    advisories: tuple[Advisory, ...] | None = None
    leads: tuple[Lead, ...] | None = None
    truncated: tuple[Truncated, ...] = ()
    unknowns: tuple[str, ...] = ()
    excluded: tuple[tuple[str, int], ...] = ()
    evidence_rows: tuple[MatchEvidence, ...] = ()
