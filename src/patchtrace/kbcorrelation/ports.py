"""Protocol ports for sibling-package calls (KB-integration-plan section 9).

``kbcorrelation`` domain modules never import ``intelligence``, ``acquisition``, ``enrichment``, ``unified`` or
``secondary`` behaviour; they call these ports. Only ``wiring.py`` (slice K3) imports siblings and binds
implementations. Ports use plain data (bytes, str, dict, tuple) so no sibling type leaks into the domain.
"""
from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class AdvisoryPort(Protocol):
    """CSAF facts (``intelligence``): validate and normalise exact bytes, return JSON-compatible dicts."""

    def parse_csaf(self, raw: bytes, *, source_sha256: str) -> Mapping[str, Any]: ...

    def report_for(self, cve: str, facts: Sequence[Mapping[str, Any]], older_sha256: str | None,
                   newer_sha256: str | None, *, superseded: Collection[str] | None = None) -> Mapping[str, Any]:
        """What the documents state about the products tied to two files, as ``{applicability, withdrawn}`` (KBF-03
        s5.2). ``facts`` include the current revision of every advisory that lists ``cve``, because one that dropped it
        supersedes the older ones. A caller with an index passes the source ids that it lists as replaced in
        ``superseded``, and that decides; without it the release dates and revision numbers do."""
        ...


@runtime_checkable
class IndexPort(Protocol):
    """Winbindex rows (``acquisition``): rows for a file name, keyed by SHA-256, in index order."""

    def rows_for(self, file_name: str, winbindex_key: str) -> Sequence[Mapping[str, Any]]: ...


@runtime_checkable
class TransportPort(Protocol):
    """Consented HTTPS fetch. Only K6/K7 bind it; the domain never opens a socket."""

    def fetch(self, url: str, *, max_bytes: int, timeout_s: int) -> bytes: ...


@runtime_checkable
class ProjectPort(Protocol):
    """Project creation and enrichment rows (``ProjectService`` and ``enrichment.storage``)."""

    def create_project(self, older_path: str, newer_path: str, *, directory: str) -> Mapping[str, Any]: ...

    def put_row(self, project_id: str, kind: str, key: str, body: bytes) -> None:
        """Store one row. It never removes another one: a full project refuses it (``PT-KBC-LIMIT``)."""
        ...

    def check_room(self, directory: str, rows: Sequence[tuple[str, str, bytes]]) -> None:
        """Raise that refusal for (kind, key, body) rows before the first is written; writes nothing."""
        ...

    def get_row(self, project_id: str, kind: str, key: str) -> bytes | None:
        """``None``: no such row. Bytes that are not JSON (the real port returns none at all): a stored row that
        cannot be read."""
        ...

    def read_sides(self, directory: str) -> tuple[str, str]:
        """Older and newer SHA-256 of the project already in ``directory``."""
        ...

    def write_acquisition_sidecar(self, project_id: str, body: bytes) -> None:
        """Validate project/pair ownership and exclusively publish bounded acquisition evidence."""
        ...

    def validate_acquisition_source(self, body: bytes, *, project_id: str | None = None) -> None:
        """Verify retained source and any existing project owner before creating or resuming an acquisition."""
        ...


@runtime_checkable
class EvidencePort(Protocol):
    """Comparison evidence for lead rows (``unified`` and ``secondary``); read-only."""

    def evidence_for(self, project_id: str, run_id: str | None) -> Sequence[Mapping[str, Any]]: ...


@runtime_checkable
class ClockPort(Protocol):
    def now_utc(self) -> str: ...


@runtime_checkable
class CancelPort(Protocol):
    def is_cancelled(self) -> bool: ...
