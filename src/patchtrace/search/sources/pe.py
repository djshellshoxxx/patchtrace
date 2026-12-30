"""Group `pe:<side>`: imports, exports and build facts of one verified artifact copy (WB1 section 7).

Everything read from the file is untrusted text: it is escaped by the segment builder, and the COFF timestamp is
labelled untrusted because the build can forge or randomise it. A table that is there but was not read, not read
to its end, or read with a name missing, is a gap of the group: its names are unknown, not absent.
"""
from __future__ import annotations

import threading
from collections.abc import Iterable
from pathlib import Path, PurePosixPath, PureWindowsPath

from patchtrace.artifact_bytes import ArtifactBytesError, VerifiedArtifactReader
from patchtrace.models import Artifact
from patchtrace.pe_overview.inspect import inspect_pe
from patchtrace.pe_overview.models import PeOverview
from patchtrace.search.errors import SearchError
from patchtrace.search.segment import SegmentDoc, SegmentGap
from patchtrace.search.sources.base import SourceSpec, name_fields

KINDS = ('import', 'export', 'build')
TABLE_SETS = ('name', 'text')
PE_INPUTS_VERSION = 2  # 2: unread tables, names and file ends are gaps of the segment
TABLES = ('Import', 'Export', 'Debug')  # the directories whose text this group indexes


class PeLoader:
    """Parses each side's artifact at most once per build request; a failure reads as None (unknown)."""

    def __init__(self, root: Path, artifacts: dict[str, Artifact]):
        self._root, self._artifacts = Path(root), dict(artifacts)
        self._lock = threading.Lock()
        self._done: dict[str, PeOverview | None] = {}

    def overview(self, side: str) -> PeOverview | None:
        with self._lock:
            if side not in self._done:
                self._done[side] = self._inspect(self._artifacts[side])
            return self._done[side]

    def _inspect(self, artifact: Artifact) -> PeOverview | None:
        try:
            with VerifiedArtifactReader.open_artifact(artifact, self._root) as reader:
                overview = inspect_pe(reader)
        except (ArtifactBytesError, OSError):
            return None
        return overview if overview.status != 'not_pe' else None

    def image_base(self, side: str) -> int | None:
        overview = self.overview(side)
        return overview.image_base if overview else None


def _basename(path: str) -> str:
    return PureWindowsPath(path).name or PurePosixPath(path).name or path


def _facts(overview: PeOverview) -> Iterable[tuple[str, str]]:
    for section in overview.sections or ():
        yield 'Section', section.name
    if overview.machine:
        yield 'Machine', overview.machine.name
    if overview.subsystem:
        yield 'Subsystem', overview.subsystem.name
    if overview.coff_timestamp and overview.coff_timestamp.iso_utc:
        yield 'COFF timestamp (untrusted)', overview.coff_timestamp.iso_utc
    if overview.codeview:
        yield 'PDB', _basename(overview.codeview.pdb_path)
    for hint in overview.packer_hints:
        yield 'Packer hint', f'{hint.name} ({hint.confidence})'


def _entries(overview: PeOverview) -> list[tuple[str, str, str]]:
    """(kind, label, dll) rows, sorted: the order does not depend on the file's table order."""
    rows = [('build', f'{title}: {value}', title) for title, value in _facts(overview)]
    for dll in overview.imports.dlls if overview.imports else ():
        rows.extend(('import', f'{dll.name}!{name}', dll.name) for name in dll.functions)
    rows.extend(('export', name, '') for name in (overview.exports.names if overview.exports else ()))
    return sorted(set(rows))


def _ends_early(overview: PeOverview) -> bool:
    """The file ends before the section data that its headers declare, and a table with names is in it. The parser
    returns a name that runs to the end of a file without a warning, so the last name may be half of one."""
    return (any(s.raw_size and s.raw_offset + s.raw_size > overview.size for s in overview.sections or ())
            and any(d.present and d.name in TABLES for d in overview.data_directories or ()))


def _gaps(overview: PeOverview) -> Iterable[SegmentGap]:
    """The parts of the file whose text this group should hold and does not."""
    codes = {w.code for w in overview.warnings}
    if overview.data_directories is None or 'optional_header_truncated' in codes:
        yield SegmentGap('file headers not read')
    elif overview.sections is None:
        yield SegmentGap('section table not read')
    elif codes & {'section_table_truncated', 'section_count_over_cap'}:
        yield SegmentGap('section table incomplete')
    for title, name, found in (('import', 'Import', overview.imports),
                               ('export', 'Export', overview.exports)):
        directory = overview.directory(name)
        if found is None and directory is not None and directory.present:
            yield SegmentGap(f'{title} table not read')
        elif found is not None and (found.truncated or f'{title}_rva_out_of_file' in codes):
            yield SegmentGap(f'{title} table incomplete')
    if codes & {'debug_unparseable', 'internal_error_debug'}:
        yield SegmentGap('debug directory not read')
    if 'name_truncated' in codes:
        yield SegmentGap('a name is cut')
    if _ends_early(overview):
        yield SegmentGap('the file ends inside its section data')


def _documents(loader: PeLoader, side: str) -> Iterable[SegmentDoc | SegmentGap]:
    overview = loader.overview(side)
    if overview is None:
        raise SearchError('PT-SEARCH-SOURCE', 'the PE file could not be read for the search index', recoverable=True)
    yield from _gaps(overview)
    for ref, (kind, label, owner) in enumerate(_entries(overview)):
        if kind == 'build':
            yield SegmentDoc(kind, side, owner[:64], label, ref, text_title=owner, text_body=label.split(': ', 1)[1])
        else:
            function = label.split('!', 1)[1] if kind == 'import' else label
            yield SegmentDoc(kind, side, (owner or 'export')[:64], label, ref, **name_fields(label, function, owner))


def pe_spec(side: str, artifact: Artifact, loader: PeLoader) -> SourceSpec:
    return SourceSpec(f'pe:{side}', KINDS, TABLE_SETS, side,
                      {'artifact_sha256': artifact.sha256, 'inputs': PE_INPUTS_VERSION},
                      lambda: _documents(loader, side))

