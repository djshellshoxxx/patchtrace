"""Field-by-field comparison of two PE overviews with reason and provenance."""
from __future__ import annotations

from collections.abc import Callable
from functools import partial
from typing import Any

from ._common import exact_text, shown_text
from .labels import embedded_label
from .metadata import PeMetadata
from .models import FieldComparison, PeOverview, SectionInfo
from .sections import SCN_MEM_EXECUTE, SECTION_FLAGS

IDENTITY = 'recorded file identity'
COFF = 'COFF file header'
OPT = 'PE optional header'
SECT = 'section table'
DIRS = 'data directories'
IMPORT = 'import directory'
EXPORT = 'export directory'
SCAN = 'file scan'
DEBUG = 'debug directory'

SCN_MEM_WRITE = 0x80000000
RVA_FIELD = 'Section virtual addresses (RVA)'
RAW_FIELD = 'Section raw file offsets'
CHARS_FIELD = 'Section characteristics'
WX_FIELD = 'Writable and executable sections'
EXPORT_NAMES_FIELD = 'Export names in one file only'
EXPORT_NAMES_SRC = 'export name table only; ordinal-only exports have no name and are not compared'
MAX_EXPORT_DELTA_NAMES = 50  # per side
ALIKE = 'names shown alike differ in characters that are not displayed'
_INCOMPLETE_SECTIONS = frozenset({'section_count_over_cap', 'section_table_truncated'})


def _hex(v: int | None) -> str | None:
    return None if v is None else f'0x{v:X}'


def _label(v: Any) -> str | None:
    return None if v is None else f'{v.name} ({v.code:#x})'


def _join(v: tuple[str, ...] | None) -> str | None:
    return None if v is None else (', '.join(v) if v else '(none)')


def _dir_present(ov: PeOverview, name: str) -> str | None:
    d = ov.directory(name)
    return None if d is None else ('present' if d.present else 'absent')


def _dll_names(ov: PeOverview) -> list[str] | None:
    """Lower-cased names as they are in the file, in display order; pass through `shown_text` to show them."""
    if ov.imports is None:
        return None
    return sorted({exact_text(d.name, d.name_hex).lower() for d in ov.imports.dlls},
                  key=lambda n: (shown_text(n), n))


def _imports_absent(ov: PeOverview) -> bool:
    d = ov.directory('Import')
    return d is not None and not d.present


def _import_reason(old: PeOverview, new: PeOverview) -> str:
    a, b = set(_dll_names(old) or ()), set(_dll_names(new) or ())
    parts = []
    if b - a:
        parts.append('added: ' + ', '.join(sorted(map(shown_text, b - a))))
    if a - b:
        parts.append('removed: ' + ', '.join(sorted(map(shown_text, a - b))))
    return '; '.join(parts) or 'same DLL set'


# --- section layout ---------------------------------------------------------------------------------------------

_SectionKey = tuple[str, int]  # (name as in the file, occurrence of that name)


def _sections(ov: PeOverview) -> dict[_SectionKey, SectionInfo] | None:
    """Sections in table order; None when they were not read or the list is incomplete."""
    if ov.sections is None or any(w.code in _INCOMPLETE_SECTIONS for w in ov.warnings):
        return None
    seen: dict[str, int] = {}
    out = {}
    for s in ov.sections:
        name = exact_text(s.name, s.name_hex)
        seen[name] = seen.get(name, 0) + 1
        out[name, seen[name]] = s
    return out


def _section_label(key: _SectionKey) -> str:
    name = shown_text(key[0]) or '(unnamed)'
    return name if key[1] == 1 else f'{name}#{key[1]}'


def _per_section(value: Callable[[SectionInfo], str]) -> Callable[[PeOverview], str | None]:
    def get(ov: PeOverview) -> str | None:
        found = _sections(ov)
        return None if found is None else _join(tuple(f'{_section_label(k)}:{value(s)}' for k, s in found.items()))
    return get


def _flag_list(value: int) -> str:
    return '|'.join(name for bit, name in SECTION_FLAGS.items() if value & bit)


def _is_wx(s: SectionInfo) -> bool:
    return bool(s.characteristics & SCN_MEM_WRITE and s.characteristics & SCN_MEM_EXECUTE)


def _wx_names(ov: PeOverview) -> str | None:
    found = _sections(ov)
    return None if found is None else _join(tuple(_section_label(k) for k, s in found.items() if _is_wx(s)))


def _exact_sections(ov: PeOverview) -> list[str]:
    return [exact_text(s.name, s.name_hex) for s in ov.sections or ()]


def _exact_pdb_path(ov: PeOverview) -> str | None:
    return ov.codeview and exact_text(ov.codeview.pdb_path, ov.codeview.pdb_path_hex)


# Rows that show names: what is compared besides the displayed text, so that sanitising cannot hide a change.
_IDENTITIES: dict[str, Callable[[PeOverview], Any]] = {
    **dict.fromkeys(('Section names', 'Section sizes (virtual/raw)', RVA_FIELD, RAW_FIELD, CHARS_FIELD),
                    _exact_sections),
    WX_FIELD: lambda ov: [k for k, s in (_sections(ov) or {}).items() if _is_wx(s)],
    'Imported DLLs': _dll_names,
    'PDB path': _exact_pdb_path,
}


def _offset_delta(attr: str) -> Callable[[SectionInfo, SectionInfo], str | None]:
    def delta(a: SectionInfo, b: SectionInfo) -> str | None:
        x, y = getattr(a, attr), getattr(b, attr)
        return None if x == y else f'{"+" if y > x else "-"}{abs(y - x):#x} ({x:#x} to {y:#x})'
    return delta


def _flag_delta(a: SectionInfo, b: SectionInfo) -> str | None:
    x, y = a.characteristics, b.characteristics
    if x == y:
        return None
    parts = [f'{verb} {", ".join(names)}' for verb, names in (
        ('gained', [n for bit, n in SECTION_FLAGS.items() if y & ~x & bit]),
        ('lost', [n for bit, n in SECTION_FLAGS.items() if x & ~y & bit])) if names]
    return f'{x:#010x} to {y:#010x}' + (': ' + '; '.join(parts) if parts else '')


def _section_reason(delta: Callable[[SectionInfo, SectionInfo], str | None],
                    older: PeOverview, newer: PeOverview) -> str:
    a, b = _sections(older) or {}, _sections(newer) or {}
    parts = [f'{_section_label(k)} {text}' for k in a if k in b and (text := delta(a[k], b[k]))]
    for side, here, there in (('older', a, b), ('newer', b, a)):
        only = [_section_label(k) for k in here if k not in there]
        if only:
            parts.append(f'only in {side}: {", ".join(only)}')
    return '; '.join(parts) or 'section order differs; matched values are identical'


def _wx_reason(older: PeOverview, newer: PeOverview) -> str:
    a, b = _sections(older) or {}, _sections(newer) or {}
    groups = (
        ('became writable and executable', [k for k in b if k in a and _is_wx(b[k]) and not _is_wx(a[k])]),
        ('no longer writable and executable', [k for k in a if k in b and _is_wx(a[k]) and not _is_wx(b[k])]),
        ('writable and executable in a section only in newer', [k for k in b if k not in a and _is_wx(b[k])]),
        ('writable and executable in a section only in older', [k for k in a if k not in b and _is_wx(a[k])]),
    )
    return '; '.join(f'{text}: {", ".join(map(_section_label, keys))}' for text, keys in groups if keys) \
        or 'section order differs'


_REASONS: dict[str, Callable[[PeOverview, PeOverview], str]] = {
    RVA_FIELD: partial(_section_reason, _offset_delta('virtual_address')),
    RAW_FIELD: partial(_section_reason, _offset_delta('raw_offset')),
    CHARS_FIELD: partial(_section_reason, _flag_delta),
    WX_FIELD: _wx_reason,
    'Imported DLLs': _import_reason,
}


# --- export names -----------------------------------------------------------------------------------------------

def _export_set(ov: PeOverview, side: str) -> tuple[frozenset[str] | None, str]:
    """(names, '') for a fully read name table; (None, why) when the side's export names are unknown."""
    info = ov.exports
    if info is None:
        declared = ov.directory('Export')
        if declared is not None and not declared.present:
            return frozenset(), ''  # the headers say the file has no export table: a known, empty one
        return None, f'{side} file: exports could not be read (status {ov.status})'
    if info.truncated:
        return None, f'{side} file: export table was cut short (safety limit or unreadable data)'
    hexes = info.names_hex or (None,) * len(info.names)
    return frozenset(exact_text(n, h) for n, h in zip(info.names, hexes, strict=True)), ''


def _name_list(names: frozenset[str]) -> str:
    ordered = sorted(names, key=lambda n: (shown_text(n).casefold(), shown_text(n), n))
    text = _join(tuple(map(shown_text, ordered[:MAX_EXPORT_DELTA_NAMES])))
    hidden = len(ordered) - MAX_EXPORT_DELTA_NAMES
    return f'{text} (+{hidden} more not shown)' if hidden > 0 else text


def _export_names(older: PeOverview, newer: PeOverview) -> FieldComparison:
    before, why_before = _export_set(older, 'older')
    after, why_after = _export_set(newer, 'newer')
    if before is None or after is None:
        reason = '; '.join(why for why in (why_before, why_after) if why)
        return FieldComparison(EXPORT_NAMES_FIELD, '', '', 'unavailable', reason, EXPORT_NAMES_SRC)
    removed, added = before - after, after - before
    if not removed and not added:
        return FieldComparison(EXPORT_NAMES_FIELD, _join(()), _join(()), 'unchanged', 'same export name set',
                               EXPORT_NAMES_SRC)
    reason = f'{len(added)} added, {len(removed)} removed (older to newer)'
    if max(len(added), len(removed)) > MAX_EXPORT_DELTA_NAMES:
        reason += f'; lists show the first {MAX_EXPORT_DELTA_NAMES} names per side'
    if set(map(shown_text, added)) & set(map(shown_text, removed)):
        reason += f'; {ALIKE}'
    return FieldComparison(EXPORT_NAMES_FIELD, _name_list(removed), _name_list(added), 'changed', reason,
                           EXPORT_NAMES_SRC)


def _rows() -> list[tuple[str, str, Callable[[PeOverview], str | None]]]:
    return [
        ('File size (bytes)', IDENTITY, lambda o: str(o.size)),
        ('SHA-256', IDENTITY, lambda o: o.sha256),
        ('Header magic', 'file header', lambda o: o.header_magic),
        ('PE type', 'COFF characteristics and subsystem (heuristic)', lambda o: o.pe_kind and o.pe_kind.kind),
        ('Machine', COFF, lambda o: _label(o.machine)),
        ('COFF timestamp (untrusted)', COFF, lambda o: o.coff_timestamp and (
            f'{o.coff_timestamp.raw} ({o.coff_timestamp.iso_utc or "n/a"})')),
        ('Characteristics', COFF, lambda o: _join(o.characteristics)),
        ('Optional header format', OPT, lambda o: o.optional_magic),
        ('Entrypoint RVA', OPT, lambda o: _hex(o.entrypoint_rva)),
        ('Entrypoint VA', OPT, lambda o: _hex(o.entrypoint_va)),
        ('Image base', OPT, lambda o: _hex(o.image_base)),
        ('Section alignment', OPT, lambda o: _hex(o.section_alignment)),
        ('File alignment', OPT, lambda o: _hex(o.file_alignment)),
        ('Size of image', OPT, lambda o: _hex(o.size_of_image)),
        ('Size of headers', OPT, lambda o: _hex(o.size_of_headers)),
        ('Subsystem', OPT, lambda o: _label(o.subsystem)),
        ('DLL characteristics', OPT, lambda o: _join(o.dll_characteristics)),
        ('Stored checksum', OPT, lambda o: o.checksum and _hex(o.checksum.stored)),
        ('Computed checksum', SCAN, lambda o: o.checksum and _hex(o.checksum.computed)),
        ('Section count', SECT, lambda o: None if o.sections is None else str(len(o.sections))),
        ('Section names', SECT, lambda o: None if o.sections is None else _join(tuple(s.name for s in o.sections))),
        ('Section sizes (virtual/raw)', SECT, lambda o: None if o.sections is None else _join(tuple(
            f'{s.name}:{s.virtual_size:#x}/{s.raw_size:#x}' for s in o.sections))),
        (RVA_FIELD, SECT, _per_section(lambda s: f'{s.virtual_address:#x}')),
        (RAW_FIELD, SECT, _per_section(lambda s: f'{s.raw_offset:#x}')),
        (CHARS_FIELD, SECT, _per_section(lambda s: f'{s.characteristics:#010x} ({_flag_list(s.characteristics)})')),
        (WX_FIELD, SECT, _wx_names),
        ('Imported DLLs', IMPORT, lambda o: _join(tuple(map(shown_text, _dll_names(o)))) if _dll_names(o) is not None else (
            '(none)' if _imports_absent(o) else None)),
        ('Imported function count', IMPORT, lambda o: None if o.imports is None else str(o.imports.total_functions)),
        ('Export count', EXPORT, lambda o: None if o.exports is None else str(o.exports.count)),
        ('Overlay present', SCAN, lambda o: None if o.sections is None else (
            'yes' if o.overlay else 'no')),
        ('Overlay size', SCAN, lambda o: None if o.sections is None else str(o.overlay.size if o.overlay else 0)),
        ('Certificate table present (signature not verified)', DIRS, lambda o: (
            None if o.certificates is None else ('yes' if o.certificates.present else 'no'))),
        ('TLS directory', DIRS, lambda o: _dir_present(o, 'TLS')),
        ('Relocation directory', DIRS, lambda o: _dir_present(o, 'BaseReloc')),
        ('Exception directory', DIRS, lambda o: _dir_present(o, 'Exception')),
        ('Resource directory', DIRS, lambda o: _dir_present(o, 'Resource')),
        ('Debug directory', DIRS, lambda o: _dir_present(o, 'Debug')),
        ('PDB path', DEBUG, lambda o: o.codeview and o.codeview.pdb_path),
        ('PDB GUID/age', DEBUG, lambda o: o.codeview and f'{o.codeview.guid}/{o.codeview.age}'),
        ('Packer hints', SECT, lambda o: _join(tuple(f'{h.name} ({h.confidence})' for h in o.packer_hints))),
    ]


def _cut_dll_names(older: PeOverview, newer: PeOverview) -> str:
    """Why equal DLL lists prove nothing, or '' when every listed name was read whole."""
    sides = [side for side, ov in (('older', older), ('newer', newer))
             if ov.imports is not None and any(d.name_truncated for d in ov.imports.dlls)]
    return f'{" and ".join(sides)}: an imported DLL name was cut short, so equal listed names do not show ' \
           'equal DLL names' if sides else ''


def compare_overviews(older: PeOverview, newer: PeOverview) -> tuple[FieldComparison, ...]:
    out = []
    for name, provenance, get in _rows():
        a, b = get(older), get(newer)
        sa = '' if a is None else str(a)
        sb = '' if b is None else str(b)
        if a is None or b is None:
            missing = [side for side, v in (('older', a), ('newer', b)) if v is None]
            out.append(FieldComparison(name, sa, sb, 'unavailable',
                                       f'not available in {" and ".join(missing)} file '
                                       f'(status: older {older.status}, newer {newer.status})', provenance))
        else:
            identity = _IDENTITIES.get(name)
            hidden = sa == sb and identity is not None and identity(older) != identity(newer)
            cut = _cut_dll_names(older, newer) if name == 'Imported DLLs' and sa == sb and not hidden else ''
            if cut:
                out.append(FieldComparison(name, sa, sb, 'unavailable', cut, provenance))
            elif sa == sb and not hidden:
                out.append(FieldComparison(name, sa, sb, 'unchanged', 'identical values', provenance))
            else:
                explain = _REASONS.get(name)
                reason = explain(older, newer) if explain else 'values differ'
                if hidden:
                    reason += f'; {ALIKE}'
                out.append(FieldComparison(name, sa, sb, 'changed', reason, provenance))
        if name == 'Export count':
            out.append(_export_names(older, newer))
    return tuple(out)


# --- version, manifest and signature (SPEC-51 D2-5) --------------------------------------------------------------

VERSION_SRC = 'RT_VERSION resource (VS_VERSIONINFO), verified bytes'
MANIFEST_SRC = 'RT_MANIFEST resource, verified bytes, parsed without DTDs or entities'
SIGNATURE_SRC = 'WIN_CERTIFICATE PKCS#7 container: structure and digest only, chain not evaluated'
NONE = '(none)'
NOT_APPLICABLE = 'not applicable'
LEAD_FIELD = 'Combined lead (not a verdict)'
LEAD_TEXT = 'newer build requests administrator rights and is not signed (a lead, not a verdict)'
_STRENGTH = {'md5': 0, 'sha1': 1, 'sha256': 2, 'sha384': 3, 'sha512': 4}
Getter = Callable[[PeMetadata, 'str | None'], str]


def _primary_block(meta: PeMetadata):
    if meta.version is None or meta.version.primary_index is None:
        return None
    return meta.version.blocks[meta.version.primary_index]


def _quad(attr: str) -> Getter:
    def get(meta: PeMetadata, _trust: str | None) -> str:
        block = _primary_block(meta)
        if block is None or block.fixed is None:
            return NONE
        return '.'.join(str(part) for part in getattr(block.fixed, attr))
    return get


def _string(key: str) -> Getter:
    def get(meta: PeMetadata, _trust: str | None) -> str:
        block = _primary_block(meta)
        return next((s.value for s in block.strings if s.key == key), NONE) if block else NONE
    return get


def _manifest_value(read: Callable[[Any], Any]) -> Getter:
    def get(meta: PeMetadata, _trust: str | None) -> str:
        value = read(meta.manifests[0]) if meta.manifests else None
        if value is None or value == ():
            return NONE
        if isinstance(value, bool):
            return 'yes' if value else 'no'
        return ', '.join(value) if isinstance(value, tuple) else str(value)
    return get


def _dependencies(found) -> tuple[str, ...]:
    return tuple(f'{d.name} {d.version}'.strip() for d in found.dependencies if d.name or d.version)


def _signers(attr: str, fallback: str) -> Getter:
    def get(meta: PeMetadata, _trust: str | None) -> str:
        if not meta.signatures:
            return '(not signed)'
        names = [getattr(s, attr) or getattr(s, fallback) or '(unnamed)' for sig in meta.signatures
                 for s in sig.signers]
        return '; '.join(dict.fromkeys(names)) or '(no signer)'
    return get


def _digest_algorithms(meta: PeMetadata, _trust: str | None) -> str:
    return '; '.join(dict.fromkeys(s.digest_algorithm for s in meta.signatures)) or '(not signed)'


def _digest_state(meta: PeMetadata, _trust: str | None) -> str:
    if not meta.signatures:
        return NOT_APPLICABLE
    states = {s.digest_match for s in meta.signatures}
    if False in states:
        return 'does NOT match'
    return 'matches' if states == {True} else 'not computed'


def _claims(meta: PeMetadata, _trust: str | None) -> str:
    claims = [f'{t.kind} {t.claimed_time_utc}' for s in meta.signatures for t in s.timestamps if t.claimed_time_utc]
    return '; '.join(dict.fromkeys(claims)) or NONE


def _embedded(meta: PeMetadata, trust: str | None) -> str:
    return embedded_label(meta.signatures, trust)


_METADATA_ROWS: tuple[tuple[str, str, Getter], ...] = (
    ('File version (fixed)', VERSION_SRC, _quad('file_version')),
    ('Product version (fixed)', VERSION_SRC, _quad('product_version')),
    ('FileVersion string', VERSION_SRC, _string('FileVersion')),
    ('ProductVersion string', VERSION_SRC, _string('ProductVersion')),
    ('OriginalFilename', VERSION_SRC, _string('OriginalFilename')),
    ('InternalName', VERSION_SRC, _string('InternalName')),
    ('CompanyName', VERSION_SRC, _string('CompanyName')),
    ('FileDescription', VERSION_SRC, _string('FileDescription')),
    ('ProductName', VERSION_SRC, _string('ProductName')),
    ('Requested execution level', MANIFEST_SRC, _manifest_value(lambda o: o.execution_level)),
    ('UI access', MANIFEST_SRC, _manifest_value(lambda o: o.ui_access)),
    ('Supported OS', MANIFEST_SRC, _manifest_value(lambda o: o.supported_os)),
    ('Dependent assemblies', MANIFEST_SRC, _manifest_value(_dependencies)),
    ('Long path aware', MANIFEST_SRC, _manifest_value(lambda o: o.long_path_aware)),
    ('DPI awareness', MANIFEST_SRC, _manifest_value(lambda o: o.dpi_awareness)),
    ('Signature (embedded)', SIGNATURE_SRC, _embedded),
    ('Signer subject', SIGNATURE_SRC, _signers('subject_cn', 'subject_dn')),
    ('Signer issuer', SIGNATURE_SRC, _signers('issuer_cn', 'issuer_dn')),
    ('Signature digest algorithm', SIGNATURE_SRC, _digest_algorithms),
    ('Signature digest vs file', SIGNATURE_SRC, _digest_state),
    ('Claimed signing time (not verified)', SIGNATURE_SRC, _claims),
)


def describe_metadata(meta: PeMetadata, trust: str | None = None) -> tuple[tuple[str, str, str], ...]:
    """(field, value, provenance) of one side with the same wording as the comparison rows."""
    return tuple((name, get(meta, trust), provenance) for name, provenance, get in _METADATA_ROWS)


def _weakest(meta: PeMetadata) -> int:
    return min((_STRENGTH.get(s.digest_algorithm, -1) for s in meta.signatures), default=-1)


def _metadata_reason(name: str, older: PeMetadata, newer: PeMetadata) -> str:
    if name == 'Requested execution level':
        return 'privilege request changed'
    if name == 'Signature (embedded)' and bool(older.signatures) != bool(newer.signatures):
        return 'signature removed' if older.signatures else 'signature added'
    if name in ('Signer subject', 'Signer issuer'):
        return 'signer changed'
    if name == 'Signature digest algorithm' and _weakest(newer) < _weakest(older):
        return 'digest algorithm weaker'
    return 'values differ'


def compare_metadata(older: PeMetadata | None, newer: PeMetadata | None, *,
                     trust: tuple[str | None, str | None] = (None, None)) -> tuple[FieldComparison, ...]:
    """Old/new rows for version, manifest and signature facts, changed rows first, order otherwise stable.

    `trust` carries the Windows `TrustResult.status` of each side when the platform probe ran.
    """
    if older is None or newer is None:
        missing = ' and '.join(side for side, meta in (('older', older), ('newer', newer)) if meta is None)
        return (FieldComparison('Version and signing', '', '', 'unavailable',
                                f'not available in {missing} file', VERSION_SRC),)
    out = []
    for name, provenance, get in _METADATA_ROWS:
        a, b = get(older, trust[0]), get(newer, trust[1])
        if a == b:
            out.append(FieldComparison(name, a, b, 'unchanged', 'identical values', provenance))
        else:
            out.append(FieldComparison(name, a, b, 'changed', _metadata_reason(name, older, newer), provenance))
    lead = _lead(older, newer)
    if lead is not None:
        out.append(lead)
    return tuple(sorted(out, key=lambda r: r.status != 'changed'))


def _lead(older: PeMetadata, newer: PeMetadata) -> FieldComparison | None:
    """Both deltas together: a neutral field diff each, a triage lead jointly (never a verdict)."""
    level = _manifest_value(lambda o: o.execution_level)
    old_level, new_level = level(older, None), level(newer, None)
    if new_level != 'requireAdministrator' or old_level == new_level or newer.signatures or not older.signatures:
        return None
    return FieldComparison(LEAD_FIELD, f'{old_level}; signature present', f'{new_level}; not signed', 'changed',
                           LEAD_TEXT, f'{MANIFEST_SRC}; {SIGNATURE_SRC}')
