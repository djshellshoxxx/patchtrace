# PE overview (SPEC-26 requirement D, backend stream)

> **SPEC-31 status amendment (2026-11-04, A-09, documentation only):** the file-level radiff2-inspired items are hosted as SPEC-26 extensions, not SPEC-31: RD-F01 (byte spans), RD-F02 (PE layout delta) and RD-F03 (offset alignment). This file is part of SPEC-26.

## Responsibility

`patchtrace.pe_overview` produces a bounded, read-only, preliminary description of a PE file
(EXE/DLL/SYS), a section map for the raw byte viewer, a field-by-field old/new comparison and an
optional, Windows-only Authenticode trust probe. It never executes, loads or maps the target, never
touches the network, imports no Qt and uses only the stdlib (`struct`, `hashlib`-free: identity comes
from the reader). All bytes come from `patchtrace.artifact_bytes.VerifiedArtifactReader`; no other
file access exists in the package except `authenticode.verify_authenticode(path)`.

## Interface

- `inspect_pe(reader, *, cancel=None, limits=Limits()) -> PeOverview`
- `PeOverview.to_dict()` (JSON-serializable), `PeOverview.section_map() -> SectionMap`
- `SectionMap.from_overview(ov)`, `SectionMap.rva_to_file_ranges(rva, length) -> tuple[FileRange, ...] | None`
- `compare_overviews(older, newer) -> tuple[FieldComparison, ...]`
- `headers.read_image_layout(reader) -> tuple[int, int] | None`: (ImageBase, SizeOfImage) from the DOS and optional
  headers alone, with no section, entropy, checksum or directory work; `None` unless both are readable and
  SizeOfImage is not zero. For callers that need nothing else (`unified/addressing.layout_from_reader`).
- `authenticode.verify_authenticode(path) -> TrustResult`, `authenticode.classify_hresult(hr) -> str`

All records are frozen slotted dataclasses. Unavailable values are `None`, never guessed.

## Error contract

`inspect_pe` never raises for malformed or hostile content. It returns a `PeOverview` with
`status` in `ok | partial | not_pe | cancelled` and `warnings` (`PeWarning(code, message)`, stable codes).
`not_pe`: no `MZ`, or a readable but wrong `PE\0\0` signature. `partial`: any header stage truncated,
cap exceeded, unreadable table or any other warning except purely informational ones. `cancelled`: the
`cancel` callable returned true between stages or between chunks; fields gathered so far are kept.
Only `ArtifactBytesError` from the reader (I/O or identity failures) propagates. An unexpected internal
exception in a stage is converted to the warning `internal_error_<stage>`.

Manifest resource backing amendment (2026-11-05, SPEC-51 extension): when the
declared manifest leaf is not fully backed by readable file bytes, the manifest
reader returns `manifest_xml_invalid`, no digest and no manifest facts, even if
the available prefix is well-formed XML. It refuses that incomplete leaf before
XML parsing; the metadata aggregate is `partial`. Fully backed XML and its
supported trailing NUL padding retain their existing behavior. A syntactically
closed prefix cannot establish the contents of the unreadable declared tail.

Warning codes: `too_short`, `not_mz`, `lfanew_out_of_range`, `lfanew_over_cap`, `pe_signature_missing`,
`coff_truncated`, `optional_header_truncated`, `optional_magic_unknown`, `directories_over_cap`,
`section_count_over_cap`, `section_table_truncated`, `section_unmapped`, `import_rva_out_of_file`,
`import_descriptor_loop`, `import_name_pointer_loop`, `import_dlls_over_cap`, `import_functions_over_cap`,
`import_names_over_cap`, `export_rva_out_of_file`, `export_count_implausible`, `export_names_over_cap`,
`name_truncated`, `debug_unparseable`, `certificate_table_out_of_file`, `certificate_entry_invalid`,
`data_after_certificate_table` (informational), `checksum_skipped_large`, `entropy_budget_exhausted`,
`internal_error_*`.

## Limits (`Limits`, all enforced)

max e_lfanew 64 KiB; max sections 96; max data directories 16; max import DLLs 512; max functions per
DLL 4096; max total import names 20000; max name length 512 bytes; max export names 20000; entropy cap
8 MiB per section/overlay and at most four such ranges (32 MiB) per file, spent in section-table order and
then on the overlay, so sections that overlap cannot multiply the work (`sampled=True` when a range is capped
or cut; the first bytes are measured). A range that finds the budget spent is measured with what is left, or
not at all (`entropy` None, `entropy_bytes` 0, `sampled=True`), and the file gets the warning
`entropy_budget_exhausted` (status `partial`); checksum skipped with a warning above 256 MiB. Reads are
made in at most 1 MiB pieces. `cancel()` is polled between stages and between chunks.

Import cap boundary amendment (2026-11-11, audit 20261015 PE-6): the three import caps count entries, and a
table that ends exactly at a cap is complete. `import_dlls_over_cap`, `import_functions_over_cap` and
`import_names_over_cap` are raised (and the table or DLL marked truncated) only when a further non-terminator
entry was read past the cap; that entry is not listed. The reader therefore reads the entry after the cap: a
zero terminator there ends the table with no warning, and one that is not backed by file data gives
`import_rva_out_of_file` as anywhere else in the table. The caps, the amount listed and the cancellation
polls are unchanged.

Name truncation wording amendment (2026-11-11, audit 20261015 PE-8): `name_truncated` keeps its code and its
effect (the name is cut and its table marked truncated); only the message changes, so that it names the limit
that applied. A name with more than 512 bytes before its terminator is `a name longer than 512 bytes was
truncated`, as before. A name whose section data ends before a terminator and before the 512-byte limit is
reported as cut at the end of its section data, with the number of bytes read; it is not called longer than
the limit, which is not known. With a non-default `max_name_length` above the 1 MiB single-read clip, a name
that fills one read is reported as cut by that read. A name that runs to the end of the file without a
terminator is still returned whole with no warning. As for every warning code, a file keeps one message per
code, the first.

## Semantics

- Kind: `DLL` if IMAGE_FILE_DLL; else `SYS` if subsystem is NATIVE; else `EXE` if IMAGE_FILE_EXECUTABLE_IMAGE;
  otherwise `unknown`. A reason string states the rule. This is a heuristic, not a filename claim.
- COFF timestamp: raw integer plus ISO UTC string. It is attacker-controlled (and reproducible builds
  randomize it); it is never a file creation or signing date.
- Entrypoint: RVA and VA (`image_base + rva`) only. Register state is runtime state and is not reported.
- Checksum: stored vs. the standard PE checksum (16-bit ones-complement word sum with the checksum
  DWORD zeroed, folded, plus file length). Match is informational; most user-mode binaries store 0.
- Sections: names decoded latin-1, NULs stripped, hostile characters replaced by `?`: the control characters
  (C0, DEL and C1, U+0080 to U+009F) and the format characters (categories `Cc` and `Cf`, in Latin-1 only the
  soft hyphen U+00AD), the surrogates, and the line and paragraph separators U+2028 and U+2029 (categories `Zl` and
  `Zp`, added 2026-11-07 because Qt breaks a one-line label at them), as judged by `patchtrace.hostile_text.is_hostile`, the one rule that
  `intelligence.tools.process.sanitize` shares. Amended 2026-11-11 (SEC-B; PE-4, PE-5): resource text
  (`resources.sanitize_text`: resource names, VERSIONINFO keys and values, manifest attributes and settings) is
  judged by the same rule and the character is dropped, not replaced; before, the reader's own list kept the soft
  hyphen, the zero-width and tag characters and every other format character outside the bidirectional controls
  (158 code points). Entropy is Shannon entropy of raw bytes (bits/byte, four
  decimals; constant data is `0.0`, never `-0.0`).
- Overlay: bytes after the last section raw end, excluding the certificate table (which is a file-offset
  directory, not an RVA, and not overlay).
- Certificate table: presence, offset, size, `WIN_CERTIFICATE` headers. `signature_status` is always
  `not_verified` in the overview; presence of a table is never validity. An all-zero tail of at most
  4096 bytes after the last entry is padding, not an invalid entry.
- Debug: CodeView `RSDS` (GUID, age, bounded PDB path) when safely parseable.
- Packer hints: section-name and layout evidence with `confidence` `low` or `medium` and an evidence
  string. Entropy alone never produces a compression claim (only a low-confidence "high entropy
  executable section; may be packed or encrypted" note).

## Comparison: section layout and export names (RD-F02)

`compare_overviews` adds the rows below to the section names, sizes and export count rows. They are ordinary
`FieldComparison` records (same six fields, nothing persisted), and they state facts only: no row calls a change
a vulnerability or ranks it.

Sections are matched by name, the n-th section of a name with the n-th of the same name (shown as `name#n` from the
second; an empty name is shown as `(unnamed)`). Each row lists every section of each side in table order, and the
reason states the older-to-newer difference of each matched section; unmatched ones are named as only in one file.

| Row | Value per section | Reason |
| --- | --- | --- |
| `Section virtual addresses (RVA)` | `name:0x1000` | signed hex delta and both values |
| `Section raw file offsets` | `name:0x400` (PointerToRawData) | signed hex delta and both values |
| `Section characteristics` | `name:0x60000020 (CODE\|EXECUTE\|READ)` | both values, flags gained and lost |
| `Writable and executable sections` | names with both `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE`, or `(none)` | became, no longer, new section, or removed section |

These four rows are `unavailable` when a side's sections were not read or the section list is incomplete
(`section_count_over_cap`, `section_table_truncated`), so a missing section is never reported as removed.

`Export names in one file only` follows the import API delta (`api_delta.py`): `older` lists the removed names,
`newer` the added names, `(none)` when there are none. It compares the set of names in the export name table: names are
case-sensitive, a repeated name counts once, and ordinal-only exports have no name and are not compared (the
`Export count` row covers the address table size). A file whose headers say it has no export table has a known,
empty set. The row is `unavailable`, listing nothing, when a side's table could not be read or was cut short
(`ExportsInfo.truncated`, which now includes a truncated name); unknown is never reported as all added or all
removed. Each side lists at most 50 names, sorted; a longer list ends with `(+N more not shown)` and the reason says
the list was shortened while keeping the full counts.

Names that sanitising changes (see Sections under Semantics) are compared as they are in the file and displayed
sanitised, so a change to a hidden character is not reported as unchanged. This applies to section names (every row
above and the section names and sizes rows), imported DLL names (case still ignored), imported function names (API
delta), export names and the PDB path. The row is `changed` even when both displayed values are equal, and its reason
says that names shown alike differ in characters that are not displayed. The records keep such a name as ASCII hex of
its bytes (`name_hex`, `functions_hex`, `names_hex`, `pdb_path_hex`), set only when the displayed text is not exact,
so no record holds hostile text. These optional fields appear in `PeOverview.to_dict()`, which nothing persists.

### Unavailable, never changed or unchanged

A row is `unavailable` when the stage it comes from failed or did not parse on either side, in both
`compare_overviews` and `compare_metadata`. A value that claims absence (`(none)`, `(not signed)`, `Not signed`) is
blank for that side; `describe_metadata` shows `unavailable` instead.

- Imports: the API delta's rule for both import rows. A cut DLL or function name marks the table truncated, so names
  that differ past the cut never compare equal.
- Sections: every section row and both overlay rows need a complete section list. Overlay rows also need the overlay
  stage and, when there is an overlay, the certificate table. Packer hints also need the packer stage and every
  entropy measurement. `PE type` needs a subsystem unless the DLL flag is set. A cut PDB path is not compared.
- Metadata: a cancelled or non-PE side compares nothing. Version and manifest rows need the whole resource tree; a
  version resource or manifest that did not parse makes its own rows unavailable. Signature rows need a readable
  certificate table and, except for adding or removing a signature, completely parsed signatures. A digest that was not
  computed and a Windows trust probe that did not run are not changes. The combined lead needs both sources.
- `inspect_metadata` warns `resource_source_unavailable` or `signature_source_unavailable` when the headers could not
  locate or fully read a source (`unread_sources`); such a file is `partial`, and a cached record is not reused.

- A signature that was not read is never shown as `Not signed`: the CLI label and the signature tree say `unavailable`
  (`labels.metadata_label`; not a member of the closed signature label set).
- A partly parsed signature does not decide `Signature (embedded)` unless it reports a failed digest or signature math.
  A digest computed over an incomplete section list is not compared (`signature_digest_source_unavailable`).
- `patchtrace inspect` compares whenever both sides have metadata, including `partial` sides, which stay labelled
  `partial` with exit code 3. Its text output lists the rows that were not compared. A non-PE, unreadable or cancelled
  side still gives no comparison.

## SectionMap rules

Header region (`rva < size_of_headers`) maps 1:1 to file offset 0. In a section, an RVA in
`[VirtualAddress, VirtualAddress + extent)` (`extent = VirtualSize or SizeOfRawData`) maps to
`rva - VirtualAddress + PointerToRawData` while below `SizeOfRawData` and inside the file. Virtual-only
bytes, gaps, unmapped RVAs, overlapping coverage (including a section overlapping the header region),
negative values and results above 2**32 return `None`. A range crossing contiguous file-backed regions
returns one `FileRange` per region; a zero length returns `()`.

## Authenticode (`authenticode.py`)

Windows only, `WinVerifyTrust` via ctypes (`WTD_REVOKE_NONE`, `WTD_UI_NONE`, `WTD_CACHE_ONLY_URL_RETRIEVAL`
and `WTD_REVOCATION_CHECK_NONE`; `WTD_STATEACTION_VERIFY` then always `WTD_STATEACTION_CLOSE`). Status:
`trusted_no_revocation_check | unsigned | untrusted | invalid | unknown | unavailable`. It is never
described as fully valid: revocation was not checked. Embedded signatures only: catalog-signed files
report `unsigned` or `unknown`. Other platforms return `unavailable` without touching `windll`.

## Not done

No execution or loading, no network, no revocation or timestamp-authority checks, no catalog
signatures, no certificate chain parsing or signer names, no version-info or manifest parsing, no
resource enumeration (directory presence only), no .NET metadata, no ARM64EC/CHPE analysis, no trust in
timestamps, no unpacking.
