# PE version resource, manifest and Authenticode verification without execution (SPEC-51; SPEC-26 D2)

Status: partly built (SPEC-51), written 2026-10-14, updated 2026-11-19; promoted from program-e/. Built: D2-1, D2-2 (`resources.py`, `version_info.py`, `manifest.py`), D2-3 (`der.py`, `signature.py`, `metadata.py`), D2-4 behind fakes only (`catalog_win.py`; the real WinVerifyTrust catalog call has NOT run on Windows: BLOCKED, needs Windows CI), D2-5 (`compare.compare_metadata`, `labels.py`, `cache.py` key and port with a fake store, `cli.py` + `cli_commands/inspect.py`, `signing_view.py` + the Files tab in `ui_inspection.py`), D2-6 (`rsa_verify.py`). D2-5 integration (2026-11-19): the bounded `pe-metadata` store, owner-thread publication and existing inspection-worker metadata read are implemented; see section 7.6 for the exact cache and trust boundary. The `--trust cache|online` modes exit 3 `PT-PE-TRUST-UNAVAILABLE` until D2-4 is accepted on Windows. Source check 2026-11-04: learn.microsoft.com and download.microsoft.com still return 403 (proxy), so the Microsoft facts stay [unverified: MS host blocked] at the primary source but are CORROBORATED against signify 0.7.1 (MIT, raw GitHub `signify/authenticode/signed_file/pe.py`, sdist `signify/asn1/spc.py`, `authenticode/structures.py`): CheckSum at optional header +64, Security directory entry at +128 (PE32) / +144 (PE32+), WIN_CERTIFICATE revision 0x200 type 2, omitted ranges = CheckSum, Security directory entry, certificate table, OIDs 1.3.6.1.4.1.311.2.1.4 (SpcIndirectDataContent) and .2.1.15 (SpcPeImageData), SpcIndirectDataContent {data, messageDigest DigestInfo}, nested signature 1.3.6.1.4.1.311.2.4.1, RFC 3161 attribute 1.3.6.1.4.1.311.3.3.1. Section order by PointerToRawData and the SUM_OF_BYTES_HASHED tail rule are the author's recollection of Authenticode_PE.docx and agree with signify only for contiguous sections; digest tests cross-check hashlib slicing against the three-range formulation. Deviations: `max_der_depth` is 64 (12 cannot read a timestamped signature, see 7.3); labels added to the closed set (`Signature present, digest not computed`, `...signature math ok, chain not evaluated`, `...signature math does NOT verify`); accessible names are readable text with the spec ids as object names; the signature tree is an item model over materialised nodes; `pe.sig.chain` and `pe.sig.timestamp` are node tips until `tooltips.py` registers them. Extends `docs/specs/pe-overview.md` (SPEC-26 D) additively. Owner package: `src/patchtrace/pe_overview/`. Canonical alias: SPEC-51 (part D2 of SPEC-26).

Source-access note (whole file): `learn.microsoft.com` and `download.microsoft.com` are blocked from this sandbox (egress proxy returned 403 on 2026-10-14). Every Microsoft-format fact below is therefore marked `[unverified: MS host blocked]`: it is written from the documented format as the author knows it and the build slice must re-check it against the cited page before coding. Upstream facts that could be fetched carry a retrieval date.

## 1. Verdict and scope

Build: (a) a bounded, read-only reader for the resource tree, `VS_VERSIONINFO` and the application manifest; (b) a cross-platform, stdlib-only Authenticode **structure and digest** verifier that reads `WIN_CERTIFICATE` blobs, parses the PKCS#7 `SignedData`, recomputes the PE Authenticode digest and reports signer identity, certificate validity window, timestamp claims and nested signatures; (c) a Windows-only extension of the existing `WinVerifyTrust` probe for catalog signatures and consented revocation modes; (d) old/new comparison rows, persistence by artifact SHA-256 and a "Version and signing" tab in File overview.

Deliberately not built: chain building or trust decisions on Linux (no trust store; reported `not_evaluated`); any network fetch of CRL/OCSP/timestamp/AIA URLs by PatchTrace itself; execution, loading or mapping of the target; .NET metadata; RSA/ECDSA signature math in v1 (optional slice D2-6); the words "valid", "verified publisher" or "safe" in UI or export for any combination of results.

## 2. Sources and facts

| claim | source | retrieved | confidence |
|---|---|---|---|
| Existing probe uses `WinVerifyTrust` with `WTD_REVOKE_NONE`, `WTD_UI_NONE`, cache-only URL retrieval; embedded signatures only; reopens the file by path | `src/patchtrace/pe_overview/authenticode.py` (this repo) | 2026-10-14 | high |
| Overview reports certificate-table presence only; `signature_status` is constant `not_verified` | `pe_overview/certificates.py`, `models.py` (this repo) | 2026-10-14 | high |
| `build_windows.py` passes no `--version-file`, so shipped `PatchTrace.exe` carries no PatchTrace version resource | `tools/build_windows.py` (this repo) | 2026-10-14 | high |
| Resource section is a directory tree (type, name, language); directory-entry offsets are relative to the resource section start; `IMAGE_RESOURCE_DATA_ENTRY.OffsetToData` is an RVA; high bit of an entry offset marks a subdirectory, high bit of a name field marks a UTF-16 name | https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#the-rsrc-section | not retrievable | [unverified: MS host blocked] |
| `RT_VERSION` = 16, `RT_MANIFEST` = 24, `RT_ICON` = 3, `RT_GROUP_ICON` = 14; manifest resource id 1 (EXE) or 2 (DLL) by convention | https://learn.microsoft.com/en-us/windows/win32/menurc/resource-types ; https://learn.microsoft.com/en-us/windows/win32/sbscs/application-manifests | not retrievable | [unverified: MS host blocked] |
| `VS_VERSIONINFO`: `wLength`, `wValueLength`, `wType`, UTF-16 `szKey` "VS_VERSION_INFO", DWORD padding, `VS_FIXEDFILEINFO` (signature `0xFEEF04BD`), `StringFileInfo` tables keyed by 8 hex digits (language id + code page), `VarFileInfo`/`Translation` | https://learn.microsoft.com/en-us/windows/win32/menurc/vs-versioninfo (and `stringfileinfo`, `varfileinfo`, `vs-fixedfileinfo`) | not retrievable | [unverified: MS host blocked] |
| Security data directory "RVA" is a file offset; entries are 8-byte aligned `WIN_CERTIFICATE {dwLength, wRevision 0x0200, wCertificateType 0x0002 = PKCS_SIGNED_DATA}` | https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#certificate-table-section | not retrievable | [unverified: MS host blocked]; current parser already follows it with tests |
| Authenticode PE digest excludes the optional-header CheckSum field, the Security directory entry and the certificate table; hashes headers, then sections in ascending `PointerToRawData`, then trailing data before the certificate table | "Windows Authenticode Portable Executable Signature Format", https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx | not retrievable | [unverified: MS host blocked] |
| Container: PKCS#7 `SignedData` carrying `SpcIndirectDataContent` (OID 1.3.6.1.4.1.311.2.1.4), `SpcPeImageData` (1.3.6.1.4.1.311.2.1.15), `DigestInfo`; counter-signature attribute 1.2.840.113549.1.9.6; RFC 3161 timestamp attribute 1.3.6.1.4.1.311.3.3.1; nested signature attribute 1.3.6.1.4.1.311.2.4.1 | same Authenticode_PE.docx; RFC 2315 and RFC 5652 | not retrievable | [unverified: MS host blocked]; OIDs to be confirmed against a real fixture |
| `WinVerifyTrust` with `WTD_CHOICE_CATALOG` plus `CryptCATAdminCalcHashFromFileHandle` / `CryptCATAdminEnumCatalogFromHash` validate catalog-signed files | https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust | not retrievable | [unverified: MS host blocked] |
| `pefile` 2024.8.26 is MIT, pure-Python wheel, parses version info and resources | https://pypi.org/pypi/pefile/json | 2026-10-14 | high (version, licence) |
| `cryptography` 50.0.2 is `Apache-2.0 OR BSD-3-Clause`; cp312 wheel list not confirmed (page truncated) | https://pypi.org/pypi/cryptography/json | 2026-10-14 | high licence, low wheels |
| RFC 3161 `TSTInfo.genTime` is a claim bound to the TSA signature and chain | https://www.rfc-editor.org/rfc/rfc3161.txt | host blocked | [unverified: host blocked] |

Decision on dependencies: **no new runtime dependency.** `pefile` stays a test-only cross-check (dev extra, never imported at runtime, like `calibration-dev`): its resource parser follows attacker offsets without PatchTrace's per-read limits and bypasses `VerifiedArtifactReader`. `cryptography` would add a native wheel to the PyInstaller bundle for a v1 that deliberately makes no cryptographic trust claim. A small DER reader (`pe_overview/der.py`, about 150 lines, definite length only, depth and size capped) suffices for structure, digest and identity.

## 3. Standalone baseline versus PatchTrace value

Standalone: Explorer Details, `sigcheck` and `signtool verify` show one file's version strings and signature, on Windows, one file at a time; `signtool` shells out and may go online.

PatchTrace adds, only inside a pair:

1. **Orientation-aware deltas**: FileVersion/ProductVersion/OriginalFilename/CompanyName old vs new; manifest delta (`requestedExecutionLevel`, `uiAccess`, `supportedOS`, dependent assemblies, `longPathAware`); **signer delta** (subject or issuer changed, signature added or removed, digest algorithm downgraded). A newer build that lost its signature or requests more privilege is a triage lead no single-file viewer states.
2. **Digest against the exact verified copy**: recomputed from bytes read through `VerifiedArtifactReader` (hash-pinned), not a path that may change (the current `WinVerifyTrust` call reopens by path).
3. **Anchors out**: build facts (file version, product version, original filename; CodeView GUID already present) feed KB patch search and Winbindex matching; signer facts feed report provenance.
4. **Off Windows**: Linux analysts get structure, digest and identity instead of "not checked on this platform".
5. **Catalog honesty (Windows)**: most Windows system binaries are catalog-signed and today read `unsigned`; D2 says "no embedded signature; catalog signature present / absent".

Workflows: open a pair and read "FileVersion 10.0.22621.3880 -> 10.0.22621.4249; signer unchanged; digest matches embedded signature (both sides)"; spot a hotfix build whose newer side lost its signature (lead, never a verdict); copy FileVersion into KB patch search.

## 4. Cross-feature links

| Anchor / evidence | Direction | Other tracks | Use |
|---|---|---|---|
| build fact `file_version`, `product_version`, `original_filename`, `internal_name` | emit | KB patch search (KPS), acquisition, RPT2 provenance | Build identification only; never a vulnerability claim |
| build fact `manifest.requested_execution_level`, `ui_access`, `supported_os`, `dependent_assemblies`, `long_path_aware` | emit | DIE, capa notes, guided RE | "What changed in how this runs" lead |
| build fact `signer.subject_cn`, `issuer_cn`, `digest_alg`, `timestamp_claim` | emit | RPT2, FAB | Signer delta lead; timestamp is a claim |
| build fact CodeView GUID/age (existing) | consume | GHR symbol policy | Key for analyst-supplied PDBs |
| KB / CVE text | consume | KB-CVE correlator | Version string used as text search only, never a match score |

No score is produced. Signer or version changes enter ranking only as a labelled lead channel owned by FAB, never averaged with engine scores.

## 5. Synergy test

Fixture set `tests/fixtures/pe_meta/` built by `tests/pe_builder.py` plus new `tests/pe_meta_builder.py` (synthetic; no Microsoft bytes). Older: EXE, version 1.0.0.0, manifest `asInvoker`, one embedded signature by synthetic CA "PT Test Root". Newer: same layout, version 1.0.1.0, manifest `requireAdministrator`, signature **absent**, one code byte changed.

Expected: version channel `1.0.0.0 -> 1.0.1.0` changed; manifest channel `asInvoker -> requireAdministrator` changed and labelled "privilege request changed"; signature channel `present -> absent`; digest channel older `digest_match=true`, newer `not_applicable`. Combined lead: "newer build requests administrator rights and is not signed"; each channel alone is a neutral field diff. Second case: newer signed but one section byte altered after signing gives `digest_mismatch` and no trusted-looking label. Tests: `test_synergy_privilege_and_signature_delta`, `test_tampered_section_reports_digest_mismatch`.

## 6. Traps and guards

| Trap | Guard |
|---|---|
| "Signed" read as "safe" | Closed label set (7.4); no label contains "valid", "verified" or "trusted" except the existing Windows text suffixed "(no revocation check)" |
| Digest match mistaken for trust | Separate rows Structure, Digest, Chain, Revocation, Timestamp; each defaults to `not_evaluated` off Windows |
| Hostile strings (bidi override, control characters, huge values) | UTF-16 decode with `errors='replace'`; drop C0/C1 and bidi controls U+202A-U+202E, U+2066-U+2069 (amended 2026-11-11, SEC-B: drop every character `patchtrace.hostile_text.is_hostile` rejects, that is categories `Cc`, `Cf`, `Cs`, `Zl`, `Zp`; the list before kept the soft hyphen, zero-width and tag characters); 1024 chars per value, 64 keys per table, `truncated` flag |
| Manifest XML bombs, XXE | Retain the conservative decoded-text `<!DOCTYPE`/`<!ENTITY` screen and independently reject every parser-recognized doctype before entity processing, including NUL-bearing text reinterpreted as UTF-16 and the pure-Python ElementTree fallback; retain the existing resource byte/time budgets; no URL resolution; `schemaLocation` stays inert |
| Resource tree cycles and fan-out | Depth exactly 3, visited set of directory offsets, 512 entries per directory, 4096 nodes, data reads capped (version 64 KiB, manifest 256 KiB) |
| Timestamp shown as signing or file date | Show "claimed signing time (not verified)" from timestamp or counter-signature attributes only; never a file date; expired-at-signing not evaluated |
| CRL/OCSP/AIA URLs inside certificates are attacker data | Inert text only; revocation solely through OS APIs and consent (7.5) |
| WinVerifyTrust reopens by path (time-of-check gap) | Run on the hash-verified project copy (existing) and re-hash afterwards; discard the result if the digest changed |
| Hostile PKCS#7 (deep nesting, indefinite length, giant lengths) | DER reader: definite length only, depth 64, 20000 nodes, 256 KiB per signature, 64 certificates, 4 signers; failures become warning codes, never exceptions |
| Catalog-signed file shown as unsigned | Wording "No embedded signature (catalog signature: present / absent / not checked)" |
| False precision | No numbers or scores produced |

## 7. Contracts

### Manifest DTD boundary recovery (2026-11-19)

The decoded-text screen alone cannot prove that ElementTree will not recognize a
DTD: its input may contain NUL characters that the parser interprets as UTF-16.
The XML parser must reject doctypes through its tree-builder callback. The
pure-Python ElementTree fallback must install the same rejection callback on its
exposed Expat parser, including internal-only doctypes. A refusal preserves the
stored-byte SHA-256, returns `manifest_dtd_rejected`, and exposes no manifest
facts. Existing accepted UTF-8/UTF-16 manifests, namespaces, limits and public
metadata shapes remain unchanged. No target binary is executed.

Metadata cache version 3 invalidates version 2 results that could contain facts
expanded by the old manifest parser. Both the cache-key version and the envelope
version change. Reopening a project reparses its verified bytes; old cache rows
remain preserved as historical records and cannot supply current inspection facts.

### VERSIONINFO readable backing

An RT_VERSION data entry declares its byte extent independently of the
inner VERSIONINFO root length. If the reader returns fewer bytes than the
smaller of that extent and the version byte limit, report
`version_block_malformed`. A usable root in those bytes is `partial` and still
supplies its readable fixed and string facts. A complete root may be followed by
fully backed padding. When a read reaches the byte limit on a larger declared
resource, report `version_over_cap`. A larger declaration with a readable prefix
ending before the limit gets only the backing diagnostic for the read. An absent
resource has no block. A zero-length leaf is `malformed`, and a positive read
request that yields no bytes for a nonempty leaf is `unreadable`.

A zero byte budget for a nonempty leaf yields `partial` with `version_over_cap`
and no facts. A cap inside a structurally permitted header, key or value can
leave the root incomplete. That root is `partial` if the cap is the only
diagnostic. An invalid length or key identified in the bytes read remains a
malformation. A missing terminator within a fully read node is malformed even
if an outer resource reaches its byte cap.

At a known node start, a complete two-byte length can establish an invalid
header before all six header bytes are available. A child can begin only where
its parent has room for a header. Alignment and trailing padding remain valid.
String value lengths count UTF-16 units. Translation value lengths count
bytes. If a declared value exceeds its node, report `version_block_malformed`
and retain readable text or complete translation pairs. Keep lenient String
decoding, and mark a displayed String `truncated` if the read stops inside its
node before a terminator is observed.

Metadata cache version 4 preserves older rows as history. Current inspection
reparses verified bytes because an older result could report an unqualified
version block. Only complete results qualify for reuse under §7.6.

Metadata cache version 5 (2026-12-24) does the same for version 4 results, which
could say "Not signed" for a file whose certificate table is there but cannot be
read. The empty `signatures` tuple now means only that the file has no certificate
table. Otherwise:

- a table without a readable entry, or with bytes that are no entry after its last
  readable one, gives one more item with `structure: malformed`. This covers a file
  cut inside the table, a damaged `WIN_CERTIFICATE` length, more entries than the
  cap, and a failed certificate or signature stage. Zero bytes after the last entry
  are padding;
- when the optional header ends before the directory entry of the table, nobody can
  say whether there is a signature: one item with `structure: unread`;
- both items carry the warning `signature_table_unreadable`, and the metadata has
  the same warning, so its status is `partial` and it is never cached;
- the digest is not computed when the declared table ends after the file, because
  the hashed range depends on the size of the table.

### Reading what real signers and linkers write (2026-12-24)

- A `TSTInfo` is parsed under the same `max_der_bytes` and `max_der_depth` as the signature that holds it, and at most
  1000 nodes: every token is parsed on its own, so the node limit of the signature would apply many times over. It is a slice of bytes that already passed them, and its `tsa` GeneralName and extension values nest as
  deeply as their own types do (a `directoryName` is seven levels down).
- A `GeneralizedTime` may carry a fraction of a second in the form of RFC 3161 section 2.4.2: `.`, any number of
  digits, no trailing zero. The claimed time is reported in whole seconds; the fraction is dropped. A comma, an
  empty fraction, a trailing zero, an offset or a fraction on a `UTCTime` gives no time.
- In a version resource, bytes that are all zero from where a child would start to the end of the parent's
  `wLength` are padding and end its children. A zero length followed by non-zero bytes stays
  `version_block_malformed`, and so does any non-zero byte in a tail too short to hold a node header.
- A String's `wValueLength` counts UTF-16 units. A count in bytes is accepted only when it is exactly the size of
  the terminated string.
- A `Translation` value length that is not a multiple of 4 gives `version_block_malformed`; complete pairs are kept.
- A part that is not read is stated, because the block would otherwise say that the file has no such strings or
  languages. A child of the root other than `StringFileInfo` and `VarFileInfo`, and a child of `VarFileInfo` other than
  `Translation`, gives `version_key_mismatch`. Non-zero bytes after the terminator of a String value or after the
  counted `Translation` pairs give `version_block_malformed`. So do non-zero
  bytes behind the root, whose length then ends before its children, and a root value length above 52. When that length
  still ends inside the root, the children are read from its end if a `StringFileInfo` or `VarFileInfo` starts there,
  else from the end of the 52 byte fixed part; a length that ends behind the root makes the block `malformed`.
- A signature stays `ok` but carries `signature_der_invalid` when a certificate SEQUENCE is not an X.509
  certificate, a key usage list cannot be read (`eku_code_signing` is then `None`) or an unsigned attribute is not
  an OID with a SET of values, or is a timestamp or nested-signature attribute with no value (that attribute is not
  read). A key usage list over its cap carries `signature_der_over_cap`.
- The containers around a signer are checked, and `signature_der_invalid` is stated when: `SignedData` holds
  anything but a constructed `[0]` then `[1]` between its content and `signerInfos`; `signerInfos` is empty; a
  certificate is under another tag (including under `[1]`), or a certificate choice is not constructed; a
  `SignerInfo` lacks a signature algorithm OID or a primitive signature OCTET STRING, or holds after it anything
  but one constructed `[1]`; a certificate's extensions are not a tagged SEQUENCE of extensions. A primitive
  SEQUENCE or SET makes the element that holds it `malformed`. A signer whose certificate was not read is shown
  as "(no matching certificate was read)", never as absent from the file.
- At most 8 timestamp claims are kept per signature; more adds `signature_der_over_cap`.

These are part of metadata cache version 5, which no release has shipped, so the version does not change again.
Only complete results are reused, so a cached `ok` result can hold an unread timestamp; releases up to
cache version 3 are invalidated by version 5.

All additive. New frozen slotted dataclasses in `pe_overview/models.py`; `PeOverview` gains optional fields defaulting to `None` or `()`. Persisted metadata-cache JSON carries `overview_version: 5` (constant `OVERVIEW_VERSION`); the public metadata shape is unchanged.

### 7.1 Models

- `ResourceSummary`: `present`, `types: tuple[ResourceTypeCount]` (`type_id`, `type_name`, `entries`), `total_nodes`, `truncated`.
- `VersionInfo`: `fixed: FixedFileInfo | None` (`file_version`, `product_version` as 4-tuples, `file_flags`, `file_os`, `file_type`), `translations: tuple[str, ...]` (e.g. `'040904B0'`), `strings: tuple[VersionTable, ...]` (`lang_codepage`, `values: tuple[tuple[str, str], ...]`, `truncated`), `rva`, `size`, `fixed_vs_string_mismatch`.
- `ManifestInfo`: `encoding`, `size`, `assembly_identity` (`name`, `version`, `processor_architecture`, `type`), `requested_execution_level`, `ui_access`, `supported_os` (GUIDs plus name from a fixed table), `dependent_assemblies`, `long_path_aware`, `dpi_awareness`, `active_code_page`, `status` in `ok | rejected_doctype | too_large | not_xml | absent`.
- `SignatureInfo` (one per `WIN_CERTIFICATE`; nested signatures flattened with `nested_depth`): `index`, `nested_depth`, `structure` (`ok | malformed | unsupported_type | unread`), `digest_algorithm` (`sha1 | sha256 | sha384 | sha512 | md5 | unknown`), `digest_claimed_hex`, `digest_computed_hex`, `digest_match: bool | None`, `weak_digest`, `signers`, `certificates`, `timestamps`, `signature_math: 'not_evaluated'`, `chain` (`not_evaluated` or a WinVerifyTrust status), `revocation` (`not_checked | checked_cache | checked_online`).
- `SignerInfo`: `issuer_cn`, `issuer_dn`, `serial_hex`, `subject_cn`, `subject_dn`, `not_before`, `not_after` (ISO UTC from the certificate), `eku_code_signing`, `digest_alg`, `signature_alg_oid`, `signer_cert_found`.
- `TimestampClaim`: `kind` (`rfc3161 | ms_countersignature`), `claimed_time_utc`, `token_structure_ok`, fixed `note` "Claimed by the signature container; its signature and chain were not verified."
- `CatalogResult` (Windows): `state` (`present_trusted_no_revocation_check | present_untrusted | absent | not_checked | unavailable`), `catalog_name` (basename, cleaned), `hresult`.
- Existing `TrustResult` and `verify_authenticode(path)` keep their signatures. New: `verify_embedded(reader, overview, cancel) -> tuple[SignatureInfo, ...]`, `verify_catalog(path) -> CatalogResult`.

### 7.2 Warning codes (added to the pe-overview list)

`resource_dir_out_of_file`, `resource_depth_exceeded`, `resource_cycle`, `resource_nodes_over_cap`, `resource_data_out_of_file`, `version_unparseable`, `version_over_cap`, `version_strings_over_cap`, `manifest_over_cap`, `manifest_doctype_rejected`, `manifest_not_xml`, `signature_der_invalid`, `signature_der_over_cap`, `signature_unsupported_type`, `signature_digest_unsupported`, `signature_certs_over_cap`, `signature_nested_over_cap`, `signature_digest_mismatch`, `signature_table_unreadable`, `digest_skipped_large`.

### 7.3 Limits (added to `Limits`)

`max_resource_nodes=4096`, `max_resource_entries_per_dir=512`, `max_version_bytes=65536`, `max_manifest_bytes=262144`, `max_version_keys=64`, `max_value_chars=1024`, `max_der_bytes=262144`, `max_der_depth=64`, `max_der_nodes=20000`, `max_signers=4`, `max_signature_certs=64`, `max_nested_signatures=4`. Digest recomputation reads 1 MiB pieces via `ctx.read`, polls `cancel`, and is skipped with `digest_skipped_large` above 256 MiB (the existing checksum constant).

`max_der_depth`: a timestamp signer that names its certificate by issuer and serial (`signingCertificateV2` with `issuerSerial`, RFC 5035) is 26 levels deep, and every nested signature around it adds 8: 34 for a dual-signed file and 58 at `max_nested_signatures`. The whole `WIN_CERTIFICATE` is one parse, so a smaller number loses the primary signature too. The parse is iterative and the byte and node caps bound its work.

### 7.4 Closed label set (UI and export)

Row "Signature (embedded)": `Not signed`; `Signature present, structure unreadable`; `Signature unknown, file headers unreadable` (`structure: unread`, 2026-12-24); `Signature present, digest does NOT match file`; `Signature present, digest matches file; trust not evaluated on this platform`; on Windows the existing `trusted_no_revocation_check` text. Row "Catalog": `Not checked`, `Catalog signature present (no revocation check)`, `No catalog signature found`. Test `test_label_set_is_closed` enumerates them.

### 7.5 Trust and network policy

Setting `inspection/trust_mode`, default `offline`: `offline` (structure, digest, local WinVerifyTrust with `WTD_REVOCATION_CHECK_NONE` and cache-only URL retrieval as today); `cache` (Windows; revocation from already-cached data only); `online` (Windows; the OS may contact CRL/OCSP/timestamp hosts named inside the file's certificates). `online` needs a per-operation consent dialog: "Windows will contact certificate revocation servers named inside this file, which tells those servers this file's certificate is being checked. PatchTrace does not make these requests itself." The consent record (time, mode, file SHA-256) is stored with the result. Never default, never remembered as "always".

### 7.6 Persistence and cache key

Enrichment sidecar kind `pe-metadata` (amendment to `enrichment/storage.py` `KINDS`; treated as derived). Key = `sha256(artifact_sha256 | OVERVIEW_VERSION | limits_digest | trust_mode | trust_fingerprint)` with fingerprint `win32:<build>` or `portable`; a portable result is never reused as a Windows result. Error codes: `PT-PE-INPUT` (reader failure), `PT-PE-LIMIT` (cap, partial), `PT-PE-TRUST-UNAVAILABLE`, `PT-PE-CONSENT-REQUIRED`. Existing statuses `ok | partial | not_pe | cancelled` are unchanged; D2 findings are warnings.

#### D2-5 integration amendment (2026-11-19)

The `pe-metadata-cache/1` envelope stores offline structure and digest facts inline in
the existing enrichment table. It includes the artifact SHA-256, exact cache key,
overview version, limits digest, platform fingerprint, and explicit offline/no-network
consent record. The limits digest includes both `Limits` and the resource-reader
defaults. Cached bodies are capped at 8 MiB, validated against the complete frozen
metadata shape with exact primitive types and fields, and reject hostile text and
persisted chain/revocation claims. Computed digests require the algorithm's exact
lowercase hexadecimal width; claimed digests preserve even-length hexadecimal
values, including malformed-length claims reported by the parser. Positive RSA
math claims require retained signers, matching certificate identity fields and
supported signer algorithms; these consistency checks do not re-prove signature
math. Only complete `ok` metadata without top-level parser warnings is reusable; partial,
cancelled, failed, malformed, older-version, foreign-project, and wrong-key rows are
misses. An interrupted read or failed cache publication preserves previous rows.

The owner thread loads at most the two exact keyed rows through the new bounded
`EnrichmentStore.entry(kind, entry_id)` lookup, then gives immutable metadata values
to the existing artifact inspection worker. The byte predicate is repeated in the
body SELECT so an oversized row is not materialized in Python after concurrent
growth. This is not a bound on SQLite's internal page reads or cast allocations.
Every cache hit still opens and hashes
the current project-owned artifact before use. The worker reads missing metadata
before handing its held readers to the GUI, so the Files tab no longer starts a
second reader on those same handles. The owner publishes after checking the project
identity and oriented artifact digests again. A cache failure cannot hide a live
inspection result. OS trust is always evaluated separately for the current read;
it is never restored from metadata cache. A freshly recomputed matching body
renews stale/failed cache status rather than treating an unusable old row as a hit.
Cache storage does not enable the blocked
catalog or online-revocation modes.

The metadata cache is recomputable, but this first integration deliberately keeps
`pe-metadata` outside the existing pipeline-generation retention algorithm, whose
guards describe analysis runs rather than artifact identities. There is at most one
row per exact metadata key, the existing 128 MiB project cap still applies, and a
refused publication leaves inspection available. No history or imported evidence is
deleted to make the cache succeed.

## 8. CLI and GUI

CLI: `patchtrace inspect <project> --side older|newer|both [--trust offline|cache|online --consent-online] --json`, envelope `enrichment-cli/1`, exit codes 0 ok, 2 invalid arguments, 3 runtime failure, 4 no PE input, 5 cancelled. `--trust online` without `--consent-online` exits 2 with `PT-PE-CONSENT-REQUIRED`. Output is stable-sorted and contains no absolute paths.

GUI (single main window): File overview gains a **"Version and signing"** tab. Widgets: `QTabWidget` page with a `QTableView` over a `QAbstractTableModel` of `FieldComparison` rows (changed first; model already supports `unavailable`), a read-only `QPlainTextEdit` for the manifest text, and a `QTreeView` of signature, signer and certificate nodes with lazy children. Under 200 rows, so default Qt view virtualization suffices. Keyboard: Tab order tab bar, table, manifest, tree; Ctrl+C copies selected rows as TSV. Accessible names `pe.version.table`, `pe.manifest.view`, `pe.signature.tree`; tooltip ids `pe.version.fileversion`, `pe.manifest.execlevel`, `pe.sig.digest`, `pe.sig.chain`, `pe.sig.timestamp` registered in `tooltips.py` in the existing WHAT/WHY/SOURCE form.

States and exact copy: empty "This file has no version resource."; no manifest "No embedded manifest was found. Sidecar .manifest files are not read."; loading "Reading version, manifest and signature (read-only)..."; blocked "Certificate chain trust is only evaluated on Windows. This platform reports the signature structure and whether the file digest matches the signature."; error "Could not read this section: <code>. Other sections are unaffected." File text renders as plain text: set `QLabel.setTextFormat(Qt.PlainText)` explicitly (auto-detect would render `<b>` from a vendor name), use `setPlainText`, never `QTextBrowser`. Partial metadata shows "Some version, manifest or signing facts could not be read. Available facts are shown below." without guessing a resource-limit cause. Missing metadata reports unavailable input, and the loading announcement precedes the existing worker's read. Parsing runs on the existing inspection worker; target under 150 ms for a 10 MB EXE excluding the cancellable digest pass. Offscreen tests build the model from fixtures, assert label strings, and run 20 times without abort.

## 9. Slice plan

| Slice | Scope | Exclusive files | Depends | Tier | Size | Gate | Fallback |
|---|---|---|---|---|---|---|---|
| D2-1 | Resource tree reader, `ResourceSummary` | `pe_overview/resources.py`, `tests/test_pe_resources.py`, `tests/pe_meta_builder.py` | none | sonnet (hostile-offset tests) | S | cycle, depth-4 and fan-out fixtures give warnings; `pefile` cross-check agrees on clean fixture | summary only |
| D2-2 | `VersionInfo`, `ManifestInfo` | `pe_overview/version_info.py`, `manifest.py`, tests | D2-1 | sonnet | S | Unicode and bidi cases, DOCTYPE rejection, UTF-8 BOM and UTF-16 manifests | version only |
| D2-3 | DER reader, embedded signature structure and digest | `pe_overview/der.py`, `signature.py`, tests with a DER-writing helper | none | sonnet; opus only if known-answer digests fail twice | M | digest equals an independent `hashlib` computation; tamper test; dual-signature fixture | structure without digest |
| D2-4 | Windows catalog and consented revocation | `pe_overview/catalog_win.py`, `authenticode.py` (owned here) | D2-3 | sonnet | M | native Windows CI on a system catalog-signed DLL read in place, never copied or committed; skipped elsewhere | catalog `not_checked` |
| D2-5 | Compare rows, persistence kind, CLI, GUI tab | `pe_overview/compare.py`, `ui_inspection.py`, tooltips, tests; one-line `enrichment/storage.py` KINDS edit by the integration owner | D2-2, D2-3 | sonnet | M | offscreen tests, label-set test, 20x repeat | table without tree |
| D2-6 (optional) | RSA PKCS#1 v1.5 check with `pow()`, no chain | `pe_overview/rsa_verify.py` | D2-3 | sonnet, opus review of wording | S | known-answer vectors; label stays "signature math ok, chain not evaluated" | skip |

## 10. Amendments, test and QA plan

Amendments: `docs/specs/pe-overview.md` "Not done": replace the version-info, manifest, resource and catalog bullets with "see SPEC-26 D2" and keep "no revocation check by default"; same file Semantics: add the closed label set. `docs/specs/gui-preflight-inspection.md` D: point signer/chain/timestamp to this file. `docs/specs/acquisition.md` line 29: Authenticode of downloaded binaries is reported (structure, digest) but is still not a vendor-authenticity claim. `docs/modules.md` pe overview row: add resources, version_info, manifest, der, signature. `tools/build_windows.py`: pass `--version-file` so `PatchTrace.exe` carries its own version resource (see `windows-release-signing-policy.md`, SPEC-52). Registry: promoted as SPEC-51 (alias SPEC-26 D2).

Tests: generated fixtures only (no Microsoft binaries); the synthetic CA key is a test constant. Goldens: JSON of `VersionInfo`, `ManifestInfo`, `SignatureInfo` for 6 fixtures. Properties (hypothesis, already a dev dependency): `inspect_pe` never raises on mutated resource and certificate bytes; `digest_match` is true only for unmodified files; byte flips inside the excluded regions (checksum, security directory entry, certificate table) keep the match, flips elsewhere break it. Windows pitfalls: mark `*.exe`/`*.der` fixtures and goldens binary or LF-pinned in `.gitattributes`, short explicit parametrize ids, `time.monotonic` compared with `>=`, hermetic tests. One-off manual cross-check against `signtool verify /pa /v` or `osslsigncode verify` on a self-made signed file is recorded in `docs/qa.md` as evidence only (osslsigncode is GPL: external reference, no code copied, licence [unverified]). Live gates only the owner or Windows CI can close: catalog result on a real system file, consented online revocation, screen-reader pass of the new tab, DPI 200% layout.

## 11. Open questions (defaults, none blocking)

1. Show issuer as well as subject in the signer delta? Default both, subject first.
2. Read sidecar `<name>.manifest` files? Default no (the reader sees one file).
3. Persist `online` results? Default yes with the consent record and a "network used" provenance flag.
4. Build D2-6 RSA math? Default defer until requested.
5. Allow `pefile` as a runtime fallback? Default no.
