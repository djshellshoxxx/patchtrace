# SPEC-07: Phase 2 enrichment — change signals, ranking, WIL, CVE context, cache

Status: implementation contract, 2026-10-12. Contract version `enrichment/1`.

## 0. Provenance and reconciliation

The handoff package named in the delivery brief (`PatchTrace-Extension-Specification-2026-10-11.md`, `PatchTrace-Phase2-Contracts-v1.schema.json`, `PatchTrace-Phase2-Synthetic-Examples-v1.json`) was **not supplied** to the implementing session (absent from uploads and every repository branch on 2026-10-12). This specification is therefore authored by PatchTrace from the normative text of the 2026-10-12 delivery brief. Field names below are PatchTrace's own. When the supplied schema becomes available, reconcile it here first: rename or add fields through a new contract version, never by silently reinterpreting stored records. Until then the generated `docs/schemas/enrichment/*.json` are the only machine schema and **do not claim** to be the supplied one; the nine valid / nine invalid supplied examples have not been validated.

CLI exit codes for Phase 2 commands follow the brief (§8), which supersedes the unmerged SPEC-05 draft table for these commands.

## 1. Boundaries

Package `patchtrace.enrichment`:

| Module | Responsibility | May import |
|---|---|---|
| `contracts.py` | Strict frozen Pydantic records and enums for every enrichment output | pydantic, stdlib |
| `identity.py` | Canonical JSON and domain-separated SHA-256 identities | stdlib |
| `signals.py` | B1 deterministic detectors over immutable match views | contracts, identity, alignment |
| `ranking.py` | Exact integer `attention/1` scoring and ordering | contracts, identity |
| `wil.py` | B2 `Feature_<uint32>` recognition and transition classification | contracts, identity |
| `cve.py` | B3 pure CVE normalization and contextual reranking | contracts, identity |
| `intelligence.py` | B3 bounded HTTPS transport for MSRC/NVD (explicit consent only) | contracts, stdlib |
| `cache.py` | B4 content-addressed derived-stage and raw-output cache | contracts, identity, stdlib |
| `pipeline.py` | Stage orchestration, cancellation, partial results | all above except transport |
| `storage.py` | Additive SQLite tables via ProjectStore | persistence |

`contracts`, `identity`, `signals`, `ranking`, `wil`, `cve` import no Qt, Java, Ghidra, subprocess or network modules (enforced by test). Transport, subprocess, cache I/O and persistence are adapters injected into the pipeline. `ProjectService` remains the only transaction owner; GUI and CLI call the same application services.

## 2. Common record rules

All records: `extra='forbid'`, `strict=True`, frozen, `contract: Literal['enrichment/1']`. Integers reject booleans; floats are not used for scores. Strings are NFC-normalized at identity time, not mutated in records. Statuses: `complete | partial | unavailable | cancelled | failed`. `unavailable` means the required input evidence is missing — never "no defect". A valid zero-signal result is `complete` with an empty list.

Typed errors (`EnrichmentError`): `code` (`PT-ENRICH-INPUT`, `PT-ENRICH-OWNERSHIP`, `PT-ENRICH-CONFIG`, `PT-ENRICH-LIMIT`, `PT-ENRICH-CANCEL`, `PT-ENRICH-STALE`, `PT-ENRICH-CACHE`, `PT-ENRICH-NETWORK`, `PT-ENRICH-PROVIDER`), `recoverable: bool`, redacted `message`, developer `__cause__` chain. Completed earlier stages are preserved when a later optional stage fails.

Cancellation is checked at stage boundaries and at least every 256 functions. Per-function detector work is bounded: at most 20,000 lines and 2,000,000 characters per side are scanned; larger functions yield `partial` with limitation `function-too-large`.

## 3. Identity (`identity.py`)

`canonical_json(value)`: UTF-8, NFC strings, `sort_keys=True`, separators `(',', ':')`, `allow_nan=False`, integers only (floats rejected), booleans allowed only where typed. Unordered sets are passed as sorted, deduplicated lists by the caller.

`domain_id(domain, version, payload) = sha256(b'patchtrace\x00' + domain + b'\x00' + str(version) + b'\x00' + canonical_json(payload)).hexdigest()`.

| Identity | Domain | Payload |
|---|---|---|
| diff | `diff` v1 | `{older_sha256, newer_sha256, raw_sha256, tool}` (ordered sides; reversing changes it) |
| occurrence | `occurrence` v1 | `{diff_id, side, address, name, ordinal}` (address int or null; 0 valid) |
| pairing | `pairing` v1 | `{diff_id, category, manual, older: [occurrence...], newer: [occurrence...]}` (lists sorted) |
| signal | `signal` v1 | `{pairing_id, detector, detector_version, group_key, locations}` |
| stage | `stage` v1 | `{stage, stage_version, inputs: {name: digest}}`; since SPEC-07h Phase D every derived stage's `inputs` include `algorithm` = `pipeline.algorithm_digests()[stage]` |
| config | `ranking-config` v1 | semantic config only (weights, enabled detectors, formula) |
| raw cache | `raw-cache` v1 | `{older_sha256, newer_sha256, fingerprint}` (ordered; full §9 runtime fingerprint) |
| edit group | `edit` v1 | `{pairing_id, hunk_ordinal, side, text}` shared by B1 and B2 (`signals.edit_group_key`) |

Timestamps, display preferences and absolute paths are never hashed. Existing project/run/function/match UUIDs are retained alongside. Manual rematching yields a new pairing identity (manual flag and membership change); dependent results become stale, history is kept. Identity equality is not authorization or semantic equivalence; ownership is validated separately.

## 4. Evidence locations

`SourceLocation`: `side`, `artifact_id`, `run_id`, `function_id`, `representation` (`decompiled|assembly|metadata`), `start_line`, `end_line` (1-based inclusive, `end >= start`), `excerpt_sha256` (SHA-256 of the exact UTF-8 lines joined by `\n`), optional `address` (int ≥ 0; 0 is valid; null = unknown). Before navigation or save, `validate_location(project, loc)` checks artifact/run/function ownership, side, line bounds and excerpt hash. Implemented as `views.validate_location(project_or_run_view, loc)` (`PT-ENRICH-OWNERSHIP` / `PT-ENRICH-STALE`; SPEC-07h Phase D amendment).

### Desktop signal activation, 2026-11-27 (P2-NAV-1)

Each activation of a stored signal must validate its current SourceLocation with
`views.validate_location` before changing the display mode, cursor or selection.
Its function, run, artifact and side must also belong to the currently selected
pairing; a valid location elsewhere in the same project/run cannot be borrowed.
The current signal action supports decompiled text only; assembly and metadata
locations are explicitly unavailable through this action and must not be
substituted with decompiled text. Unknown or mismatched function/run/artifact/side/
address and stale line/excerpt bindings leave the existing view untouched and
produce a plain diagnosis bounded to 300 characters. Address zero is valid.
Successful activation retains the existing representation switch and line reveal.
Every activation rechecks current project evidence; no previously successful
navigation certifies a later one. This boundary changes no score, persisted
signal, interpretation or project record.

## 5. B1 change signals (`signals.py`)

Input: `MatchView` (immutable): pairing id, match id, category, older/newer function views (id, artifact id, run id, code lines, assembly lines or None), diff hunks from `alignment.diff_hunks`. Detectors only inspect lines inside changed hunks plus a bounded 6-line window of context for linkage.

| ID | Weight | Observable change (positive requires all) | Default confidence |
|---|---:|---|---|
| BND | 30 | Added/changed comparison of an index/length/offset/count variable against a bound **and** that variable used in a subscript, pointer arithmetic, or memcpy-family size within the window | moderate (text); strong only with typed IR (not available in this release) |
| INT | 22 | Comparison operator strictness change (`<`↔`<=`, `>`↔`>=`) or signedness/width cast change on the same operands | weak; moderate when both sides show the same operands |
| OVF | 28 | Added overflow guard: `a + b < a`, `x > MAX - y`, `x > MAX / y`, intrinsic/`ULongAdd`/`SizeTMult`-style checked arithmetic, linked to arithmetic feeding a size/alloc/copy | moderate |
| VAL | 20 | Added validation/probe call (`ProbeForRead/Write`, `*Validate*`, `*Check*` returning status) or newly checked return value of an existing call | weak |
| ERR | 12 | New predicate-controlled early return/goto with error status (`return 0xC000000D`, `STATUS_*`, negative errno, `return -1`) | weak |
| SIZE | 24 | Size argument changed for the same callee name at the same call ordinal (memcpy/memmove/RtlCopyMemory/alloc families) | moderate |
| WIL | 12 | Qualifying B2 feature-gate transition (introduced/removed/condition-changed/guarded-behavior-changed) for this pairing | from B2 |
| SCRUB | 34 | Added zeroing/masking (`memset(x,0,..)`, `RtlZeroMemory`, `RtlSecureZeroMemory`, `&= mask`) of object `x` **before** a copy-out/copy (`memcpy`, `RtlCopyMemory`, `copy_to_user`, `ProbeForWrite`+copy) whose source is the same `x` in the newer side | moderate |

Predicate lines include `if (…)`, `} else if (…)` and `else if (…)`. ERR recognises negative literals, NTSTATUS error values 0xC0000000–0xFFFFFFFF and `STATUS_*` error names; HRESULT failures (0x80000000–0xBFFFFFFF) are a documented false negative because that range overlaps NTSTATUS warnings. SIZE does not fire when the newer size argument is a decompiler temporary assigned, within the window, an expression equal to the older argument (temporary spill).

Not sufficient alone (negative fixtures required): API names, nearby zeroing without the same object, decompiler variable renames, whitespace/display hunks, instruction hashes, call-name proximity. Added/removed functions (one side absent) cannot produce two-sided guard claims; detectors return `unavailable` for those categories except where the rule is one-sided by definition (none in this release). Missing decompiled code on a required side → detector status `unavailable` (not zero). No special-casing of any binary name.

Each detector declares: `id`, `version`, `prerequisites`, `categories` (default: `modified`, `split`, `merged`, `ambiguous` with ambiguity recorded), `limitations`. A disproved prerequisite suppresses that detector (status `complete`, no signal) and never yields negative scores.

`group_key`: the identity of the underlying edit — `sha256` of the normalized newer-side predicate/callsite text plus hunk ordinal. Signals on the same edit share a group.

Hardening (SPEC-07h, `docs/specs/enrichment-hardening-backlog.md`): unavailable-outcome reasons start with `NOT-APPLICABLE:` (structural, e.g. added/removed function or category) or `LIMIT:` (missing/truncated code); `SignalSet.status` ignores NOT-APPLICABLE outcomes when another outcome is complete, is `unavailable` only when all are not applicable, and is `partial` for LIMIT reasons or failed/partial outcomes. The WIL outcome is derived per pairing (stage failure overrides); the `signals` stage is `partial` only if a set is `partial`, and a ranking entry for a one-sided pairing is `unavailable` without degrading the ranking status. SIZE compares `size_canon` arguments (casts, redundant parentheses and integer base/suffix removed; `sizeof(type)` kept), so cast-only edits do not fire. BND (detector version 2) skips comparisons on a loop header (`for`/`while`) unless the edit's old range had a loop of the same keyword. Decompiler temporaries (`_TEMP`) are a closed table (`uVar1`, `local_18`, `param_3`, `in_RAX`, `DAT_<hex>` ...); names such as `myVar1`, `in_len`, `local_buffer` stay visible. Stage versions: signals 2, wil 2, ranking 2, contextual 2.

## 6. Ranking `attention/1` (`ranking.py`)

Exact integer arithmetic; no floats anywhere.

1. Multiplier: strong=100, moderate=70, weak=35, unavailable=0.
2. `q = (weight * multiplier + 50) // 100`.
3. Deduplicate signals by `signal_id`; group by `group_key`.
4. Per group, sort q descending, tie by signal id; `a`,`b` = two largest (b=0 if absent); `group = min(40, a + min(12, b // 4))`.
5. `raw = min(80, sum(groups))`; `score = (raw * 100 + 40) // 80`.
6. Order: score desc, strong independent-group count desc, pairing id asc.

Weights: integers 0..100 for exactly the eight IDs; unknown IDs or bools rejected. `RankingConfig.digest` = config identity; formula version `attention/1`. Results store per-group subtotals (`a`, `b`, `points`, signal ids), raw, score, formula and config digests. Attention score, match certainty (`FunctionMatch.quality`), evidence coverage and counterevidence are separate fields. AI output never enters scoring. A score is research prioritization, not exploitability or CVE proof.

## 7. B2 WIL (`wil.py`)

Identifier: regex `(?<![A-Za-z0-9_])Feature_(\d{1,10})(?![A-Za-z0-9_])`, value must be ≤ 4294967295 (else rejected as `overflow`), leading zeros preserved in `identifier` text but numeric `feature_id` canonical. Unknown → `feature_id: null`; 0 is valid. No friendly names invented. Wrapper recognizers (`wil::details::FeatureImpl<...>::__private_IsEnabled`, `Feature_N__private_IsEnabledDeviceUsage`, `IsEnabled`) only from the documented public WIL pattern list; private families are not assumed.

Facts kept separate: `FeatureSite` (identifier, side, location, enclosing control text), `control` (`cfg-dominance` — never produced without CFG evidence; `lexical-enclosure`; `adjacent`; `unknown`), and per-pairing `FeatureTransition` with kind `introduced | removed | condition-changed | guarded-behavior-changed | unchanged-around-change | unknown`, both-side sites, confidence. Adjacent-only references are contextual notes and never qualify for WIL scoring. Sites inside string literals or comments are ignored. Whitespace-, comment- and rename-only hunks never satisfy the changed-hunk prerequisite (same noise rule as B1), and conditions are compared in normalized form. Documented false negatives: code in `else` bodies and brace-less statements on the same line as the `if` are not treated as gated. B1 prerequisites (a changed hunk inside the lexically enclosed region) apply before WIL scoring. Duplicate sites at distinct locations are preserved. Input bounds: 2,000,000 characters per function, 4,096 sites per pairing. PDB GUID/age validation and symbol provenance are recorded as `symbol_status` (`verified|unverified|mismatched|absent`); the detector never downloads symbols.

## 8. B3 CVE context (`cve.py`, `intelligence.py`)

CVE ID: `^CVE-\d{4}-\d{4,19}$`, length ≤ 24, validated before any I/O. Transport: explicit consent object listing providers and exact request URLs; HTTPS allowlist (`api.msrc.microsoft.com`, `services.nvd.nist.gov`), redirects only within the allowlist (max 3; an address with a character outside printable ASCII is refused, and only that request fails), 4 MiB response cap, connect timeout 10 s, total 30 s, max 3 attempts only for 429/502/503/504/timeouts, honoring `Retry-After` ≤ 60 s, cancellable sleeps. Never sends binary bytes, code, project paths or notes. API key session-only (NVD `apiKey` header), absent from logs/settings/exports. Wrong-ID HTTP 200 is invalid. Endpoint/schema details are pinned to captured fixtures; live probes are recorded separately.

An answer whose size differs from the announced `Content-Length` (`netutil.declared_length`; a chunked answer has none) is a failed request, `PT-ENRICH-NETWORK`, and not a malformed record of the provider (2026-12-30).

`CveSnapshot` identity pins provider response digests and normalization version; retrieval time/freshness stored separately. Fields keep source attribution; conflicts are recorded, not merged. Normalization version 2 (2026-12-24) differs from version 1 in three points: the NVD record status is kept, an NVD `cpeMatch` row with `vulnerable: false` (the platform an affected product runs on) is not a product (a missing or non-boolean flag is read as affected, as before), and each provider list drops its duplicates before the bound of 64 values applies.

Cut lists (2026-12-25, normalization version 3): `CveSnapshot.cut_lists` is an additive, attributed, optional list of (provider, `products` | `cwes` | `advisories`) for each list that held more than 64 different values and was cut; `advisories` are the references. It is left out when empty, so a release before this change still reads a snapshot file of which no list was cut and refuses one that holds the field; no project row holds one. A merged snapshot keeps the entries of the providers whose data it takes. A version 2 snapshot did not record a cut, so a provider list of exactly 64 values in it may have been cut. A version 1 snapshot cut before it removed duplicates: only its full lists can be suspected, and nothing is claimed about its shorter ones. With a known or suspected cut the contextual result is `partial`, `correlate` names the CVE and the lists in a warning, and the pilot source names a cut CWE list in its limitations. The search group `cve` is then incomplete coverage and the CVE document counts as cut text.

Record status (2026-12-24): `CveSnapshot.record_status` is an additive, attributed, optional list; NVD's `vulnStatus` is its only source and MSRC publishes none. It is left out of the serialised snapshot when empty. Empty means unknown, never "not rejected": every version 1 snapshot, an NVD answer without the field, and a snapshot without NVD data (only MSRC answered or was asked) are unknown. Version 1 snapshots stay readable with their old identity. A release before this change refuses a snapshot file that holds the field; no project row holds one.
- Rejected: the NVD status is `Rejected`, or the NVD text opens with the boilerplate of a withdrawn record (`** REJECT **`, `Rejected reason:`), which also covers snapshots without a stored status. A rejected CVE is no context: none of its data, MSRC's included, adds a point or a term; entries that it would have matched get a `rejected: <CVE>` line in `blocked`; the result is `partial` and `correlate` names the CVE in a warning.
- Unknown: the snapshot is used as before, but the result is `partial` and `correlate` warns that it is unknown whether the CVE was rejected. This also holds for `--providers msrc`: such a result is never `complete`.

Age of each answer (2026-12-24): `CveSnapshot.provider_retrieved_at` (provider -> time) is an additive, optional map that only a merged snapshot holds, because its `retrieved_at` is that of its oldest part. The choice between snapshots uses it; staleness keeps using `retrieved_at`. A file whose map names a provider without a digest, or a time before `retrieved_at`, is refused (`PT-ENRICH-INPUT`). It is left out when empty; a release before this change refuses a snapshot file that holds it, and no project row holds one. A version 1 snapshot of several providers without the map may be a merge that the released build saved, so the time of its answers is only known to be `retrieved_at` or later.
- A rejection stands until an NVD answer that is certainly newer records another status: one that this run fetched, or one dated after a rejection whose own time is known. A tie, a later answer without a recorded status (version 1), and a rejection in a version 1 snapshot whose time is not known do not end it. When only some of the supplied NVD answers show the rejection, `correlate` says so, and says whether the rejection is used.

Contextual ranking (never alters B1 values or order): tokenization `[A-Za-z_][A-Za-z0-9_]{2,}` lowercased, versioned stopword list, cap 256 terms. Contributions, each citing a context field and a binary evidence ref or B1/B2 signal:
- technical identifier/entity overlap (term equals a function name token or callee in the pairing): +12 each, cap 24;
- CWE aligned to an existing strong/moderate signal (mapping table versioned, e.g. CWE-787/125/119/120→BND/SIZE, CWE-190/191→OVF/INT, CWE-200/908/909→SCRUB, CWE-20→VAL): +10 each, cap 20;
- verified advisory feature ID also present in B2: +8;
- advisory product-module match to artifact name: +4 once;
- total adjustment cap 30; `context_score = min(100, base + adjustment)`.
Conflicting provider data blocks the affected contribution. No binary support → 0: a pairing has binary evidence only if its `SignalSet` has a `ChangeSignal` (any detector, confidence other than `unavailable`) or a qualifying transition; otherwise `adjustment = 0`, no contributions and `blocked = ('no-binary-evidence',)` when a name matched. Identifier contributions cite `signal:<lowest signal_id>` (or `transition:<id>`) as `binary_ref` and keep the matched name in `detail`. The product-module contribution is artifact-wide, so it is awarded only to an entry that already has another contribution. Order: context desc, base desc, pairing id asc. Persist base/context ranks and contributions.

Provider failures: one provider failing does not discard another provider's successful response, and one CVE without a usable record (an unknown ID, a malformed answer) does not discard another CVE; the result is `partial` with the CVE, the failed provider and the reason named, and `--save-snapshot` writes the snapshots that are valid. The fetch fails (exit 3; the error names every request that failed and its reason) only when no requested CVE has a snapshot, neither fetched nor loaded with `--snapshot`. Several snapshots for one CVE (`select_latest`): per provider the newest answer wins (tie: smallest snapshot_id; an answer that this run fetched is newer than any file), except that a rejection stands as described below; one contributor is returned unchanged, otherwise a merged snapshot is synthesized with the same id recipe as `normalize`, `retrieved_at` = the OLDEST contributing time (conservative for staleness), `provider_retrieved_at` = the time of each provider's answer, `normalization_version` = the lowest contributing one, the record status of the chosen NVD data, conflicts re-derived, `feature_ids=()`; snapshots contributing nothing are reported as ignored. The search index labels a stored snapshot `older snapshot` only when every provider it holds has a certainly later answer in another snapshot of that CVE (2026-12-25): a merged snapshot is not judged by its oldest part, and an answer whose time is not known is not called older. A snapshot document or advisory document whose text exceeds 64 KiB is marked as cut. CVSS/severity conflicts exist only across providers (`source` prefix before `:`) whose record sets share no `(base vector, score)` pair; NVD Primary/Secondary differences are kept in `cvss` but are not conflicts. Stored snapshots keep their old `conflicts` strings until re-normalized. A CWE disagreement blocks only contributions that depend on the disputed CWE values.

Saved snapshots (2026-12-30, `output_file.py`): `correlate --save-snapshot FILE` writes the selected snapshots of the requested CVEs and no others, as indented JSON with LF line ends, through a synced temporary file in the same folder. A snapshot is a dated answer of a provider and may not be available again, so an existing file is never replaced by default: with the same bytes nothing is done, with other content the command ends with exit 2 and names the path. The other CVEs of that file are not merged in; the message and the help say how to keep them (a new file). `--overwrite` replaces the file as a whole, atomically. With `--fetch` the target is checked before the first request, so a refusal costs none of the consented requests; a missing folder is refused at the same point. A write failure is exit 3 and leaves the earlier file.

Feature IDs: neither NVD nor MSRC (as probed 2026-10-12) publishes WIL feature IDs, so `normalize` always leaves `CveSnapshot.feature_ids` empty and the +8 contribution is dormant until a curated, attributed source is specified (a future contract version must add it to `snapshot_id`). Snapshots loaded from a file cannot be re-verified against provider bodies: they are labelled unverified and their `feature_ids` are discarded. A stale snapshot (older than `max_age_days`, default 30, or dated in the future) is still usable offline but the result status is `partial` (also when the 256-term cap truncates) with a per-CVE warning; when `now`/`max_age_days` are not given freshness is not evaluated and the status is unchanged. The `correlate` envelope is `complete` only when every requested CVE has a snapshot: otherwise it is `partial` and `result.missing_cves` lists the CVEs without one (exit 0 as for every partial result; no snapshot at all stays `unavailable`, exit 4). `result.status` describes the reranking of the snapshots that exist.

## 9. B4 cache (`cache.py`)

Derived-stage cache keyed by stage identity (§3). Raw cache keyed by ordered artifact hashes + full runtime fingerprint (engine, Ghidriff revision, Ghidra, PyGhidra, Python, Java, platform arch, loader/analysis options, adapter version, effective symbol policy, symbol-input digest). Unverified runtime versions (`unknown`) or `online` symbol policy → raw entries ineligible. Reversed pair → different key.

Layout: `<cache>/v1/<stage>/<key[:2]>/<key>/` with `payload`, `manifest.json` written last (strict: key, stage, size, sha256, inputs, created), `complete` marker implied by manifest. Private same-volume staging `<cache>/v1/.staging-<uuid>`; `os.replace` publish; lock file per key via `O_EXCL` with owner pid+host+nonce; stale lock recovery only when the owning pid is provably dead on this host. Corrupt entries move to `<cache>/v1/quarantine/`. Budget default 20 GiB, raw JSON ≤ 100 MiB, LRU eviction by manifest access time excluding leased entries. Admission failure never fails analysis. `no_cache` = no reads/writes; `refresh` bypasses reads for the selected stage and descendants; both together invalid. The cache module bypasses exactly the stage names it is given; the pipeline expands descendants (`signals` → `wil` → `ranking` → `contextual`; only `signals` and `wil` are cached today, so CLI `--refresh` passes both). Cache hits create a new project-owned run with copied, re-validated raw output.

Cache manifests are UTF-8 strict JSON: duplicate keys at every object level and nonfinite numbers are corrupt entries. The serialized manifest is bounded to 1 MiB on both admission and read; oversized admission returns False before acquiring locks, evicting entries or publishing files.

LRU clock: a hit updates the manifest file's mtime (content and hash unchanged); prune orders by mtime. atime is not used (unreliable on noatime mounts). Within-process orphan locks/staging are recognised by an unregistered nonce for the live pid. Raw-key payload: `raw-cache` identity (§3). Only fully `complete` stage values are admitted; a cache hit is served only after every record re-derives against the live views (pairing set, match ID, function/side/artifact/run ownership, excerpt hash), otherwise it is a miss.

## 10. Persistence

Additive tables in `project.sqlite3`: `enrichment_meta(key TEXT PRIMARY KEY, value TEXT)` with `extension_version`, and `enrichment_entries(id TEXT PRIMARY KEY, kind TEXT, project_revision INTEGER, run_id TEXT, raw_sha256 TEXT, input_digest TEXT, status TEXT, stale INTEGER, created TEXT, body TEXT)`. `user_version` stays 1 because v1 clients ignore unknown tables (demonstrated by test: open/read/save/backup with tables present). Before first creation a verified backup is made. Row body ≤ 32 MiB, project derived total ≤ 128 MiB (row bodies only; fixed per-row metadata is not counted). Publication rechecks project id, run id, raw hash and input digest immediately before commit; a mismatch stores the result as `stale`; a row that is written again under its id takes the project id, run id, raw hash and input digest of the new body too (2026-12-30: it kept those of the replaced body, so a repeated import stayed bound to an earlier run) (revision is recorded as the revision the result was computed from, for provenance, but is not part of currency because note/review edits do not change derived inputs). Rows whose content depends on configuration (signals with merged WIL signals, ranking, pipeline) are keyed by the ranking stage ID; the `pipeline` row records `config_digest`, `default_profile` and all stage IDs. The desktop and exports load only the default-profile rows via `pipeline.load_default`; a CLI run with non-default weights/detectors/feature filter can never be presented as the default. Unknown future `extension_version` → read-only, never dropped. A damaged row (integrity hash, a body that is no JSON text, a column with another type or text that is no UTF-8, 2026-12-30) hides only itself: `entries` reports its id to `on_corrupt`, or raises `PT-ENRICH-INPUT` without it, and `entry` raises `PT-ENRICH-INPUT`. While such a row has a damaged id, no sidecar directory of its kind counts as an orphan. A row whose `kind` is damaged belongs to no kind, so nothing reads or reports it.

Retention (SPEC-07h H1; no schema change, additive meta key `retention_version='1'`, v1 clients ignore it): a generation is the `pipeline:<rid>` row plus `signals:<rid>`, `ranking:<rid>`, `wil:<id>`, `contextual:<id>` it references (`wil`/`contextual` rows may be shared and are reference counted). After each `pipeline.publish`, `apply_retention` keeps the newest 8 current generations (plus the live default profile) and 2 stale generations per `config_digest`, deletes the rest and orphans older than a 5 minute grace, in one `BEGIN IMMEDIATE` transaction after a verified `backups/project-pre-retention-*.sqlite3` (once; "verified" means re-opened read-only and integrity-checked, see SPEC-07h Phase D amendments; no trusted backup, no deletion). It is best-effort and rolls back on failure. When the 128 MiB cap would be exceeded `make_room` first frees stale generations (oldest first), then older current generations (never the protected set or the live default profile) and only then raises recoverable `PT-ENRICH-LIMIT` ("N MiB freed, M MiB still needed"), leaving rows untouched. A write with `evict=False` (the `kb-*` rows, 2026-12-30) never calls `make_room`: it refuses at the cap with the same code, and `check_room` gives that answer, or the one for rows of a newer version, for a list of rows without writing. `secondary-matches`, `cve-snapshot`, unknown kinds and read-only stores are never deleted. Space returns to SQLite's free list; no automatic `VACUUM`.

Some readers of `entries` withhold more than the damaged row, by their own rule (2026-12-30): `kb explain` and `kb export`, the pilot's retained KB context and the bounded desktop capture of tool rows (`intelligence/tools/snapshot.py`) answer for a kind only when every stored row of it can be read. That capture reads the columns with its own query, so a text that is no UTF-8 or a body of another storage class withholds all the kinds that it captures. The unified results and the fabric batches skip and report the damaged row.

Between two edits (2026-12-30, `enrichment/inputs.py`): the desktop asks `load_default` or `load_profile` again after every edit that can move a match. An open project keeps two derived values in memory for that, in `ProjectStore.kept`: the part of the input digest of each match, and the records of the ranking and signal rows that were parsed last. Neither is written to disk, and closing the project drops both. Rules: a part is made again when any field that the digest or the ownership check of its match reads is different, and every part when the run, a side's artifact or its hash is; it is compared by value, never by revision. The parsed records are answered only for the same two body hashes, and both rows are still read and checked against those hashes each time. So the answer is the one that a first read gives. Digest, guard and rows are unchanged. The records stay in memory when an edit makes the ranking outdated, because the undo of a correction makes it current again. They go when another ranking is read or the project closes, not before. The cost with 10,000 pairs (19 MiB snapshot, measured with `tracemalloc`): 109 MiB for the records, which before went as soon as the ranking was no longer shown, and 9 MiB for the parts of the digest. Measured with 10,000 pairs (CPU time, same machine): `load_default` with a current ranking 1.45 s before and 0.20 s now, 0.15 s of it for reading the rows; the guard alone 0.35 s before.

## 11. CLI (headless, no Qt import)

`patchtrace rank PROJECT [--weights FILE] [--json] [--limit N]`, `patchtrace flags PROJECT [--feature-id N]... [--json]`, `patchtrace correlate PROJECT --cve ID... [--snapshot FILE] [--fetch --consent-providers msrc,nvd] [--json]`, `patchtrace cache {status,verify,prune} [--cache-dir D] [--json]`. JSON mode: exactly one document on stdout `{"contract":"enrichment-cli/1","command":..,"status":..,"result":..,"warnings":[..]}`, plus `"error": <message>` and `status: "failed"` when the command fails, or `status: "cancelled"` on interruption; diagnostics on stderr. Exit codes: 0 success, 2 invalid arguments/config/environment, 3 runtime failure, 4 legitimate no-results (rank/flags with zero entries on complete evidence), 5 cancellation. Partial success is explicit (`status: partial`).

## 12. Analysis profiles (shared nonsecret settings)

Status: implemented 2026-10-12 and extended 2026-10-22 (`enrichment/profiles.py`, Setup → Profiles, CLI `--profile` on rank/flags/correlate). Storage: `<settings-file dir>/profiles` for file-backed settings, otherwise `%APPDATA%\PatchTrace\profiles` (Windows), `~/Library/Preferences/PatchTrace/profiles` (macOS), `$XDG_CONFIG_HOME` or `~/.config/PatchTrace/profiles` (Linux). Profile rows are loaded by config digest **and** WIL stage ID (the config digest excludes the feature filter). Symbol policy: Setup defines the maximum mode; profiles may narrow `online` to `local` or `disabled`, `local` to `disabled`, or `online` to `local`, but cannot enable symbols beyond Setup. The default profile follows Setup directly. Online mode still requires the explicit Setup consent. Amendment 2026-11-11: profiles are also managed headless with `patchtrace profile list|show|validate|save|delete` over the same `ProfileStore`; the contract is `docs/specs/cli-profile-doctor-runtime.md` section 2.

`AnalysisProfile` (strict, versioned `profile/1`, stored as JSON in the desktop settings directory, never in the project and never containing secrets): `name` (1–64 chars), `weights` (exactly the eight detector IDs, integers 0–100), `enabled` (subset of the eight), `feature_ids` (≤ 256 uint32 or null), `symbol_policy` (`disabled|local|online`; `local` permits matching PDBs from Setup folders without network), `cve_providers` (subset of `nvd,msrc`), `snapshot_max_age_days` (1–3650), `cache_dir` (absolute path or null), `cache_budget_gib` (1–1024). A built-in read-only `default` profile equals `RankingConfig()` with no feature filter. Identity: `profile_digest = domain_id('analysis-profile', 1, semantic fields)`; `name`, `cache_dir` and budget are presentation/operational and excluded. Adding `local` introduces a new digest value while preserving all existing `disabled`/`online` digests. Of the profile data, QSettings keeps only the selected profile name; the rest of the app's settings (engine paths, run policy, provider preferences and presentation) are also in QSettings and are inventoried in `docs/specs/app-settings.md` section 1. No credential is stored there.

Behavior: Setup gains a Profiles tab (create/duplicate/edit/delete non-default; validation errors shown inline; incompatible combinations — e.g. all detectors disabled — rejected). Rank changes uses the selected profile; when it is not `default` the navigator header shows the profile name and the ranking rows are published under their own stage IDs, so `load_default` remains correct; the desktop loads the selected profile's rows by `config_digest`. CLI gains `--profile NAME|FILE` (mutually exclusive with `--weights`/`--disable`). Exports record the profile digest and name. Acceptance: round-trip, strict rejection (bools, extra keys, unknown IDs), digest invariance under presentation edits, GUI/CLI/report agreement for a non-default profile, no secret persisted.

Dirty profile navigation amendment (2026-11-19 UTC, audit #116): selecting another
profile or creating/duplicating one must resolve the current editable draft with
Save, Discard or Cancel. Save validates and commits before continuing; validation
or storage failure retains the draft, previous selection and inline error. Cancel
retains the draft and selection without writing. Discard is the explicit choice
to continue without committing the draft. A save that renames the current profile
must still navigate to the originally requested destination. Internal successful
save/reload does not re-enter the navigation prompt. Unchanged/read-only profiles
navigate without a prompt. Existing Setup acceptance and delete confirmations
retain their separate semantics. No profile/schema or provider-consent change.
If the requested destination disappears or becomes invalid before it is loaded,
retain the previous selection and editor contents, including a still-uncommitted
draft, and show the read failure inline. Never display one profile as selected
while editing another.

## 13. Raw output cache integration

Status: implemented 2026-10-12 in `backend.run_comparison`; enabled only when the selected profile sets `cache_dir`. Java is now probed (`java -version` on the child's JDK); any unparseable version makes the run ineligible. Fingerprint `adapter_version` is `patchtrace-ghidriff-adapter/1` and must change whenever PatchTrace changes Ghidriff argv/options. Hits are labelled in the match tooltip.

After a completed native run, if `RuntimeFingerprint.eligible()` (all versions known, symbol policy `disabled`, no symbol inputs), `backend` admits the raw JSON (≤ 100 MiB) with `put_raw`. Before launching Ghidriff, `run_comparison` computes the fingerprint and, unless `no_cache`/`refresh`, calls `get_raw`; on a hit it writes a new project-owned run directory with the copied bytes, records provenance `cache_origin = {key, created}` in `AnalysisRun.settings`, and continues through the existing normalization/service publication (identical validation to a fresh run). A hit never skips normalization or artifact identity checks; the case remains usable after the global cache is deleted. Fingerprint inputs come only from probed versions (`diagnose`), never from defaults; `unknown` makes the run ineligible. Acceptance: hit produces byte-identical raw JSON and identical matches; swapped orientation misses; any version change misses; corrupted entry falls back to a real run; GUI displays "from cache" in run details.

### Native cache diagnostic retention (2026-11-20)

The acceptance harness `tools/live_cache_check.py` accepts an optional
`--diagnostics-dir DIRECTORY`. It requires a new directory before starting
analysis and never overwrites an existing directory or report. With no option,
it retains its original temporary-project cleanup and acceptance behavior.

With the option, `first.json` and `second.json` retain each attempted run's
status, allowlisted runtime/cache settings, raw digest and match count when
available, at most 64 event records, and at most four existing Java-probe
observations. A record is written even when that run fails. `result.json`
records the unchanged final acceptance outcome and exception class/message.
Each document uses `native-cache-diagnostics/1` and is capped at 512 KiB.
Event messages are limited to 512 characters; Java output and error messages
are redacted and limited to 4,096 characters. Environment mappings, credentials,
target bytes, raw analysis bodies, and complete projects are not exported.

The harness observes the existing `java -version` process calls only. It
forwards the original arguments, return objects, and exceptions, and restores
its temporary observer in `finally`. It adds no probes or retries and changes
no timeout, Java verification rule, cache admission rule, or acceptance
assertion. Diagnostic write errors are reported explicitly and never suppress
the original analysis or acceptance exception. The existing workflow uploader
retains these files through its unchanged `always()` step.

Fake-based tests establish diagnostic retention and observer transparency.
They do not establish the cause of a native unverified-Java result or replace
source-specific native acceptance on a supported runner.

## 14. Acceptance

See tests `tests/test_enrichment_*.py`. Golden arithmetic, invariants (property-based where useful), negatives listed per detector, ownership forgery, side reversal, stable ordering, CLI/GUI/report value agreement, storage compatibility with v1 code paths. Performance objectives: 10,000 pairs / 100,000 lines in 10 s / 512 MiB — measured 6.6 s / 240 MiB (synthetic, Linux, `tools/bench_enrichment.py`); derived-cache hit 500 ms — measured 3.1 s, **not met** (input hashing and ownership revalidation dominate; both are correctness requirements). Phase D track B (same synthetic workload, best of 3 on one shared Linux host): 4.49 s before, 1.79 s after; still **not met** (`docs/qa.md` `[B:hardening]`). UI responsiveness at that scale and Windows timings are unmeasured.
