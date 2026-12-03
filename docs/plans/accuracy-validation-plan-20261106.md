# Accuracy validation plan (2026-11-06)

Purpose: decide, with stated confidence bounds, how accurate PatchTrace's KB/CVE correlation and pair diffing are,
using the cheapest ground truth first and a small set of real Windows patches last. Nothing here is a result.
One live MSRC/Winbindex smoke probe has passed (one month, one CVE; docs/qa/kbc-live-probe-20261107.md). No join-accuracy,
Ghidra, BinDiff or Rizin run has happened yet; every accuracy number below is a target.

## Claims, one per layer (never one blended percentage)

| Layer | Question | Ground truth | Independent cases | Claim it can support |
|---|---|---|---|---|
| L1 advisory join | KB or CVE -> product -> file -> pair correct? | MSRC CVRF/CSAF + Winbindex records | 60+ (automated, hundreds possible) | >= 95% (60 cases, 0 errors) |
| L2 pair diff, open source | engine finds the function the fix changed | fix commit; own builds before/after | 46 projects-worth, <= 1 miss | >= 90% |
| L3 Windows reality | same, on Microsoft-shipped stripped PE | published patch analyses | 15 first, grow to 29 | >= 82% at 15/0 errors, >= 90% at 29/0 |

Bounds are one-sided exact (Clopper-Pearson, alpha 0.05): `python -m tools.research_qualification samplesize`.

### Scoring admission correction (2026-11-19)

The shared `scoring.score_case` boundary accepts a case for ranking only when
`facts` is exactly `verified`. Unverified, missing or unsupported facts produce
`BLOCKED`, a null rank and `reason: facts_not_verified`, even if a reported name
matches the expected function, an accepted alternative, or an empty no-change
result. Existing malformed-result validation remains in force. The `score`
aggregate excludes these rows from scored counts, hits, misses, false positives,
top-one counts and the confidence denominator. The `parity` aggregate excludes
them from comparisons, disagreements and overlap/Jaccard averages. Public CLI
commands must not report success when only blocked cases are supplied.

This enforces the existing prohibition on scoring unverified facts at every
public scorer entry point. It does not verify source claims, alter real case
manifests or promote their facts. Unit fixtures marked verified are authored
mechanical controls with explicit synthetic byte hashes, never real accuracy
evidence. L1/L2/L3 and native acceptance remain separate.

Cases from one project or release are not independent; count distinct projects. Report per stratum
(compiler family, release-vs-own-build), never pooled.

### Cohort and confidence-bound admission (2026-11-19)

The generic `score` and `parity` commands aggregate exactly one explicit
`(layer, stratum, holdout)` cohort. Mixed cohorts or missing/invalid cohort
metadata are usage errors (exit 2), including when a different cohort contains
only blocked cases. A successful result identifies its layer, stratum and
holdout flag. An empty manifest has null cohort fields and no scored result.
Keep frozen manifests intact; establish separate cohorts before running an
accuracy experiment, rather than pooling incompatible evidence afterward.

Per-case verdicts are not independent statistical trials when several scored
cases share a project. The generic scorer and L3 `scorerun` retain every
per-case verdict and descriptive count, but set `lower_bound` to null when
scored project identities are missing or repeated. They report
`scored_projects` and an explicit `bound_reason`; they do not invent a rule for
combining several case outcomes into one project outcome. Blocked and
unverified cases do not enter this decision. A bound for distinct project
labels remains conditional on justified independence under the frozen
protocol; the labels alone do not establish it.

L3 `scorerun` continues to separate development and holdout results and reject
non-L3 cases individually. It reports each stratum separately and withholds a
pooled bound across different scored strata. The markdown summary presents the
bound reason alongside each count. These are reporting safeguards, not new
ground truth, live tool qualification, or a real-pair accuracy result.

## Case sources (cheapest first)

1. **S0 self-compiled fixtures** (built: `fixture_pairs.py`). Engine-bug detector only; says nothing about Windows.
2. **S1 open-source, own MSVC builds** on the Actions Windows runner at the commits before and after a fix, identical
   flags, optimized, then stripped. Cleanest truth for PE/MSVC.
3. **S2 open-source Windows apps, official releases** (candidate projects, all unverified until checked: 7-Zip,
   Notepad++, PuTTY, WinSCP, KeePass; VLC and FileZilla are MinGW and form their own stratum). Pick point releases with
   small diffs; the fixed function must be among the changed ones.
4. **S3 open-source components shipped in Windows with MSRC advisories** (curl, zlib, libarchive/tar, OpenSSH are
   candidates; unverified). Bridges L1 and L3.
5. **S4 real Windows patch pairs** with a published fixed function. Expensive; this is the L3 evidence.

## Rules that keep the numbers honest

- Freeze the case list (ids, hashes, expected function) in a manifest **before** running any engine. Keep a holdout
  set that is never used for tuning.
- Score "fixed function in the top 5 candidates" and also rank; do not score a yes/no only.
- Include no-code-change and noise-only patches to measure false positives.
- Every case records source URL, licence, commit/release, SHA-256 of each binary, compiler/flags if known.
- A case that cannot be fetched or built is BLOCKED, never dropped silently or counted as a pass.
- Unverified facts (CVE ids, mappings) stay marked `unverified` until a fetch confirms them.
- Third-party binaries are fetched in Actions (the authoring session cannot reach those hosts), never committed.

## Work items

| ID | Item | Status |
|---|---|---|
| AV-0 | Plan, sample-size tool, fixtures S0 | done (this branch) |
| AV-1 | Case manifest schema + validator (`cases.py`), frozen-before-run check | done (tested) |
| AV-2 | Candidate list: projects, CVE ids, fix commits, release pairs (all `unverified` first) | next |
| AV-3 | Actions workflow: fetch/build pairs on Windows runner, hash, emit receipts | after AV-2 |
| AV-4 | Top-k rank scorer (`scoring.py`, `score` command) | done (tested; engine output adapter still to write) |
| AV-5 | L1 automated join evaluation over several MSRC months with an independent oracle | prerequisite smoke probe passed (one month, one CVE); the join evaluation itself has not started, so the L1 claim is unchanged |
| AV-6 | S3/S4 Windows pairs, 15 then 29 | after AV-5 |
| AV-7 | Report: per-layer bound table with counts, stratified, unverified list | last |

## Done criteria

Each layer's claim is stated as "at least X% (95% one-sided), n independent cases, k errors" with the case manifest
hash and receipts attached. A layer with fewer cases than its table row says so and claims less.

## Windows pair-publication contract (2026-11-18)

Publication uses the exclusively held staging file and its held destination parent. Native
`NtSetInformationFile` uses `FileRenameInformation` (10), a simple UTF-16LE leaf name,
`ReplaceIfExists=False`, and the exact parent handle; its zeroed buffer is at least
`sizeof(FILE_RENAME_INFORMATION)` plus the encoded name length. Owned failure cleanup uses
`FileDispositionInformation` (13) on the same source handle, followed only by closing it.
Source handles retain DELETE access and synchronous, nonalert operation. Each information call
has its own zeroed `IO_STATUS_BLOCK`; negative signed NTSTATUS values are converted through
`RtlNtStatusToDosError`. A pending or other nonzero success status is not completed publication
and must block credit. No path-based rename, replacement, or cleanup fallback is permitted.

The primary publication exception, including `FileExistsError` and cancellation, survives any
secondary discard or close failure. Bounded secondary diagnostics remain attached to that
exception, and the exact owned handle is always given its close attempt. A close failure after
otherwise successful publication also prevents a success claim. These rules preserve prior
evidence and do not promise removal of an already published but uncredited destination.

Portable ABI/dispatch and injected cleanup controls are regression evidence only. Acceptance
requires actual Windows publication, one-character and non-BMP target names, concurrent-target
preservation, owned-stage cleanup, held-ancestor/stage protection, and reparse mutation controls
on the exact candidate head. The error-87 failure on PR #304 at `bb4277ae` remains recorded;
the available log does not establish which original Win32 parameter or call caused that error.

Primary API contracts: [NtSetInformationFile](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntsetinformationfile),
[FILE_RENAME_INFORMATION](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information),
and [FILE_DISPOSITION_INFORMATION](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_disposition_information).

## Receipt source identity in linked worktrees (2026-11-18)

The shared research receipt helper must identify the requested checkout's HEAD
without invoking Git, loading configuration or running hooks. Support ordinary
`.git` directories and the documented `gitdir:` pointer used by linked worktrees
and submodule checkouts. Read worktree-local HEAD; read shared branch refs and
packed refs from the declared `commondir`, retaining per-worktree ref exceptions.
Relative pointer paths resolve against the containing Git metadata location.
See the [Git repository layout](https://git-scm.com/docs/gitrepository-layout)
and [worktree details](https://git-scm.com/docs/git-worktree).

Return only a validated lowercase 40-character commit identity. Missing, invalid,
ambiguous, oversized or nonregular metadata yields unknown (`None`), never an
arbitrary text value presented as a commit. Bound individual metadata files to
64 KiB and packed refs to 8 MiB. Ref names must remain relative inside their Git
metadata namespace; reject traversal and absolute paths. Do not substitute the
main checkout's HEAD for a linked worktree's detached or branch HEAD.

This metadata observation does not independently verify clean source content or
authenticity. Exact-tree/dirty-state evidence and input hashes remain separate.
Old receipts remain immutable; new execution produces new receipts with the
resolved identity. No accuracy claim follows from source identification.

## RQ-00 receipt cleanup

Keep the original publication error and traceback if removing the receipt's
temporary file also raises an ordinary exception. A collision remains a
`ReceiptError` with its original `FileExistsError` cause. Attach a fixed
cleanup diagnostic when possible. Interruption during cleanup propagates.
If publication succeeded and its temporary file cannot be removed, report the
cleanup error and retain the published receipt.

## RQ-00 receipt scalar and timestamp validation

Receipt schema version 1 is an integer, not a boolean or floating-point value.
`result.exit_code` is an integer or null; booleans and floating-point values do
not stand in for process exit codes. PASS still requires integer zero. Negative
signal exits and unsigned Windows exit values remain representable, and a
non-PASS result may have an unknown (null) exit code.

`patchtrace` must be an object. When present, `repo` is a string and `ref` and
`sha` are strings or null. Unknown source fields remain representable; this
structural check does not require a resolved checkout SHA or grant provenance
acceptance. The receipt builder's existing object shape and source observation
rules remain unchanged.

Experiment and scenario slugs and SHA-256 fields must match their entire
documented format. A terminal newline is not part of a slug or a 64-character
lowercase hexadecimal digest and must not survive validation or publication.

Every floating-point JSON value in a receipt must be finite, including nested
observation metrics and other receipt objects or arrays. NaN and either infinity
produce a validation problem identifying the field and are refused before an
output directory or receipt is created. This applies both to direct receipt
values and to valid JSON number spellings such as `1e999` that overflow the
loader's floating-point representation. Check each floating-point token while
decoding, including values subsequently hidden by a repeated member name; the
existing decoding behavior for repeated finite values is unchanged. Finite
floats and integer values keep
their existing representation and limits; integers are not converted to floats
for this check. The writer also disables nonstandard NaN/Infinity serialization
as a defense after validation. Strict constant rejection on load remains in
place. No additional non-JSON object coercion or acceptance policy is introduced.

Optional `observed.started_utc` and `observed.ended_utc` values use the existing
`YYYY-MM-DDTHH:MM:SS[.fraction]Z` form, with ASCII digits and a valid Gregorian
calendar date and time (hours 00-23, minutes and seconds 00-59). Compare their
actual UTC order, treating omitted or trailing fractional zeros as equal and
retaining every supplied fractional digit. Validation must neither reject equal
instants written at different precision nor hide a reversed submicrosecond
interval by rounding. Invalid fields produce the existing validation problem
list; loading or writing an invalid receipt raises `ReceiptError` before any
receipt is published. Existing valid receipt bytes, schema version, deterministic
projection and publication/cleanup behavior are unchanged.
