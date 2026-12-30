# Windows acceptance and milestone builds

## Desktop archive preflight amendment (2026-11-05)

`tools/check_windows_package.py ARCHIVE --sha256 DIGEST --commit SHA --label LABEL`
checks a Windows **desktop** portable ZIP against an independently obtained expected
SHA-256 and source identity. It never extracts or executes archive contents, downloads
dependencies, or marks Windows acceptance passed. Its JSON receipt records archive
size/digest, manifest identity and file count; Windows smoke, native and manual gates
remain `not-run`. A matching digest establishes equality to the supplied digest, not
publisher authenticity.

Before opening ZIP members, bound archive size to 2 GiB, central directory to 16 MiB
and entries to 50,000; refuse ZIP64 and split archives explicitly. Accept only stored
and DEFLATE compression, as emitted by the current builder. Bound total declared
expanded bytes to 4 GiB and each metadata JSON to 4 MiB. Reject encrypted members,
non-file/non-directory Unix types, duplicate/casefold/NFC-colliding names, unsafe
Windows path components (255 UTF-16 code units maximum), NUL-truncated ZIP names,
and file/directory-prefix conflicts. Require the single
`PatchTrace/` root, a nonempty `PatchTrace.exe`, replaceable Qt6Core DLL and Windows
platform plugin, a Python DLL, Python and Qt LGPL notices, `dependency-versions.json`
and `file-inventory.json`. Runtime files must occupy the current PyInstaller layout:
`_internal/python3*.dll`, `_internal/PySide6/Qt6Core.dll` and
`_internal/PySide6/plugins/platforms/qwindows.dll`. Parse JSON strictly. The dependency manifest must identify
the exact expected PatchTrace label and 40-character lowercase source commit, plus
nonempty Python/PySide6 versions. Inventory must equal the archive's files except
the inventory itself (the current builder emits its inventory before writing it).
Archive contents and inventory names use identical path validation. Check the opened
archive's metadata for mutation after hashing and metadata inspection. Do not claim
protection against a hostile writer that can alter and restore all observed metadata.

This is a structural preflight: executable resource identity remains
`check_windows_exe.py`, decompression/CRC of every payload and frozen execution remain
the clean Windows extraction/smoke. The full offline bundle uses its existing backend
manifest validator and disconnected qualification; this preflight does not qualify it.

Status: draft spec, 2026-10-14. Sections marked **(new)** are not implemented; everything else describes current behaviour, including the release gate paragraph of section 1.1 (slice RG).

Observed state (read-only GitHub REST, 2026-10-14; re-check before acting): remote `main` = `4985132535` (local HEAD `c0df3ad` adds this file and is unpushed); open PRs = 0; latest prerelease `v0.1.0-beta.131` targets `b7e819a`. The `main` push run 135 at `4985132` **failed in `qa (ubuntu-latest)`** at the `pytest` step, so `release` was skipped and no prerelease exists for that commit. The run log was not retrievable from this session, so the failing test is unknown.

---

## 1. Milestone build policy

### 1.1 What publishes today

From `.github/workflows/qa-windows.yml`:

| Trigger | Jobs that run | Publishes a GitHub prerelease? |
|---|---|---|
| `push` to `main` | `qa` (ubuntu-latest, windows-latest) with `qa-windows-suite` and `qa-linux-suite`, `qt-gate` (Linux and Windows), `windows-validate`, `linux-package`, `linux-smoke` (22.04, 24.04), `release-gate`, `release` | Only if `qa`, `qt-gate`, `windows-validate` and `linux-smoke` succeed and the release gate says so (every third counted merge, see the release gate paragraph below). Tag `v0.1.0-beta.<run_number>` |
| `push` of a tag matching `v*` | same jobs | Yes. The tag name is used as the release tag |
| `pull_request`, `workflow_dispatch` | QA jobs only | No |

- `live-backend.yml` (native Ghidriff matrix) never publishes. It is a gate for the same SHA.
- The `release` job has no `paths` filter; the release gate (paragraph below) limits publication to every third counted merge, and a docs-only merge that carries a skip marker neither runs the workflow nor counts.
- `linux-package` requires `qa`, `qa-linux-suite` and `qt-gate`. `release` directly requires `qa`, `qa-windows-suite`, `qa-linux-suite`, `qt-gate`, `windows-validate`, `linux-smoke` and `release-gate`; its condition retains GitHub's implicit success check. A tag or `publish=true` cannot bypass a failed, cancelled or skipped acceptance gate. The cadence gate's fail-open policy does not bypass acceptance checks.
- Each `qa` matrix leg records `job.status` after its final acceptance step (including Windows portable and installer acceptance), immediately before the always-run evidence artifact upload. Release notes read these per-leg results and use the aggregate QA result only when a status file is missing. The suite does not fit one job of 120 minutes (Windows since 2026-12-25, Linux since 2026-12-30): `pytest --suite-slice K/3` (`tests/suite_slice.py`) deals its files over the `qa` leg of each system (slice 1/3, and on Windows all packaging steps) and the two legs of `qa-windows-suite` and of `qa-linux-suite`; the notes add their counts, and a system counts as passed only when all three passed.
- `run_number` counts every run of the workflow, including PR and failed runs. Observed tags therefore have gaps (beta.118, .120, .127, .129, .131).
- Release notes are generated by `tools/milestone_notes.py` with the selected tag and ref kind; the fixed fallback preamble does not label tagged builds as beta. `target_commitish` is `github.sha`.
- Uploaded release assets (`release/*`): `PatchTrace-0.1.0-windows-x64.zip`, `PatchTrace-0.1.0-windows-x64.zip.sha256`, `PatchTrace-0.1.0-linux-x86_64.tar.gz`, `PatchTrace-0.1.0-linux-x86_64.tar.gz.sha256`. The version `0.1.0` is hard-coded in `pyproject.toml`, both build scripts and the workflow, so the tag is not in the filenames.
- Known failure mode: publishing returns HTTP 403 `Resource not accessible by integration` when the head commit adds or changes `.github/workflows/*` (see `docs/plans/phase-c-multi-engine-plan.md`, handoff B1). The build is green but no release exists. The ZIP and tarball remain as Actions artifacts `PatchTrace-windows-x64` and `PatchTrace-linux-x86_64`. Report such a run as "build green, publish failed", never as a release.

**Release gate (slice RG, `tools/release_gate.py`).** A push-only `release-gate` job decides whether this push publishes: `release` needs it and runs only for a `v*` tag or when the gate prints `publish=true`. The gate counts the first-parent commits on `main` after the commit (`target_commitish`) of the latest published, non-draft prerelease whose tag starts with `v0.1.0-beta.`, the head included, and publishes at the third. It also publishes for a head message containing `[release]`, for a tag, when no such prerelease exists or the latest one is not on the head's first-parent history, and whenever the gate itself fails (fail open: the reason is printed, and the count and the reason go into the release notes). A commit whose whole message, subject and body alike, contains `[skip ci]`, `[ci skip]`, `[no ci]`, `[skip actions]` or `[actions skip]` is not counted, because GitHub runs no workflow for it and no build exists; the head always counts, because this run exists. Consequences: `qa`, the packages and the smoke jobs still run on every push that is not skipped; a squash body that quotes a marker on any line skips the whole push run (PR #48 was skipped that way), so do not write the literal markers in commit messages or PR bodies unless that is the intent, and `[release]` belongs to the owner and instance A; two runs in flight at once both read the release list before either publishes, so an extra prerelease is possible; a `workflow_dispatch` run no longer publishes even from a `v*` tag ref, because the gate job is push-only.

### 1.1.1 Run concurrency and required Windows upload (2026-11-21)

The QA workflow cancels an older run only for a newer `pull_request` run of the
same workflow and PR ref. Its concurrency group suffix is the PR ref for
`pull_request` and `github.run_id` for other events. Separate push, tag and
manual runs therefore have separate groups; cancellation is disabled for them.
Re-running one run retains its run id. Keep these recovered expressions:

```yaml
group: ${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.run_id }}
cancel-in-progress: ${{ github.event_name == 'pull_request' }}
```

| Event | Group suffix | Cancel an in-progress run in that group |
|---|---|---|
| `pull_request` | PR ref | Yes |
| `push` to main or a `v*` tag | Run id | No |
| `workflow_dispatch` | Run id | No |

This scheduling control does not authorize publication. Preserve the triggers,
job graph, all Action pins, permissions, QA/Qt/native gates, artifact paths and
the existing `[no release]` condition. Pages and its `[no deploy]` control are
unchanged.

The existing `PatchTrace-windows-x64` upload sets `if-no-files-found: error`.
At pinned `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02`,
this input fails the action when none of the declared paths resolves to a file;
the default only warns. Keep the existing Windows/success condition and the
four ZIP/Setup/checksum paths. Other uploads retain their existing behavior.
This control does not prove that every required member exists or that downloaded
artifacts pass the Windows smoke tests; section 1.1.2 checks those separately.
The historical exact build/dev pins and repository-wide CODEX-5 closure also
remain separate.

`tests/test_release_gate.py` retains the original concurrency regression and
checks event-pair grouping for this exact expression shape, plus the required
upload input and paths. These are source checks and bounded fixtures, not a
GitHub expression engine or hosted scheduling/upload acceptance.

Pinned input and implementation references:
[action.yml](https://github.com/actions/upload-artifact/blob/ea165f8d65b6e75b540449e92b4886f43607fa02/action.yml),
[empty-file handling](https://github.com/actions/upload-artifact/blob/ea165f8d65b6e75b540449e92b4886f43607fa02/src/upload/upload-artifact.ts).

### 1.1.2 Downloaded Windows artifact acceptance (2026-11-21)

Recover the historical CI donor's separate `windows-validate` job without
replacing the current build, full pytest, Qt repetition or frozen CLI gates.
After both `qa` legs succeed, a fresh `windows-latest` job checks out this
workflow's source and downloads the same run's `PatchTrace-windows-x64` artifact
into `dist` using the existing reviewed Action pins. Checkout precedes download.
The job installs no application/development dependencies, builds no package and
installs no NSIS compiler. After checksum verification it selects Python 3.12
using the existing pinned setup Action solely for a standard-library acceptance
checker. The checker runs with `-S` (no site packages) and the checked-out source
path; it must not depend on an installed PatchTrace or any third-party package.
Its 45-minute timeout bounds the job.

Before extracting the portable ZIP or executing either package, require these
four regular files under `dist`:

- `PatchTrace-0.1.0-windows-x64.zip`
- `PatchTrace-0.1.0-windows-x64.zip.sha256`
- `PatchTrace-Windows-x64-Setup.exe`
- `PatchTrace-Windows-x64-Setup.exe.sha256`

Each sidecar must contain exactly one SHA-256 record: 64 hexadecimal digits,
one space, a space or `*` mode marker, and the exact corresponding basename,
optionally followed by one LF or CRLF. Refuse malformed, empty, multiline or
wrong-filename records. Hash each fixed artifact path independently and compare
its SHA-256 with its sidecar before either smoke script runs. Both digests must
match; a valid ZIP must not allow a missing or corrupt installer through.
This proves equality to the sidecars from the same workflow run, not signing,
publisher authenticity or protection against a concurrent hostile writer.

Run the existing `tools/test_windows_portable.ps1 -Archive <downloaded ZIP>`
and `tools/test_windows_installer.ps1 -Installer <downloaded Setup.exe>`
on these artifacts. They perform portable extraction and frozen startup/CLI checks,
then installation, runtime checks and non-destructive uninstall with project
data sentinels. Uninstall must remove the installer's HKCU Software\PatchTrace
InstallDir value and Windows Apps registration, while retaining unrelated
values and the PatchTrace preferences subkey. The Windows smoke checks both
a sibling value and a nested preference across uninstall.
After each extracted or installed application's existing native smoke, run
`tools/frozen_smoke.py <absolute executable> --version-only` with the host
interpreter. Admit the bounded packaged build record before launching the
application's `version --json`, require an exact strict-JSON match with no
warnings, and recheck the record after execution. Missing, damaged or
inconsistent records and detected path/record changes fail acceptance. The child receives the shared restricted
environment, excluding the host's source path and Python overrides. This checks
the transported application's agreement with its packaged record; it does not
establish signing, authenticity or compiled-bytecode identity. The independent
builder-side full frozen CLI smoke remains and includes the same version check.
All verification and smoke steps are required, with no failure suppression or
publication-marker condition. `release` directly needs `windows-validate` in
addition to every existing dependency, retaining its existing condition and
`[no release]` hold. Pages and `[no deploy]` remain unchanged.

Source-contract regressions check download identity, ordering, job dependencies
and preservation of the gates. PowerShell fixtures run the exact verification
step against authored inert bytes, accepting valid sidecars and refusing missing
members, malformed records, filename substitutions and digest mismatches. Those
fixtures skip explicitly when PowerShell is unavailable; they do not execute
their fixture artifacts. Exact-source hosted Windows execution is required
before claiming downloaded-package acceptance. A fresh GitHub runner still has
its standard image software: this job does not establish a pristine Windows 11
profile, manual GUI/accessibility acceptance, signing/trust, upgrade behavior,
or full offline-backend acceptance.

### 1.2 Which commits are milestone candidates

A commit is a **milestone candidate** only when all of these hold on that exact SHA:

1. `qa (ubuntu-latest)`, `qa (windows-latest)`, both `qa-windows-suite` legs, both `qa-linux-suite` legs, every `qt-gate` matrix leg, `windows-validate`, `linux-smoke (ubuntu-22.04)` and `linux-smoke (ubuntu-24.04)` are green.
2. `Native Windows Ghidriff acceptance` is green when `src/**`, `tools/live_*`, `tools/seed_symbol_cache.py` or `tests/fixtures/**` changed.
3. The automated additions in section 2 are green (once implemented).
4. The release notes (section 4) list every open gate. No manual check is marked passed without a row in the section 3 record.

Naming:

- `v0.1.0-beta.<run_number>` remains the automatic integration build from `main`. It is not an acceptance statement.
- Acceptance candidates use an **annotated** tag on the reviewed SHA: `v0.1.0-alpha.<n>` (n starts at 1 and never reuses a number).
- **(recovered from PR #281 on 2026-11-16)** A `v*` tag names its release `PatchTrace <tag> (Windows x64, Linux x86-64)`; the notes title already derives from the tag (`tools/milestone_notes.py --tag`, "tagged build"). Automatic main builds keep `PatchTrace beta <run_number>`. `tests/test_release_gate.py` pins both names.

### 1.3 Verification after each release

Replace `<TAG>` and `<SHA>`. Use an empty directory for downloads.

```bash
# Metadata: target commit, prerelease flag, asset list
gh release view "<TAG>" --repo djshellshoxxx/patchtrace \
  --json tagName,isPrerelease,targetCommitish,assets \
  --jq '{tagName,isPrerelease,targetCommitish,assets:[.assets[].name]}'

# Require the plain tag ref, then compare the peeled SHA when present and the plain SHA otherwise.
git ls-remote --tags origin "refs/tags/<TAG>" "refs/tags/<TAG>^{}"

# Download and verify both artifacts
gh release download "<TAG>" --repo djshellshoxxx/patchtrace --dir "<EMPTY_DIR>"
cd "<EMPTY_DIR>" && sha256sum -c PatchTrace-0.1.0-windows-x64.zip.sha256
```

PowerShell (sidecar is `<sha256>  <name>`, two spaces):

```powershell
$zip = 'PatchTrace-0.1.0-windows-x64.zip'
$exp = (Get-Content "$zip.sha256").Split(' ')[0].ToLower()
$got = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
if ($exp -ne $got) { throw "SHA-256 mismatch: $got" }
Expand-Archive $zip -DestinationPath .\extract
Test-Path .\extract\PatchTrace\PatchTrace.exe, .\extract\PatchTrace\file-inventory.json, .\extract\PatchTrace\dependency-versions.json
```

Then compare the digest with the Actions artifact of the same run (`gh run download <RUN_ID> -n PatchTrace-windows-x64`), and record in `docs/qa.md`: tag, peeled SHA, run URL and number, both sizes, both SHA-256 values. If publishing returned 403, record the Actions artifact and "release not published".

The offline verifier takes the `git ls-remote` listing for both the plain tag
ref and its peeled form. Repeated identical ref/SHA records are equivalent to
one record. Different SHAs for the same ref make the listing ambiguous and
produce input exit 2, regardless of row order. The expected tag must have a
plain ref record. With that record present, the verifier uses the peeled SHA
when supplied (annotated tag) and otherwise uses the plain SHA (lightweight
tag). A missing plain ref, including a listing with only the peeled line for
the expected tag, fails `commit:peeled` with `PT-REL-COMMIT-MISMATCH` and exit 3.

---

### 1.4 Offline verifier archive safety amendment (2026-11-18 UTC)

`tools/verify_release.py` inspects archive metadata and bounded metadata members;
it never extracts archives or executes their contents. Required ZIP members must
be regular files: an absent Unix type field is compatible with conventional ZIP
writers, but explicit directory, symlink, FIFO, device or socket kinds cannot
stand in for a required file. Unsupported special members anywhere in ZIP or tar
are archive-content failures.

Member identities normalize dot and redundant separator aliases, treating both
slash spellings as separators; Windows ZIP identities also normalize Unicode to
NFC and fold case. Colliding member identities fail. Windows ZIP member names
and link targets reject components with trailing dots or spaces, reserved device
names (case-insensitive, including extensions and the superscript COM/LPT forms),
colon/alternate streams, Win32 forbidden characters or controls, invalid Unicode,
and more than 255 UTF-16 code units. Dot and parent components in link targets
retain their normal relative-path meaning and must still resolve inside the
archive. ZIP names truncated at NUL by the ZIP reader fail rather than validating
only their visible prefix. A reader's ordinary backslash-to-slash normalization
is not NUL truncation and remains a valid separator alias; inspect the original
name for NUL rather than treating every reader spelling change as corruption.
These Windows rules do not restrict Linux tar names.
No member may be located below a symbolic or hard link,
irrespective of archive order. Link targets are resolved component by component
against the complete declared link map, so a link followed by `..` cannot hide
an escape through lexical normalization. Symbolic targets start at their
member's parent; hard-link targets start at archive root. Absolute targets,
root escapes, targets over 4,096 bytes and chains exceeding 64 link expansions
fail. Ordinary relative links that stay inside the archive remain supported;
their target need not be present for this structural check. This is not evidence
of successful extraction or execution on Windows or Linux.

## 2. Automated Windows acceptance additions

Existing: `tools/build_windows.py` runs the frozen `--self-test` and `rank --help` after freezing. Windows-only Job Object tests in `tests/test_jobs.py` are skipped on Linux. The native Ghidriff matrix covers the known DLL patch and raw cache hit.

Exit codes (`src/patchtrace/cli.py`): 0 success, 2 invalid arguments or environment, 3 runtime failure, 4 no results, 5 cancelled. Unknown first arguments reach the CLI and must exit 2 (`tools/desktop_entry.py`).

| ID | Status | Test | Command or method | Pass criterion |
|---|---|---|---|---|
| A1 | partly existing | Frozen CLI help for every command | `.\PatchTrace.exe <cmd> --help` for `rank flags correlate cache acquire series secondary` | Each exits 0, prints `usage:` to stdout |
| A2 | implemented | Frozen usage error | `.\PatchTrace.exe bogus-command` | Exit 2, no traceback on stderr |
| A3 | implemented | Frozen missing project | `.\PatchTrace.exe rank C:\does\not\exist` (check the positional form with `rank --help` first) | Exit 2, actionable message, no Qt window |
| A4 | existing, extend | Frozen desktop self-test | `$env:QT_QPA_PLATFORM='offscreen'; .\PatchTrace.exe --self-test` | Exit 0; temporary `patchtrace-self-test-*` directory removed afterwards |
| A5 | implemented in `tools/frozen_smoke.py` (CI-only for the frozen EXE) | Frozen JSON contract | `.\PatchTrace.exe rank <sample-project> --json` | Exit 0 or 4; stdout is exactly one JSON document; stderr holds diagnostics only |
| A6 | **(new)** | Native 3-build N-way series | `.\PatchTrace.exe series create --builds v1.dll v2.dll v3.dll --root C:\gout\series --labels a b c --run --python <venv python> --ghidra-dir <ghidra> ` then `series chains --json` | Exit 0; two hops in `series.json`; each pair exit 0 or 4; chains list parses. Needs a third fixture DLL (`tests/fixtures/` currently has old and new only) |
| A7 | **(new)** | Job Object containment, kill-on-close | Harness process starts `run_process` on a child that spawns a grandchild sleeping 300 s; `taskkill /F` the harness | Grandchild PID absent within 5 s (`tasklist /FI "PID eq <pid>"` returns no match) |
| A8 | **(new)** | Job Object cancel and timeout | Same tree; cancel, then separately time out | No surviving PID; process returns cancelled or timeout status |
| A9 | **(new, after C1)** | Scheduler fan-out cancel | Two fake engines, one cancel event | Both children gone; each outcome reports its own status |
| A10 | partly implemented (spaces, Unicode, OneDrive-style, 200-char; no trailing-dot/reserved names), `tools/frozen_smoke.py` and `tests/test_acceptance_smoke.py` | Path cases (pytest, `windows-latest`) | Parametrised `tmp_path` roots: spaces; Unicode (`Проект\дело`, `研究`); OneDrive-style `OneDrive - <Org>\PatchTrace`; path over 240 characters; trailing dot or space segment; reserved names `CON`, `NUL` | Project create, open, save round trip works, or fails with the existing actionable error. Never a traceback. Ranking output equals the ASCII-path baseline |
| A11 | **(new)** | Transient files off the sync folder | Create a project under a OneDrive-style root, run analysis with fake runtime | Scratch and GZF paths are local temporary paths (see `src/patchtrace/backend.py` around line 446), not under the sync root |
| A12 | **(new)** | Antivirus or other process holding a file | Helper opens the artifact or project file with share mode `None`; PatchTrace attempts export or save | Clear error, no crash, no partial output file, project SQLite hash unchanged |
| A13 | implemented in `tools/frozen_smoke.py` (SPEC-31 S1, A-20) | Frozen unified-engine package contents | `tools/frozen_smoke.py dist/PatchTrace/PatchTrace.exe` (check U1; U2 runs `unified --help` and `unified _worker --self-check` as soon as `src/patchtrace/unified/cli.py` exists in the tree) | The extractor script `patchtrace/unified/extract/ghidra_script.py` is in the onedir exactly once and byte-identical to the source tree, `licenses/upstream/bindiff-v8-aecc14d/LICENSE` ships; `tools/build_windows.py` and `tools/build_linux.py` refuse to publish without both |

Run A2 to A5 in the release job after `tools/build_windows.py`. Run A6 to A8 in the native matrix (`live-backend.yml`). Windows-only tests stay `skipif(os.name != 'nt')`, and the CI summary must list which of them ran.

A7 must drive the real `jobs.run_process` path and write the grandchild PID to a temp file for the assertion. A PowerShell-only harness proves nothing about PatchTrace.

### 2.1 Original Ghidra archive in the native matrix (2026-11-21)

The existing five-variant `live-backend.yml` matrix retains only the original
Ghidra ZIP in `ghidra-archive/ghidra.zip`, using the Tier R archive convention
from `known-answer-corpus.md`. Reuse pinned
`actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830` with path
`ghidra-archive` and exact key `ghidra-archive-v1-${{ env.GHIDRA_SHA256 }}`.
No restore-key fallback or extracted `ghidra-runtime` tree belongs in the cache.
Keep the existing Ghidra 12.0.4 release URL and SHA-256
`c3b458661d69e26e203d739c0c82d143cc8a4a29d9e571f099c2cf4bda62a120`,
Python 3.12, Temurin 25 and Ghidriff revision unchanged.

The PowerShell provisioning step runs for every variant on hits and misses.
It refuses a missing or malformed pin before download. The entire pin value
must be exactly 64 lowercase hexadecimal characters, with no terminal LF or
other whitespace; use the absolute .NET anchors `\A[0-9a-f]{64}\z`.
It downloads only when the original ZIP is absent and verifies that ZIP against
the source-reviewed pin before changing the extraction directory. A corrupt
restored ZIP fails the step; it is not silently replaced by a download. After a matching SHA-256,
remove any prior `ghidra-runtime`, extract the same verified ZIP afresh and
export `GHIDRA_INSTALL_DIR` as before. Download, hash, removal and extraction
errors are terminating. Keep the verified original ZIP available for the cache
action's normal successful-job save hook.

Preserve all five native cases and their existing strict assertions:
`repro-plain-ghidriff`, `patchtrace-clean`, `patchtrace-seeded-store`,
`patchtrace-seeded-store-no-adjacent-pdb` and `raw-cache-hit`. Fixture compilation,
symbol-store setup, native commands, diagnostic upload, triggers, permissions,
concurrency and the 25-minute job limit remain unchanged. The raw-analysis cache
check remains separate from the original-archive cache.

`tests/test_live_ghidra_archive.py` checks the workflow contract and replays only
the actual provisioning step against tiny authored ZIPs, with a local download
double and no engine or target execution. The terminal-LF pin control requires
rejection before any download, runtime extraction or environment export.
PowerShell fixtures skip explicitly where `pwsh` is unavailable; Windows QA
requires it. These checks establish no
hosted cache or native acceptance. Exact-source hosted evidence must separately
show a cold miss, pinned download/checksum/fresh extraction and successful cache
save, followed by an actual exact-key restore/checksum/fresh extraction, with
all five native outcomes retained. Complete the first run before the second:
the existing concurrency policy can cancel an earlier same-event/ref run.
Cache access also depends on ref scope and the action's internal version, so a
matching key alone proves neither availability nor a restore. An archive pin
does not hash-lock Java or the Ghidriff Python dependency graph, qualify the
import-only Tier R Ghidriff evaluator, or close manual/air-gap acceptance.

---

## 3. Manual acceptance checklist (clean Windows 11 profile)

Not automatable here. Nothing counts as passed until a named tester records it.

Setup:

1. Clean Windows 11 x64 profile, or a new local account with no Python, Java, Ghidra or Ghidriff installed.
2. Record `winver` build, display scale, theme, ZIP SHA-256, tester, date. Keep Defender real-time protection on.
3. Extract the ZIP to `%USERPROFILE%\Downloads\PatchTrace`; repeat M03, M04 and M18 from a OneDrive-synced folder if available.

Result is `pass`, `fail` or `not-run`; default `not-run`.

| ID | Check | Steps | Expected result |
|---|---|---|---|
| M01 | Launch | Double-click `PatchTrace.exe` | Window appears within 15 s; no error dialog; no console window left open |
| M02 | Sample | Open Sample | Project label contains `SYNTHETIC SAMPLE`; matches list is non-empty |
| M03 | New project | New, choose a folder whose name has a space | Project created; closing and reopening it works |
| M04 | File overview | Open File overview before any analysis | PE metadata for both files shown without analysis; changed and unchanged fields distinguishable |
| M05 | Raw views | Hex, Binary, Base64; whole file and from function entry; page forward and back; go to offset; enter an out-of-range offset | Values match the original bytes; out-of-range offset gives a message, no crash |
| M06 | Tooltips, main window | Hover each toolbar control and each File overview row | Readable text with WHAT, WHY and SOURCE; no visible markup tags |
| M07 | Tooltips, disabled controls | Open Setup; hover disabled controls | Tooltip states why the control is disabled |
| M08 | DPI 100% | Settings, Display scale 100%; use every main tab | No clipped labels or buttons; tables readable |
| M09 | DPI 150% | Same at 150% | Same as M08 |
| M10 | DPI 200% | Same at 200% | Same as M08; no controls hidden |
| M11 | High contrast | Settings, Accessibility, Contrast themes, high contrast | Text legible; keyboard focus visible on every focused control |
| M12 | Resize and keyboard | Shrink to about 800 x 600, then maximise; Tab through the main controls | Splitter panes keep content; no clipped page without scrolling; focus order follows layout |
| M13 | Export | Export each format offered in the UI | File created; content matches the on-screen ranking and preview |
| M14 | Cancel analysis | Start analysis with a configured native runtime; cancel after about 30 s | Status shows cancelled; no `java.exe`, `ghidra` or Ghidriff child left in Task Manager within 10 s |
| M15 | Close during analysis | Close the window while analysis runs | Prompt or clean stop; afterwards no residual `java.exe`; project opens without a lock error |
| M16 | Antivirus or file lock | Hold the export target or project file open exclusively (helper as in A12); attempt export and save | Clear error; no crash; no partial file; project still opens |
| M17 | Restart persistence | Quit and relaunch | Last project and settings restored |
| M18 | Unicode path | Project folder with non-ASCII name; open, export | Works; exported file name and content correct |
| M19 | NVDA walk | Start NVDA; walk each panel with Tab and the arrow keys; run one search and read the results table | Panel names spoken; table cells read with units; one announcement per completed search; no description flood |
| M20 | Narrator walk | Start Narrator (Caps Lock+arrows; developer mode Ctrl+Caps Lock+F12 to read the tree); walk each panel and its table headers; trigger one notification | Table headers read with each cell; status and notification speech as the GUI plan states |
| M21 | Keyboard-only walk | Without the mouse: Tab through every panel, F6 and Shift+F6 to cycle panels, Ctrl+Shift+P for the palette, move one panel | Every control reachable; focus visible; palette and panel move work without the mouse |
| M22 | Windows contrast themes | Settings, Accessibility, Contrast themes; each contrast theme; open each panel | Chips legible; focus visible on every focused control |
| M23 | Layout persistence | Float one panel onto a second monitor; quit and relaunch; View, Reset panel layout | Floating panel restored after relaunch; Reset returns the defaults and is announced |
| M24 | DPI and monitor moves | Run at 100%, 150% and 200% scale; move the window between monitors of different scale | No clipped chips or rows after each change |
| M25 | Accessibility Insights | Run Accessibility Insights for Windows FastPass and Live Inspect on each panel | Results recorded per panel; no unexplained failure |
| M26 | 100k-row table under Narrator | Open a 100,000-row table with Narrator running; sort, filter and move through cells | No hang; the window stays responsive; cells read on focus |
| M27 | Panel shortcuts while floating | Float a panel; press each panel shortcut | Each shortcut acts on its own panel while the panel floats |
| M28 | Frozen style plugin | Inspect `PySide6/plugins/styles` in `file-inventory.json` of the frozen package; note which style renders | The record names the style that renders |

Record table (copy per test run; one row per check):

| ID | Result (pass / fail / not-run) | Windows build | ZIP SHA-256 (first 12) | Tester | Date | Evidence or notes |
|---|---|---|---|---|---|---|
| M01 | not-run | | | | | |
| M02 | not-run | | | | | |
| M03 | not-run | | | | | |
| M04 | not-run | | | | | |
| M05 | not-run | | | | | |
| M06 | not-run | | | | | |
| M07 | not-run | | | | | |
| M08 | not-run | | | | | |
| M09 | not-run | | | | | |
| M10 | not-run | | | | | |
| M11 | not-run | | | | | |
| M12 | not-run | | | | | |
| M13 | not-run | | | | | |
| M14 | not-run | | | | | |
| M15 | not-run | | | | | |
| M16 | not-run | | | | | |
| M17 | not-run | | | | | |
| M18 | not-run | | | | | |
| M19 | not-run | | | | | |
| M20 | not-run | | | | | |
| M21 | not-run | | | | | |
| M22 | not-run | | | | | |
| M23 | not-run | | | | | |
| M24 | not-run | | | | | |
| M25 | not-run | | | | | |
| M26 | not-run | | | | | |
| M27 | not-run | | | | | |
| M28 | not-run | | | | | |

A `fail` links to an issue and states observed behaviour. A check not performed stays `not-run` with the reason. Never copy a result to a new SHA.

---

## 4. Release-notes template (every milestone; never write "production ready")

```markdown
## PatchTrace <TAG> - <one-line purpose>

Commit: <full SHA> (<main | tag>) - Run: <run URL> (run number <n>)
Assets:
- PatchTrace-0.1.0-windows-x64.zip - <bytes> bytes - SHA-256 <hex>
- PatchTrace-Windows-x64-Setup.exe - <bytes> bytes - SHA-256 <hex>
- PatchTrace-0.1.0-linux-x86_64.tar.gz - <bytes> bytes - SHA-256 <hex>
Verify: `sha256sum -c <file>.sha256`. Extract the whole ZIP before running PatchTrace.exe.

### What changed
- #<PR> <title> - <one line>

### Automated evidence (this SHA only)
| Check | Result | Link |
|---|---|---|
| Linux pytest | <passed / skipped / failed counts> | <run> |
| Windows pytest | <counts> | <run> |
| Ruff | pass / fail | <run> |
| Linux package and smoke, 22.04 and 24.04 | pass / fail | <run> |
| Windows frozen self-test and rank --help | pass / fail | <run> |
| Section 2 additions A1-A12 | <which ran, which did not exist> | <run> |
| Native Ghidriff matrix (5 variants) | pass / fail | <run> |

### Manual evidence
Clean Windows 11 checklist (section 3): <n> pass, <n> fail, <n> not-run. Record: <link or path in docs/qa.md>. A gate leaves "Open" only with a recorded pass and evidence link.

### Open gates (not passed in this build)
- Clean Windows GUI acceptance M01-M18 (unless listed as pass above)
- Live local and remote AI provider acceptance (no credentials supplied)
- Relocatable offline backend bundle and disconnected Windows acceptance
- Confirmed Windows OneDrive-backed real Ghidriff analysis
- rz-diff and BinDiff live runs
- Matching accuracy and performance: unmeasured, no claim made

- Limitations: unsigned beta; Ghidra, Java and Ghidriff external. Release publication: <published | not published (403), Actions artifact only>.
```

## WIN-1 reconciliation acceptance (2026-10-30)

Port the executable/window owner mark and version resource from PR #102 commit `9121bbc3e307c9641a47df475fbeecec1a7e6f71`, preserving current workflow policy and launcher/extractor inventory checks. Generate validated release labels and fixed version fields from the existing package/build version and CI ref/run; include the source commit in Comments and dependency-versions.json. Unsigned builds must not invent CompanyName. Use the byte-identical existing `site/assets/cdl-mark.svg`; package it for the window icon and render PNG frames into the executable ICO. Keep PyInstaller's default manifest.

Before archiving, read back the executable with the bounded PE parser and reject missing/incomplete version information, mismatched string/fixed versions or commit, and missing/empty/unreadable icon groups. Validate actual referenced icon payloads, rather than accepting an empty group directory. Linux tests prove generation/parser/rendering only; frozen Windows startup, resource read-back and installer acceptance require exact-head Windows CI. No signing, publisher-identity or Windows-acceptance claim follows from synthetic fixtures.

Read-back compares both fixed file/product quads with the explicit build fields (including the run/build component), and string versions with the exact release label. The general PE parser pads a three-component string prefix with zero, so its `fixed_vs_string:FileVersion` / `fixed_vs_string:ProductVersion` observations are expected for a nonzero CI build component. Only these two observations may be ignored when the independent exact string and quad checks pass; cross-resource conflicts, malformed/incomplete blocks, and all other contradictions still fail. Source-commit provenance requires the full 40-character lowercase Git SHA.

The generated PatchTrace executable must have exactly one RT_VERSION leaf/block, matching PyInstaller 6.22.3's single resource-ID-1 version writer. Reject additional version leaves before accepting primary-block identity; this build-only checker is not a general multi-language PE acceptance tool. This prevents a parser cap or alternate stale-commit/publisher block from hiding behind the primary block. Resource/version context warnings are incomplete evidence and must also refuse publication.

Within that version block, require one StringFileInfo language/codepage and unique string keys before building the identity dictionary. Duplicate identity fields or alternate language tables must not be collapsed with last-wins semantics. The generated version writer emits this canonical single-table shape.

## WIN-1 build-output staging amendment (2026-10-30)

The version-info and ICO generators keep their caller-selected `--out` destinations; these are build-tool output paths, not application/model instructions. Each writer must exclusively create a random adjacent staging file, write through its owned handle, close it before atomic replacement, and remove its stage after a write or replacement failure. Existing predictable `<out>.tmp` files or symlinks, and their targets, must remain untouched. Normal output bytes and replacement of the explicitly selected destination remain supported. This bounded repair does not claim hostile-parent-directory confinement or resolve the separate Sonar quality finding without fresh evidence.

### Early native publication controls (2026-11-18)

Run the ordinary, integrity and owned-handle research pair-publication regression
files on both QA operating systems before the full suite. This makes Windows
handle/rename and reparse failures visible before the longer suite and package
build, without replacing or reducing either gate. Retain their JUnit receipt in
the existing per-OS QA artifact even if a later stage fails. These authored-byte
checks exercise native filesystem operations; they do not execute target binaries
or qualify a real Windows vulnerability pair.
