# Headless project lifecycle and single-pair comparison: `patchtrace project`, `patchtrace compare`

Status: built 2026-11-11 (slice CLI-A, finding F-D01). Registered in `REGISTRY.md`. Verified only with hermetic tests in the build sandbox: synthetic PE fixtures and a fake Ghidriff backend. Behaviour with a real Ghidra and Ghidriff runtime, and on native Windows, is UNVERIFIED by this slice.

Amends: SPEC-44 (`cli-umbrella.md`) section 7 recorded `project` as "not in the alpha". The owner's required CLI list supersedes that row; this file is the owner spec of both verbs. The umbrella section now points to these implemented verbs.

## 1. Purpose

Before this slice two local binaries could become an analysed project only in the desktop. `series create --run` needs 3 to 8 builds, `acquire fetch` needs the network, `kb import-pair` needs an investigation id, and nothing imported a Ghidriff JSON, listed the analysis runs or made a backup headlessly. These two verbs close that gap so the core workflow can be scripted: create (or import), compare, then every derived verb (`rank`, `flags`, `unified`, `export`, ...).

Code: `src/patchtrace/project_cli.py` and `src/patchtrace/compare_cli.py` (Qt-free dispatchers), `src/patchtrace/cli_commands/project.py` and `compare.py` (registry adapters, at most 25 lines). `cli.py`, `service.py`, `persistence.py` and `backend.py` are called, not changed.

## 2. Rules common to every leaf

- Envelope `enrichment-cli/1` through `cli._emit`. With `--json` stdout carries exactly one JSON document; diagnostics and progress go to stderr. `command` is `project <leaf>` or `compare`, also in the failure envelope.
- Exit codes: 0 success; 2 invalid arguments, input or environment (the analyst must correct something); 3 runtime or storage failure, including a project that is locked; 4 legitimate no result (`project runs` on a project without runs); 5 cancelled.
- Never done: no input file or project artifact is executed, loaded or modified; no network request is made by these verbs themselves (`compare --symbols online --consent-online-symbols` lets Ghidra contact its symbol servers, exactly as `series create --run` does); nothing is read from stdin and nothing prompts. Confirmation is a flag.
- Untrusted text (file names, project names, backend error text) is shown in text mode with control and bidirectional characters escaped and bounded to 300 characters per field. JSON carries the stored value.
- Lock: every leaf that opens a project takes the project's advisory lock file `.patchtrace.lock`. When the desktop or another process holds it the leaf exits 3 with the service's `PT-STORAGE: project is locked by another writer or lock is inaccessible` followed by the lock file name and what to do. Any other reason the project cannot be opened (missing directory or database, damaged snapshot, changed artifact) exits 2 with the service's message.
- Read-only leaves (`project info`, `project runs`) open the store directly and load the snapshot with `recover_interrupted=False`, without the legacy raw cleanup. They change no byte in the project directory except the lock file, which every opener rewrites with its holder record. This is stricter than `ProjectService.open(maintenance=False)`, which would still rewrite a stored `queued` or `running` run as failed.
- No Qt import on any path.

## 3. `patchtrace project`

### 3.1 `project create --older FILE --newer FILE --project DIR [--name NAME] [--json]`

Wraps `ProjectService.create`. Both files are copied into `DIR/artifacts/<sha256>.bin`, hash-verified and statically validated as PE32+ AMD64; `DIR/project.sqlite3` holds the first snapshot. `--name` defaults to the service default (`Untitled comparison`).

- Refusals (exit 2): `project directory already contains a project` when `DIR/project.sqlite3` exists (the wording and code of `acquire fetch --project`); `the project directory must be absent or empty` for any other non-empty directory (the desktop's rule, `persistence.creation_directory_available`); every refusal the service raises, with its message (`PT-INPUT: ...` for a missing, unreadable, non-PE or non-AMD64 file, `PT-STORAGE: ...` when the directory cannot be created).
- Rollback: when the second input is refused, the copy of the first input, the `artifacts` directory and the database are removed by the service. The directory itself may remain holding only `.patchtrace.lock`; the service never unlinks a lock inode (unlinking would let two later writers lock different files). A retry into the same directory works.
- Ctrl+C on the main thread requests cooperative cancellation through the ordinary creation checkpoints in
  SPEC-01. The CLI checks for a request before destination preflight and the service checks through the last
  checkpoint immediately before the first snapshot COMMIT. A request observed at a checkpoint exits 5
  with `status: cancelled` and `result: null`, using the service's owned-file rollback. An operation already
  inside a filesystem or SQLite call reaches the next available checkpoint once that call returns. Additional
  Ctrl+C presses make the same request. After the final checkpoint, a successful commit still returns its normal
  success receipt, and a storage failure retains its ordinary error. The prior SIGINT handler is restored when
  the leaf exits. An explicit cancellation event still reaches the checkpoints when the leaf runs off the main
  thread, when the prior handler is unknown, or when SIGINT is already ignored.
- Identical inputs are not refused: the service records an `identical` run and the result says `identical: true`.
- Result: `project` (absolute directory), `project_id`, `name`, `revision`, `identical`, `artifacts` (older first; each `side`, `name`, `size`, `sha256`).
- Text: one line per artifact (`older: NAME SHA256 (SIZE bytes)`), `project: DIR (id ID)`, and a closing line that the inputs were copied and verified, not executed or modified.

### 3.2 `project sample --project DIR [--json]`

Wraps `ProjectService.sample`: the synthetic walkthrough project (authored PE fixtures, authored Ghidriff-shaped result, authored finding; no engine and no model is run). For scripted smoke tests and first trials. Same directory refusals and result fields as `create`, plus `sample: true`, `run_id` and `matches` (`total`, `by_category`).

### 3.3 `project info PROJECT [--json]`

Read-only summary. Result:

- `project`: `id`, `name`, `created`, `revision`, `schema_version` (snapshot contract), `database_version` (SQLite `user_version`), `sample`.
- `artifacts`: older first; `side`, `name`, `size`, `sha256`, `format`, `architecture`. `orientation`: `{older: sha256, newer: sha256}`.
- `runs`: `total`, `by_status` (every status of the contract, zero included), `latest_completed` (id of the newest `completed` run, the default of `--run` elsewhere, or null).
- `matches`: `total`, `by_category`, `by_review` (every value of the contract, zero included), `manual`.
- `findings`: `total`, `interpretations`, `by_review`, `stale`.
- `annotations`: per kind (`note`, `bookmark`, `match-override`, `validation`) `total` and `stale`. An active manual correction is a `match-override` that is not stale. The identity records of notes and contexts (manual-corrections-exchange.md section 10) are stored as `validation` annotations and are not counted.
- `derived`: enrichment entries stored in the project database, per kind `entries` and `stale` (the stored flag); `{}` when none exist. The table is read, never created.

Exit 0. Text: a fixed block of lines in this order (project, contract, older, newer, runs, matches, findings, annotations, derived results).

### 3.4 `project runs PROJECT [--json]`

Every recorded analysis run, newest record first, including failed, cancelled, identical and quarantined runs. Per run: `id`, `status`, `backend`, `backend_version`, `created`, `tools` (the tool versions the backend recorded in the run settings: `ghidra_version`, `python_version`, `pyghidra_version`, `java_runtime_version`; absent keys are omitted), `error`, `error_code` (the leading `PT-...` code of `error`, or null), `raw_path` and `raw_sha256` (the preserved raw result, relative to the project, or null), `output_dir` (`runs/<id>` or `runs/quarantine-<id>` when that directory exists, else null), `quarantined`, `current` (true for `latest_completed`). The result also carries `latest_completed`.

The v1 run contract stores one timestamp per run (`created`: when the run record was made, which for a backend run is when the backend returned). Separate start and end times are not recorded and are not invented.

Exit 0 with at least one run; exit 4 (`status: complete`, empty `runs`) for a project without runs. Text: one row per run (`*` marks the current run), followed by an indented `error:` line where one is recorded.

### 3.5 `project import-json PROJECT FILE [--json]`

Wraps `ProjectService.prepare_import` and `apply_import`: imports an existing Ghidriff JSON result for exactly this pair. Strict JSON parsing, the 100 MiB bound, the input-hash identity check and normalization are the service's. The raw bytes are preserved under `runs/<id>/raw/result.ghidriff.json` and the run is recorded as `completed`, backend `ghidriff-import`.

- Exit 2 (bad input, project unchanged): `PT-SCHEMA: ...` and `PT-INPUT: ...` refusals (unreadable or malformed file, duplicate keys, a result for another pair, an unsupported shape) and a record that violates the function contract.
- Preparation and discard roll back only this attempt’s unchanged files and newly created empty directories, using recorded filesystem identities. Existing backend output, pre-existing directories, and foreign replacements are retained. Raw publication is exclusive and cannot overwrite a concurrently created destination. Closing the service discards any uncommitted prepared imports with the same ownership checks. Rollback and comparison quarantine consult the persisted snapshot when memory has not recorded the run; a committed run or unreadable database retains its raw evidence.
- Exit 3 (storage failure): `PT-STORAGE: ...` refusals and operating-system errors while the raw copy is staged or the snapshot is committed. A prepared import that is not applied is discarded (also on Ctrl+C), so no staged raw copy and no empty `runs` directory stays behind.
- Result: `run_id`, `backend`, `revision`, `raw_path`, `raw_sha256`, `matches` (`total`, `by_category`).

Importing invalidates like any new analysis: the revision rises and stored interpretations, findings and annotations are marked stale. The new result replaces every relation. Manual corrections and relation reviews on the replaced ones are saved first (manual-corrections-exchange.md section 9): only then the result carries `superseded_corrections` (`corrections`, `reviewed_matches`, `path`, `sha256`) and `warnings` holds one line with the counts and the path (stderr in text mode). When notes or bookmarks were on the replaced relations, or one of an earlier result has its function pair again, the result also carries `notes` (`on_replaced_matches`, `on_the_same_pair`, `without_a_current_function`, `with_a_function_again`), the text output has a line with the same numbers, and `warnings` holds one line when at least one note has no current function (manual-corrections-exchange.md section 10). `compare` reports the same. Exit code and prompts do not change.

### 3.6 `project backup PROJECT --out DIR [--json]`

Wraps `ProjectService.backup`: a complete new copy (SQLite online backup plus `artifacts`, `runs`, `exports`, `kb`, `intelligence`). `DIR` must not exist and must be outside the project (exit 2, `PT-STORAGE: backup destination must be new and outside project`); nothing is ever overwritten. Before publication the service reopens the staged database read-only and checks database integrity, snapshot hash, saved artifact and raw-output hashes, and equality with the SHA-256 of the exact persisted source payload, including its JSON scalar types and original v1 representation. A verification failure follows the staging cleanup path. The CLI repeats this check against the published path while holding the project lock and refuses verification if another session owns that copy. Result: `backup` (absolute directory), `project_id`, `revision`, `verified: true`. A copy that fails this check exits 3, names the directory and leaves it in place for inspection. Other service failures exit 3.

Cancellation while constructing the staged copy remains exit 5 with `status: cancelled`. If a filesystem
error prevents removing an unsuccessful attempt's staging directory, the service preserves the original failure or
cancellation and attaches a fixed, path-free `PT-STORAGE` exception note that staging may remain; it does
not claim cleanup succeeded. Successful publication returns without inspecting or removing the former
staging pathname, which no longer belongs to that completed copy. Staging cleanup must not delete or
modify the source project or final destination, and no incomplete copy is reported as verified.

If closing the temporary SQLite backup connection also fails while a backup error or cancellation is
already in flight, the original outcome remains authoritative; a fixed, path-free note records the
secondary close failure. A close failure after an otherwise successful SQLite copy prevents publication
and attempts owned-stage cleanup through the normal failure path, with the existing fixed note if cleanup fails.
Cleanup diagnostics are best effort: an overridden `add_note`, malformed exception notes, or another
cleanup failure must not replace the original error or cancellation. If stage cleanup cannot finish,
the incomplete stage remains unverified and the original project is preserved.

### 3.7 `project swap PROJECT --confirm [--json]`

Wraps `ProjectService.swap_orientation`. Without `--confirm` it exits 2 (`PT-CLI-CONFIRM`) and explains the effect; it never prompts. Effect, as the service implements it: the older and the newer artifact exchange sides; every match is mirrored (`added` and `removed` swap, `split` and `merged` swap); the project revision rises by one; every interpretation context, every finding and every annotation (notes, bookmarks, manual-correction records) is marked stale. Analysis runs, preserved raw results and derived results in the database are not touched; whether a derived result is still current is decided by its own reader. Result: `revision`, `artifacts`, `matches` (`total`, `by_category`), `invalidated` (`interpretations`, `findings`, `annotations`: the records this swap marked stale). Matches keep their IDs and functions, so every note stays on its match and none is reported (manual-corrections-exchange.md section 10.2).

## 4. `patchtrace compare PROJECT`

`compare PROJECT --python EXE --ghidra-dir DIR [--timeout SECONDS] [--cache-dir DIR] [--symbols off|local|online] [--symbol-dir DIR]... [--consent-online-symbols] [--force] [--json]`

Runs the primary Ghidriff analysis for the project's pair through the path the desktop and `series create --run` use: `backend.run_comparison`, then `ProjectService.prepare_analysis` and `apply_import`; a result the service rejects goes through `backend.quarantine_failed_run`; a failed, cancelled or identical run is recorded with `record_terminal_run`. `series_run.run_pair` is not called because it cannot force a new run and returns neither the run nor the cancellation; the flow is replicated and a test runs both on the same fake backend and compares the recorded runs. `BackendConfig` is built from the same flags in the same way as `series create --run` (also pinned by a test), so the runtime flags mean the same on both verbs.

- Preflight, before the project is opened or anything is written (exit 2): `--python` and `--ghidra-dir` are required; `--timeout` must be 10..86400 (default 3600); the symbol flag rules of SPEC-53 (`PT-SYMBOL-NETWORK-REFUSED`, `PT-SYMBOL-MODE`); every `PT-BACKEND: ...` configuration error of the backend (not an absolute existing Python, not a Ghidra root, ...).
- Bundled runtime (2026-12-30): when the two paths are the bundle's own, the run uses its isolated mode, and a bundle that fails the fast check is not started (runtime-discovery.md). The same holds for other paths when `JAVA_HOME` or `PATH` leads to the Java of the bundle; the line then names the variable. Damage that already makes the configuration unusable (its manifest, a link, a missing Python or Ghidra) is refused with the flags, before the project is opened. The check of all files stands right before the start, so a project that is left alone (next point) needs none. Both exit 2 with the `PT-BUNDLE-*` line; no run is recorded and the project is unchanged. A cancel during the check exits 5 and records no run.
- No-op: a project that already has a `completed` or `identical` run is left alone (the reuse rule of `series create --run`): exit 0, result `ran: false`, `forced: false`, `run_id` and `status` of that run, `revision`, `matches`, and a line that says so. `--force` runs again; the earlier run and its raw result stay in the project.
- Success: exit 0, `status: complete`, `ran: true`; result `run_id`, `status` (`completed` or `identical`), `backend`, `backend_version`, `raw_path`, `raw_sha256`, `revision`, `forced`, `matches` (`total`, `by_category`). A forced run that replaces manual corrections or relation reviews saves them first and adds `superseded_corrections` and one warning, as `project import-json` does (section 3.5).
- Failure: the terminal run is recorded as `failed` and its output is kept under `runs/quarantine-<id>`; exit 3, envelope `status: failed`, result `ran`, `forced`, `run_id`, `status`, `error`, `error_code`, `output_dir`; the error is also printed as `error: ...` on stderr. The envelope carries the result rather than a top-level `error`, so a script gets the run id. Earlier results are preserved, and a failed run is not a result: the next `compare` runs again without `--force`.
- Cancellation: exit 5, envelope `status: cancelled`, a `cancelled` run is recorded, result as for a failure. While the comparison runs, the first Ctrl+C sets the cancel event (so the backend stops its child and the run is recorded) and restores the previous handler; a second Ctrl+C interrupts as everywhere else in the CLI (exit 5; that run is then not recorded and its partial output stays under `runs/quarantine-<id>`). Where no handler can be installed (not the main thread) the first Ctrl+C already behaves like the second.
- Progress: stage events on stderr as `compare: <stage>: <message>`, through `CliBackendProgress` (bounded, never from inside child supervision).

After a successful compare, `rank PROJECT` and the other derived verbs work on the project.

## 5. Tests and evidence class

`tests/test_project_cli.py` and `tests/test_compare_cli.py` drive `patchtrace.cli.main` in process (plus one subprocess smoke through `python -m patchtrace`). Inputs are the synthetic PE fixture `sample.synthetic_pe`; the backend is the fake Ghidriff of `tests/test_jobs.py` and `tests/test_nway_series.py`. Evidence class: synthetic and mocked. None of it is live evidence for Ghidra, Ghidriff, Windows file locking or a frozen build.

Full disk (2026-12-30): `analysis.log` and `failure.txt` are written best effort, so `run_comparison` still returns
a `failed` or `cancelled` run with its own `PT-` reason, and a completed result that is then refused or cancelled is
still moved to `runs/quarantine-<id>` and recorded (an operating-system error gets the `PT-STORAGE` prefix). When the
folder cannot be renamed, the run is recorded all the same and its output stays in `runs/<id>`. When the project
cannot be saved (`PT-STORAGE`), the command and the window show the run's reason first, then that the run was not
recorded and, when the folder exists, where its output is. `compare --json` adds that sentence to `warnings`. The exit
code follows the run's status; an identical pair that could not be recorded exits 3 with envelope `status: failed`,
result `status: identical` and a `PT-STORAGE` `error`. A pair run of `series create --run` whose result may already be
committed leaves its output in place.
