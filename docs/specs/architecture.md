# PatchTrace beta architecture (SPEC-01, schema v1)

Normalization review amendment (2026-11-18 UTC): address zero is a known numeric
address, distinct from an unavailable address. Within a one-to-many conflict
group, ordering compares known addresses numerically, then unavailable addresses.
Same-named functions at zero, nonzero and unavailable addresses must not cause
mixed-type comparisons. Reversing input entries preserves the group identity.

> **SPEC-31 status amendments (2026-11-04, documentation only; rows A-01 and A-01b of `unified-engine/10-amendments.md`):**
> - **A-01** (section "Objective and decisions", DEC-02) reads: "Never fork or patch Ghidriff; an in-house DERIVED engine (SPEC-31) may match independently; Ghidriff stays primary and its results are never overwritten." This line is the reworded DEC-02 for SPEC-31.
> - **A-01b** (section "Interfaces and ownership"): "one active analysis job per window" covers the unified run (extraction and worker); the project directory adds `runs/<run_id>/unified/` (IR, results, transient GZFs).

## Objective and decisions
PatchTrace is a local Windows 11 x64 desktop for static PE AMD64 patch comparison, manual review and optional evidence-linked hypotheses. Older/newer is selected explicitly. No target binary is executed. Python 3.12 + PySide6 separates desktop from a pure Python domain layer and Ghidriff CLI process. Ghidra/Java/Ghidriff are external analysis dependencies; the desktop ZIP bundles Python and Qt. AI is optional. SQLite stores validated JSON snapshots and append-only revisions in transactions; immutable copied inputs and raw analysis outputs accompany the database. Qt widgets provide keyboard accessibility and scalable plain-text code views. JSON schemas are generated from strict Pydantic models. Upstream schemas are accepted only through an adapter.

DEC-01: avoid embedding Java in GUI. DEC-02: use supported CLI, preserve raw outputs, do not fork matching. DEC-03: implement a Diffalayze-inspired bounded interpretation flow, reuse conceptual staging with attribution rather than importing its acquisition/execution workflow. Exact reuse awaits source investigation. DEC-04: Ollama localhost and OpenAI-compatible HTTPS endpoints through standard library HTTP; credentials session-only, never persisted. DEC-05: preserve all beta requirements in traceability even if runtime verification is blocked. Never call an unverified path complete.

## Dependency graph
```mermaid
flowchart TD
    UI[Desktop] --> Service[Project service]
    Service --> Domain[Versioned contracts]
    Service --> Store[SQLite snapshots]
    Service --> Jobs[Worker lifecycle]
    Jobs --> Backend[Ghidriff adapter]
    Service --> Interpret[Context and interpretation]
    Interpret --> Providers[HTTP providers]
    Backend --> Domain
    Interpret --> Domain
    Store --> Domain
    Service --> Reports[Report export]
```

Build order: contracts → ingestion/persistence/normalization → backend/jobs and context/providers/reports → service → desktop → packaging/acceptance.

## Interfaces and ownership
Domain models are immutable by convention except project aggregate changes in the service. UUID identifiers are assigned by PatchTrace. Every model forbids extra fields. Database loads validate schema versions and relationships before use. Workers return values to UI thread through queued signals; only service transactions change project state. One active job per window, one writer per project through exclusive lock file. No module imports UI except UI. Cancellation is cooperative for providers and process-tree termination for analysis; delivered remote data cannot be recalled. Logs omit credentials and are capped.

Project directory: `project.sqlite3`, `.patchtrace.lock`, `artifacts/{sha256}.bin`, `runs/{run_id}/raw/`, `exports/`. Relative artifact paths cannot escape root. Each DB commit stores current validated aggregate plus history. Backup uses SQLite backup API and copied artifact/run files. Interrupted runs are marked failed on load. Future schema versions fail closed; v1 needs no legacy migration. Migrations require backup and explicit ordered transforms, never reinterpret future data.

Stored snapshot admission (2026-12-24): the SQLite column type does not prevent another program from storing a blob, a number or NULL as the snapshot payload. `ProjectStore.load` therefore reads the stored type and byte length in the same statement as the payload, and the payload reaches Python only when it is text of at most 256 MiB. The bound is the UTF-8 size in every database encoding (amended 2026-12-30): a UTF-16 database, which PatchTrace never writes but opens, is measured by its text, and a stored value above twice the bound or with more characters than the bound is refused without being read. Anything else is `PT-STORAGE: project snapshot is not stored as text` or `PT-STORAGE: project snapshot exceeds 256 MiB`; a changed text payload stays `PT-STORAGE: project snapshot hash failed`. A refusal changes nothing in the database. Backup verification uses the same load, so a copy with such a payload does not verify. No contract changes for a project PatchTrace wrote.

Cost of a save (2026-12-25): every save still validates the whole project and writes one complete snapshot, on the thread that owns the project. The cyclic garbage collector is paused while the validation builds every record anew (`gc_pause.py`). When the pause ends, what was built joins the oldest objects without being looked at (2026-12-30): the collector used to walk it up to three times in a row, 1 to 2 s with 10,000 pairs and open panels. The collector does not count what joins them in this way, and each pause sets its own counts back to zero, so its next full collection can stay away for a whole session. Therefore the pause counts for it: when the number of memory blocks in use has doubled since the last full collection that a pause made (or since the first pause), the outermost pause ends with one, on its own thread. Objects that such work leaves in cycles are found then and do not pile up without end. The bound counts the small blocks of Python's own allocator, not bytes, so paused work must not leave large buffers in cycles; none found does. An edit replaces records, so it seldom sets one off; opening a large panel can, and so can the first edit of a session with some panels open. Three things a save did on top of that are gone, without a change of what is stored or refused. An edit prepares a candidate that shares the unchanged records of the open project and puts changed copies in the place of the others, so a failed save leaves the open project as the database holds it. The text just written is parsed again only when `reload_check.reloads` cannot show from the validated values that it will load; a refusal always comes from that parse. The desktop leaves the history bound and its verified copy to a thread with its own connections ([SPEC-07h](enrichment-hardening-backlog.md), "H2 beside the window").

Project backup builds the complete copy in a private directory alongside the requested destination. Publication moves that directory to the final name in one operation that refuses every existing destination. Service and CLI resolve parent directory aliases, retain the requested final component, and refuse an existing final link even when its target is absent. A parent alias resolving into the source project also fails admission. Callers must control the parent and private stage through publication and cleanup. Windows uses `os.rename`. Linux requires libc `renameat2` with `RENAME_NOREPLACE` support on the destination filesystem. A macOS source checkout, another unsupported OS, or a Linux filesystem lacking the primitive receives a publication error. The operation retains an existing destination and the source project on error. Desktop backup (2026-12-24, load moved 2026-12-30): the owning thread admits the project (reconcile check, snapshot hash, destination check) and a worker loads it with every check of an open, 2 to 3 s at 10,000 function pairs, and then makes the copy through its own read-only database connection, with stage text and a cancel check between files; cancel removes this attempt's staging directory and publishes nothing. Editing stays disabled until the job ends. Publication is also refused when the persisted snapshot is no longer the admitted one (`PT-STORAGE: the project changed during the backup; nothing was published`), so an edit committed mid-backup cannot produce a mixed copy. The open project stays the one in memory only when it is provably what is stored (`ProjectStore.is_committed`): it is the object that the last load or save returned, the stored snapshot hash is still the one of that load or save, and no interrupted run waits for its recovery. Otherwise the owning thread loads the project, recovers it and adopts the result, as `ProjectService.backup` always does. A project that does not load is reported by the job, nothing is copied, and edits are refused until it is reopened, as after the same failure on the owning thread. [Windows rename semantics](https://docs.python.org/3.12/library/os.html#os.rename) · [Linux filesystem support](https://man7.org/linux/man-pages/man2/rename.2.html)

Project writer-lock admission requires the opened `.patchtrace.lock` handle and its current non-symlink pathname to identify the same regular, singly linked file. Check this before buffered IO and again after acquiring the kernel lock, before writing ownership metadata. Reject observed hardlinks, special files and pathname substitutions as PT-STORAGE, closing all owned handles without changing their bytes. Use nonblocking open where available so a substituted special file cannot wait for a peer. Retain the persistent lock inode on release for safe retry. This is a cooperative filesystem lock: checks do not atomically prevent a noncooperating writer from replacing the path after the last check, and native Windows/filesystem qualification remains separate.

## Ingestion and worker contracts
`inspect_artifact(path, side, root) -> Artifact`: regular readable PE file, 1 GiB maximum, DOS header, bounded PE offset, machine 0x8664, PE32+ magic. Hash during copy in chunks; source size/mtime before and after must agree, otherwise delete staging. Atomic rename after flush. Original untouched. Identical SHA-256 pairs are valid and may skip analysis with explicit identical status. Optional symbols are deferred from automated loading, can be recorded as analyst documents.

`normalize_ghidriff(raw, project, run_id) -> list[FunctionMatch]`: handle modified/added/deleted functions from pinned known output; require recognizable function structure; reject unknown schema rather than silently empty. Missing code/address/assembly is represented explicitly. Raw source hashes and backend metadata accompany run. Upstream percentages are uncalibrated match metrics, never vulnerability probability. Manual split/merge/ambiguous relations use multiple function IDs. Equality of addresses never establishes a match.

**Repeated upstream functions (SPEC-31 A-32, status 2026-11-18: APPLIED, slice `ghidriff-1toN`).** Each upstream record has the identity (side, `fullname` or `name`, parsed address): the address is read with `enrichment.identity.parse_address`, as every consumer reads it, so `0x180001000` and `180001000` are one address and an empty or unparsable address is address-less (follow-up 2026-11-04). The normalizer validates and indexes the whole document before it emits a row. It rejects the document with `PT-SCHEMA` when (a) the same (old identity, new identity) pair appears in two `modified` entries (CORE-2, a copied entry: `upstream pair is repeated`); (b) one identity appears with different record content, compared as canonical JSON (`upstream function is repeated with conflicting content`; an address-less record cannot be told apart from another one of the same name, so it rejects too); (c) an identity repeats inside `added`/`deleted`, or is both one-sided and paired (`upstream function is repeated`: "no counterpart" and "matched" at once); (d) (new with A-28, for every document, not only those with repeats) an upstream record carries a PatchTrace-owned metadata key: `upstream_similarity`, `diff_types`, `upstream_name`, `instructions_hash`, `assembly_unavailable` or `upstream_one_to_many` (`carries the PatchTrace-reserved metadata key`). Rule (d) rejects rather than strips: these keys state what PatchTrace derived from the entry (calibration, the unified engine and the tier-R scorer read `upstream_similarity`), so a planted value is either hostile or from another producer; silently dropping it would make the normalized record disagree with the preserved raw file without telling the analyst, and rejecting keeps the "reject unknown schema" rule. The one accepted repeat is an identity with identical content on one side of two or more distinct `modified` pairs: pinned Ghidriff 4f5d895 memoises `enhance_sym` per (symbol, program), so its real one-to-many matches repeat one record (a pin bump must re-run a live one-to-many fixture; a Ghidriff that enhanced each pair separately would turn real one-to-many back into rule (b)). The connected components of the `modified` pair graph that contain such a repeat (1:N, N:1, or an N:M chain such as A1-B1-A2-B2) are conflict groups, and no pairing inside a group becomes a match: not the first seen (Ghidriff's order is correlator and bucket order, not a ranking) and not the highest ratio (PatchTrace would take a side). Each distinct function of a group becomes exactly one `FunctionRecord` in its own one-sided, non-manual `ambiguous` match (`review` `needs-review`, `quality` `unknown`, no `match_types`, a reason naming the group and "Correct match"); these rows follow the `modified` rows, groups in order of their first entry, older records before newer, each by (name, address). Such a record carries no `upstream_similarity` and no `diff_types` (both belong to a pair) and instead the side-relative key `upstream_one_to_many` = `{group, pairings: [{entry, pointer, counterpart: {name, fullname, address}, match_types, diff_types, ratio}]}`, sorted by `entry` (the index into `functions.modified` of the preserved raw file, `run.raw_sha256`); `pointer` is the RFC 6901 pointer `/functions/modified/<entry>`; `group` is `g1n-` plus the first 16 hex digits of the SHA-256 of the canonical JSON of the group's sorted identities, so it does not depend on input order. Conflicting claims are kept per pairing, never averaged. Each claim is referenced from both of its endpoints, so any aggregator deduplicates claims on (run id, entry). A document without repeats and without reserved keys normalizes exactly as before (golden test); before A-28 a planted reserved key in such a document was silently kept, now it is rejected by rule (d). One document that spells one address two ways is rejected by rule (b). The analyst resolves a group with the existing manual correction, which already accepts functions from several rows of one run. The unified engine builds the group from `matches.address_matches` (SPEC-31 06 s10 item 3); the tier-R and attention evaluators do not score such a pair (`tier-r-engine-output/1` has no field for an abstention next to `implicit_unchanged`) and report it `failed` with a `one-to-many` reason.

`diff_hunks(older, newer, match_id)` aligns original text using half-open line ranges. Up to 2000 lines per side, use exact SequenceMatcher alignment with popularity filtering disabled. From 2001 through 10000 lines, enable popularity filtering to bound repeated-line matching work; alignment is a display aid, never binary correspondence evidence. Above 10000 lines on either side, use a linear common-prefix/common-suffix scan and represent the remaining middle as one replace/insert/delete region. Equality regions must always contain identical original lines. `alignment_strategy` exposes the selected strategy so the desktop can disclose coarse large-region alignment; no assembly or missing code is invented.

`run_comparison(config, project, cancel_event, on_event) -> AnalysisResult`: shell=False, absolute executable path and argv; Python `-m ghidriff` only for configured external interpreter. Timeout 3600 seconds default. Output bounded to 100 MiB JSON and 2 MiB log tail. New unique run directory, no cache use until keyed by hashes/version/settings. On failure raw output quarantined, prior results preserved. Working and normalization-failure directories use `runs/quarantine-<canonical-UUID>` without dot-prefixed elements; older existing `.quarantine-*` directories are left untouched for backward compatibility. Before invoking Ghidriff, validate every component in the resolved `--output-path` (including project ancestors) because Ghidra refuses components whose names start with `.`. Reject an unsafe path with a specific PT-BACKEND error, rather than silently renaming or moving the analyst's project. On Windows, reject output paths 240 characters or longer with guidance to relocate the project under a shorter path; nested Ghidra project paths may impose stricter practical limits. Spaces and OneDrive directories without a dot-prefixed component remain permitted; pass paths as individual argv elements and do not rely on shell quoting. Use Ghidriff's separately supported `--project-location` and `--gzfs-path` options for a fresh private temporary workspace outside the case directory; Python's TemporaryDirectory lifecycle must remove this scratch after the contained process exits, both on success and error. Only raw comparison output (JSON/Markdown), analysis.log, and failure metadata belong under the case. Never delete previously completed case outputs. Default Ghidriff symbols remain under raw/symbols until a separately reviewed versioned cache is designed. `BackendConfig.allow_symbol_downloads` is a backwards-compatible opt-in bool (default false). When false, pass pinned Ghidriff's supported `--no-symbols` CLI flag; when true, leave upstream symbol behavior available. UI labels must communicate that this flag disables Ghidriff symbol processing, potentially affecting function naming and match quality. Record the choice in per-run provenance as `allow_symbol_downloads` plus `symbol_policy` (`disabled` or `online`) and `ghidra_settings` (`isolated-per-run`). Every Ghidriff child runs with `XDG_CONFIG_HOME` pointing at a fresh directory inside the private scratch workspace. Ghidra resolves its user settings directory from the `application.settingsdir` property, then `XDG_CONFIG_HOME` on every platform, then %APPDATA%/~/.config (ApplicationUtilities.getDefaultUserSettingsDir). Isolation prevents a symbol-server configuration persisted by an earlier manual or symbol-enabled Ghidriff run (PdbPlugin preferences) from being consulted: Ghidriff `setup_project()` (PyPI 1.0.0 and pinned commit 4f5d895) calls `get_pdb(allow_remote=False)` under `--no-symbols` and raises `FileExistsError` ("Symbols are disabled, but the symbol is already downloaded") whenever that persisted local store already holds a matching PDB. Isolation also stops symbol-enabled runs from writing symbol-server configuration into the analyst's global Ghidra preferences. The analyst's PDB caches and global settings are never read, modified or deleted. Ghidriff's `--jvm-args` is not used because PyPI ghidriff 1.0.0 declares it `nargs='?'` and iterates the string character by character (later upstream commits use `append`); the environment variable works with both. SPEC-53 now offers a PatchTrace-owned launcher for local PDB mode: it forces an empty Ghidra symbol-server list, stages only identity-matched PDBs per run, and keys the raw cache by staged-PDB digest. This is configuration evidence, not an OS-level air-gap guarantee; GHR-5 remains unverified. If the FileExistsError still occurs (for example a PDB beside the analysed copy), diagnostics classify it as a cached-symbol conflict without echoing the path. This is not a guarantee of whole-system network isolation because Ghidra extensions and other processes are outside this flag's control. Offline mode performs no intentional dependency downloads by PatchTrace; air-gapped users still require local compatible tools. Reject nonboolean flag values to avoid unintended network behavior. A crash may leave an abandoned OS temp directory to be handled by system cleanup. Scratch removal after a run is retried a bounded number of times; if it still fails (for example antivirus or a lingering Java child holding a file), the run keeps its real status and a warning names the leftover path — cleanup failure never turns a completed analysis into a failed one. User binaries and prior run files are preserved if preflight rejects a path. On Windows create subprocess suspended, attach to kill-on-close Job Object, then resume; fail if containment unavailable. POSIX process group kill. Never claim process isolation is a sandbox. Default memory/thread settings are forwarded only if verified supported. No invented hard memory cap.

**Launch argument rules (process-supervision audit items 2, 3 and 5, status 2026-11-04: APPLIED in `jobs.run_process`; the Windows-only behaviour is evidenced only by the `qa-windows` cases of `tests/test_jobs_windows_launch.py`).** `run_process` refuses an argv before anything is spawned, with a `ValueError('PT-BACKEND: ...')` that never echoes the refused text, when (a) any element contains NUL, on every OS (Windows would otherwise truncate the command line silently); or (b) on Windows argv[0] is a batch file (its name, case-folded and without trailing dots and spaces, ends in `.bat` or `.cmd`) and any element, argv[0] included, contains `&`, `|`, `<`, `>`, `^`, `%`, `!`, CR or LF. `CreateProcessW` runs a batch file through `cmd.exe`, which still parses these characters after `list2cmdline` quoting, so a hostile artifact file name passed to, for example, a pyenv-win `python.bat` shim could start a command; the message asks the analyst to configure the program `.exe`. Quotes, spaces, `=` and parentheses stay allowed (the dependency probe code contains quotes). The Windows environment block is sorted case-insensitively (upper-case order, as `CreateProcessW` documents) and refuses an empty name, NUL in a name or value and `=` in a name after its first character. The earlier TB-15 check in `run_process` (`_valid_environment`) is stricter and runs first: it refuses `=` anywhere in a name, so PatchTrace never passes the `=C:` drive entries; the block builder's own check is a second line of defence. The Job Object limit flags are `KILL_ON_JOB_CLOSE` and `DIE_ON_UNHANDLED_EXCEPTION` (a crashed tool exits instead of waiting in an error-report dialog until the timeout; that every such dialog is suppressed is unverified), plus `PROCESS_MEMORY` only when a cap is given, and never a breakaway flag. The Job, process and pipe handles are released even when the final kill raises. Callers already turn a runner `ValueError` into a failed outcome.

**Windows child handle inheritance (2026-12-24; native behaviour is evidenced only by the hosted `qa-windows` cases of `tests/test_jobs_windows_handles_native.py`, which skip elsewhere).** `bInheritHandles=TRUE` alone gives a child every inheritable handle of the parent, so `jobs.run_process` starts the child with `STARTUPINFOEXW`, `EXTENDED_STARTUPINFO_PRESENT` and a `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` that names only its stdio handles: the `NUL` input, the stdout pipe and, with `separate_streams`, the stderr pipe (each handle once). The handle array and attribute buffer stay alive past `CreateProcessW`, and an initialised list is deleted on every path. If the list cannot be sized, initialised, filled or accepted by `CreateProcessW`, the launch raises `OSError`, closes what it created and is not retried without the list. There is no parameter for passing further handles to a child. The list bounds only children started here: a different spawner in the same process that inherits without a list can still receive the pipe and `NUL` handles during the launch window.

`BackendConfig.retain_gzf: bool = False` (SPEC-31 A-01c, D-05; a non-bool is a configuration error). When true AND the Ghidriff process exited 0 without a stop reason AND the run was not cancelled, `run_comparison` calls `unified.extract.retain.retain_run_gzfs` BEFORE the private scratch is removed: exactly two regular, non-symlink `*.gzf` files whose names equal `<artifact file name>-<sha1[:6] of the artifact>.gzf` and whose total size is within L-36 (4 GiB) are moved into `quarantine/unified/gzf/{older,newer}.gzf` (renamed with the run directory by `publish()`) and `settings["gzf"]` records `{name, sha256, bytes}` per side. Any other layout, any I/O error or the flag off retains nothing; a warning event is emitted and the run is never failed or altered. argv, the raw-cache fingerprint and the settings of a run with the flag off are unchanged (regression test). A raw-cache hit runs no Ghidriff and therefore retains nothing.

The additive [timeout/progress amendment](ghidriff-timeout-progress.md) (SPEC-01a) defines bounded process observations, fixed-vocabulary stage events, live elapsed/budget status and an atomic best-effort `backend-execution.json` process receipt. Receipt state distinguishes subprocess exit from validated comparison completion. No raw text enters the live status or receipt; the existing sanitized terminal log remains authoritative. The configured deadline and matching/cache identities are unchanged.

## Context and interpretation contracts
`build_context(project, match_ids, max_chars=24000) -> AnalysisContext`: deterministic changed functions first then available caller/callee records, explicitly record unavailable references; assign evidence IDs to exact code side/function/line ranges. Bound total characters and record omitted/truncated data. Conservative token estimate ceil(UTF-8 bytes/3), a budgeting estimate rather than provider tokenizer equivalence. Context digest covers exact serialized payload, artifact hashes, run and matches. UI preview is exact request context. User starts each transmission explicitly. Remote HTTPS only; local mode loopback only, reject URL credentials/fragments and IPv4-mapped IPv6 literals (SPEC-41 R11). No tools or command execution. Timeout 120 seconds, which also ends a blocked connect or read; response cap 2 MiB (SPEC-41 R13, R14); no automatic retry of sent requests.

`interpret(context, provider) -> InterpretationRun`: instruct provider to distinguish observed changes, uncertainty, ordinary fixes, alternatives, support/counterevidence and proposed verification. Strict JSON response; one malformed response fails visibly and raw response remains quarantined in run. Every transport error becomes a `PT-PROVIDER` message with fixed text (SPEC-41 R33). Validate every cited evidence ID against exact context, including function/run/artifact ownership. Model confidence labels qualitative, review status starts unreviewed. No inferred CVE/severity/affected versions: a finding that names a CVE, CWE or CVSS claim absent from the context is dropped, the run keeps its other findings with a note, and a run whose findings are all dropped fails (SPEC-41 R29; severity and exploitability wording is not screened). Analyst conclusion is separately entered text.

## Findings and invalidation
Reanalysis, orientation swap, manual match change or settings change increments project revision and marks previous contexts, findings and annotations stale. Before the matches change, each note, bookmark and interpretation context that is still current gets the names, addresses and file hashes of its function pair recorded in the same commit (manual-corrections-exchange.md, section 10), so a stale one still says what it is about. Raw runs retained. Evidence navigation checks stale and run ID before jumping. Match override records original IDs, selected new IDs, timestamp and reason; can revert using history. Review accepted/rejected/needs-review states do not imply validation. Notes and bookmarks have analyst origin. Imports verify relationships, bounded size and schema; no pickle/eval. The shared strict JSON loader (`persistence.strict_json`) also bounds nesting at `MAX_JSON_DEPTH` = 128 arrays/objects and rejects lone surrogate escapes, both as PT-SCHEMA before anything is staged; secondary-engine parsers (rz-diff, BinDiff) apply the same loader and treat version strings beyond `int()` digit limits as unrecognised. `ingestion.safe_path` refuses NUL, components over 255 UTF-8 bytes, unencodable components and filesystem errors as PT-STORAGE, never a raw `OSError`. PE base-relocation blocks are checked against `MAX_RELOCS` before they are walked (2026-10-30, hostile-input sweep).

## Reports
`export_project(project, format, destination, include_code=False, include_notes=True) -> ExportManifest`: stable ID ordering, JSON v1, Markdown escaped text and HTML escaped values with no network assets/scripts. Default excludes code and raw provider text. Include hashes/run versions, current/stale status, unknowns and limitations. Redact absolute source paths and credentials by default (SPEC-50 amendments A-7 and A-8; web addresses stay). Write to sibling temporary then replace. Failure leaves prior report intact. An existing destination whose bytes differ is first kept beside it as `<stem>.previous-<sha256[:8]><suffix>` (created exclusively, never overwritten, skipped when identical; an existing backup must be a regular non-symlink file with exactly the expected bytes before reuse, otherwise export is refused; a failed backup aborts the export before the replace and removes its own incomplete file when possible); an existing file larger than the report cap is refused, not read or replaced (2026-10-28). Manifest records SHA-256, selected finding IDs, flags and schema version. Reports derive only from persisted project snapshots.

### Report staging cleanup (2026-11-19)

Report publication consumes its temporary staging name after a successful
replacement. Do not attempt to remove that consumed name or turn a completed
export into a failure because of a later cleanup operation. If publication or
previous-report preservation fails, attempt to remove the staging file. A
secondary cleanup failure must preserve the original typed export failure or
interruption, with a fixed diagnostic note that the temporary report remains
for manual cleanup. Never report a failed cleanup as successful removal. The
previous destination and any verified previous-report copy retain the existing
failure-preservation guarantees. This changes no report bytes or wire schema.

## Error taxonomy

PT-INPUT invalid/unreadable/changed/oversize/incompatible input; PT-SCHEMA unknown or malformed contract; PT-BACKEND missing/version/execution/timeout; use the pure `diagnostics.describe_backend_exit(code, sanitized_log_tail)` classifier for a *known* runtime failure (Ghidra dot-prefixed workspace, incompatible Java bytecode/JDK, missing Ghidriff module, Java heap exhaustion, full disk, permissions), and preserve original exit code and full bounded analysis log; unknown failures keep the generic error. Fixed category strings must not echo untrusted or secret-containing log text. PT-CANCEL cancellation; PT-PROVIDER transport/status/malformed/ungrounded; PT-STORAGE lock/corruption/disk-full; PT-EXPORT write failure. UI retains previous committed data, gives actionable message and recovery control. No silent empty success.

## Project-owned report destination protection (2026-11-01)


Project-backed report writes use `ProjectService.export_report` and pass `project_root` to `reports.export_project`. The optional root argument preserves the standalone renderer API used for previews; it does not infer project ownership. Before creating directories, staging or backups, project-backed export refuses any destination inside the project except its `exports/` subtree, and refuses registered artifact/raw evidence paths even if they occur there. Protect the database, WAL/SHM, lock, run/evidence/backup/sidecar stores through this rule. Resolve parent aliases for ownership checks; reject existing aliases to protected evidence. Preserve the existing final-symlink refusal and previous-report backup semantics. Ordinary external destinations and non-evidence files in `exports/` remain supported. GUI export keeps the same checks as the service route: the thread that owns the database compares the snapshot hash and checks the destination, then the worker reloads and verifies the committed snapshot through its own read-only connection (`ProjectStore.committed_reader`), compares the hash again and publishes with `project_root`; the preview is rendered in memory (SPEC-50 section 8, A-15 of 2026-12-24). Refusal preserves project/evidence bytes, creates no report/backup/staging files, and leaves the project reopenable. This adds no wire-schema change and is not an OS-level filesystem sandbox.

`ProjectService.export_report` renders and checks ownership against a loaded committed snapshot, leaving an unsaved mutable in-memory aggregate untouched. Existing-destination alias checks are bounded to registered artifacts/raw evidence and fixed database/companion/lock paths; never recursively enumerate an entire project on the GUI export path. Namespace checks protect other project-owned internal stores without an unbounded file walk.

Committed report reads are non-mutating: `ProjectStore.load(*, recover_interrupted=True)` retains existing default startup recovery, while service export uses `recover_interrupted=False`. Export must neither mark queued/running records failed nor publish recovery/history changes, including when a destination is refused; normal reopen recovery remains unchanged.


## Failed initial project creation ownership (2026-11-05)

Before a first snapshot commits, `ProjectService.create` rolls back only files positively recorded as published by that attempt, while retaining the exclusive project lock until cleanup finishes. Ingestion has an optional Python-only `created` ledger of `(Path, os.stat_result)` values for newly created artifact directories and published files; it never records a reused content-addressed file. Publication links the validated same-directory stage exclusively into the content-addressed destination, never overwriting a concurrent destination. An existing destination must still match exact bytes before reuse. New artifact publication requires a hardlink-capable project filesystem (for example NTFS); unsupported filesystems fail closed with PT-INPUT rather than fall back to a non-atomic overwrite. Native Windows/filesystem compatibility remains a separate acceptance gate. The ledger records the staged inode before read-only chmod so a failure after publication remains recoverable.

Cleanup verifies the recorded file identity, size and modification time and refuses observed symlinks/replacements; it may clear read-only only on those owned files. It removes recorded directories only when empty. It never recursively walks or deletes unfamiliar paths. The SQLite connection closes before deleting this attempt's matching database, with the project lock held; already committed first snapshots are retained even if the caller receives a later failure. Uncertain ownership or cleanup errors retain files and preserve the original exception. The persistent `.patchtrace.lock` file is deliberately retained: kernel lock release permits retry, and unlinking a lock inode can split ownership between concurrent writers. Existing/prior files, reused artifacts and foreign paths observed before the final ownership check retain their bytes and permissions. This follows the existing cooperative project kernel-lock model, not an OS filesystem sandbox: metadata checks are not an atomically conditional unlink. A noncooperating process can replace an owned pathname between its last check and unlink/chmod; that residual race is explicitly outside this bounded guarantee. A quarantine or native handle-based hardening design remains open. No wire/schema changes.

### Admission of an incomplete database for creation retry (2026-11-18)

`ProjectStore(create=True)` may recycle an existing database only after a bounded,
read-only check under the existing exclusive project lock. A nonempty file must
be a regular, singly linked file no larger than 1 MiB, have the current
`user_version` and the default SQLite `application_id` of zero, and contain
exactly the canonical `current_snapshot`, `history`
and SQLite `sqlite_sequence` table definitions produced by current initialization.
All three tables must be empty and the SQLite integrity check must succeed.
Additional views, triggers, indexes, tables, columns or altered constraints are
unrecognized schema and refuse reuse, even when both project tables have no rows.
Nonempty databases with no schema, a changed version, retained sequence metadata,
unreadable or damaged content, or exceeded validation budgets also refuse reuse.

Retain the existing zero-byte regular-file retry when there are no SQLite
companions. Any `-journal`, `-wal` or `-shm` entry refuses reuse before opening the
database: an immutable read must not overlook data in a companion or cause
recovery to mutate it. Validation opens only a read-only immutable connection,
disables trusted schema, limits SQLite values to 1 MiB and SQL to 4 KiB, and bounds
VM execution to 100,000 instructions with a 1,000-instruction callback interval.
These are admission bounds, not a schema migration or a generic database repair.

Refusal uses the existing `PT-STORAGE: project database already exists` result,
releases the held lock, and preserves the original database, companion files and
other project entries byte-for-byte. The lock holder record may change through
ordinary lock acquisition, but its persistent inode remains. Positive checks
must create and reopen a project through the real service using an exact current
empty database and a zero-byte leftover. The current desktop and CLI destination
preflights retain their existing stricter behavior; this amendment changes only
the store's authoritative retry decision. The established cooperative-lock and
noncooperating pathname-race limits above remain in force.

Follow-up ownership requirement (2026-11-18): a successful read-only admission
does not authorize unlinking whatever later occupies `project.sqlite3` or its
companion names. If the candidate is replaced after admission, during connection
opening or before initialization, creation must refuse and preserve the
replacement database and any companion evidence. Initialization failure must
not delete a preexisting file reached through a reused pathname. The implementation
must bind mutation to a validated owned database, or conservatively retain an
uncertain captured file; a final pathname-stat check followed by unlink is not
an ownership mechanism. Healthy empty-current and zero-byte retries remain
required. The earlier schema-only QA checkpoint does not establish this guarantee.

The retry strategy reuses the admitted file in place. Recheck candidate identity,
metadata and companion absence before and immediately after opening the writable
connection, then validate schema/emptiness on that actual connection within the
initial transaction. Existing empty tables are not recreated. For a preexisting
zero-byte file, schema creation remains uncommitted until the first snapshot
succeeds; cancellation, ingestion/save failure or close rolls it back. Retry
rollback must retain the original database bytes and inode and remove only
artifacts positively published by the failed attempt.

New database creation reserves its file exclusively and records that owned file
separately from reused candidates. Only that ownership record can authorize
initialization/service rollback cleanup; observing a pathname later does not
create ownership. Refuse an observed replacement before accessing schema or
initializing the database, preserving it and any newly observed companions.
These checks and the SQLite transaction address the reproduced admission/open/
initialization seams. They do not make arbitrary noncooperating filesystem
renames or journal creation between checks race-free: SQLite recovery on first
database access and final owned-file cleanup retain the established cooperative
filesystem assumption. No namespace-race immunity or native filesystem
qualification is claimed.

A constructor interrupted after acquiring the project lock must release the
connection and lock before propagating the interruption. It may clean up a newly
reserved database, and must preserve any preexisting retry database. If cleanup
also fails, the primary failure keeps its original identity or SQLite error
mapping and receives a bounded diagnostic about possible residual resources.

### Failed project open ownership (2026-12-06)

After `ProjectStore(root)` returns, `ProjectService.open` owns that store until
snapshot loading, service construction and the optional H8 maintenance call have
all completed. Any `BaseException` before returning the service, including
`KeyboardInterrupt` and `SystemExit`, attempts store closure exactly once and
then propagates the original exception with its identity, traceback and cause
intact. If closure also fails, attach only the fixed, bounded diagnostic
`PT-STORAGE: project open cleanup failed; resources may remain` through the
existing best-effort note helper. A diagnostic failure cannot replace the
primary failure.

Healthy closure releases the actual SQLite connection and kernel writer lock;
the persistent lock inode, committed database, immutable artifacts and foreign
files remain. A failed close retains the existing conservative store behavior:
do not force-release the writer lock when connection closure is uncertain and
do not claim residual resources were released. This boundary does not add file
deletion, rollback or another load. Existing startup recovery and H8 maintenance
semantics remain unchanged. A successful open returns its live service without
closing it, and `maintenance=False` still skips H8 maintenance. This is failure
cleanup, not a new open/load cancellation API or native Windows qualification.

### Ordinary creation read checkpoints (2026-12-01)

`ProjectService.create(..., checkpoint=None)` accepts an optional keyword-only
`ReadCheckpoint = Callable[[int], None]` for ordinary pathname inputs. Validate a
supplied callback before resolving paths or acquiring the store. A zero count
checks the caller's operation; a positive count accounts bytes actually read and
checks that same operation. Check before each bounded read and charge its actual
returned length afterward, including the initial copy prefix, existing-blob
rehashing, full immutable verification and every PE header/section read. Requests
remain at most 1 MiB. Check around metadata and before publication/mutation
boundaries as well. These are cooperative checks, not interruption of an OS call,
SQLite operation or pure model validation already in progress.

The Qt-free `input_readers.py` supplies the checkpoint type and `InputReadError`
with fixed, bounded reasons `cancelled`, `limited`, `changed`, `unavailable` and
`invalid`. No callback, timer or budget is stored on a project or store. The
caller owns the operation; this change adds no aggregate byte allowance or
deadline. Positive counts measure read work, so validation rereads are counted
again and copying an already-counted prefix into the destination is not charged
twice. A neutral operation stop retains its exact exception object and reason.
Existing mappings for unrelated input OS errors and SQLite errors remain.

Forward the same callback through both artifact inspections and first save.
`inspect_artifact`, `sha256_file`, `validate_pe`, `verify_artifact`,
`ProjectStore._verify_files` and `ProjectStore.save` accept the optional keyword.
Preserve full hash, PE, descriptor/path identity, verification-cache and ownership
checks. Cache hits still check the operation but do not invent positive read
counts. When the callback is omitted, invoke existing dependencies with their
original argument shapes, without passing unnecessary `checkpoint=None` keywords.

Save checks before verification, after serialization before starting its
transaction, and immediately before leaving the existing snapshot transaction
for COMMIT. A stop at that last checkpoint rolls back the first snapshot and
history writes. There is no checkpoint after successful COMMIT, during deferred
postcommit maintenance, or after `store.save` returns to creation. A later failure
does not authorize deleting committed or uncertain state. Preserve the current
service save-failure reconciliation and its refusal of later writes when the
committed outcome cannot be reloaded.

An active primary failure also survives secondary `BaseException` failures from
file-context exit (including Windows metadata fingerprinting), temporary-stage
unlink, transaction rollback, connection close,
owned-file cleanup or store close. Add only fixed bounded notes, without secondary
exception text or paths. File/SQLite context cleanup may not suppress an active
stop. Diagnostic attachment is best effort and cannot replace the primary. A
cleanup or commit failure without a primary remains observable. Unknown
database state or unsuccessful connection close retains files; only after a
proven empty database has closed may independent ledger-owned cleanup continue.
Always attempt store closure. Never expand ownership to reused, replaced,
preexisting or foreign files, or remove the retained writer-lock inode.

Constructor admission follows the same primary-preservation rule. If its
diagnostic note cannot be attached, the original exception and existing SQLite
error mapping remain authoritative. Closing a newly reserved raw database
descriptor must not replace an admission failure. If that close raises, whether
before or after the operating-system close, clear the exclusive-creation
ownership token and conservatively retain the database file: the descriptor
state is uncertain and later cleanup may not unlink its pathname. A close
failure without an admission failure remains visible. The writer lock must still
be released and preexisting or replacement files must not be changed.

Qualification uses authored PE files, actual reads and real SQLite transactions:
early refusal, copy/validation/reuse-hash/save stops, verified-cache checks,
pre-COMMIT rollback, postcommit retained reopen, original-exception preservation
under secondary cleanup failures, and unchanged no-callback calls. This amendment
recovers only the ordinary backend checkpoint seam from historical #318/#320.
Held-reader capabilities, preallocated project IDs, checkpointed open/load,
explicit incomplete-project retry and GUI/CLI cancellation/adoption wiring remain
separate. Portable tests do not establish native Windows or package acceptance.

### Normalizer derived metadata boundary (2026-11-05)

Enhanced upstream function records may not supply PatchTrace-reserved derived metadata keys `upstream_similarity`, `diff_types`, `upstream_name`, `instructions_hash`, `assembly_unavailable`, or `upstream_one_to_many`. The normalizer rejects their presence with `PT-SCHEMA` instead of accepting forged provenance, even when the supplied value is null. Ordinary upstream metadata remains preserved. Rejected imports preserve raw source bytes and prior committed results. This boundary does not introduce one-to-many normalization or change the stored schema.

### Normalizer canonical address identity (2026-11-05)

The normalizer identifies a function by side, qualified name (`fullname` or fallback `name`), and the address parsed by `enrichment.identity.parse_address`. Equivalent address spellings therefore cannot bypass the existing repeated-function rejection (`PT-SCHEMA`). Empty, unparseable and overflowing addresses occupy one address-less bucket for a given side and qualified name; different qualified names or distinct parsed addresses remain distinct. Stored address text and raw source bytes remain unchanged. The normalizer continues to reject all repeated identities; one-to-many abstention and its coordinated consumer changes remain deferred. No schema change.

## Path and child-process boundary hardening (2026-11-11; audit TB-09, TB-12, TB-15)

Source: `docs/qa/audit-trust-boundaries-20261107.md`. No persisted or CLI contract changes. Built: the TB-12 and TB-15 guards below, and the TB-09 guard on POSIX systems supporting `waitid` with `WNOWAIT` (2026-11-16). POSIX runtimes lacking these primitives are refused before spawning with a typed backend diagnostic.

`ingestion.safe_path` (TB-12) also refuses, with the existing `PT-STORAGE: project path has an invalid or over-long component` error, any component that Windows would not store under the name given: a reserved device name with or without an extension, in any letter case (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`, their superscript-digit forms, `CONIN$`, `CONOUT$`), and a component that ends in a dot or a space. The rule is on the string and applies on every platform, because a project written on Linux is opened on Windows later. It is the one predicate the offline-bundle path rule already uses (`offline_bundle.windows_unsafe_component`); there is no second copy of the name list. Project-owned paths (`artifacts/<sha>.bin`, `runs/<id>/raw/json/result.ghidriff.json`, dot-prefixed names such as `.patchtrace.lock`) stay accepted.

`jobs.run_process` (TB-15) validates the child environment before any spawn, on every platform: every name and value is a `str`, a name is not empty and contains neither `=` nor NUL, and a value contains no NUL. A violation raises `ValueError('PT-BACKEND: child environment has an invalid variable name or value')`; the text never echoes the name or the value. The Windows environment block is NUL-separated, so an unchecked NUL would add a variable the caller did not name.

`jobs.run_process` (TB-09, POSIX only; the Windows Job Object path is unchanged): the process group is to be signalled only while its leader has not been reaped. The supervisor observes the leader's exit with `waitid(P_PID, pid, WEXITED | WNOHANG | WNOWAIT)`, which leaves it a zombie, sends the group `SIGKILL` (descendants that still hold the output pipe are terminated as before), and only then reaps the leader. Once the leader is reaped its pid can be recycled, so no later `killpg` is sent, including on the cleanup path. The cleanup covers the child from the moment the spawn returns: an interrupt or a failure before the first reader thread exists also stops the group and closes the pipes. On the main thread the Python handlers of SIGINT, SIGTERM, SIGHUP and SIGBREAK are held back during the spawn, on every system, and run once the child is known (2026-12-24); a handler that raised in between would lose a child that only the operating system knows. SIGKILL and a signal without a Python handler end PatchTrace at once and can leave a child. Where `os.waitid` or its required constants do not exist (including older macOS Python runtimes), spawning fails with `OSError('PT-BACKEND: safe process supervision requires POSIX waitid with WNOWAIT')`; upgrade to a runtime exposing these primitives. A cancelled request still returns without spawning.

TB-09 supervision errors are not converted to a successful exit: an externally reaped child raises `PT-BACKEND` and disables further group signals; other `waitid` errors propagate after cleanup. The Windows Job Object path is unchanged.
