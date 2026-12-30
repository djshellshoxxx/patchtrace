# Local runtime discovery (SPEC-05)

PatchTrace's backend installation remains outside the frozen Qt desktop. On the first visit to Setup, discover an existing external Python/Ghidriff environment and a Ghidra installation through read-only bounded local filesystem probes. This feature is detection and prefill only; it never executes another program, downloads packages, installs components, or grants administrator privileges.

## Pure module contract

`discover_local_runtimes(environ: Mapping[str, str] | None = None, search_roots: Sequence[Path] = ()) -> RuntimeCandidates` returns frozen sorted tuples `python_executables` and `ghidra_roots` of absolute, deduplicated readable candidates. The defaults are a dedicated `%LOCALAPPDATA%/PatchTrace-backend/Scripts/python.exe` venv and per-user `%LOCALAPPDATA%/PatchTrace/runtimes/` installs; explicit `PATCHTRACE_BACKEND_PYTHON` and `GHIDRA_INSTALL_DIR` may be discovered as hints; directories such as `C:/Tools`, `%USERPROFILE%/Downloads`, and optional `search_roots` are searched only one level for `ghidra_*` installations. All candidates must be existing non-symlink files under existing non-symlink roots. Ghidra roots must contain `Ghidra/application.properties`. Never walk arbitrary disk roots recursively; never trust `python` on PATH or `PatchTrace.exe` as an analysis interpreter.

A Ghidra candidate directory can be registered directly by explicit env, or discovered as a child of a searched root. The routine must not mutate environment variables or user's files. It must remain usable without Qt and must accept injected environments and roots for deterministic tests.

## Desktop integration

Setup first checks the persisted path in QSettings. For each empty field, populate it only if discovery yields **exactly one** valid candidate. Existing manually configured paths are not replaced. Multiple or missing candidates are listed in plain-text diagnostics with instruction to choose using existing Browse controls. A **Find existing installations** button rescans on demand. Setup's existing independent **Diagnose dependencies** action is still required for metadata validation and never claims a complete Ghidriff comparison has been performed.

No automatic network, auto-install, or executable launch should occur as a side effect of displaying Setup. Selecting a candidate is not a compatibility guarantee: actual `BackendConfig` and `diagnose` validate paths and runtime readiness before comparison.

## Tests

- Fake dedicated venv and fake Ghidra home are detected with an injected environment.
- Alternate installs, spaces, Unicode and duplicates are handled without recursion.
- Nonexistent files, unrelated python binaries and symlink directories are ignored.
- UI prefill preserves manually selected paths and does not silently pick one of multiple candidates.
- Existing Windows, Linux, Qt, Ruff, PyInstaller and native Ghidriff jobs remain passing.

## Bundle runtime policy (consumer side)

`tools/build_backend_bundle.py` writes `payload/config/runtime-policy.json` into a bundle. In bundle mode the app reads it and applies exactly one value from it, the analysis timeout. Nothing in the file is ever added to an argument list or environment.

- Location: `<bundle root>/payload/config/runtime-policy.json`. No file means no policy: the timeout default stays 3600 s.
- Trust boundary: the file and the `payload` and `config` folders must not be links or junctions; the file must be a regular file of at most 4096 bytes; UTF-8 JSON object; duplicate keys and nonfinite numbers are rejected.
- Exact key set: `schema` = `patchtrace-runtime-policy/1`; `ghidriff_args` = `["--no-symbols"]`; `symbol_servers` = `"disabled"`; `analysis_timeout_s` = integer (not a boolean) from 10 to 86400; `timeout_enforced_by` = `"process"`. A different value means a policy this app cannot honour.
- Precedence: a `BackendConfig.timeout_seconds` that the caller set (any integer, including 3600) wins. `None` (the default, "not chosen") takes the bundle policy, or 3600 without one. `patchtrace backend selftest` passes `None` when `--timeout` is omitted. The desktop passes `None` while no usable `backend/timeout` is saved. Setup shows that as `Automatic`, and saving Setup in that state removes any primary `backend/timeout` key (or stores `'auto'` in the primary store if a fallback QSettings scope still supplies a usable timeout, so explicit `Automatic` persists without disabling unrelated fallbacks). A value that an older version saved with Setup, 3600 included, counts as chosen until the user picks `Automatic`.
- Failure: a present but unacceptable file is never silently ignored. `bundle_backend_kwargs` still returns bundle mode (it must not fall back to a non-isolated configuration) and records `PT-BUNDLE-MANIFEST: runtime-policy.json ...`, which configuration validation reports, so diagnose shows it and a comparison refuses to start.
- Unusable bundle (2026-12-30): when `find_bundled_runtime` refuses the folder (damaged or missing manifest, linked `backend`), and at least one runtime path is saved and every saved one lies inside `<exe dir>/backend` (as written or resolved), the desktop configuration stays in bundle mode with the restricted environment and carries the `PT-BUNDLE-*` line. Diagnose shows it and a comparison refuses to start. Other configurations are returned unchanged; the next point says what is still checked for them.
- Which starts are checked (2026-12-30): `runtime_discovery.check_used_bundle` decides whether a child would get a part of the bundle next to the executable. It would when a runtime path that it is given (the Python program, the Ghidra folder, the private Java home) lies inside `<exe dir>/backend`, as written or resolved, for example the bundled Python with another Ghidra. It would also when the Java that the child finds in its own environment lies there: `<home>/bin/java` of `JAVA_HOME_OVERRIDE`, `JAVA_HOME` or `JDK_HOME`, when that file exists, and the first `java` on `PATH`. The environment is the one that the child gets: with a private Java home, `JAVA_HOME` and the first `java` on `PATH` are those of that home. Then the whole bundle is checked, not only the part in use, and nothing is started when the check fails. When only the environment leads to the bundle, the `PT-BUNDLE-*` line names the variable. When a path points into a `backend` folder that is gone, the check fails with `PT-BUNDLE-MISSING`. A configuration without any path starts nothing; when an unusable bundle is the reason, the check gives its line.
- Where the check stands (2026-12-30): `require_bundle_ok` (for a backend configuration) right before a comparison of the desktop, `compare` and `series create --run` and before the decompile of a Unified run; `check_configured_bundle` in Diagnose; `check_bundle` in `backend selftest` and `backend diagnose`, for the bundle they name; `require_paths_ok` (for plain paths) before `intel-tools run --capa-backend ghidra` gives `--ghidra-dir` and `--java-home` to capa (`three-tool-evidence-adapters.md` T4).
- Command line (2026-12-30): `compare`, `series create --run` and `unified run` pass `--python` and `--ghidra-dir` through `bundle_config`. When both are the bundle's own paths, the run uses the isolated bundle mode with the bundled Java, as in the window. These verbs have no flag for Java: with other paths it comes from the environment, and the check above looks at it. A damaged bundle is not started: `compare` exits 2 with the `PT-BUNDLE-*` line and records no run; `series create --run` gives the line as the warning of every pair it would have run (exit 3) and records no run; for `unified run` see below.
- A relative `PATCHTRACE_BUNDLE_DIR` or `--bundle-dir` is read against the current folder; the paths of the bundle are absolute from there on (2026-12-30).
- Limit: only the bundle next to the executable is checked (in `PATCHTRACE_BUNDLE_DIR` when PatchTrace is not a packaged executable; in the folder of `--bundle-dir` for `patchtrace backend`), and by the fast check: names, types and sizes, no hashes. A file changed without a change of its size passes. A change after the check and before or during the run is not seen. Not checked:
  - a runtime in any other folder, a copy of a bundle and a per-user installed runtime included; it is started as it is;
  - a program outside the bundle that itself starts files of the bundle: a wrapper script, a virtual environment made from the bundled Python whose `python.exe` is a launcher, or a Ghidra whose `support/launch.properties` names the Java of the bundle. PatchTrace looks at the path it is given and at links, not into such files;
  - capa, FLOSS, Detect It Easy, BinDiff and rz-diff themselves, which are not part of the bundle, and the workers that PatchTrace starts with its own interpreter;
  - the developer scripts under `tools/` that call `run_comparison` directly.
- Unified run (2026-12-30): only its decompile stage starts the bundled Python and Ghidra. Right before that start it makes the same fast check as a comparison. When the check fails, nothing of the bundle is started, the stage is `skipped` with the `PT-BUNDLE-*` code as its reason, and the run keeps the rest of its result and shows the line (`unified-engine/05-fusion-and-noise.md` s5). A run that decompiles nothing makes no check. In bundle mode a Ghidra path with fewer than three folders above it has no bundle root: the check fails with `PT-BUNDLE-MISSING`.

## Dependency diagnosis: Java version and probe timeouts

- The required Java is JDK 21 or newer: `tools/backend_pin.json` `jdk_decision.selected` is `21` (25 is the recorded fallback and is what the live backend workflow runs). `tools/` is not shipped, so the app holds the same number as a constant and a test keeps them equal.
- Diagnose runs `java -version` as an argument array with the same restricted child environment as a comparison, bounded output, 15 s and one retry of 30 s for a timeout. Legacy `1.x` version strings count as major `x`.
- When the fast check of a bundled runtime that the configuration would use fails, Diagnose shows the `PT-BUNDLE-*` line, starts neither Python nor Java, and says that Python, ghidriff and Java were not checked (2026-12-30). A bundle without its Python, Ghidra, Java, manifest or whole folder gives these two lines too, in place of the plain configuration errors ("select an external Python"), so Diagnose and a comparison name the same reason. The plain errors stay when no path of the configuration and no Java of its environment lies in the bundle, or when the bundle passes the check.
- Outcomes are distinct: version accepted; too old (`PT-BACKEND`); timed out (`PT-BACKEND`, says timed out); the command failed or printed no recognizable version (`PT-BACKEND`); Java not found (unchanged).
- The Python dependency probe reports a timeout as a timeout, not as a bad interpreter.
- Tests use fake scripts and synthetic bundles only; no real Java, Ghidra or target binary is run.

## Future provisioning

A checksum-verified portable offline runtime pack and user-initiated guided installer are separately specified in the runtime reliability audit. Discovery does not perform those operations.
