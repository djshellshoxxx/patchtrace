# Independent review — primary environment default recovery

**Disposition: approve the bounded source change at the exact commit below. Merge remains blocked on the recorded exact-candidate hosted/native/package gates.** No blocking source-correctness or test-weakening finding was identified.

| Identity | Reviewed value |
| --- | --- |
| Candidate commit | `665b4c80f20b1993ed3fc9d29747dbd6fd543bfa` |
| Complete tree | `5d4ddc5fed63111ba6bf30b241bb24cdd3eb17ed` |
| Sole parent / reviewed base | `609be82437883ef5116c8f9b48f1b2184a1bcb00` |
| Donor #311 | `09b032f205f4ffa1838bef56007ebdb7a2308420` |
| Unmerged donor base #307 | `58fc130631f602b6e907bb054d30c21d810551d4` |
| Checkout | `/workspace/scratch/56b664df01ac/patchtrace-env-defaults` |

The candidate was clean before and after independent controls. The final diff contains three production files, four regression files, three spec amendments, one engineering record and eight evidence files. Its sole parent is the requested main baseline; the donor parent stack was not imported.

## Standards

**No blocking finding.** Reviewed `AGENTS.md`, relevant `docs/modules.md` entries, project configuration and the changed code. The existing environment policy remains in `backend.py`; the UI changes only defaults and explanatory text. No schema, provider, allowlist, validation or process-supervision implementation changed. The amendments and engineering record preserve the repository's distinction between fake-child tests and native compatibility evidence.

The redaction fixture now deliberately selects `restrict_env=False`; its positive assertion that every authored secret reached the child, and its checks of all redacted output surfaces, remain intact. The unified timeout/cancellation fixture adds only its existing `PT_TEST_BEAT` name to passthrough; timeout, cancellation, cleanup and proof that the grandchild started and stopped remain unchanged. The historical inheritance test now explicitly selects the compatibility option. These adaptations do not weaken the tested invariants.

## Specification

**No blocking implementation finding.** Reviewed the H7 section and November 29 amendment in `docs/specs/enrichment-hardening-backlog.md`, plus the app-settings, network-egress and relevant bundle specifications.

`BackendConfig` and both absent-setting desktop readers now default to restriction. Explicit saved `False`, direct configuration, validated named passthrough and the external `PATCHTRACE_CHILD_ENV=inherit` choice retain their meaning. Bundle mode continues to force restriction despite either inheritance switch. The unchanged builder supplies automatic proxy/CA inheritance only for online symbol mode. Default reads introduce no settings migration. The implementation reuses the existing shared environment call paths for primary analysis, dependency/JVM probes and unified extraction.

Every added/removed line in the six modified runtime/existing-test files matches the donor hunks. The new 122-line default test file is byte-identical to the donor. This comparison ignores hunk offsets, retaining modern main's surrounding UI and tooltip changes.

## Actual verification

- Independently verified all seven runtime/test Git blobs and SHA-256 values against the committed manifest, plus all seven retained evidence-file hashes and sizes.
- Independently parsed the retained JUnit receipts: baseline controls **9 failed / 4 passed**; recovered controls **13 passed**; affected selection **359 passed / 3 skipped**. These are inspected implementation results, not rerun claims. The 13 controls are included in the affected selection and are not additive.
- Independently passed **12 bounded review controls**, including **six actual authored Python children**. They checked dependency/JVM probe environment propagation for off/local/online modes, four combinations of bundle restriction/override, and selected-name passthrough. The production environment construction and process runner were used; engine output and executable selection were replaced with authored dummy behavior. No Java, Ghidriff, analyzed binary or real credential was executed or supplied.
- Verified isolated import binding to this checkout with `/workspace/scratch/56b664df01ac/patchtrace-env-defaults-venv/bin/python -I`.
- Independently passed `git diff --check 609be82437883ef5116c8f9b48f1b2184a1bcb00...HEAD`.
- The implementation's retained record reports required Ruff and dependency checks passed. The independent review did not duplicate the 17-module selection or a broad suite.

Reproduction command: `/workspace/scratch/56b664df01ac/patchtrace-env-defaults-venv/bin/python -I /workspace/scratch/56b664df01ac/environment-default-review/independent_controls.py`.

Machine-readable observations: `independent-controls.json`. Reproducible bounded controls: `independent_controls.py`.

## Remaining integration and release gates

1. Full hosted Linux/Windows QA on this candidate, including the three existing Windows-only controls that were skipped locally.
2. H7 native Linux and Windows primary-engine qualification on the actual candidate, including the required native raw-cache hit and authored secret/injection sentinel evidence.
3. Exact-source package qualification. Windows packaging must run on Windows; this review provides no package or release acceptance.

The existing `.github/workflows/live-backend.yml` includes Windows analysis and `raw-cache-hit` variants, but contains no authored H7 sentinel step. Its ordinary workflow badge alone cannot establish all H7 obligations, particularly Linux qualification and the sentinel receipt. The new specs explicitly retain these requirements before merge. Environment minimization is not a network sandbox, native engine compatibility, or proof of native memory/output bounds.

**Summary by axis:** Standards: 0 blocking findings. Specification implementation: 0 blocking findings. Qualification gates remain open and block guarded integration until evidence is obtained. Any source change requires rebinding this review to the new commit/tree.
