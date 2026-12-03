# Mergify current-main integration — December 2, 2026 Pacific

UTC execution date: December 3, 2026. Existing draft PR: #385,
`mergify/test-engine-setup`. This continuation resolves integration drift on that
branch. It does not resolve the discretionary Codex reporting contract or
authorize release/deployment.

## Source and bounded plan

The starting PR head is `8f76c525d6ab165ca946ff34d9249552c803d276`, tree
`bbaed0b0d225f6581da729d4553abb0ea81efe40`. Its previous main integration was
`4be765667ba54c3cb9ed9874c6bc5df061ad8742`, also the verified merge base with
current main `fa7d0420538348a512c2c0a00714027250d00f58`.

1. Preserve the existing PR and both histories with an append-only merge.
2. Reconcile the six overlapping paths, preserving current main's provisioning,
   application source and records alongside the existing reporting integration.
3. Reproduce the composed workflow-census mismatch, then correct its expectation
   using the repository's actual command audit helper.
4. Run the affected selection and whole-tree Ruff; obtain an independent
   original-step preservation audit.
5. Publish only after review through a non-force expected-head update. Attribute
   normally triggered hosted checks to the new source and retain the draft hold.

No replacement PR/branch, discretionary test wrapper, runtime dependency change,
manual workflow dispatch or target execution is part of this continuation.

## Integration decisions

The overlapping paths are `.github/workflows/corpus-tier-r.yml`,
`docs/modules.md`, `docs/qa.md`, `tasks/todo.md`,
`tests/test_codex5_command_audit_20261121.py` and `tests/test_tier_r_shard.py`.
Four had textual conflicts. Both sets of historical QA/tracker entries survive;
their original pending or non-green observations are not rewritten.

The Tier R workflow retains main's complete pinned LLVM archive/cache checks,
archive digest and reparse-point refusal, Clang builtin-header validation,
pinned Windows rizin installation and actual toolchain capture. Its original
smoke command, advisory policy, timeout and `windows-toolchain.json` artifact
remain intact. Mergify's existing converter/upload steps, exact Action pin,
job-scoped OIDC and fork/report conditions are retained. Provisioning steps do
not acquire invented test cases.

Both parents independently changed the Tier R command-count expectation from 19
to 22. Main added three provisioning/toolchain commands; the reporting branch
added three converters. The combined source has **25 run scalars, six pip install
invocations and six still-unprotected installs**. Only the run-scalar expectation
changes, from 22 to 25; the strict CODEX-5 dependency-closure expected failure and
all other workflow counts are unchanged. The broader dependency-closure gate
remains open.

## Observed local verification

The pre-fix composed tree was `ea3e88c60b1b494b1915d4e653a03805f0e6746d`.
The one-test census reproduction failed as intended: actual `(25, 6, 6)` versus
expected `(22, 6, 6)`, with the other 20 workflow entries identical. This was an
executed regression, not an inferred failure.

The corrected executable/test source tree was
`3785aa88a9267a5a7e496b5d12cd93f7c1a85356`. On that source:

- Four affected modules: **172 passed, one existing strict expected failure,
  24 subtests passed, zero unexpected failures**; pytest time 2.74 seconds.
- Whole-tree `python -m ruff check src tests tools`: passed.
- `git diff --cached --check`: passed.
- Declared development dependency consistency and offscreen Qt initialization:
  passed after environment recovery.

The affected selection was:

```sh
QT_QPA_PLATFORM=offscreen python -m pytest -q \
  tests/test_codex5_command_audit_20261121.py \
  tests/test_tier_r_shard.py \
  tests/test_tier_r_windows_dependencies.py \
  tests/test_mergify_junit.py
```

Raw commands, source-tree identities, exit codes, logs and JUnit are retained in
[`evidence/mergify-main-sync-20261203/`](evidence/mergify-main-sync-20261203/).
These are affected-source results, not a full application or native/Windows
qualification. The final record-bearing source adds documentation/evidence;
published identity and tree equality are recorded in the PR continuation.

The host became unavailable after conflict resolution and before this test
sequence. The checkout survived, but temporary environments did not. Declared
dependencies were rebuilt and verified before the recorded tests. No interrupted
or unexecuted test is counted as a pass. The independent #391 qualification was
not duplicated or claimed by this continuation.

## Independent preservation review

The independent parsed comparison against exact main `fa7d0420` covers all 21
workflow files. It retains **50 original job definitions and 405 original
steps**, with no differences beyond the reviewed reporting allowances. Nineteen
workflow files add 69 reporting steps: 28 converters and 41 uploaders across 36
jobs, plus 58 stable IDs and eight JUnit-only environment additions. The source
audit distinguishes these additions from original execution and outcome policy.

Main's complete Windows LLVM/cache/rizin/toolchain mappings, Windows environment
and toolchain artifact are identical. `codex-cloud.yml` and the Qt pytest wrapper
are byte-identical to main; the scoring job's original `actions: read` permission
survives. The audit's workflow source fingerprint is
`a1cdd2121c9863e358c709e22cd3af3cf9fb1160bc47bdf5e061b99cdcbbbb86`.
The audit is source-preservation evidence; it does not execute native tooling or
establish receipt at Mergify.

## Prior hosted receipts and current limits

All eight PR-triggered workflows for predecessor head `8f76c525` completed
successfully. In [QA run 46815921439](https://github.com/djshellshoxxx/patchtrace/actions/runs/46815921439),
the inspected logs show 11 successful jobs and two skipped release jobs. Linux
full QA reports 26,210 passed / 56 skipped / four xfailed; Windows reports 26,068
passed / 199 skipped / three xfailed; each has 24 subtests passed. Actual logs
contain 15 explicit Mergify upload receipts across those 11 jobs. The two Linux
reporters in [native run 46815921471](https://github.com/djshellshoxxx/patchtrace/actions/runs/46815921471)
add two directly inspected receipts; that native run has seven successful jobs.

Every inspected log checked out synthetic merge
`154ca258c4c4a75c77a58b96cfe501e285e65312`, combining `8f76c525` with `4be76566`.
Those results qualify the previous combined source only. They are not current
main-integration acceptance and must not be transferred onto the new head.

## Remaining gates and successor

- Refresh exact published head/main and current ownership before further edits.
- Qualify the new record-bearing source with its actual Linux/Windows, Qt,
  native/package and independent artifact-consumer jobs. Inspect original test
  outcomes and real Mergify upload receipts; a green job alone is not a receipt.
- Preserve the explicit Codex Cloud hold: arbitrary future test invocations lack
  an enforceable per-invocation structured-result contract. Free text or an action
  exit code cannot establish all test results. No exclusion is approved, no
  discretionary command behavior is changed, and PR #385 remains draft.
- Reuse this implementation and evidence. Repair only demonstrated new failures
  on this existing branch; do not replay prior deterministic repairs or create a
  replacement candidate. Merge only after all applicable gates and the reporting
  contract are resolved, using the freshly expected head.

[no release] [no deploy]
