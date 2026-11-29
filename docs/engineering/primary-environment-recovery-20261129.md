# Primary child environment default recovery

## Source and scope

Baseline main: `609be82437883ef5116c8f9b48f1b2184a1bcb00`.
Donor PR #311: `09b032f205f4ffa1838bef56007ebdb7a2308420`, based on
unmerged #307 `58fc130631f602b6e907bb054d30c21d810551d4`.
Only the default-policy, tooltip, specification and regression hunks are recovered.
The old branch and evidence remain preserved; its parent stack is not merged.

## Plan and acceptance

1. Reproduce the inherited-environment default with the donor's authored-sentinel
   tests on unchanged current-main runtime source.
2. Enable the existing allowlist in `BackendConfig` and both absent-setting desktop
   readers. Preserve explicit opt-outs, validated passthrough, bundle enforcement,
   online symbol consent and settings-read purity.
3. Run focused actual-source default/fake-child/UI/probe regressions, neighboring
   backend/runner tests and required Ruff, then obtain independent review.

No analyzed target binary, real credential or live native engine is used locally.
The source-specific native H7 Linux/Windows, raw-cache, sentinel, full hosted QA
and package gates remain required before merge. Fake children do not qualify
native compatibility. Primary memory/output bounds are a separate task.

## Verification

| Check | Actual result | Scope |
| --- | --- | --- |
| Original default controls | 9 failed / 4 passed in 4.45 s | Unchanged current-main runtime with exact donor test file; authored sentinels only |
| Recovered default controls | 13 passed in 3.19 s | Backend default, real fake child, consent, GUI default/read purity and explicit compatibility choices |
| Affected 17-module selection | 359 passed / 3 skipped in 80.61 s | Includes the 13 controls; backend/probes, raw cache, process lifecycle, consent, desktop and tooltips |
| Required Ruff and whitespace | Passed | `python -m ruff check src tests tools` and `git diff --check` |
| Dependency/source binding | Passed | `pip check`, Qt 6.12.0, isolated `python -I` import bound to this checkout |

The three skips are existing Windows-native Job Object/process cleanup and path
controls. They are not credited as passes. The selections overlap and must not be
added. Full hosted/native/package qualification has not been executed for this
recovered source. No generated project/assessment schema is changed.

The existing redaction fixture now explicitly requests external unrestricted
mode, so it still exercises printing and redacting the authored secret values.
The process-tree timeout/cancellation fixture passes only its existing authored
`PT_TEST_BEAT` marker; its process termination and cleanup assertions are unchanged.
The test of legacy unrestricted behavior now selects `restrict_env=False`
explicitly. No production allowlist, validation rule or assertion was relaxed.

## Reproduction and handoff

[Source/evidence manifest](evidence/primary-environment-20261129/source-manifest.json)
records exact runtime/test Git blobs and SHA-256 values, all retained receipt
hashes and the skipped case identities. Original red and final green logs/XML
are preserved there. The [affected command receipt](evidence/primary-environment-20261129/affected-command.json)
records the actual interpreter, checkout, full selector, time and exit code.

The isolated editable environment is
`/workspace/scratch/56b664df01ac/patchtrace-env-defaults-venv`; its import root is
`/workspace/scratch/56b664df01ac/patchtrace-env-defaults/src`. Recreate declared
dependencies and reverify source binding when those scratch paths are unavailable.

At the initial runtime checkpoint, independent review and the missing H7 wiring
were pending. Their completion is recorded below. Current-source full
Linux/Windows QA, packaging and actual H7 native execution remain required before
guarded integration. Preserve the donor's original acceptance limits and the
separate foreground #378/#379 integration ownership.

## Completed runtime review and acceptance wiring

Independent review approved the bounded runtime/spec/test source at local
`665b4c80f20b1993ed3fc9d29747dbd6fd543bfa` (tree
`5d4ddc5fed63111ba6bf30b241bb24cdd3eb17ed`). The reviewer verified all seven
runtime/test blobs and all seven retained receipt hashes, then passed 12 bounded
controls including six authored Python children. The [review snapshot](evidence/primary-environment-20261129/runtime-review/review.md)
preserves the exact disposition, controls and original checkout assumptions.
Its historical script is an evidence snapshot, not an installed project test.

Acceptance author commit `de2be1b50edcb183ee839987defabae69fb1a4a1` adds the
previously missing H7 wiring without changing application runtime source or
`live-unified.yml`. It preserves all five Windows native variants and their
harnesses. The Windows raw-cache leg now runs a real authored-child sentinel
check, then publishes the exact statically analyzed synthetic DLLs with a SHA-256
manifest. Two Linux matrix cases download that same-run, source-named artifact,
verify its bytes, and run the maintained clean-analysis and raw-cache harnesses
with the pinned Ghidra and Temurin 25 configuration.

The sentinel helper invokes the actual default environment builder and process
supervisor. Its positive control proves authored sentinels reach an unrestricted
child; its restricted child must exclude them while retaining required launch
settings. Only named launch settings and authored dummy values enter these
children. Receipts contain booleans and process/platform metadata, not environment
values or raw child output. No target fixture is executed.

The author reported **82 passed / 10 skipped in 2.73 s** for
`test_live_child_env_check`, `test_live_child_env_workflow`,
`test_live_ghidra_archive`, `test_live_cache_diagnostics`, `test_child_env` and
`test_workflows`, using an isolated source-bound interpreter. The skips are the
existing PowerShell archive fixtures because `pwsh` is unavailable locally.
Required Ruff, whitespace, direct probe CLI, new Linux shell syntax and inert
Windows-CRLF manifest interoperability checks passed. These are local wiring and
authored-child controls; they do not qualify native engine compatibility.
This selection overlaps the earlier affected lane and is not an additive total.

Root cherry-picked the acceptance change as `7bd6d013ddb3e28d6e4b78b6cb8a055e04bae4a9`
after its documentation pointer commit. All source, test, tool, workflow and
module-index bytes match the author's frozen commit. Required Ruff, whitespace
and isolated import binding passed again on the composed checkout. The remote
publication identity and actual CI gates are recorded in the successor PR.

Independent acceptance review approved `de2be1b50edcb183ee839987defabae69fb1a4a1`
(tree `39f61d21837b17799fc364b1b745e910e07ec8c3`) with nine passed control
groups including four actual authored probe children. The reviewer verified
five-file byte identity on the composed root checkout, direct isolated CLI
success, rejection of an induced sentinel leak and nonboolean observations,
create-only receipt behavior, and Windows-CRLF manifest interoperability plus
changed-byte rejection. All five original Windows cases and steps remain intact.
The [acceptance review snapshot](evidence/primary-environment-20261129/acceptance-review/review.md)
contains the exact disposition and bounded receipts. No remaining source-review
blocker was found; hosted native and package qualification is still required.
