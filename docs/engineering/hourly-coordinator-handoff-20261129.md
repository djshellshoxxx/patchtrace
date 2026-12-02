# Hourly coordinator: initial trial checkpoint

## Current continuation — 2026-12-02 UTC

Main is `4be765667ba54c3cb9ed9874c6bc5df061ad8742` (#386 research-adapter identity
merged). The separate local `feature/async-raw-paging-20261201` branch incorporates that
main through merge `1862a51c9e44cc3884a01d91699426ca8ecabfc2`. Its tested application
source and test head is `90c65704040e291d4f2c0e1e4338b7609537b931`, complete tree
`8aaa9ed95f0d05e65d81bad988fd6dac62058aeb`; implementation commit is
`648de59a412bd8aa891b200cb7c2a3be0d277447`. This branch is local at this
checkpoint and has not been published or merged.

SPEC-26-B fixed-offset Hex/Binary/Base64 page reads now use one coalescing TaskRunner
lane after artifact inspection. The GUI clears old byte/copy eligibility while a page
is pending; only exact-context results may display. Rapid changes coalesce on one
thread. Paired physical-window alignment remains separate. Thrown worker failures
can retry the same selection;
an artifact-byte failure returned by the verified reader stays unavailable until
inspection or context changes. Modified paths: `src/patchtrace/ui_raw_paging.py`,
`src/patchtrace/ui.py`, `docs/specs/byte-representations.md`,
`docs/specs/REGISTRY.md`, `docs/modules.md`, `tests/test_ui_raw_paging.py`,
`tests/test_ui_raw_alignment.py`. The two changed
existing assertions still verify their original bytes after waiting for the worker.

Combined-main verification: 235 affected offscreen Qt/representation/GUI task cases
passed in 37.34 s; `python -m ruff check src tests tools`, `git diff --check` and
`python -m pip check` passed. Python 3.12 project/dev/search/rules and locked site
dependencies were installed locally. One full `QT_QPA_PLATFORM=offscreen python -m
pytest -q` run was intentionally interrupted at about 1% to preserve the reviewed
slice promptly; it has no aggregate verdict. No hosted Linux/Windows, native,
frozen-package, artifact-consumer or manual accessibility acceptance is claimed.

At the last live read, #387 is open at `f63ccc2bc774d3ad5b0f739277983990f1127120`
and #388 at `3f1941e0701cd7108afde9c8dbee618dcc5cde78`; both are separate and
unmerged. Recheck their heads, owners and CI before acting. #375/#379 training and
package scopes remain held by their recorded gates. Do not repeat this paging slice
or reopen obsolete radiff2-adapter work (SPEC-31 D-26).

**Successor prompt:** In `djshellshoxxx/patchtrace`, refresh main, this branch and
all active PR heads/ownership. Continue existing `feature/async-raw-paging-20261201`
from tested source `90c65704040e291d4f2c0e1e4338b7609537b931`; review only the
seven paths above against main and run `QT_QPA_PLATFORM=offscreen python -m pytest -q`
plus `python -m ruff check src tests tools`. Verify current-head hosted Linux/Windows
QA, Qt, applicable native/package and artifact consumers; fix genuine failures on
this branch without weakening tests. After all applicable jobs are green and no
blocker remains, merge through REST with an exact head-SHA guard and both
`[no release] [no deploy]` markers in the actual merge title and body. Verify main
ancestry/tree and publication suppression, then update this handoff with exact
results and choose the next independent approved milestone. Do not overlap #387 or
#388 ownership or claim full/release qualification from affected tests alone.

Run ID: `patchtrace-hourly-trial-20261129-0718Z`.
Baseline main: `609be82437883ef5116c8f9b48f1b2184a1bcb00`.
This is a dated evidence checkpoint, not an indefinite ownership lock. The live
successor PR and PR #311 continuation note record current ownership and release.

## Completed work to reuse

- Closed #324–#338 and #342–#344 after proving each live head is an ancestor of
  merged #349 and main. Closed #281, #283 and #323 after complete-proposal
  retention/supersession review. Original descriptions and branches are retained.
- Checked all 63 subsequently open PR heads for ancestry; none is an ancestor
  of baseline main. Compared all changed-file metadata for eleven proposals and
  100 of 124 paths for #224. This does not establish complete semantic coverage.
  The [machine-readable checkpoint](evidence/hourly-coordinator-20261129/checkpoint.json)
  retains exact heads, closure receipts, coverage limits and selective recheck rules.
- Qualified #376's actual CI source `1774de3cba597e39603056da6829bdf8e90c6e75`,
  whose tree equals head `a815c100d584f17559ef756a821ac3d4eb8f1d39`.
  Inspected 18 executed jobs and ten artifacts; full Linux/Windows QA and package
  receipts are linked in its PR body. Passed 39 additional local desktop controls.
  Reuse unchanged source/job/artifact receipts rather than redownloading packages.
- Recovered only #311's child-environment default/spec/regression slice onto
  current main and completed independent source review. Added the missing H7
  Linux and authored-child acceptance workflow coverage with separate review.
  [Recovery record](primary-environment-recovery-20261129.md) contains exact
  implementation/review identities, actual local tests and remaining gates.

## Next actions

1. Find the existing `integration/primary-environment-defaults-20261129`
   successor PR. Inspect its actual current head, main/base, automatic full QA,
   native Windows/Linux, authored sentinel, raw-cache and package results. Repair
   concrete failures on that same branch. Do not create another replacement.
2. Before integration, inspect all applicable jobs/artifacts and bind qualification
   to the actual combined tree. Use expected-head REST merge only after required
   gates pass; include `[no release] [no deploy]` in both merge title and body.
   Reconcile donor #311 after verifying retained scope on main. Keep donor refs.
3. Respect the separately recorded foreground #376/#378/#379 integration owner.
   Its workspace being absent here does not establish release. One bounded fresh
   ownership check per run is sufficient while evidence is unchanged. Continue
   disjoint work. The #379 hosted `train=true` path remains unverified.
4. Continue incremental semantic consolidation from the coverage checkpoint.
   #341's current source/test/spec appears recovered; verify its generation-30
   history-bundle evidence and disposition of excluded roll-up edits before any
   closure. Check its live PR note for a later completed disposition first.

## Execution observations

The current trial could clone and prepare isolated source-bound Python/Qt
environments. Earlier execution outages are historical observations, not a reason
to skip a fresh capability check. Native Git push lacked credentials; connected
Git object publication is usable and must preserve the exact reviewed tree.

One hourly coordinator replaces two overlapping schedules. It should resume
verified work, use actual available worker capacity, and checkpoint before the
next invocation. The initial trial has already run; do not recreate it or repeat
an unchanged complete branch census. Future runtime/tool availability must be
checked on each invocation. Never claim unlimited execution or that workers live
beyond their actual session.
