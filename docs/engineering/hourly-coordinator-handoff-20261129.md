# Hourly coordinator: initial trial checkpoint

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
