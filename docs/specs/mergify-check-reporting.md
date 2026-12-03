# Mergify reporting for existing CI checks

## Scope

The owner requested Test Engine results from every CI test job without changing
the selected tests, test commands, runtime versions, or authoritative job
outcomes. Pytest sessions use their built-in JUnit output and a post-test upload.
The native pytest client also applies remote quarantine and test-skip policies;
that would change the owner's required test selection or authoritative outcomes.
JUnit reporting therefore takes precedence over the setup skill's default
native-client recommendation. Existing test commands stay identical; an
environment-only `PYTEST_ADDOPTS=--junitxml=...` supplies a report only where the
original command did not already request one. Original failing test steps remain
failed regardless of subsequent Mergify policy. No native test client is loaded.

This contract also covers the existing Python and PowerShell acceptance,
import, corpus, benchmark-gate, and fuzz commands that do not expose individual
pytest cases.

`tools/ci/mergify_junit.py` converts observations from those commands into JUnit.
It never runs a check, changes a test's result, imports application modules, or
uploads data. Each JUnit case represents **one original CI check step**, not an
individual fuzz input, assertion, binary, function, or accuracy measurement.
Original command output and existing evidence artifacts remain authoritative.

## Input and result contract

The workflow supplies a fixed suite label through `MERGIFY_CHECK_SUITE` and a
JSON array through `MERGIFY_CHECKS`. An entry contains `name` and the original
GitHub step `outcome`. Optional `evidence` has an exact
repository-relative `path` and a supported `kind`:

- `status`: top-level `status` from the existing live probes or cache check.
- `bundle`: top-level boolean `ok` and `dry_run` from offline bundle acceptance.
- `tier-r`: case statuses from the existing shard result.
- `bench`: the existing benchmark gate's `verdict`.
- `live-pairs`: an existing nonempty `pairs` array, with nonempty result rows.
- `scorerun`: exact `rq-scorerun/1`, layer L3, and `rows[].verdict` values
  `PASS`, `FAIL`, `BLOCKED`; the original scorer excludes blocked cases from
  the scored set. Any FAIL fails, otherwise any PASS passes the scored set,
  and an entirely blocked set is skipped. No raw case results are transmitted.

Only fixed labels, aggregate classifications, and fixed explanatory messages go
into the report. Never copy raw logs, evidence contents, command output,
credentials, source code, binary paths, or detailed analysis results into it.
Evidence reads accept regular files only, are bounded, and cannot resolve
outside the checkout. Invalid or excessively nested JSON stays unverified.

An executed original failed step remains a failed coarse case, even if its JSON
looks clean or is missing. Explicitly blocked evidence produces a skipped case;
the original failed process outcome still accompanies the upload. A successful
step with blocked, incomplete, invalid, missing, or contradictory failure
evidence becomes skipped/unverified, never a claimed pass. Existing job-level
advisory behavior remains a workflow policy; no original test failure is
suppressed and no per-test quarantine is enabled.

Unexecuted steps never read stale evidence. When all selected checks are skipped,
cancelled, or absent, no report is uploaded and any prior generated report is
removed. If some checks executed, the report retains skipped siblings. The
adapter writes `has_report` and aggregate effective `outcome` to `GITHUB_OUTPUT`.
It reports conversion success independently of test success: original check
steps still determine the job result.

## Workflow integration

Keep every original `run`, `if`, `continue-on-error`, runtime, matrix, timeout,
artifact, and job name unchanged. Add stable IDs to selected checks, job-scoped
`permissions: {contents: read, id-token: write}`, and additive report/upload
steps. Reporting runs on `(success() || failure())`, after the original checks,
and is skipped for pull requests from other repositories. The upload also
requires `has_report` and an existing report file. No token input,
`MERGIFY_TOKEN`, command wrapper, or legacy CLI pin is added. The three native
pytest live-tool workflows already make the Windows test step advisory through
`${{ matrix.advisory }}`. Their corresponding upload step uses exactly the same
expression so a failed JUnit result cannot make that existing advisory job fail.
This preserves the owner's explicit outcome requirement; it is the only
exception to the setup skill's general prohibition on adding
`continue-on-error`. Every original test step retains its existing policy.

The Mergify action is SHA-pinned like the repository's other actions. CLI upload
errors do not replace the supplied test outcome; repository trust configuration
must authorize the job's GitHub ID token. Existing job-level advisory policy
continues to govern the whole job. Matrix identities include OS and distinct
test variants, while shards of the same suite share one identity.

The manual diff-and-score workflow captures the scorer's exit code in its
original `score` step and enforces it with a later failure step. Its one coarse
scoring case uses failure from that original deferred verdict, otherwise the
original score-step outcome. Using the captured-command step alone would falsely
claim success. The case label explicitly states that BLOCKED cases are excluded;
an all-BLOCKED result is skipped and the original nonzero verdict still fails the
job. The score job retains its existing `actions: read` permission for artifact
downloads from the selected run alongside `contents: read` and `id-token: write`.

Reports use `build/mergify/checks.xml`, already excluded by the repository's
`build/` ignore rule. They are generated after the existing test execution;
there is no second test run or additional binary execution.

## Covered custom checks

- Nightly BinExport and parser fuzz loops.
- Optional dependency import assertion.
- Native backend reproduction, cache identity, static fixture acceptance,
  Windows and Linux H7 child-environment checks, and the Linux same-run fixture
  byte check. Both existing Linux native variants receive their own coarse
  outcome reports; the original native checks and job dependencies remain
  authoritative.
- Live rz-diff and unified extraction assertions.
- Live NVD/MSRC, KEV, and KB correlator probes.
- Packaged offline acceptance and extracted/installed executable checks.
- Build commands that also run packaged self-tests and frozen CLI smoke checks;
  their coarse case is explicitly the combined build-and-embedded-check outcome.
- Tier R shard execution and merge/determinism integrity checks.
- Unified live pair and mutant comparisons.
- Unified benchmark gates, which can fail on correctness/performance verdicts.
- Manual L3 expected-function, top-k, and no-change scoring assertions; reporting
  does not run additional experiments or expose the underlying research cases.

Pure provisioning, downloading, building, data generation, report assembly, and
release/deployment steps do not acquire invented test cases. The discretionary
Codex task has no predetermined test command or environment and cannot promise
reporting for arbitrary future agent commands. Hosted OIDC acceptance and native
Windows/live-backend execution require actual CI evidence; local converter tests
do not establish those results.

## Authentication and verification

Every reporting job grants `contents: read` and `id-token: write`. The score
job also retains its existing `actions: read` for cross-run artifacts. The
action is `mergifyio/gha-mergify-ci` v33, pinned to
`2b8ec4bcd7ef231030755a0283008321e878fa4b`; its unmodified default installs
Mergify CLI 2026.11.26. No package dependency or existing lockfile changes are
needed. Reusable-workflow callers must grant `id-token: write` themselves;
there is no such caller inside this repository. Fork pull requests keep running
the original tests but do not upload because they cannot use this repository's
OIDC authorization.

An existing Mergify organization trust policy must cover this repository and
the workflows' original events. If no policy covers them, an organization admin
or CI Admin can create a repository-scoped policy after confirming that choice:

```sh
mergify oidc trust-policies create --org djshellshoxxx --name "patchtrace CI" --repository patchtrace
```

Test Engine must also be enabled for the repository. Neither that dashboard
state nor a trust policy is implied by repository configuration. Verify results
against the exact pull-request head with `mergify tests runs --sha <head> --json`
or the actual upload logs. A green job alone does not prove receipt: rejected
authorization and transient upload failures are reported separately by the CLI.

The post-test design follows the published
[CLI JUnit behavior](https://github.com/Mergifyio/mergify-cli/blob/3ec032258b5d20fc79fab77c8b4dbfe98d72284b/skills/mergify-ci/SKILL.md)
and the [pinned action](https://github.com/Mergifyio/gha-mergify-ci/blob/2b8ec4bcd7ef231030755a0283008321e878fa4b/action.yml).
The inspected [pytest client 2026.12.1](https://pypi.org/project/pytest-mergify/2026.12.1/)
loads remote test policies before tests execute; it was evaluated locally but is
not installed by this integration.

## Verification

Use authored result fixtures to check pass/failure/blocked precedence,
partial and entirely skipped jobs, invalid/missing evidence, empty results,
path confinement, bounded reads, XML escaping, stale report removal, and absence
of raw evidence in the serialized report. Compare workflow mappings to the
pre-change source to prove original execution semantics stayed intact.

Existing workflow contract tests must recognize only the exact reviewed
reporting Action pin and trusted step-outcome expressions. Their checks for
original triggers, test commands, and untrusted event data remain in force.
Where a test freezes complete workflow bytes, review the additive reporting
diff and freeze the resulting complete source; retain its separate installer
and dependency assertions.
