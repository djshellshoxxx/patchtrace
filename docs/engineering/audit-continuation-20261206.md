# PatchTrace audit and unfinished-feature continuation — December 6, 2026

**Status: scoped repairs implemented and independently reviewed on existing draft PR #312; full qualification remains open.** Four agents divided repository/CI review, feature and resource-lifecycle work, coordination and workflow review, and integration. Independent reviewers examined the other workers' changes. This iteration creates no branch or PR and authorizes no release or deployment.

## Evidence baseline and consolidation

The audit observed main at [`2ba412f485e849dbbb3863a403cbcec013c2e53a`](https://github.com/djshellshoxxx/patchtrace/commit/2ba412f485e849dbbb3863a403cbcec013c2e53a). That commit merged [#391](https://github.com/djshellshoxxx/patchtrace/pull/391); its [main QA run](https://github.com/djshellshoxxx/patchtrace/actions/runs/47071300611) and [native Ghidriff run](https://github.com/djshellshoxxx/patchtrace/actions/runs/47071300249) succeeded. Earlier priority PRs [#370](https://github.com/djshellshoxxx/patchtrace/pull/370) and [#376](https://github.com/djshellshoxxx/patchtrace/pull/376) are also merged. Historical descriptions that still call their jobs queued must not cause completed work to be repeated.

The continuation starts from [#312](https://github.com/djshellshoxxx/patchtrace/pull/312) source `3c85b5f657ec07ad18e195cee0398ca1b03e49ca`, tree `2d9ea8b98b2730468e65e3471adfdcdab0dc7203`. Its retained [coordinator handoff](https://github.com/djshellshoxxx/patchtrace/blob/3c85b5f657ec07ad18e195cee0398ca1b03e49ca/docs/engineering/hourly-coordinator-handoff-20261129.md) directs further work on this existing draft while preserving source-specific evidence and holds.

Five complete branch API pages and local Git history agree on **408 remote branch heads**: main, **201 other tips ancestral to main**, and **206 non-ancestral tips**. There are **36 open PRs: 28 draft and eight non-draft**. None of those open PR heads is literally ancestral to main. This is an inventory, not a complete semantic audit of every historical change: cherry-picked or superseded work needs a path-level behavior comparison before a PR can be retired. Preserve refs and unique work. No defensible whole-project completion percentage follows from these counts.

### Non-draft PR gate review

All eight non-draft heads received a fresh metadata and exact-head workflow read. The counts below describe the latest returned PR-event workflows, not every independent acceptance gate. Returned historical base SHAs are retained as evidence and are not proof of current-main composition.

| PR | Successful / failed workflows | Outstanding disposition |
|---|---:|---|
| [#384](https://github.com/djshellshoxxx/patchtrace/pull/384) | 0 / 1 | QA failed. Proposed automatic reviewer configuration names `@acme/maintainers`; its intended team and policy need verification. |
| [#382](https://github.com/djshellshoxxx/patchtrace/pull/382) | 1 / 0 | Proposed auto-merge rule requires `ci/build`, absent from all 16 returned checks and the one returned commit status. No submitted reviews were returned. Reconcile actual required gates and policy before approval. |
| [#379](https://github.com/djshellshoxxx/patchtrace/pull/379) | 5 / 0 | GitHub reports conflicts; the whole-branch hosted training hold remains. |
| [#375](https://github.com/djshellshoxxx/patchtrace/pull/375) | 2 / 0 | GitHub reports conflicts; automatic/skipped training does not satisfy the hosted training contract. |
| [#318](https://github.com/djshellshoxxx/patchtrace/pull/318) | 1 / 3 | QA, corpus and security workflows failed; preserve the whole-branch hold and stacked base. |
| [#316](https://github.com/djshellshoxxx/patchtrace/pull/316) | 7 / 2 | QA and security failed; GitHub reports conflicts. Preserve the donor while comparing individual retained behaviors. |
| [#307](https://github.com/djshellshoxxx/patchtrace/pull/307) | 2 / 1 | QA failed on the retained stacked source; native successes do not supply full acceptance. |
| [#61](https://github.com/djshellshoxxx/patchtrace/pull/61) | 0 / 1 | QA failed; GitHub reports conflicts. Historical skills/spec changes require semantic comparison before consolidation. |

These observations establish no immediately qualified whole-PR merge. Exact heads, workflow links, checks and policy observations are retained in the evidence archive under `root/non-draft-pr-gates.json` and `root/pr382-policy-review.json`.

## Repairs completed in this candidate

### Windows scanner Unicode failure and exact evidence fixtures

Actual [Windows packaging](https://github.com/djshellshoxxx/patchtrace/actions/runs/47054660741/job/144074915240) and [runtime](https://github.com/djshellshoxxx/patchtrace/actions/runs/47054660741/job/144074915262) scan artifacts show `pip inspect` exiting 2 before the product dependency audit: cp1252 cannot encode U+1F44B in package metadata. Both ZIPs' CRCs and recorded process-output hashes were verified. Their context binds to synthetic checkout `1b3e5f03af8bd93563be49f7e865ad18a2be676c`, with the same tree as the original #312 source.

`tools/dependency_security.py` now supplies **`-I -X utf8`** to every controlled Python child, including environment creation, installs, inventory, checks and scanners. Isolated mode ignores inherited Python settings, so a workflow-only environment change would not establish this contract. Receipt validation constructs the same exact argv. Binary capture, dependency identities, complete-closure validation, pins, time limits and fail-closed policy remain unchanged.

Two Windows QA failures were fixture defects. The raw-output test now emits explicit bytes, preserving its LF assertions and adding CRLF, NUL and non-UTF-8 bytes. The authored requirements fixture writes canonical UTF-8/LF bytes, matching production; an added negative control still rejects CRLF-reencoded requirements. No production evidence normalization was introduced.

Corrected regression probes against the exact baseline produced **four failures and five passes**, including a real offline `pip inspect` Unicode failure. The final complete scanner module passed **192 tests without skips**. Independent review compared all **36 planned commands**, rejected **63 modified receipt argv**, and confirmed **16 capture/validation/policy functions unchanged by AST**; its 27 focused tests overlap the authored selection. These are local Linux subprocess and authored-metadata controls, not native Windows qualification or a fresh public-advisory audit.

### Project opening releases untransferred resources

The audit found that `ProjectService.open()` could retain its newly opened store when loading, service construction or maintenance failed before a service was returned. The repaired method attempts to close the untransferred store exactly once on failure, including interruption, while preserving the original exception and traceback. If closing also fails, it attempts to attach the existing bounded cleanup diagnostic; cleanup or diagnostic failure cannot replace the primary error. Resources may remain held when closing itself fails. Successful calls retain normal caller ownership; `maintenance=False` still skips maintenance. No new cancellation API or storage schema was introduced.

The completed new regression selection produced **29 failures and four passes before repair**, then **33 passes after repair**. The adjacent selection passed **245 tests including those 33**, covering successful ownership, open/load/maintenance failures, interruptions and cleanup failure. Counts are overlapping, not additive. SPEC-01 documents the ownership contract before implementation.

### Workflow fingerprint and specification registration

Original [Linux QA](https://github.com/djshellshoxxx/patchtrace/actions/runs/47054660787/job/144074917108) recorded two failures: the Sigstore workflow test still expected 26 run scalars, and the dependency-security specification lacked a registry entry. The original [Windows QA](https://github.com/djshellshoxxx/patchtrace/actions/runs/47054660787/job/144074917096) recorded those plus the two fixture failures above.

The reviewed workflow now has **27** run scalars because the existing candidate already added source-bound publication qualification. The repair updates the exact full-workflow fingerprint and its explanatory specification; it retains the narrow normalization of the Sigstore installer line and does not exclude the publication guard from protection. Independent comparison confirms all bytes before the publication job remain identical to the earlier protected workflow and that this iteration changes no workflow bytes. The missing specification registry entry is added. Related tests passed **217 cases**; the independent 137-case selection overlaps them.

## Qualification state

Whole-project Ruff, whitespace and installed-dependency consistency checks passed. Separate temporary-directory schema regeneration produced 72 files, all byte-identical to the repository. The raw evidence retains original hosted failures, the initial authored probe mistake, corrected baseline controls and final results. Local receipt indexes include `scanner/qualification.json`, `scanner-independent/final-review.json`, `project-open/qualification.json` and `coordination_ci/workflow_review.json`; the coordinator preserves them with the final source manifest.

**Full offscreen repository pytest completed with exit 1: 26,891 passed, 172 skipped, four expected failures, one failed, zero errors and 20 warnings; 27,068 cases in 3,056.27 seconds.** The sole failure is `tests/test_network_consent_guard.py::test_a_local_unix_socket_is_not_network`. Its traceback shows `PermissionError: [Errno 1] Operation not permitted` in the stdlib `socket.socket(AF_UNIX)` constructor, before entering `NetworkGuard` or binding a path. Existing QA history records the same isolated stdlib refusal. The test remains enabled and this full run remains failed; applicable qualification in a permitted environment is still required. Skips include unavailable LLVM/Clang, PowerShell, native/platform acceptance and optional build dependencies.

All 5,330 frozen file hashes remained unchanged through the run. The nine reviewed source/test/specification changes match implementation commit [`1ae93877a7ac518f13af27860102a06a4fe7c913`](https://github.com/djshellshoxxx/patchtrace/commit/1ae93877a7ac518f13af27860102a06a4fe7c913), tree `2d6afa4e343269dee7ac25f2a830b2ff5b90d963`. Tests ran on that exact working content while HEAD remained the baseline; later report/history/evidence additions are separately reviewed. The [source manifest](evidence/audit-20261206/source-manifest.json), [qualification record](evidence/audit-20261206/qualification.json), and [raw results archive](evidence/audit-20261206/reviewed-results.zip) bind those boundaries. No focused totals are added to the full-suite total.

The [strict static job](https://github.com/djshellshoxxx/patchtrace/actions/runs/47054660741/job/144074914781) retains **79 blocking detector findings**, independently counted from the downloaded artifact. They are not 79 proven vulnerabilities. The unchanged policy still requires substantive triage and repair; no suppression, allowance or clean scan is inferred from these scoped fixes. Receipt parent-substitution and moved-staging defects remain open, with held #150 lineage separate; a previously rejected substitution must not narrow supported filesystem capabilities.

The team inspected source context for every reported site. The [36 SQL-construction findings](evidence/audit-20261206/static-review-sql.md) use fixed identifier maps, generated placeholders, bound values or constant limits in the inspected paths; no direct user-value interpolation was established by that bounded review. The [19 assertion/exception findings](evidence/audit-20261206/static-review-exceptions.md) include internal invariants and deliberate observer isolation, plus cleanup-diagnostic decisions that need explicit contracts. The [remaining 24 URL, XML, subprocess, staging and literal findings](evidence/audit-20261206/static-review-boundaries.md) have documented context and remaining coverage needs. Priorities are native cleanup failure visibility, subprocess executable/argument admission across callers, and retained parser/network boundary coverage. Source review is not a fresh scan, full exploitability assessment or gate clearance.

The [receipt-ownership handoff](evidence/audit-20261206/receipt-ownership-next.md) identifies `tools/research_qualification/receipt.py::write_receipt` as the affected writer, distinguishes it from the release-gate report writer, and supplies a compatible implementation and acceptance plan. The descriptor-to-path ownership gap is confirmed by source inspection; current race outcomes were not dynamically reproduced in this audit.

Native Windows/full hosted checks, package consumers, manual accessibility, disconnected non-admin runtime, signing/trust and separate **L1/L2/L3 accuracy acceptance** remain distinct. A local green test does not establish any of those gates. Production singleton quarantine and whole #318/#320 holds are preserved.

## Next unfinished work, in priority order

| Lane | Evidence and next action |
|---|---|
| #312 qualification | Verify actual published-head hosted checks and retain the local AF_UNIX failure. Continue security and receipt ownership work without weakening policy. Keep draft until every applicable blocker clears. |
| [#168 native research](https://github.com/djshellshoxxx/patchtrace/pull/168) | Current recorded source `c1b2dbf1` has successful native/research workflows but failed QA. Its Windows raw-page test waited for inspection before asynchronous page publication. Refresh the recorded repair and ownership before completing the bounded regression; preserve independent producer and runtime acceptance. |
| [#375](https://github.com/djshellshoxxx/patchtrace/pull/375) / [#379](https://github.com/djshellshoxxx/patchtrace/pull/379) training | Retained records require the explicitly authorized unlocked `smoke` / `rz-diff` / `train=true` journey, two shards, seed 1, and a verified training report. Recheck exact source, authorization consumption and available capability before any invocation. Historical capability statements are not fresh checks; automatic/skipped training does not qualify the combined branch. |
| [#320 Tier W](https://github.com/djshellshoxxx/patchtrace/pull/320) | Retained `803eae4f` describes a reviewed local-only 20-path recovery with 406 passes and two native-tool xfails. Preserve draft/whole-branch hold; network acquisition, symbols-visible, native real-input and full acceptance remain unverified. |
| [#385 Mergify reporting](https://github.com/djshellshoxxx/patchtrace/pull/385) | Eight workflows succeeded on `189b9fdf`, but the fresh PR read reports conflicts and the arbitrary Codex per-invocation reporting contract remains held. Resolve the contract and current-main composition without changing authoritative tests or outcomes. |
| CAP-C13-STATE | The [coordination Page](https://chatgpt.com/space/page_6b0fd35f4d18819190f27d0d5353dbe3) records a prepared, unassigned desktop correctness slice. Correct refresh/state semantics require bounded local raw-sidecar reparse with original producer identity on cache hits; preserve persisted evidence and perform no tool execution or network request. A state-label-only repair is insufficient. |
| WB3-STRINGS-COVERAGE | The same Page records a prepared six-module regression plan. #321 `f851d74d` is a scoped donor, not a whole-branch merge instruction. Refresh implementation and ownership before using its prepared acceptance cases. |
| DOC-EXPORT-QUALIFY | The Page records prepared documented-behavior corrections, guarded replacements and six focused modules, with no selected branch or owner. These are planned scopes, not fresh implementation or runtime success; re-read exact guidance and current source before pickup. |

Main's larger [Tier R run](https://github.com/djshellshoxxx/patchtrace/actions/runs/47520837679) also records both 80-case noise shards timing out in `evaluate:rz-diff` after 1,800 seconds. The merger correctly retains two failed cases. Investigate the bounded evaluation workload; passing shorter smoke workflows cannot replace this result or justify changing time limits without diagnosis.

## Concise successor handoff

Refresh main, #312's actual head, ownership and the completed qualification receipt before editing. Reuse these reviewed fixes and evidence; repair only a demonstrated remaining defect on the existing branch with isolated file ownership and an independent reviewer. Publish append-only with the expected previous head when qualified for draft continuation; any later merge requires every applicable test/review gate, REST with an expected-head guard, and **[no release] [no deploy] in both actual merge title and body**. Verify resulting source identity and preserve all held, native, manual and accuracy work as open until separately evidenced.
