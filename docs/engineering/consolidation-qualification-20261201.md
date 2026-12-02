# Consolidation qualification and integration — December 1, 2026

[PR #380](https://github.com/djshellshoxxx/patchtrace/pull/380) is merged after
22 substantive, source-bound PR jobs completed successfully and their applicable
logs and artifacts were verified. The guarded REST merge occurred at
**2026-12-01 13:37:13 UTC**. This dated record adds the final outcome to the
[earlier source checkpoint](consolidation-20261201.md); earlier pending statuses
and original failed evidence retain their source-specific meaning.

## Actual source and merge proof

| Identity | Exact value |
| --- | --- |
| Published PR head | `4901acb9acb33a31f31459bb7493b90be4af907a` |
| Reviewed local equivalent | `13c550a55277b863e9a0388c2b6ef3b711ec25c5` |
| Hosted checkout | `367b6c123e6497d6f4d269d660b7be53b357c1a4` |
| Actual main merge | `ccf5c370f35f44c1951b5c1b74912434a208c8ed` |
| Shared complete tree | `994b3a993f6c041ed656d108807d3084ce34eb5c` |
| Merge parents | `9cb7eff21aaf8fc2aca5cf9899a9ce693593f49f`, `4901acb9acb33a31f31459bb7493b90be4af907a` |

The actual merge title **and** body retain `[no release] [no deploy]`. The current
main ref, complete tree, ordered parents and PR merged state were independently
re-read. Post-merge push executions are separate from the completed PR jobs; this
record does not infer their final results or authorize a release/deployment.

## Qualified hosted execution

All four observed workflow runs are attempt 1. The 22 unique substantive jobs
cover full Linux/Windows QA, five repeated-Qt jobs, seven native cases, two unified
jobs, two advisory Intel jobs, Linux package production and three independent
package consumers. Windows package production occurs within the Windows full-QA
job and is not counted again.

| Source-bound evidence | Observed outcome and limit |
| --- | --- |
| [Linux full QA](https://github.com/djshellshoxxx/patchtrace/actions/runs/46630940389/job/142584982982) | 26,016 passed, 56 skipped, 4 xfailed; zero failures/errors; all 26,076 cases accounted for |
| [Windows full QA/package producer](https://github.com/djshellshoxxx/patchtrace/actions/runs/46630940389/job/142584983401) | 25,875 passed, 198 skipped, 3 xfailed; zero failures/errors; all 26,076 cases accounted for |
| Linux repeated Qt | Four shards, 2,268 cases × 20 repetitions: 45,360 passing executions; zero failed/errored/skipped/xfail/xpass cases |
| Windows repeated Qt | 2,268 cases × 5 repetitions: 11,340 passing executions; zero failed/errored/skipped/xfail/xpass cases |
| [Native workflow](https://github.com/djshellshoxxx/patchtrace/actions/runs/46630940312) | All seven source-specific job contracts verified, including the expected upstream plain-Ghidriff failure reproduction; this is not seven successful analysis runs |
| [Unified workflow](https://github.com/djshellshoxxx/patchtrace/actions/runs/46630940428) | Windows 90 and Linux 92 checks passed, zero failed/skipped; fixture and result identities verified within retained evidence limits |
| [Intel workflow](https://github.com/djshellshoxxx/patchtrace/actions/runs/46630940304) | Linux 4 passed; Windows 3 passed and 1 skipped. Tool/provision statuses are unmocked; Windows FLOSS offline remains blocked because `unshare -rn` is unavailable |
| Package producers and independent consumers | Windows and Linux artifacts, source identity, inventory and applicable hashes/CRC verified. Frozen smoke records contain 66 passing outcomes, including all 32 CLI help commands; applicable platform self-tests passed |

These overlapping selections and repeated executions are not an additive unique
case total. Native cache diagnostic archives omit raw output/full match records,
so their reported raw-output hashes cannot be independently recomputed from the
archive. Complete unified IR/GZF bytes are absent. Loaded analysis JVM identity
remains unverified. Windows long-path smoke met the permitted actionable-error
outcome; no separate long-path ranking-equality pass is claimed. Package consumer
dependency results do not establish universal dependency closure.

## Preserved local failure and controlled recovery

The original full local run used local source `13c550a5` / tree `994b3a99` and
collected **26,076 cases**. Its actual outcome remains **62 failed, 25,849 passed
calls, 161 skipped, 4 xfailed and 3 teardown errors**, in 3,380.10 seconds. JUnit
has 25,846 wholly passing records because three passing bodies later errored in
teardown; these are not extra collected cases.

The 62 failures were 58 research path-confinement refusals, one live-probe output-
confinement refusal, one Rules Git-ancestor refusal, one KEV timing miss and one
host AF_UNIX capability denial. The three teardown errors arose from the custom
`failed` temporary-retention policy interacting with adversarial filesystem
patches. Original logs, JUnit, collection/outcome, failed-node list and supporting
harness/retention diagnostics are preserved without changing their outcomes.

All **65 unique affected cases** were rerun unchanged with a short consistent
`/tmp` root and normal `all` retention: **64 passed, one failed, zero errors or
skips**. The remaining failure is host `EPERM` during `socket.socket(AF_UNIX)`
construction, before bind or NetworkGuard. KEV's unchanged one-second assertion
passed during recovery; the original 1.058-second miss remains recorded. No
application guard, test assertion, budget, skip or host restriction was weakened.

The fresh hosted Linux full JUnit has clean, unskipped passes for every one of
those 65 cases, including AF_UNIX and KEV. This supplies the capability coverage
needed for the published source while preserving the non-green local attempt.
Original 161 skips and four xfails remain separate; the recovery selection is not
itself a full-suite pass.

## Donor and companion disposition

| PR | Exact donor head | Final disposition |
| --- | --- | --- |
| #372 | `72de37b02cf51eb8be8cb4b6281897a827eabf48` | Merged by ancestry, 13:37:15 UTC |
| #373 | `cdf3fe946ec12f9d8c5de98156c35409b92ffc33` | Merged by ancestry, 13:37:15 UTC |
| #374 | `c9e4d7d94600b99eaae9d6df50df87629b43fce3` | Merged by ancestry, 13:37:15 UTC |
| #376 | `a815c100d584f17559ef756a821ac3d4eb8f1d39` | Merged by ancestry, 13:37:15 UTC |
| #377 | `2ac6432ad0c567db734a76ecb5be02e2a97266d0` | Merged by ancestry, 13:37:15 UTC |
| #378 | `bd88df46d603148093a9f0fe82975106090dee16` | Merged by ancestry, 13:37:15 UTC |
| #310 | `26558cd0723aa5fa6d883f2935ad3c43cef94a86` | Closed as superseded, 13:42:08 UTC |
| #311 | `09b032f205f4ffa1838bef56007ebdb7a2308420` | Closed as superseded, 13:42:12 UTC |
| #313 | `a4061979547ef88855fbdb085228a42c3be21603` | Closed as superseded, 13:42:15 UTC |
| #314 | `b41d6631e679ad2777d248fa087ea71582a5bf63` | Closed as superseded, 13:42:19 UTC |

The last four donor heads are not ancestors of #380. Their bounded source/spec/
help/evidence scopes were selectively recovered and qualified on actual main;
closure does not import their parent stacks or claim unrelated remaining work.
Original branch refs and historical receipts are preserved. #313/#314's 23
original dedicated evidence files remain exactly indexed; #310's ten historical
QA files and the old donor ledger/matrix remain on retained branches. Historical
140/16-case and 1,924-case results keep their original source attribution.

The #373 historical conditional closure warning and #376 historical foreground
handoff warning remain in the census. Current ancestry, qualified combined-main
proof and the dated owner-refresh record resolve this bounded integration; held
#375/#379 training/manual scopes are not adopted.

[Draft #386](https://github.com/djshellshoxxx/patchtrace/pull/386) was retargeted to
`main` at **13:42:23 UTC**, retaining head
`0367d9c8b194845c1e7ed0e173dd3cf7e29a5d9f` and `draft=true`. It was not promoted
ready or merged. Its applicable current-head qualification remains separate.

## Evidence and remaining scope

The [retained evidence README](evidence/consolidation-qualification-20261201/README.md),
[receipt index](evidence/consolidation-qualification-20261201/receipt-index.json)
and [exact receipt archive](evidence/consolidation-qualification-20261201/receipts.tar.gz)
contain source-bound records for the failed local full/recovery, hosted checks,
premerge guard, merge proof, donor closures and companion retarget. The index
binds original member bytes; it does not turn missing target bytes into verified
payloads. Target fixture DLL/PDB files, shared/unified target ZIPs and package
binaries are excluded from this committed evidence archive.

Manual native Windows accessibility/DPI, disconnected runtime, signing/trust,
broader native compatibility and L1/L2/L3 accuracy acceptance remain open. The
[ordinary backend checkpoint follow-up](creation-checkpoints-20261201.md) has a
different source tree, completed non-green local qualification and pending
hosted qualification. This parent
record supplies its qualified base without granting new-code test credit.
