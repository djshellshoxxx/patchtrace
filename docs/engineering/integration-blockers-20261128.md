# PatchTrace integration handoff — 2026-11-28 session

Coordinator checkpoint recorded at **2026-11-29T02:54:49.163183+00:00**. The root remains the single active integration coordinator. The authoritative ledger preserves every prior task, note, worker and historical qualification record.

## Current evidence-backed outcome

**PR #370 is merged into main as `609be82437883ef5116c8f9b48f1b2184a1bcb00`, tree `063b04fb60416aef16f62a0573c701cf7535b123`.** The original PR head, actual CI checkout and synthetic merge candidate have identical complete trees. All 16 applicable substantive QA/native jobs passed; retained artifact bytes were independently verified. The main merge retains the original parents and has `[no release] [no deploy]` in both title and body. Manual and broader acceptance remain open.

**All six corrective branches are published with exact tree mappings.** PR #379 documentation is published as `fc6746ded4997c50b5d7a5a8ae6b212a60495497`, tree `3d8e3b37a8e7e3bf865c6ba47f008a9e9f25b92c`; its earlier observed synthetic merge tree also equals that reviewed source. The last stored #379 hosted snapshot, `2026-11-29T02:38:18.596Z`, still had running jobs. No later completion is inferred. `publication-mappings-complete.json` records all six actual corrective branch publications.

**The current combined candidate is `b3ddb249a2da826174f2b639cc97737a61b7e81e`, tree `af33a719edc526693cde0521e6173a50754d0224`.** It normally merges all six published corrective branches and original #377, preserving #371/#372 ancestors. The root full suite is active, Independent final review is clear: Worker B passed 804 maintained UI/ownership cases without skips; Worker D passed 1,004 package/process/specification cases with 16 explicit native-Windows skips and another 112 composition cases without skips. These selections overlap. **No combined full-suite pass, final hosted qualification or combined main merge is claimed. Independent source review is clear within its stated scope.** Earlier individual-tree results remain separately scoped.

## Later local qualification findings — 2026-11-29T03:16:28.799946+00:00

The original full run on frozen `b3ddb249` is still running and has reported failures; it is not a full pass. Matching unchanged collection order identified six RapidFuzz tests, the local Unix-socket test, and the graph hard-node-cap test. The six Search failures reproduced because the original environment omitted the declared `search` extra. A separate complete environment now has the exact CI extras and hash-locked site dependencies; the unchanged failing Search tests plus adjacent site, artifact, registry and CLI checks pass **692 cases, zero skips**. Protobuf/upb, RapidFuzz/native, dependency and checkout-binding probes pass.

The Unix-socket test separately reproduces executor `EPERM` before a local socket is created; no skip or sandbox bypass was introduced. The original graph module passes **21 cases**, bounds/deadline controls pass **36**, and **32** bounded star runs preserve the original 400 ms limit; the 2,000-node cases take 25–50 ms. The full-run graph traceback remains required before classifying that earlier failure. No app or test change is justified by the current independent investigation, and no final integration acceptance is claimed.

These findings and raw receipts are preserved under `evidence/integration-20261128/`. The candidate may be published to obtain independent automatic CI; main integration remains gated on resolved findings, full hosted qualification and independently checked artifact bytes. Original local commits are preserved by a verified Git bundle, with exact local/remote tree mappings retained separately.

## Exact local source snapshot

| PR | Local commit | Complete tree | Recorded integration status |
| --- | --- | --- | --- |
| #370 | `f301d54b2d38b93c41c2215aebb8a73fb719dbcf` | `063b04fb60416aef16f62a0573c701cf7535b123` | Merged as `609be824`; exact same tree |
| #373 | `fd2692a2dddf95ce16ef8f846ecb08fa8cb3e64a` | `3418215862de44dae3c9446cb2ad79f1fe0c1563` | Published as `4daa039bdbbfb4c56c150da0339c64a92a50e1f7`; final hosted evidence pending |
| #374 | `fd56594f09f7828378d1b5f421ebda79dc340cf6` | `675f08a0e31423a79bf24b657aebd586f7dd7ac8` | Published as `c9e4d7d94600b99eaae9d6df50df87629b43fce3`; final hosted evidence pending |
| #375 | `e07dac59bf191af748ec3971139638e066aefe31` | `6216dd0c6cc2da40fb9f29c3b9877420b9392985` | Published as `f5899efc8ba625553fdd4b5cc1b0fe85e95d7b07`; final hosted evidence pending |
| #376 | `4b8a9b2d288517b7b8028cb94f926b3ba18b6dff` | `d12aff287384472239f26cf21109f3003fd5eddb` | Published as `a815c100d584f17559ef756a821ac3d4eb8f1d39`; final hosted evidence pending |
| #378 | `1ebd4c1015cd07f51e7caf0642dfa518f4541005` | `2afbef0c7ff7d2a7a36515f652d8d6c92c3bad09` | Published as `bd88df46d603148093a9f0fe82975106090dee16`; final hosted evidence pending |
| #379 | `193868aa6e2eb153596d6e929e6d28805eab1563` | `3d8e3b37a8e7e3bf865c6ba47f008a9e9f25b92c` | Published as `fc6746ded4997c50b5d7a5a8ae6b212a60495497`; final hosted evidence pending |

#374's normal merge with main is ancestry-only: repair `69bea00822839f86b39e824b0993162b33d778f6` and reconciled `fd56594f09f7828378d1b5f421ebda79dc340cf6` have the same tree. #373, #375 and #378 have different combined trees and separate post-reconciliation test receipts. #376's earlier hosted tree `1575c10777779a6f91ea6aab534d8f9c7ce37fbe` differs from its current combined corrected tree, so those hosted results do not qualify the new source.

## Completed corrections and local verification

| Scope | Original defect and smallest correction | Retained results |
| --- | --- | --- |
| #373 registry | Register `docs/specs/panels/graph-layout.md`; preserve prior registry entries and unchanged assertions. | Original 1 failure / 332 passes; repair 390 passes; independent 333 passes; combined main 824 passes. |
| #374 replay cleanup | Recover #379's compatible fixture correction. Release ProjectService handles before making only disposable originals writable and deleting them. | Original Linux test passes, controlled Windows read-only model fails; fixed unchanged model passes. Adjacent 266 passes; 16 repeated cases; independent 20 plus separate descriptor/cleanup probe. Native Windows retest remains pending. |
| #375 artifact paths | Compare expected output/report paths using the producer's `as_posix()` representation; retain exact ownership, checksum, destination and integrity checks. | Controlled regression fails before fix; focused 5 passes; adjacent 381 passes; separate 49 controls after disk recovery; 60 repeated cases; independent 35 passes; combined main 487 passes. |
| #376 desktop/inventory | Normal merge preserving both histories; give the inventory tab bar its existing distinct identifier through `apply_tip(name=...)`. | New original-code collision regression fails, unchanged corrected regression passes; corrected combined 1,132 passes; Qt repeat=3 yields 141 passes; independent 45 passes. Earlier 1,131-pass combined tree is separately retained. |
| #378 Strings registry | Register `docs/specs/panels/strings-composition.md`; preserve historical entries and assertions. | Original 1 failure / 332 passes; repair 344 passes; independent 333 passes. |
| #378 HTTP deadline | Reuse exact reviewed #379 donor files; preserve explicit deadline ownership, shorter transport timeout, cancellation priority, cleanup and caller-owned socket lifetime. | Original controls 5 failures / 1 pass; repaired docs+HTTP selection 383 passes; combined main 459 passes; independent 14 passes and 129 synthetic ownership/cleanup observations. |
| #379 CLI help | Add numbered page 85 and index entry with exact heading ``# `patchtrace package-source` ``. Document implemented source inspection and explicit extraction/import limits. | Original 1 failure / 334 passes; final local 474 passes / 2 native Windows skips; independent docs 337 passes and source inspection 33 passes / 2 native skips. |

Counts overlap and must not be added. Qt offscreen, Windows-style paths, synthetic HTTP and read-only cleanup models establish their stated contracts; they do not establish actual Windows or broader native acceptance. All correction reviews are clear within their recorded scope. Required Ruff `src tests tools`, dependency checks and isolated checkout binding passed for the correction milestones; retained receipts identify scope and source.

## Source and hosted evidence

For #370, `f301d54b2d38b93c41c2215aebb8a73fb719dbcf`, actual checkout `7efeb9d01553b5935e05d54eb09d97c2ad0563c8`, candidate `b7b0ab67ef75b701179664f9361246edd2c3d2f8` and final main all identify tree `063b04fb60416aef16f62a0573c701cf7535b123`. QA run **46090406445** and native run **46090406446**, attempt 1, are bound to their actual job checkouts. Linux JUnit has **25,416 passes, 56 ordinary skips and 4 expected failures**. Windows has **25,282 passes, 191 ordinary skips and 3 expected failures**. Skipped publication jobs receive no substantive acceptance credit. Coordinator local review passed 993 cases.

Worker D retained 18 artifacts across original #370 and #376 qualification. Their receipts record downloaded bytes, SHA-256, sizes, outer ZIP CRC, applicable inner archive integrity, checksum sidecars, JUnit and run/attempt/job identity. This draft rehashes retained archives and verifies those recorded byte identities; no payload is executed. Original #376 artifact evidence remains historical after its new substantive integration change.

At the recorded protection observation, the main branch endpoint reported protection disabled and rulesets were empty; the dedicated protection endpoint returned 403 and the alternate branch-rules fetch was unavailable. Preserve those limitations and refresh before each merge.

The stored postmerge monitor verifies the hold markers. Its release-gate output alone said publish=true, but the actual release job is vetoed by `[no release]`; final skipped status was still pending at that observation. No Pages path trigger was observed. Do not rewrite this as an observed final suppression result until a later actual receipt exists.

## Failed and unqualified attempts retained

- #376's first combined launch exhausted disk before retained test output or valid JUnit. The empty files and ENOSPC receipt remain. A successful same-source retry and a separate corrected-source run followed.
- #375's first adjacent-control attempt left empty log/XML during disk exhaustion; the later 49-pass retry is distinct.
- Worker's #375 command selected nonexistent `tests/test_tier_r_shard_failures.py`; no tests ran. The corrected selection passed 381 cases.
- Root's #375 integration command selected nonexistent `tests/test_tier_r_artifact_transport.py`; no tests ran. The corrected combined selection passed 487 cases.
- Root reports accidental `ruff check .` scans over documentation evidence copies with **1,139 and 1,141 errors**. Neither dot scan passed. Subsequent mandated `ruff check src tests tools` passed. A later diagnostic replay on the unchanged published trees reproduced every count: #373 had 1,128 diagnostics under docs and 11 under help; #378 had 1,130 under docs and 11 under help. Its complete JSON diagnostics are preserved; this replay is distinct from the original tool invocation.
- The combined full `git diff --check` reports whitespace in **nine original donor evidence files**. The inherited-whitespace receipt names them; this draft independently confirms their Git blobs exactly match published #375. Preserve those raw red/green evidence bytes and report the failing diff check. No normalization or hidden pass is claimed. The mandated source/test/tool Ruff scan still passes.
- #379's first green lane skipped three optional site-dependency checks; installing the declared site requirements removed those skips. The remaining two native Windows cases are still unverified here.

## Ownership, dependencies and next actions

The root remains the single integration coordinator and authoritative ledger owner. Correction author work is released; B/D combined source reviews are complete and clear; fresh hosted qualification and artifact verification remain active. Worker C's environment is assigned to D and was not used for this record task. Preserve original donor branches and commits. The open-PR inventory contains 84 PRs and explicit ancestry/overlap records. Key stacks are #371 → #375, #372 → #376/#377/#378, and merged #370 → #374 → #379. Their ancestry is present in the combined candidate. Conflict receipts preserve both QA/task histories, retain the richer #377 WB1 plan and Search report exactly, and preserve newer graph/replay/Strings module descriptions. Ancestry containment grants neither new acceptance nor permission to close historical PRs.

For each next candidate, refresh main and the exact PR head, preserve unique overlapping work, obtain all applicable fresh hosted gates, verify downloaded artifacts and exact tested-tree identity, resolve review findings, refresh protection requirements and merge using the expected head SHA. Put both hold markers in the actual merge title and body; verify resulting main commit/tree/ancestry and actual suppression afterward. Do not dispatch workflows manually.

Keep **manual Windows accessibility/AT/DPI, disconnected non-admin runtime, signing/trust, broader dependency closure, live-source compatibility, native JVM identity and broader L1/L2/L3 accuracy** explicitly open. Package-source documentation covers source inspection; full extraction/staging/import remains unfinished. Preserve the existing hourly continuation without creating or modifying an automation.

## Durable evidence and ledger preservation

The authoritative `task-ledger.json` appends ten tasks, three notes and one qualification-history entry. All 130 original task objects, 46 notes, 51 workers and three older qualification-history entries remain intact. Prior current-metadata values are retained in `integration_20261128.previous_ledger_metadata`.

The evidence directory is `docs/engineering/evidence/integration-20261128/`. Its `receipts.tar.gz` retains original worker/root receipts under their original relative directory names, with an independent file-size/SHA-256 inventory in `receipt-index.json`. Actual downloaded package archives remain separately retained in the execution evidence directory and are indexed by artifact ID, size and SHA-256; they are not duplicated in Git. No downloaded target or payload was executed.

`qualification-manifest.json` and `source-job-evidence.json` retain original #370/#376 job, attempt, checkout and complete-tree bindings. `publication-mappings.json` binds locally tested trees to actual published commits. The two final independent review JSON files bind to the frozen combined code tree. Complete final-publication hosted qualification is still required because this record addition creates a different complete Git tree.

The original ledger SHA-256 was `6a944a35e704da75cae695216d448adfb2c61b74170f5c67e0377198750083a6`. The preservation receipt records the exact append and before-image checks. Existing historical entries retain their original status as history; the new integration section is the current checkpoint for this scoped work.
