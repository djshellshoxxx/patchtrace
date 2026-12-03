# Ordinary creation checkpoints — December 1, 2026

Authored checkpoint: December 1, 2026 UTC, before branch/PR publication.

The bounded backend implementation and independent review are complete. Full
local session 83599 completed with **25,966 passed, 172 skipped, 4 xfailed,
1 AF_UNIX host-denial failure and zero errors**. All 67 new authored cases pass.
This local result remains non-green; applicable hosted qualification for the new
record-bearing source is pending. Parent #380 has already been qualified and merged; its
results have separate source attribution.

## Source identity and publication boundary

| Reviewed local commit | Prepared remote equivalent | Complete tree | Remote parent |
| --- | --- | --- | --- |
| `a8df83bead36731c2bbadefcbf262f330143418f` | `1468586f9e7148ed363e5a215ed6778bc153140b` | `2314557b71c4745bf051f8da0ad986dd707d0bf6` | `ccf5c370f35f44c1951b5c1b74912434a208c8ed` |
| `da38252045f96215c39cf8de6c5c2796ef575db2` | `558206b529c937d932baf66f41cc79aa94a3976b` | `c5148f9e5d5a66f8ebddb7f3907922cdf87140c4` | `1468586f9e7148ed363e5a215ed6778bc153140b` |

At this authored checkpoint, these remote commits are **prepared, unreferenced
source objects**; a feature branch and PR have not yet been created. The original `remote-source-mapping.json` and `remote-source-verification.json`
are retained as exact archive members in the
[feature receipt index](evidence/creation-checkpoints-20261201/receipt-index.json).
The reviewed local history remains `13c550a55277b863e9a0388c2b6ef3b711ec25c5`
→ `a8df83bead36731c2bbadefcbf262f330143418f`
→ `da38252045f96215c39cf8de6c5c2796ef575db2`.

The local baseline, published #380 head
`4901acb9acb33a31f31459bb7493b90be4af907a`, and actual merged main
`ccf5c370f35f44c1951b5c1b74912434a208c8ed` share complete tree
`994b3a993f6c041ed656d108807d3084ce34eb5c`. The new bounded follow-up is based
on that **qualified main**, without a pending stacked dependency on #380.
Adding final records will produce a new record-bearing tree/head, which must be
identified and qualified before integration.

The intended branch is `feature/creation-checkpoints-20261201`. After record
review and publication, the associated PR body will record its actual
record-bearing head, tree and PR identity. This dated source record does not
attempt to contain its own future commit identity.

Original #318 (`c4ace2088ce8dc9ce78a0bf3036b81096accbdb5`) and draft #320
(`6096e64d4e7b8f0ecc6af884f7d220e07790d85a`) keep their original refs and
unresolved held scopes. Their whole ancestry is excluded, and this bounded slice
does not qualify either whole PR for closure. GUI/CLI cancellation and adoption,
held readers, explicit incomplete-project retry, checkpointed open/load,
preallocated IDs, mutable-worker adoption and held training/package foundations
remain separate.

## Contract and implementation

`ProjectService.create(..., *, checkpoint=None)` accepts
`ReadCheckpoint = Callable[[int], None]`. Validate a supplied callback before path
resolution or store acquisition, and forward the same callback through both
artifact inspections and first save. A zero count checks the operation; actual
returned read lengths account bytes and check it again. Read requests remain
bounded to at most 1 MiB. Copy prefixes, reused-blob hashes, immutable verification
and PE header/section reads participate. Rereads count as read work; cached
verification still checks cancellation without positive fictional byte counts.
Omitting the callback preserves existing downstream call shapes.

The final checkpoint is **inside the existing snapshot transaction immediately
before COMMIT**. Cancellation there rolls back actual first-snapshot/history
writes. No callback is stored or invoked after successful COMMIT, during deferred
maintenance, or after save returns. Existing postcommit reconciliation and its
uncertain-outcome refusal remain intact.

Cleanup preserves an active primary `BaseException` through file-context exit,
stage unlink, transaction rollback, connection/store close and owned-file cleanup.
Fixed bounded notes are best effort, including hostile `add_note` or invalid
`__notes__`. Healthy-body close/commit failures remain observable. Unknown database
state or failed connection close retains files; only a proven empty, successfully
closed database permits independent ledger-owned cleanup. Existing identity,
ownership, reused/foreign-file and lock-inode protections remain. Windows
fingerprinting uses the same preservation wrapper without changing its metadata
query, fingerprint fields or admission checks.

| Spec/source index | Responsibility |
| --- | --- |
| `docs/specs/architecture.md`, “Ordinary creation read checkpoints (2026-12-01)” | SPEC-01 amendment, authored before implementation; existing registry ID retained |
| `docs/modules.md`, creation checkpoints row | Index of the new Qt-free module |
| `src/patchtrace/input_readers.py` | Callback/reason types, neutral error, primary-preserving context and diagnostics |
| `src/patchtrace/ingestion.py` | Bounded actual reads and copy/hash/PE/fingerprint context cleanup |
| `src/patchtrace/persistence.py` | Verification propagation and last check before snapshot COMMIT |
| `src/patchtrace/service.py` | Optional API, early validation and conservative creation cleanup |
| `tests/test_project_creation_checkpoint.py` | 20 authored operation/accounting/transaction controls |
| `tests/test_creation_cleanup_primary.py` | 47 authored cleanup and portable Windows-branch fault controls |

## Completed verification and remaining gates

| Evidence/source | Outcome |
| --- | --- |
| Original controls on baseline production plus authored tests/helper | **62 failed, 1 passed** |
| Implementation `a8df83be` | **63 passed** |
| Adjacent creation/storage/default-GUI/reconciliation regressions on `a8df83be` | **174 passed** |
| Windows fingerprint control before its fix | **2 failed, 2 passed** |
| Final authored selection on `da382520` | **78 passed: 67 new controls + 11 existing stat-view cases** |
| Independent review on `a8df83be` | **12 passed** |
| Independent review on `da382520` | **16 passed: 12 independent controls + 4 authored Windows-branch cases** |

These selections overlap and must not be added into a unique/full-suite count.
The original red failures comprise 22 missing-API failures, 28 replaced primaries
and 12 missing diagnostics; the missing-API failures alone do not exercise the
deeper transaction assertions. Real file reads and real SQLite transactions
exercise those boundaries on the green source.

Repository-wide Ruff, whitespace checks and isolated interpreter/source binding
pass. Schema generation passes with **no generated schema diff**.

### Completed full local result and separate site recovery

Full session 83599 completed at **2026-12-01 13:50:19 UTC** on clean local
`da38252045f96215c39cf8de6c5c2796ef575db2`, tree
`c5148f9e5d5a66f8ebddb7f3907922cdf87140c4`. All **26,143 cases** are accounted
for: **25,966 passed, 172 skipped, 4 xfailed, one failed, zero errors**; exit code
1. Pytest reports 3,091.06 seconds; the runner records 3,100.193 seconds. All 67
new authored cases (47 cleanup-primary and 20 checkpoint) pass unskipped.

The sole failure is `test_a_local_unix_socket_is_not_network`: this host returns
`PermissionError: [Errno 1] Operation not permitted` during `socket.socket(AF_UNIX)`
construction, before bind or NetworkGuard. No source, guard, assertion, skip or
host restriction was changed. This is a non-green local attempt and no new-source
hosted pass is inferred from the parent's earlier AF_UNIX pass.

The 172 ordinary skips remain unexecuted in this full attempt. Compared with the
parent local full, exactly 11 skips were added and none removed: ten Pillow-
dependent site/logo/render tests and one Segno QR test. They are concrete missing
site-dependency cases, not host capability restrictions. The existing 161 skips
and four xfails retain their original reasons. The coordinator has installed the
exact `tools/site/requirements-ci.lock` pins in the isolated feature environment:
Pillow 12.3.0 and Segno 1.6.6, with the site's packaging 26.3 shadowing shared 26.4;
pytest remains 9.2.0 and dependency consistency passes. On the unchanged clean
`da382520` / `c5148f9e` source, precisely those **11 cases passed, zero skipped,
xfailed, failed or errored**, in 5.76 seconds (6.828 runner seconds), finishing at
13:56:11 UTC. The selection, installation command and interpreter/module bindings
are retained. This separate recovery does not relabel the full run; the remaining
161 original ordinary skips and four xfails remain uncredited.

Recovery log SHA-256:
`28ce46c3300829f99f8d32a47ccb267a286815ac8cb6fc17195fda6ce2487d1c`.
Recovery JUnit SHA-256:
`9778cbaa14df880fe70d3c540922e340f8d2a34fed2cd148a4bca65b5051962d`.

Original full log SHA-256:
`9eae09ba54d8177b93d3504b18ea1ece6d6baff96e836ca5b3af80e11abc9d02`.
Original full JUnit SHA-256:
`2644cea78c28388ab04d50ee8dc408bbde6c912610243449d61a9db5062ab59c`.
The retained source-bound receipt records exact command, interpreter binding,
short `/tmp` root, normal `all` retention and clean final worktree.
Independent review reconciles all counts, all 67 authored passes, the unchanged
AF_UNIX failure and the exact skip delta. Its separate recovery addendum proves
the selected node list, recorded command and 11 actual JUnit cases agree; both
original audits are immutable members under `full/` in the receipt archive.

**No native Windows credit is claimed for this feature.** The four Windows-branch
fault controls use real file open/fstat/close with a stubbed metadata API. Native
Windows, repeated Qt, package and other applicable hosted gates require their own
current-source results. Parent #380's 22 qualified jobs belong to head `4901acb9`
/ tree `994b3a99`; they establish the qualified base and do not exercise this
new checkpoint implementation. See the separate
[parent integration record](consolidation-qualification-20261201.md).

## Append-only ledger record

The prepared ledger addition creates `consolidation_integration_20261201` and
`creation_checkpoints_20261201`, and appends task
`ordinary-creation-read-checkpoints-20261201`. The 130 prior task objects, all
existing top-level values, 46 notes, 51 workers, three qualification-history
entries and eight continuation-history entries remain unchanged. Only the new
task raises the task count to 131. Older global qualification, publication and
`updated_at` fields retain their historical meaning.

## Retained evidence and next actions

The exact text-only [receipt archive](evidence/creation-checkpoints-20261201/receipts.tar.gz)
and [member index](evidence/creation-checkpoints-20261201/receipt-index.json) include original red/green/adjacent
logs and XML, authored receipts, Ruff/schema output, the independent harness and
review, both independent executions, and the remote source-equivalence mapping.
The completed full-suite command/environment, receipt, raw log and XML retain
their original source identities, together with the separate 11-case recovery
and independent full-result audit. The [archive README](evidence/creation-checkpoints-20261201/README.md)
explains member paths and evidence limits; the original small
[source review](evidence/creation-checkpoints-20261201/REVIEW-da382520.md) is also visible. The separate parent evidence
archive retains #380's failed local full run, controlled recovery, hosted receipts,
merge and donor disposition records.

Target DLL/PDB files, shared native-fixture and unified target-fixture ZIPs,
project databases, temporary test trees, environments and package binaries are
excluded from the committed evidence payload.

After reviewing the final documentation, evidence and append-only ledger delta,
publish one bounded follow-up from qualified main, and
qualify its exact record-bearing source. Preserve `[no release] [no deploy]` in
any later actual merge title and body. Broader release and held-scope gates remain
open.
