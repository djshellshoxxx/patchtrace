# Research adapter identity recovery — December 1, 2026

## Completed scope

This follow-up recovers the two still-missing research identity guards from
PR #307 onto the independently reviewed application candidate #380 at
`4901acb9acb33a31f31459bb7493b90be4af907a`. It is separate from that coordinator's
application integration and does not modify its branch. The original inventory
proposal and all donor branches remain retained; other #307 QA/evidence work
still requires its own disposition.

Ghidriff now validates both reported sides, every supplied ranking ratio and
change-type value, duplicate JSON keys, normalized labels, side-relative
addresses and all unchanged/added/deleted records before name ranking. Complete
canonical repeats deduplicate; conflicting reports fail. Markdown validates
unchanged headings and matches a decorated function's diff block before name
normalization.

Rizin now admits native records as a bounded bare array with closed row/side
shapes, finite similarity, uint64 addresses, valid sizes and nonblank names.
Both sides, unchanged rows and exact repeats participate in identity validation.
Conflicting endpoints, ambiguous normalized labels, mixed/wrapped native rows,
recursive duplicate keys and orphan native markers fail before scoring.
Explicitly named legacy JSON and text preserve their existing unverified limits.

Failures retain the existing ValueError, CLI exit 2 and scorerun
`BLOCKED: unparseable_report` behavior. No production normalizer, labels,
accepted aliases, scoring contracts, tool pins, workflows or frozen results change.
No engine, target binary, network acquisition or training ran.

## Source preservation and review

The shared adapter contract and module index were restored before runtime
integration at `7a68b3673f47041498b1b88dc239fce5072ad416`. Each adapter and its
regression file exactly match retained donor blobs. Each current adapter also
matched its original prerepair donor source, so no intervening implementation
was overwritten. The agents independently cross-reviewed each other's full
runtime/test/contract changes and found no blocker; reviews do not claim a
second execution of the author's tests.

Tested combined implementation: `78b9eb6c735521764009446cfe3f2d5b4d974f7f`, tree
`669d5256fc99adee1fc8f0f7b20daf480d3a6f0c`. The later evidence commit changes
records only; the four runtime/test blobs are pinned in the receipt.

| Verification | Observed result |
| --- | --- |
| Ghidriff regression on unchanged parent | 62 failed / 7 passed |
| Rizin regression on unchanged parent | 94 failed / 13 passed |
| Ghidriff affected adapter/CLI/scoring lane | 224 passed, no skips |
| Rizin affected adapter/CLI/scoring lane | 246 passed, no skips |
| Combined complete research-qualification selection | 701 passed / 2 native Windows skips, 12.43 s |
| Whole-tree Ruff, dependency consistency, whitespace | Passed |

Selections overlap and are not additive. The initial combined run had 700 passes
and three skips; the missing optional psutil probe dependency was installed and
the unchanged selection rechecked. Only Windows sharing/handle and reparse
acceptance remain skipped. These are not native compatibility or L1/L2/L3
accuracy results.

[Qualification receipt](evidence/adapter-identity-20261201/qualification.json)
contains exact sources, commands, skip identities, blob IDs and evidence hashes.
Raw baseline and successful logs/XML are preserved losslessly in verified ZIPs.

## Merge and continuation gates

The follow-up is based on #380's integration branch so its review remains limited
to these adapters. Keep it separate until the parent coordinator completes full
Linux/Windows, Qt, native and package qualification. Do not update or merge the
parent branch from this follow-up. After #380 is qualified and merged, refresh
main and this head, retarget to main if appropriate, preserve both histories,
review any changed base and require the actual follow-up head's applicable checks.
Use an expected-head REST merge with `[no release] [no deploy]` in both title and
body. No donor closure is established by this narrow recovery alone.

Next worker: read AGENTS.md, this record, the live #380 and adapter follow-up
heads/checks, and #307's remaining dispositions. Reuse the completed parser
recovery and its evidence; do not repeat it or loosen native/accuracy gates.
Finish current-head hosted qualification, inspect any failures, and integrate
only after the parent and the follow-up qualify. Preserve all prior receipts and
branch refs; keep training, package extraction/staging and Mergify work with their
existing owners.
