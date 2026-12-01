# PatchTrace consolidation — December 1, 2026

This dated source checkpoint resumes existing PR #380 on
`integration/primary-environment-defaults-20261129`. The owner's current request
authorises continued consolidation and unfinished features. The prior #380
coordinator released its claim. A fresh application ownership check found only
the November 29 02:54 UTC claim and unchanged heads. This checkpoint establishes
no indefinite lock; refresh current refs and owners on the next iteration.

The ledger's older top-level `current_qualification` and `aggregate_source_*`
fields retain their historical November 21 meaning. The dated
`consolidation_20261201` scope and current handoff describe this iteration.

| Input | Exact observed commit |
| --- | --- |
| Main | `9cb7eff21aaf8fc2aca5cf9899a9ce693593f49f` |
| #380 environment defaults/native acceptance | `b51df40087e9b3799dc12630a421fd91bb0dcc65` |
| #373 bounded graph layout | `4daa039bdbbfb4c56c150da0339c64a92a50e1f7` |
| #376 desktop ownership/accessibility | `a815c100d584f17559ef756a821ac3d4eb8f1d39` |
| #378 Strings composition/HTTP deadline | `bd88df46d603148093a9f0fe82975106090dee16` |
| #374 retained Winbindex replay | `c9e4d7d94600b99eaae9d6df50df87629b43fce3` |
| #377 stored-source Search | `2ac6432ad0c567db734a76ecb5be02e2a97266d0` |

All inputs were normally merged, preserving parents. Runtime merged without
conflict; additive documentation conflicts preserve both histories. The richer
#377 WB1 specification and Search report survive exactly. #372 Pilot is retained
through #376/#378. Held training #375, package foundations #379 and concurrent
Mergify work remain separate.

## Completed work and evidence

The recovered HTTP fix reproduces **5 failed/7 passed** against main and **12
passed** against the composition, retaining cancellation and shorter transport
timeouts. This addresses the original #380/#374 Windows deadline failure.

New Capabilities help completes six existing columns. Spec-first regressions
give **21 failed/1 passed**, then **22 passed**. The adjacent run's sole global
audit failure was fixed by preparing the actual Capabilities panel, without an
exemption: **40 combined tests pass**. Cells, labels, copy and navigation remain
unchanged. Independent review passes **191 maintained**, **four cross-consumer**
and **67 Capabilities/desktop** controls; these overlap, not a full-suite total.

Pinned app/dev/search/rules dependencies and hash-locked site requirements are
installed. Dependency consistency, isolated binding, offscreen Qt, protobuf/upb,
required Ruff and KB schema drift pass. Source/spec whitespace checks pass;
unrestricted main-range whitespace reports unchanged donor red logs/XML, whose
raw bytes are preserved. Full local and current-head hosted Linux/Windows, Qt,
native and package qualification are pending at this authored checkpoint.

## Continue and integrate

The refreshed #373 head `cdf3fe946ec12f9d8c5de98156c35409b92ffc33` was subsequently
merged for ancestry only; the reviewed application source tree is unchanged.

Historical #313/#314 evidence is retained as 23 exact original files, indexed in
`evidence/consolidation-20261201/historical-evidence.json`. Exact donors are
`a4061979547ef88855fbdb085228a42c3be21603` and
`b41d6631e679ad2777d248fa087ea71582a5bf63`. The bounded-read runtime/test blobs,
its specification amendment and Pilot source recovery were verified; the missing
KB-to-Pilot help paragraph is restored. The old consolidation ledger and completion
matrix remain on #314's retained donor branch. Their 1,924 historical passes belong
to `ac789497597fba3cb87696990d171a7a27024fca`; #313's 140/16-case receipts likewise
remain historical. After qualified main integration, these PRs may be closed as
superseded, not described as direct ancestor merges.

The #310 saved-search acceptance gap is complete: only `search.save` and
`search.saved` were removed from pending-tip exemptions. Three controls check
panel Save, saved selector and dialog Save separately; omission and incorrect-help
mutations each cause the intended single failure. Tooltip/saved-UI/workflow
qualification passes **49 tests**. The stale module row is corrected. Donor
`26558cd0723aa5fa6d883f2935ad3c43cef94a86` retains its original ten QA files and
historical completion matrix on its unchanged branch. Close #310 only after
the recovered scope is qualified and verified on main.

Use the existing PR, guard its observed head and verify exact remote/local tree
equality. Inspect actual checkout/tree/job/attempt and package identity. Merge
through REST only when all applicable test jobs pass and no blocker remains,
using the expected head and `[no release] [no deploy]` in title and body. Verify
main ancestry/tree and publication suppression before donor closure; retain refs.
#372 is contained; #311's recovered runtime patch and regression are equivalent.
Older proposals still need their specific semantic/evidence disposition.

Continue #375 only under its recorded one-time dispatch exception after checking
consumption. #379 already contains package foundations; extraction/staging/import
is unfinished. Manual accessibility/DPI, disconnected runtime, trust/signing,
native compatibility, dependency closure and separate L1/L2/L3 gates stay open.
The PR's later current qualification section supersedes pending checkpoint status.
