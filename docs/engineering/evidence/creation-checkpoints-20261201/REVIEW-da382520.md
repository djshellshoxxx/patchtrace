# Independent backend creation checkpoint review

## Verdict

No blocking issue found within the ordinary backend checkpoint scope at commit `da38252045f96215c39cf8de6c5c2796ef575db2`, tree `c5148f9e5d5a66f8ebddb7f3907922cdf87140c4`. The final-source independent run completed with **16 passed, 0 failed, 0 errors, 0 skipped**. The worktree was clean before and after. This is a bounded independent gate, not full-suite, native Windows, hosted, or package qualification.

## Scope and source review

Reviewed the production and specification changes from frozen baseline `13c550a55277b863e9a0388c2b6ef3b711ec25c5` through `a8df83bead36731c2bbadefcbf262f330143418f`, then the complete final follow-up diff.

The callback is optional and propagated through both artifact inspections, actual copy/reuse hash/PE reads, persistence verification, and the final checkpoint inside the existing snapshot transaction before COMMIT. Omitted callbacks preserve old dependency call shapes. No callback is stored or invoked after COMMIT; no GUI/CLI, held-reader, explicit retry, or adoption behavior is added. Cleanup preserves the active primary exception and adds fixed best-effort diagnostics without expanding ownership. Unknown database state or failed connection close retains files. Existing source identity and verification checks remain.

The final follow-up changes exactly one production line: the existing Windows fingerprint reader context uses `preserve_primary`. It also clarifies the specification and adds four portable fault cases. Fingerprint fields, metadata queries, and admission policy are unchanged.

## Executed independent controls

The external peer harness verifies its imported module paths, exact HEAD, and committed/clean source, specs, and author tests before collection. It uses actual authored PE bytes and SQLite transactions; target binaries are never executed.

- Actual read cancellation stops before another read during SHA-256 and PE section validation.
- Service cancellation propagates at source copy, existing immutable blob hashing, and save verification; owned cleanup preserves source/reused/foreign bytes and releases the writer lock.
- The last checkpoint rolls back actual first-snapshot and history INSERTs.
- A failure reported after actual SQLite COMMIT retains a project that can be reopened with both artifacts and committed history.
- Reader exit, transaction exit, diagnostic attachment, and known owned-file unlink failures cannot replace the original cancellation.
- Creation never calls or retains its callback after COMMIT, including later save/load/close operations.

The final command additionally ran the four authored Windows-branch fault cases. They use real file open/fstat/close but stub the Windows metadata API; successful-body close failures remain observable, and a metadata-query failure survives subsequent close failure.

## Retained observations

| Run | Result |
| --- | --- |
| Original author red | 62 failed, 1 passed; 0 errors/skips |
| Original author green | 63 passed; 0 errors/skips |
| Author adjacent regression lane | 174 passed; 0 errors/skips |
| Windows fingerprint red | 2 failed, 2 passed; 0 errors/skips |
| Final author focused lane | 78 passed; 0 errors/skips |
| Independent a8df83be | 12 passed; 0 errors/skips |
| Independent final da382520 | 16 passed; 0 errors/skips |

The original 62 red failures comprise 22 missing-checkpoint API failures, 28 primary-exception replacements, and 12 absent cleanup diagnostics. The missing-API failures do not themselves demonstrate the deeper transaction assertions; those boundaries were exercised on the green source. The original red receipt identifies baseline production HEAD/tree with the newly authored tests/helper layered on top, rather than a clean baseline-only checkout. Original raw evidence was preserved.

## Final independent evidence

- Harness: `test_creation_checkpoint_peer.py`, SHA-256 `b85603f916f9e2c80065492f838021d0fdb9fc10dbdfdc033173ef3691088ec4`.
- Raw output: `peer-final-da382520.log`, SHA-256 `553a56c42689e9fe8a02a6c5ae09d28be9518d37f44a1a08f3a9cc0043d2dd9d`.
- JUnit: `peer-final-da382520.xml`, SHA-256 `788ed57b44e77275cfb16bf4dac7a892acfb1539f94b142a269522d53335daf6`.
- Receipt: `peer-final-da382520.receipt.json`, SHA-256 `543d61cbc940c708525282f1589ddb000dce5f789bdd98a99c9072ac56630a73`.

The receipt records the exact command, interpreter, environment, source identity, before/after status, case outcomes, elapsed time, and file hashes. The earlier a8df83be log/XML/receipt remain separate.

## Remaining gates and isolation

The parent owns the full suite and any subsequent hosted/native/package qualification. These portable controls cannot establish native Windows metadata behavior or package acceptance. No remote action, CI dispatch/rerun/cancellation, or product edit was performed by this review.

Frozen PR #380 was independently observed still clean at local HEAD `13c550a55277b863e9a0388c2b6ef3b711ec25c5`, tree `994b3a993f6c041ed656d108807d3084ce34eb5c`. This checkpoint feature remains separate from that frozen source.
