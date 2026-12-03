# Current-main Mergify integration evidence

See [the continuation](../../mergify-main-sync-20261203.md) for source identities,
commands, review and remaining gates. The before-fix census test failed once on
tree ea3e88c60b1b494b1915d4e653a03805f0e6746d. The corrected four-module
selection passed 172 tests and 24 subtests with one existing strict CODEX-5
expected failure on tree3785aa88a9267a5a7e496b5d12cd93f7c1a85356.
The JUnit suite total197 includes24 subtests; it has173 testcase elements,
zero errors/failures and one expected failure represented as skipped. This
distinction does not count the expected failure as a passed test.

Raw command/log/exit/JUnit records are retained unchanged. The independent
audit is source-only, and independent-review.json reconciles the earlier
receipts without rerunning tests. environment.json identifies the rebuilt
test runtime. The checksums index excludes itself. None of this evidence
qualifies a full application, Windows/native/package run or new Mergify upload.

The original SHA-specific hosted receipts remain at their original workflow
runs. The current publication must receive its own applicable hosted checks.
The unresolved Codex reporting contract keeps PR385 draft.

Original log/XML bytes are stored losslessly in `receipts.tar.gz`, including
pytest diagnostic whitespace. Extract beside the JSON receipts to reproduce
the original layout. `checksums.json` records each archive member separately.
