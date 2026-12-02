# Consolidation qualification evidence — 2026-12-01

This archive preserves parent PR #380 qualification. Published head `4901acb9acb33a31f31459bb7493b90be4af907a`, actual PR CI checkout `367b6c123e6497d6f4d269d660b7be53b357c1a4`, and complete qualified tree `994b3a993f6c041ed656d108807d3084ce34eb5c` remain separately attributed. Main merge `ccf5c370f35f44c1951b5c1b74912434a208c8ed` has the same tree. The original local full run records local head `13c550a55277b863e9a0388c2b6ef3b711ec25c5`. This is not evidence for the newer creation-checkpoint source or later postmerge executions.

## Files

- [receipts.tar.gz](receipts.tar.gz): **178** evidence members, **3,254,957 bytes** compressed.
- [receipt-index.json](receipt-index.json): exact paths, sizes, SHA256 hashes, source identities, original ZIP/member integrity records, exclusions and verification results.

Archive SHA256: `0e364036ddc83a0aacffc4a7e5c1b29cf36c6bd8fc351daf09f020c189739441`.

## Included evidence

`parent-local/` contains exactly **17 original files**, totaling **6,467,593 bytes**, selected by the parent-local manifest. Every original size/hash matches. The failed full run, exact recovery selection, shorter-path diagnostic and paired retention controls remain unchanged. Original failures, teardown errors and host-capability limits are not relabeled as passing results.

`hosted/` retains current parent-source logs, API observations, final receipts, verifier/source records, QA XML archives, analysis-only native ZIPs, and package manifests/checks. Original log BOMs and line endings are preserved. Earlier pending observations remain historical; later completion/qualification receipts preserve final outcomes separately.

`final-integration/` includes merge verification, the qualified merged PR body, donor dispositions and unchanged branch refs, superseded closures and draft retarget evidence. The three closure preflight records and `expected-package-source.json` are included.

## Deliberate exclusions

The shared native DLL ZIP and Windows unified DLL ZIP are excluded. The exact shared native text manifest is retained. Only the two raw Windows unified result JSON files were extracted into `hosted/46630940428/unified-windows-results/live-out/`, without normalization. Their original archive/member hashes and CRCs, and the excluded DLL members' names/sizes/digests, remain in the index.

Downloaded package binary ZIPs are excluded; artifact IDs, digests, manifests, logs and receipts remain. Source publication payloads, pytest fixture trees, preparatory drafts and creation-checkpoint feature evidence are outside this archive. The index records each explicit omission.

The scan found **116 synthetic test-value occurrences** in four original collection/JUnit reports. They are parameterized test names from eight tests in five frozen source files. Their exact document hashes, finding hashes, counts and source provenance are recorded in the index; only those exact reviewed reports receive the fixture exception. No actual signed download reference or unreviewed credential candidate was detected. No raw logs were redacted or normalized. Safe public artifact API IDs/digests remain intact.

## Integrity and scope

All **13** inspected original ZIPs passed CRC and safe/unique regular-member checks; **11** analysis/QA ZIPs are retained. The complete gzip CRC/ISIZE and every tar member's original bytes/SHA256 were verified. A second build was byte-identical. Paths are sorted; archive ownership, modes, timestamps and gzip filename are normalized. The index records the Python/zlib toolchain.

No downloaded executable or product code was run during packaging. Verifiers retain original source/workspace references; omitted binary inputs are represented by their original hashes and verification records. The adjacent parent qualification record explains outcomes; original receipts and their limits remain authoritative.
