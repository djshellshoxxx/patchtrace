# RQ receipt ownership: source-only successor handoff

Date: December 6, 2026, Pacific. Reviewed checkout: existing PR #312 at `3c85b5f657ec07ad18e195cee0398ca1b03e49ca`. **The receipt parent-substitution / moved-staging hold remains open.** This pass read source, tests, specifications, retained notes and locally available donor objects only. It made no production changes, ran no tests or probes, and performed no native, network or remote work. The contemplated current dynamic probe did not execute; this memo is not a reproduction receipt.

## Scope and current ownership

The unresolved RQ-00 writer is **`tools/research_qualification/receipt.py::write_receipt`**, used by the fixture CLI, performance harness and scorerun. `tools/release_qualification.py::main` is a separate release-gate report writer: it writes `--report` directly and optionally appends a workflow output. It does not call the RQ writer or own its temporary staging lifecycle. Its tracked-source parent checks protect source verification, not the RQ output directory. Do not apply the RQ repair to that similarly named tool by mistake. [RQ source][S1] · [release source][S2]

The retained December 2 handoff explicitly keeps parent replacement and moved staging unresolved, preserves POSIX/Windows/filesystem support, rejects a direct shared-publisher substitution, and keeps held #150 separate. These are source-recorded constraints; this pass did not refresh a live human/agent ownership claim. Before implementation, refresh the selected checkout and coordinator ownership, then attach the bounded repair to the authorized continuation. Neither this memo nor the old donor authorizes a whole-branch import. [Handoff][S3]

## Confirmed source facts

`write_receipt` has the following current sequence, unchanged in this checkout:

1. Validate the receipt; invalid input raises before output creation. `confine` resolves the requested path and checks it against the working directory, system temporary directory and operator-supplied `RQ_ALLOWED_DIRS` roots. This is an initial pathname policy decision; it retains no directory descriptor or identity. Existing symlink spellings resolving inside an allowed root are not categorically rejected. [Path guard][S4]
2. Create missing output directories, derive the immutable receipt filename and check for an existing target. Serialize the existing JSON shape with strict finite values, sorted keys and a final LF.
3. `mkstemp` exclusively creates a named stage in the output directory. The returned descriptor owns the bytes during write, flush and `fsync`.
4. Leaving `os.fdopen` closes that descriptor **before** `os.link(tmp, target)`. Both link arguments are pathnames. No held parent, stage identity, re-opened byte check or post-publication directory identity check connects that operation to the originally created file.
5. `finally` calls `os.unlink(tmp)` by its original pathname. `FileNotFoundError` is ignored; no identity check or anchored lookup determines whether the original stage moved or a different entry occupies that name. [RQ source][S1]

The maintained tests establish ordinary no-overwrite behavior, concurrent target preservation, cleanup exception precedence, collision cause, preservation of a successfully linked receipt when cleanup fails, and propagation of a cleanup interruption. They contain no current parent-rename or moved-stage scenario. Their existing cleanup contract is explicitly approved and must be preserved. This review read those controls; it did not execute them. [Tests][S5] · [Specification][S6]

### Consequences requiring future controlled verification

The ownership gap is confirmed by source. These race outcomes remain **hypotheses for the current candidate/platform** until an actual bounded regression executes:

| Proposed mutation point | Source-supported concern | Required observation |
| --- | --- | --- |
| Parent or ancestor moves/replaces after stage creation | Later absolute lookups can address a different directory or fail to find the original stage | No redirect, no false returned destination, foreign files unchanged |
| Parent moves after successful linking but before cleanup/return | Cleanup can see absence at the old path while the owned stage remains elsewhere; the returned path can be stale | Correct ownership cleanup and no success credit for an unavailable or substituted destination |
| Stage leaf is replaced before linking or cleanup | The pathname is not bound to the descriptor that held serialized bytes | Never publish substitute bytes or unlink a foreign entry |

Do not report these as reproduced vulnerabilities, assume identical Windows/POSIX behavior, or convert an unrun/blocked scenario into a pass.

## Why existing alternatives are not drop-in repairs

The shared `owned_publication.publish_bytes` dispatches only to Linux or Windows. Its Linux implementation requires `O_TMPFILE` and publishes through `/proc/self/fd`; unsupported primitives fail closed. RQ currently has no Linux-only dispatch or anonymous-stage requirement. Direct substitution would therefore add capability requirements to an existing writer whose ordinary path uses `mkstemp`/`fsync`/`os.link`. The current baseline already depends on working hard-link publication; this memo does not claim support for every filesystem. Establish actual baseline capability before asserting compatibility. [Shared publisher][S7]

Locally retained **held #150**, `2fdac2ea9042985ac3c98545d38ac3461d00f4cc`, changes the separate `tools/calibration/tier_r/receipts.py` writer and its build/pilot callers. That donor file is absent from this current checkout. Its source demonstrates parent anchoring and preserving completed results after publication failure, but it exclusively opens the **final** receipt and explicitly permits partial final evidence on write failure. That differs from RQ's staged atomic contract. Its tests are historical authored controls, including native-only cases, not current execution evidence. Selectively review the ideas and lineage; do not copy the writer or import the whole branch. [Held donor][S8]

## Compatible next implementation plan

**First amend the RQ contract, then implement within the existing writer/interface.** Preserve `write_receipt(document, out_dir) -> Path`, schema/version, filename/key generation, valid serialized bytes, allowed-root behavior, and immutable existing receipts. Do not reopen the completed scalar/timestamp, Git identity or cleanup-precedence repairs.

1. **Define the ownership lifetime.** Keep an operation context from admitted output directory through publication, post-publication verification and cleanup. It must bind the selected parent/ancestors and the exact staged file, record whether publication happened, and close every acquired handle once. A pathname alone is not ownership. Define the success point: the returned location still identifies the admitted parent and the published bytes at completion; a moved original receipt may be retained but cannot justify success at its stale spelling.
2. **Design capability dispatch before choosing a primitive.** Inventory the baseline-supported POSIX, Windows and filesystem combinations. Use directory-relative operations and held identity where supported; design the corresponding Windows handle lifetime and sharing behavior against actual supported cases. Retain a named-stage implementation where that is required for existing capability rather than imposing Linux anonymous staging/procfs globally. Directory-relative operations alone bind the directory, not a replaceable source leaf; the design must also establish exact source ownership. A sequence of path checks followed by path publication is not an atomic binding.
3. **Implement publication and cleanup as separate state transitions.** Validate/serialize, acquire owned parent and stage, write/flush, publish once without replacement, verify completion, then release owned resources. On error, preserve the original exception/traceback and collision cause. Remove a stage only through a mechanism that still owns that specific object. Parent moves must not strand an otherwise removable owned stage merely because its old spelling vanished; foreign replacement entries must survive. A real cleanup refusal remains visible under the existing bounded diagnostic contract. An already published receipt is retained, even when completion cannot be credited.
4. **Keep unresolved capability gaps explicit.** No backend may silently return to an unanchored pathname, overwrite a receipt, hide partial publication, or downgrade a supported platform merely to make the new race controls pass. If a safe backend has not been established for a baseline-supported case, the implementation is unfinished and the hold remains. This source-only memo establishes no universal portable primitive.

## Acceptance and evidence handoff

The successor should first author deterministic filesystem mutation controls at the actual creation/link/cleanup boundaries, preserving a failing baseline before changing production code. Future acceptance must cover:

- Ordinary valid writes and byte-identical round trips across the baseline-supported platform/filesystem matrix; output-directory creation, allowed-root aliases and no-overwrite collisions remain compatible.
- Parent and ancestor substitution before publication, parent movement after publication, stage movement/replacement, and concurrent final-target creation. Assert returned status/path, exact original and foreign bytes, owned-stage residue and handle closure independently.
- Write/flush/publication failure combined with cleanup failure; collision cause and traceback; cleanup-only failure after completed publication; interruption and descriptor-construction failure. Retain all existing maintained controls.
- Actual native Windows rename/share/reparse behavior and exact candidate evidence, separately labeled from portable simulations. Include Unicode paths and baseline-supported filesystem configurations. No Linux mock result qualifies Windows.
- Existing RQ receipt, CLI, perf-harness and scorerun caller regressions, independent lifecycle review, then the required exact-head qualification. Avoid recounting overlapping test totals as additional coverage.

Record source hashes, platform/filesystem capabilities, original failed attempts, final logs/XML, residual-path outcomes and independent review. Preserve historical receipts unchanged. Completion of this bounded writer repair would not close held #150, release-gate report ownership, native/manual acceptance or L1/L2/L3 accuracy gates.

## Source fingerprints

These inspected paths have no working diff from the stated PR #312 head. SHA256 values are observations of source bytes, not execution qualification.

| Path | SHA256 |
| --- | --- |
| `tools/research_qualification/receipt.py` | `a1896ce7dd2270d09f736b5e18c9fa9a7e2b09f68ff83df2b708479ad827b8a2` |
| `tools/research_qualification/pathguard.py` | `0a8ef1e6440fe6bc67fc4e1c829d7459ce7b06578b737e7a5f57612b52166a07` |
| `tests/test_research_qualification_receipt.py` | `c3ddeef5951fcb6a48cf3441fde5798192ab85d0204b289bd93b1f5214ba9e4e` |
| `src/patchtrace/owned_publication.py` | `fb6034a572b2407f6537df2804c8f211495843781d74058a49eee90d061036ce` |
| `tools/release_qualification.py` | `9549660e8641b327f1167b719378915b16defcf062ac7487cf83cd26210dd860` |
| `docs/plans/accuracy-validation-plan-20261106.md` | `e89c488211419f0b44e2f0cdc0063e61ddab43b1f692d7eae0d6552d86897f9b` |
| `docs/engineering/hourly-coordinator-handoff-20261129.md` | `497b24671d8a24aebb10e1d79e71f5fd809d497ebb7c3997c292c2061c4f322e` |

[S1]: https://github.com/djshellshoxxx/patchtrace/blob/3c85b5f657ec07ad18e195cee0398ca1b03e49ca/tools/research_qualification/receipt.py
[S2]: https://github.com/djshellshoxxx/patchtrace/blob/3c85b5f657ec07ad18e195cee0398ca1b03e49ca/tools/release_qualification.py
[S3]: https://github.com/djshellshoxxx/patchtrace/blob/3c85b5f657ec07ad18e195cee0398ca1b03e49ca/docs/engineering/hourly-coordinator-handoff-20261129.md
[S4]: https://github.com/djshellshoxxx/patchtrace/blob/3c85b5f657ec07ad18e195cee0398ca1b03e49ca/tools/research_qualification/pathguard.py
[S5]: https://github.com/djshellshoxxx/patchtrace/blob/3c85b5f657ec07ad18e195cee0398ca1b03e49ca/tests/test_research_qualification_receipt.py
[S6]: https://github.com/djshellshoxxx/patchtrace/blob/3c85b5f657ec07ad18e195cee0398ca1b03e49ca/docs/plans/accuracy-validation-plan-20261106.md
[S7]: https://github.com/djshellshoxxx/patchtrace/blob/3c85b5f657ec07ad18e195cee0398ca1b03e49ca/src/patchtrace/owned_publication.py
[S8]: https://github.com/djshellshoxxx/patchtrace/blob/2fdac2ea9042985ac3c98545d38ac3461d00f4cc/tools/calibration/tier_r/receipts.py
