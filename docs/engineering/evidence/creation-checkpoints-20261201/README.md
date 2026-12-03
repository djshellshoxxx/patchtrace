# Ordinary creation checkpoint evidence — December 1, 2026

This authored prepublication evidence packet retains **40 exact UTF-8
files**, 4,301,651 uncompressed member bytes.
The [receipt index](receipt-index.json) binds every original path, archive member,
size and SHA-256. The [archive](receipts.tar.gz) is 495,709
bytes, SHA-256 `b7368d5399b15b180f2b91c60189cf8b7d14855c651de3b2bf344356a2169b69`. Safe unique regular-file names, complete gzip/tar
round trip and every original member byte/hash were verified without extracting
or executing a target.

## Source and evidence boundaries

The reviewed local commits are `a8df83bead36731c2bbadefcbf262f330143418f` then
`da38252045f96215c39cf8de6c5c2796ef575db2`. Prepared remote equivalents are
`1468586f9e7148ed363e5a215ed6778bc153140b` then
`558206b529c937d932baf66f41cc79aa94a3976b`, with identical respective trees
`2314557b71c4745bf051f8da0ad986dd707d0bf6` and
`c5148f9e5d5a66f8ebddb7f3907922cdf87140c4`. Their mapping and verified remote
commit/parent records are archived; source objects were unreferenced at this
authored checkpoint. The qualified base is main
`ccf5c370f35f44c1951b5c1b74912434a208c8ed`.

Original red controls, authored and independent runs, receipts, schema/Ruff output,
the external review harness and source-equivalence records retain their original
bytes and source identities. The [small source review](REVIEW-da382520.md) is
also visible separately; its exact original remains archived as
`independent/REVIEW-da382520.md`. Receipt absolute paths describe the original
execution, while the index maps relocated archive members.

## Actual full result and separate recovery

`full/receipt.json`, `full/pytest.log` and `full/results.xml` preserve the completed
full run on clean `da382520` / `c5148f9e`: **26,143 cases; 25,966 passed, 172
skipped, 4 xfailed, one AF_UNIX constructor EPERM failure, zero errors**. All 67
new authored cases pass. Exit code remains 1; this is a non-green local run.

Exactly 11 added skips were missing site dependencies (ten Pillow and one Segno).
`site-recovery/` retains all six original records for the exact lock installation,
environment, selected nodes and unchanged recovery: **11 passed, zero skipped,
failed, errored or xfailed** on the same clean source. Site packaging 26.3 shadows
shared 26.4 only in that isolated recovery environment; pytest remains 9.2.0.
The original full result and its 172 skipped cases are not rewritten. The other
161 ordinary skips and four xfails remain uncredited. Neither recovery nor focused
tests constitute an additional full-suite pass; overlapping counts are not summed.

No native Windows or current-source hosted acceptance follows from portable fault
controls or this local result. Parent #380's completed 22-job qualification and its
original failed full/recovery evidence are retained in the separate
`consolidation-qualification-20261201` packet. No target fixture DLL/PDB, target ZIP,
project database, wheel/environment, package binary or temporary fixture tree is
included here. The redundant source-publication-payload is intentionally excluded.
