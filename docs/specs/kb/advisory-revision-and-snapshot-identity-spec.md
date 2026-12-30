# Advisory revisions, snapshot identity, staleness and cache keys (KBF-03)

Status: draft, developer-ready design; section 5 (KBB-03, the explain path) and sections 5.2 and 5.3 (CSAF applicability in a KB context) BUILT 2026-12-24. Date: 2026-10-15. Base commit: `54fd085`. Proposed alias: KBF-03. Owner packages: `enrichment/{cve,contracts,storage}.py`, `intelligence/{storage,explain}.py`, `intelligence/csaf/applicability.py`, `kbcorrelation/{index,context,leads}.py`, `kev/store.py`. Reads with KBF-01, KBF-02, SPEC-07 s8, SPEC-35 section I, KB plan s7.4.

## 1. Purpose and non-goals

Purpose: say precisely how a revised advisory, a re-fetched CVE record, a second KEV catalog or a replaced CVRF month changes what the product shows, which identifier changes when, and when a stored result is declared stale instead of silently recomputed or silently reused.

Non-goals: changing any persisted field (additive only; no migration); a version-control history browser; automatic refresh; merging two revisions into one claim.

## 2. Identity rules (all BUILT unless marked)

| Object | Identity | Inputs (and what is deliberately NOT an input) | Code |
|---|---|---|---|
| `CveSnapshot.snapshot_id` | `domain_id('cve-snapshot', 1, {cve_id, normalization_version, response_digests{provider: sha256}})` | NOT `retrieved_at`: re-fetching identical bytes later yields the same id with a different `retrieved_at` | `enrichment/cve.py:183` (`_snapshot_id`) |
| imported snapshot (`correlate --snapshot FILE`) | must equal the recomputed id, `retrieved_at` must parse as ISO 8601 with offset | the digests inside the file are CLAIMED; an attacker can forge a consistent id, so the file stays `unverified` (ACQ-10 fix checks consistency, not authenticity) | `cve.py:175-178`; `tests/test_enrichment_cve.py::test_acq10_*` |
| merged snapshot (`select_latest`) | same recipe over the per-provider chosen digests; `retrieved_at` = OLDEST contributor (conservative), `provider_retrieved_at` = when each provider answered, `normalization_version` = lowest contributor | order of arrival, `provider_retrieved_at` | `cve.py:402-459` |
| CVRF/CSAF/KEV document | `doc_id = domain_id('kbc.source', 1, {kind, sha256 of decompressed bytes})` | URL, retrieval time (a fetched and an imported copy of the same bytes are ONE document) | `kbcorrelation/contracts.py:SourceDoc` |
| CSAF facts | `facts_id` from source sha + `NORMALIZER_VERSION` | retrieval time | `intelligence/csaf/normalize.py` |
| CSAF retrieval | `retrieval_id` per acquisition; many per source sha | - | `intelligence/storage.py:add` |
| KB context row | `context_key = domain_id(..., {inv, base_revision, edge_set_digest, csaf_source_shas, rules_digest, lexicon_digest, kev_snapshot_sha (always None today), older, newer, scope_id})`, plus `csaf_applicability` when a card restates a CSAF statement (section 5.3) | KEV: the field exists but is `None` until KBF-06 binds KEV | `kbcorrelation/context.py:context_key` |
| Leads result (`pilot`) | `result_id` over every input digest + config + limits + rules + tiers | clock | `pilot/keys.py` |
| Search index | `index_key = domain_id('search-index', 1, [(group, digest16)...])[:16]` | cache location | `search/build.py:BuildRequest.index_key` |

Invariant I1: an id never depends on wall-clock time, absolute path, thread, locale or argument order. Invariant I2: a record with an unknown newer major is read-only and never downgraded.

## 3. Revision semantics per source

1. CVRF month (`kb index`): a revised month has different bytes -> a new `SourceDoc`; per release month the revision with the newest `current_release_date` (tie: `doc_id`) is ACTIVE; older ones stay in the index, are listed `superseded` and never deleted (`index.py:111-166,299-300`). Coverage has two axes: the document ids, and `watermark_current_release_date` with the fixed sentence "Revised CVEs may sit in earlier documents." (`scope.py:24-25,189-193`).
2. CSAF (`intelligence`): `supersession(facts)` marks a document superseded when a newer revision of the same `tracking_id` exists. `AdvisoryStore.applicability()` resolves OLD/NEW over EVERY stored document, so a newer revision that no longer lists the CVE supersedes the older claims (audit C-03 fix). `explain.build_report` does the same (fixed 2026-12-24, section 5; before that it dropped the documents that do not list the CVE and could show an older claim as current). It feeds `intelligence explain` and the Leads advisory gate.
3. SUG / NVD snapshots: no upstream revision field is stored; the NVD record status is (`record_status`, SPEC-07 section 8: a rejected CVE is no context, a snapshot without a status is unknown); a changed body is a new `response_digests` entry and so a new `snapshot_id`; `select_latest` picks, per provider, the newest answer (`provider_retrieved_at`, else `retrieved_at`; ties: smallest `snapshot_id`), except that an NVD rejection stands until a certainly newer NVD answer records another status (SPEC-07 section 8); snapshots that supply nothing are reported as `ignored`, never deleted (`cve-snapshot` rows are never evicted, `storage.py` retention).
4. KEV: each catalog is a snapshot named by its raw SHA-256; a pointer file names the current one; `prune` keeps the snapshot the pointer names even if its description is damaged (INT-1 fix). Drift between two snapshots is `kev diff`.
5. Winbindex record: `<name>@<data_date>.json[.gz]`; the newest data date wins for a name; older files stay on disk.

## 4. Staleness: what is stale, who says so, what the user sees

| Stored thing | Becomes stale when | Mechanism | User text |
|---|---|---|---|
| `kb-context` row | project revision, older/newer sha, run, rules/lexicon digest changes | enrichment `Guard` + fingerprint; link state `stale` requires `stale_reasons` (`contracts.py:498-503`) | KB14 "This context was prepared for a different file pair, analysis run or advisory revision. It is shown for reference; navigation is off." |
| `kb-context` row | a NEWER CVRF/CSAF revision for the same CVE is imported AFTER the attach | NOT DETECTED today (`edge_set_digest` is computed at attach and never re-checked against the workspace); specified in section 6 | proposed: "A newer revision of {document} is loaded (revised {date}). Refresh the context." |
| Leads result | the stored `PilotInputs` differ from `known` in any NAMED field. The Leads dock names only four: `older_sha256`, `newer_sha256`, `ghidriff_run_id`, `raw_sha256` (`ui_leads.known_inputs`). `PilotInputs` also holds `advisory_facts_ids`, `kev_snapshot_id`, `kb_link_digest`, `tool_keys`, `unified_result_id`, `secondary_set_ids`, but the dock does not pass them, so importing or revising an advisory AFTER leads were prepared does not mark the leads stale (by reading `pilot/store.py:284-287`; UNVERIFIED by a running test) | `pilot.store.load` -> `_changed` | L6 "These leads are out of date: {changed}. They are shown for reference only." Proposed in KBB-18: pass `advisory_facts_ids` (and later `kev_snapshot_id`, `kb_link_digest`) in `known_inputs` |
| Search index segment | its group digest changes (inputs pinned in `SourceSpec.inputs`) | per-group `digest16`; unchanged groups are reused | coverage status `stale` / `missing` |
| Derived enrichment cache | any stage input digest or algorithm digest | `tests/…/algorithm_digests.json` | cache miss |

Rule S1: stale data is shown for reference with navigation disabled; it is never silently recomputed in the GUI and never deleted. Rule S2: "no newer revision is loaded" is not "this is the latest revision" - coverage text must say what was checked (KBF-01 coverage words).

## 5. The explain path (KBB-03; BUILT 2026-12-24)

```
build_report(cve, advisories, older, newer):
    unique       = {a.source.sha256: a for a in advisories}          # EVERY stored advisory
    relevant     = sorted([a for a in unique.values() if a.facts.vulnerability(cve)], key=_order)
    if not relevant: raise PT-INTEL-NOTFOUND
    superseded   = supersession([a.facts for a in unique.values()])  # OR the stored flag of each advisory
    applicability = resolve(cve, [a.facts for a in unique.values()], older, newer, superseded=superseded)
    current      = [a for a in relevant if not superseded[a.facts.facts_id]] or relevant
```

Rules:

- E1. A CVE that every current revision of a tracking id has dropped is `unknown` from that advisory, never `affected`, `fixed` or `not_affected` taken from an older revision. A withdrawal is a missing statement, not a statement that the product is safe.
- E2. The older revision stays in `sources` and `facts` with `superseded: true`, its statuses stay in `applicability` with `superseded: true`, and its id is in `superseded_sources`. A limitation names the current revision and says that nothing replaces the older statements; `unknowns` names the older one.
- E3. The callers (`intelligence explain`, `pilot`'s `StoredAdvisorySource`) pass every stored advisory. A caller that passes only the listing documents gets the same resolution from their stored `superseded` flag, without the name of the current revision. A document counts as superseded when either the flag or the passed documents say so.
- E4. Documents of another tracking id, and a VEX file that still lists the CVE, are not superseded by the withdrawal.
- E5. When no current document lists the CVE, the CWE profile, hypotheses and anchors still come from the superseded text, because they only guide a search; a limitation says so. The Leads gate is then `unverified`, not `applies`.

Compatibility: `intelligence/1` and stored rows are unchanged; the report is derived at read time, so an old project shows the corrected result without a migration. A Leads result stored before the fix keeps its recorded gate until the leads are prepared again: its inputs name the same documents, so it is not marked stale.

Not covered: two different documents that are both the newest revision of one tracking id (same release date and version), of which only one lists the CVE. Both are current (`supersession`), so the listing one still speaks.

### 5.1 Validation limits in the report (KBF-02 section 4; BUILT 2026-12-24)

CSAF validation does not run every CSAF 2.0 test, and a document that violates a test that is not run is accepted. The report therefore ends its `limitations` with one line naming those tests, taken from `facts.validation.tests_not_implemented` of the documents it reports (superseded ones included); the JSON and Markdown exports and the Leads context notes carry it, and `intelligence import` prints it in text mode. The stored list is untrusted: only well-formed test ids (`6.1.8`, `6.2.2-6.2.19`) are repeated, at most 32, with the number left out. No list, no line. Test: `tests/test_intel_limitations_list_untested_validation.py`.

### 5.2 `AdvisoryPort.report_for` (BUILT 2026-12-24)

`report_for(cve, facts, older_sha256, newer_sha256, *, superseded=None)` restates what CSAF documents state about the products tied to two files. It is pure over its arguments and bound in `kbcorrelation/wiring.py`.

- Input: `facts` are `parse_csaf` results. They include the current revision of each advisory that lists the CVE even when that revision does not list it, so the rule of section 5 holds: a newer revision that dropped the CVE supersedes the older statements. `superseded` holds the source SHA-256 of the documents that the caller's own index lists as replaced, and then the index decides alone: two revisions that it cannot order are both current, so the report claims no order either. Without it the dates and revision numbers decide (`supersession`). Order and repetition do not matter.
- Output: `{applicability, withdrawn}`. `applicability` is the `intelligence/1` `ApplicabilityReport` of `resolve`, or null when no document lists the CVE or a SHA-256 is missing. `withdrawn` holds the sentences of rule E2 that name a current revision which no longer lists the CVE.
- The SHA-256 values are recorded identities (`record-only`), so a file-hash match is a `candidate` mapping, never `verified`. An untied side is `unknown`, never `not_affected`.
- Facts that are not a valid `AdvisoryFacts`, or digests that are not SHA-256 values, are `PT-KBC-SOURCE`.

Test: `tests/test_kbc_report_for.py`.

### 5.3 CSAF applicability on a KB context card (BUILT 2026-12-24)

`KbService` binds the port to the pair of an attach or a repair, and `build_bundle` asks it once for each CVE that has a card. The answer is a vendor statement about a product. It is never evidence that a changed function is the fix, and the card text says so.

- Which documents speak: the CSAF documents of the saved search scope (section 14). The current revision of the same advisories decides supersession, whether or not the search selected it; a superseded revision outside the scope is not read. When the current revision states the CVE only outside the saved scope, the side is `unknown` and an unknown asks for a repeated search: its text is not used, and the older text is superseded.
- When a card changes: only when a document of the scope states a status, current or superseded, for a product tied to one of the two files. Otherwise (no CSAF document, an unlisted CVE, untied files, a missing SHA-256) the card keeps "unknown (no loaded document states applicability to these two files)", and the bundle and its key stay byte-identical.
- Text: `{assessment}: older file {resolution}, newer file {resolution}; a vendor statement about products tied to the recorded SHA-256 of each file (a candidate mapping, not verified), not proof that any changed function is the fix; restated from CSAF {tracking id} revision {n}[ (superseded)], ...`. The qualifier comes before the source list, so the 500-character Leads chip keeps it. Advisory text is cleaned and bounded.
- Withdrawn CVE: both sides read `unknown`, the superseded revision is labelled, and an unknown names the current revision that dropped the CVE. It never reads `affected`, `fixed` or `not_affected`.
- Disputes (SPEC-31-B B4): a side reads as settled only when the index disputes no fix row for the CVE and the product of its statement. The index makes that decision in one place, `ReverseIndex._admit`, for lookups, edge digests and cards, so a card and a lookup cannot disagree and no list of causes has to be complete. A side reads `contradictory`, and an unknown names the documents, when for that CVE and product
  - another current document states the opposite: "not affected" against affected or fixed; or a fix row, or an affected or fixed status, against "not affected". A fix row that its own document disputes counts as a fix row;
  - the document of the statement lists both a fix row and "not affected" for the same product id (NEG-08). Two product ids of one scope inside one document are not compared, because several builds of one Windows release share a scope;
  - another active revision of the same advisory, whose order is unknown, does not have the same fix rows and statuses (`REVISION_EDGE_CONFLICT`, or no row at all);
  - the index disputes a fix row for any other reason, for example because two snapshots of one CVRF month, or two revisions of another advisory, disagree on the row and nothing orders them. The unknown then says that the index disputes a fix row for the product and names the documents that take part, which can be a single document that contradicts itself. No document has to state the opposite.

  This holds for every status that a side can state, also `under_investigation`; a side without a status stays `unknown`. Like the warnings of a lookup, the comparison uses the whole loaded index. The first three causes also cover contradictions between statuses that have no fix row. A `vendor_fix` that names no KB gives the index no row, so it is not compared.
- Orientation: when the older file reads fixed or not affected and the newer file reads affected, an unknown asks for a check of the build order and the product mapping (SPEC-28 `orientation`). It is not added when a side is disputed or unknown.
- Revisions that disagree: `resolve` (SPEC-28) calls a side `contradictory` when a superseded revision of the search stated another status for the same product, and picks no winner. The card keeps that answer, the same as `explain`, and an unknown says that the other statement is superseded. It is not a `SOURCE_STATUS_CONFLICT`: no row becomes disputed.
- Selected product: when the statement for a side is not about the product the analyst selected, an unknown says so. The statement stays visible, because it is about the file.
- Sources: the current documents that an unknown names (a revision that dropped the CVE, an opposing document, a current revision outside the scope) join `ContextBundle.sources`, so the project keeps their bytes. A repair rebuilds the context from the current index and copies every source that the rebuilt context cites, also one that the first attempt did not know. A superseded revision does not join: the sources of a context are current documents, and `kb leads` calls a context stale when one of them is replaced. Its bytes stay in the workspace.
- Cost: one pass over the index for each side and CVE, whatever the number of products an advisory ties to a file.
- Key: `context_key` gains `csaf_applicability`, the changed card texts by CVE and the unknowns of the context, and only when there is a changed card. A superseded document decides that text and is not a source, so without this two contexts could share a key. The value is read from the stored `ContextReport`, so a reader that recomputes the key of a stored bundle (`pilot/sources/kb_context.py`) needs nothing else. `CONTEXT_KEY_VERSION` stays 3, and every stored key stays valid.
- No persisted field, schema or chip state changes: `CveCard.applicability` exists, and the Leads applicability chip stays `unknown`. A stored context is not rewritten; a new attach or repair derives the new text.

Test: `tests/test_kbc_context_applicability.py`.

## 6. Staleness for a later-loaded revision (KBB-03 part 2)

Add (additive, no persisted field changes): `kb explain` and `kb leads` compute `current_edge_set_digest` from the CURRENT workspace index for the context's lead and compare with `bundle.edge_set_digest`; if different the report gets state `stale-advisory` (a new value of the existing free-text `stale_reasons`, not a new enum) and the sentence above. Algorithm:

```
def advisory_drift(bundle, workspace):
    index = load_index(workspace, ports)
    now = edge_set_digest(index.edges_for(bundle.lead, scope_id=bundle.scope_id))   # same function as at attach
    return None if now == bundle.edge_set_digest else StaleReason('advisory-revision', newest_doc_date(index))
```
Cost: one index load (bounded by KbcLimits) on the worker thread; the GUI never calls it directly.

## 7. Cache keys (single table; every derived cache must name these)

parse = `{doc_sha256, dialect, parser_version, alias_catalog_version}`; context = section 2 row; leads = `{context_key, run_id, raw_sha256, ranking_config_digest, unified_result_id, secondary_set_ids}`; search segment = `(group, table_sets, inputs)`; tool evidence = tool version + binary sha + rule pack + options; derived enrichment = stage inputs + algorithm digest. A digest that cannot be computed makes the cache MISS, never a hit.

## 8. Error codes

`PT-KBC-STALE`, `PT-PILOT-STALE`, `PT-TOOL-STALE`, `PT-SEARCH-STALE`, `PT-FAB-STALE`, `PT-ENRICH-STALE` already exist; no new code. `PT-INTEL-NOTFOUND` stays "no stored advisory lists {cve}". Imported-snapshot errors: `PT-ENRICH-INPUT` with the text `snapshot {n} snapshot_id does not match its provider digests` or `snapshot {n} retrieved_at is not ISO 8601 with a timezone` or `snapshot {n} provider_retrieved_at does not fit its providers and retrieved_at` (BUILT, real strings).

## 9. Security and privacy invariants

Imported snapshots and documents are `unverified-local-file`; no consistency check is called verification. No revision is deleted by sync, refresh, prune or retention. No result is recomputed behind the user's back. Revision text (titles, notes) is untrusted.

## 10. Budgets

`select_latest` over 5,000 snapshots in under 1 s; `advisory_drift` over a 60-document index in under 250 ms on the worker; no GUI-thread index load.

## 11. Test plan

New (red first): `tests/test_intel_explain_supersession.py` (section 5, BUILT); `tests/test_kbc_report_for.py` and `tests/test_kbc_context_applicability.py` (sections 5.2 and 5.3, BUILT); `tests/test_kbc_advisory_drift.py` (import r2 after attach -> `kb explain --json` carries the stale reason; unchanged index -> no reason); `tests/test_enrichment_snapshot_identity.py` (same bytes at two times -> same id; one changed digest -> different id; merged id equals fresh id over identical responses - the docstring promise at `cve.py:403`); existing `test_kbc_*` index revision tests stay green.

## 12. Open questions

Q1 Should `snapshot_id` ever include `retrieved_at`? Default no (additive-only, and identical bytes are identical evidence). Q2 Show the number of loaded revisions in `kb index status`? Default yes (cheap). Q3 Should the Leads dock offer "refresh advisory context" or only point to the KB dock? Default point.

## 13. Acceptance

Sections 5 and 6 tests green; `grep -n "vulnerability(cve) is not None" src/patchtrace/intelligence/explain.py` shows the filter applies only to the `relevant` display list, never to the argument of `resolve`.

## 14. Saved KB/CVE scope amendment (2026-11-18)

For new derivations from a saved KB/CVE investigation, the coverage reference,
coverage body and recomputed `kbc.coverage/1` identity must agree. Exactly one
coherent, readable saved scope is required before service writes or recovery's
interrupted-attempt writes. Repair checks both the current revision and each selected
journal revision. An invalid or detectably changed scope is a `PT-KBC-SCOPE` refusal
asking the analyst to repeat the search, with prior evidence and decisions retained.

Cached scopes keep their exact `doc_ids`, including an empty set, and explicit file
IDs remain finite. Month selectors retain their recorded months, but do not contain
exact historical revision identities; detectable coverage/watermark drift requires
a repeat search. The full current index determines active/superseded and native
ambiguous admission before selection. Never reconstruct an advisory subset index
to restore an older claim. Unreadable current source inputs prevent establishing
that admission set. Pair/file-only product contexts keep their existing contract.

Cached coverage may reconstruct the selected population's logical revision heads
solely for inspection bookkeeping, retaining valid existing receipts that count one
CSAF logical revision while retaining multiple snapshot IDs. This does not determine
current claims: source admission still uses the complete index.

For newly built contexts, `edge_set_digest` is the existing `kbc.edgeset/1` digest
over canonical edge IDs of selected, globally active source documents. Reuse that
same digest in the bundle and context key. Unrelated readable source additions do
not change a saved context's key. A current global native revision conflict substitutes
the existing disputed edge identity in both lookup and digest; a change in admission
must not alias two different contexts under the same key. This changes new derivation only: legacy bundle
deserialization and recorded JSON exports remain unchanged, with no schema migration
or automatic historical rewrite. See the saved-scope acceptance in the KB integration
plan. The earlier draft's independent freshness proposals are not accepted or closed
by this amendment.
