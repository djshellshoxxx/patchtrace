# SPEC-31-B: MSRC Sources, KB Reverse Index, Coverage and Product-Scoped Remediation

Status: developer-ready sub-specification; provider implementation/research required. Parent: [SPEC-31](../kb-cve-correlation-and-acquisition.md). Depends on SPEC-31-A. Owner: metadata source worker. No project mutation, Qt or binary acquisition.

## B1. Verified source entrypoints and deferred assumptions

Repository already supports per-CVE SUG requests using https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability/{CVE} and NVD CVE API 2.0 through enrichment.intelligence. Reuse those exact contracts and session-only consent. Microsoft's public MSRC Security Updates API example module documents Get-MsrcSecurityUpdate and Get-MsrcCvrfDocument / monthly releases, not a verified universal public KB->CVE query endpoint. Its published Get-MsrcCvrfAffectedSoftware and KBArticle examples establish a document-oriented extraction strategy. Live availability/schema of individual endpoints MUST be probed and recorded against real captures before enabling any new network route.

CSAF provider URL discovery uses the publisher's well-known provider metadata and official index/rollup service only after validating the discovery chain and profile; no guessed filenames. CSAF is optional until SPEC-28 implemented. Never infer that SUG, CVRF and CSAF are independent confirmations; group by common MSRC advisory/release revision.

Sources are divided:
1. MSRC per-CVE: authoritative for the record's stated remediation/products, if explicitly present; CVE-first.
2. Official release/CVRF feed: creates a bounded searchable index of contained vulnerabilities/remediation rows; KB-first reverse query after indexed coverage.
3. CSAF: product status/remediation and revised advisory context; use validated import first, fetched provider later.
4. NVD: vulnerability/CWE corroboration, not automatic Microsoft KB evidence.
5. Winbindex: candidate file metadata, never adds CVE facts.
6. Official KB support article: product/build and supplemental stated facts; no automated HTML extraction in first release.

## B2. Discovery and sync plan: no invented API

Define SourceDiscoverySnapshot {index_uri, retrieved_at, source_kind, raw_sha, discovered_document_ids, covered_date_start/end, pagination_complete, errors}. The user must specify a date window or accept last 24 months; max span 60 months per request. Never claim a complete index of all historical KBs. For KB search, first query locally accumulated remediation links; if coverage insufficient, present exactly which months/documents could be fetched, sizes if known, hosts/URLs, and estimated document count, then request consent for the enumerated operations.

Use a two-stage sync:
- Stage 1: fetch and validate official release identifiers from a documented updates/release index (or load a signed/locally provided index); persist pending IDs and release metadata.
- Stage 2: fetch a bounded page/batch of release documents with cancellation and per-document size/time limits; normalize to edges; atomic checkpoint each completed document and record failed IDs.
Resume by skipping exact {URI,ETag or raw digest, parser version} snapshots. Conditional GET is allowed only when HTTP metadata is present and well formed; 304 means reuse the verified cache, not source revalidation. Any change creates a new immutable revision. Cursor is a pure key {window, ordered_release_id, source_version} and can be resumed after crash.

For one KB, searching the reverse index is constant work relative to advisory corpus using SQLite indexed fields; do not fan out into all CVE requests blindly. When only per-CVE API is configured, an uncached KB query reports 'index unavailable/insufficient coverage', not zero results. Never manufacture a KB GET endpoint.

## B3. Parsing pipelines and edge policy

Network boundaries use existing HTTPS allowlist, exact template and per-operation consent. Strict JSON: duplicate object keys rejected, non-finite numbers rejected, UTF-8 decoded only, size/depth/item count limited, clock metadata validated, unknown required schema versions rejected. Keep raw compressed representation separately from decoded SHA when appropriate. Reject zip bombs, pointer collisions and unexpected remediation shapes with a typed partial/error, not silent fallback.

Normalize a claimed remediation only when all necessary facts occur in the same vulnerability/product scoped record:
- CVE ID validated and present in vulnerability node;
- KB article or remediation reference is structurally linked to that CVE;
- product(s) in remediation resolve through the current document product tree/product groups to concrete ids;
- remediation kind is a vendor fix or explicitly documented security update, not generic mitigation/workaround;
- evidence locator points at exact structured record;
- revised/vex product 'not affected' conflicts stay flagged as current contradiction, never overwritten.

Separate relation outputs: vendor-remediation, vendor-association, mention-only, package-contains, analyst-asserted, disputed. Text grep matching digits is never a verified remediation. A product group with several architectures must expand into per-product rows without erasing distinctions. If a remediation names 'All Windows' with no resolvable product identity, keep a group-scoped claim and mark applicability unknown; no fabricated product rows.

Example synthetic normalized claim:

~~~json
{
  "kb": "KB5000001",
  "cve": "CVE-2099-10001",
  "product_scope_id": "synthetic-client-amd64",
  "semantics": "vendor-remediation",
  "document_id": "sug-fixture-sha",
  "pointer": "/vulnerabilities/0/remediations/2",
  "source_release_id": "2099-Feb",
  "status": "resolved",
  "coverage_id": "coverage-fixture-id"
}
~~~

CVE count is counted per distinct canonical CVE and product row, while records from different months/revisions remain separately visible. Do not collapse a KB mentioned by a revision into a new vendor-remediation edge without checking the kind.

### B3.1. Bounded native MSRC monthly JSON adapter (2026-11-01)

`msrc-cvrf-json/1` accepts the native v3 API monthly JSON structure captured from the official
`/cvrf/2024-Aug` and `/cvrf/2026-Oct` routes. The prior `cvrf-json/0` and `cvrf-xml/0`
synthetic dialects remain supported; native XML and unknown structural dialects remain unsupported.
Dispatch requires native `DocumentType.Value = Security Update`, a monthly
`DocumentTracking.Identification.ID.Value`, final document status `2` (paired official XML says
`Final`), `ProductTree.FullProductName[]`, and `Vulnerability[]`. Document `Version` is revision
metadata, not a format-version declaration. Wrong root shapes, mixed synthetic/native/CSAF markers,
and unverified document-status codes fail with `PT-KBC-SOURCE`. The public importer applies the
ambiguity guard before dispatching to either the CVRF parser or the real CSAF validator; neither
dialect may hide contradictory fields as tolerated extensions.

Read native fields directly; do not convert to a fictional lowercase document. Edge/status/problem
pointers use the original key case and array positions, e.g. `/Vulnerability/193/Remediations/0`.
Diagnostics for an absent `DocumentTracking.CurrentReleaseDate`, vulnerability `CVE`, or remediation
`Type` point to the nearest existing parent object and name the missing field in their detail. If the
field is present but invalid (including JSON null), its diagnostic retains the exact field pointer.
These diagnostic locators must resolve in the imported bytes; they do not insert missing fields or
alter the adapter's acceptance, applicability, or revision-ordering rules.
Source IDs/digests and stored raw objects refer to the exact imported bytes. Derived factual fixtures
are explicitly labelled projections with both capture and fixture hashes and upstream index maps;
their pointers resolve in the fixture, not the full capture. Local import remains unverified, and
fetch authenticity still comes exclusively from the existing consented transport. No network route,
consent, host policy, binary acquisition or CVE-to-function proof changes in this adapter.

`FullProductName` is the product dictionary, following the pinned official PowerShell sample.
Do not re-expand the duplicate descriptive `Branch` tree or fabricate product groups. Duplicate
product IDs are ambiguous and produce no edges. Keep release/architecture distinctions from the
existing candidate-only product catalogue. Type `2` remediation `Description.Value` must contain
an exact KB per line; other types cannot make vendor-remediation edges. `FixedBuild`, `SubType`, and
the vendor's spelled `Supercedence` field are retained conservatively (comma-separated exact KBs,
not prose extraction). No URL/title/note scan manufactures remediation facts. Invalid or oversized
fields are diagnosed without truncating a partial KB into a claim.
If a Type `2` remediation omits `Description`, report `ROW_SHAPE` at the existing remediation
object, name the missing field, and skip the row. Other remediation kinds may omit this field;
their existing handling remains unchanged.
Malformed `Description` and `ProductID` fields have separate `ROW_SHAPE` diagnostics. A malformed
present `ProductID` points to `/ProductID` without blaming a valid description. A non-object
description points to `/Description`; an invalid present wrapped value points to `/Description/Value`.
An absent wrapped `Value` points to the existing `/Description` object and names missing
`Description.Value`. If both present fields are invalid, both diagnostics are retained. Row rejection and
the Type `2`-only requirement for a description remain unchanged.

Only numeric product status `3` is mapped to `Known Affected`: the paired official JSON/XML
capture establishes identical CVE/product memberships. Other numeric values, including `4`, are
retained as unknown status rows with their original membership pointers and a diagnostic; this
slice does **not** claim their meaning. Unknown/missing/malformed status applicability withholds
native vendor-fix rows for the affected product (or vulnerability when membership is malformed),
never silently treating it as affected or not-affected. Known negative/disputed behavior in the
existing synthetic and CSAF adapters is unchanged. Wider native enum support remains an open
compatibility gate requiring primary evidence, not guessed enum order.

All document and vulnerability revision histories remain in the raw snapshot; the pure native
parser also retains revision numbers, raw dates and pointers. A native current-release timestamp
without a zone is diagnosed and is **not** coerced to UTC or retrieval time. A same-month group
containing native snapshots with unknown revision instants, or tied distinct native snapshots,
keeps all snapshots active with `REVISION_ORDER_UNKNOWN` (B4 has the rule for other groups); no digest tie-break declares one newest.
Comparable explicit-zone revisions retain normal latest-instant selection and all prior history.
When an active native snapshot shares a release month with an active snapshot of another dialect,
and their current-release instants cannot establish an order (missing or tied), compare applicability
across every active snapshot for that month, not only the native documents. A KB/CVE/product relation
present in only part of that mixed-format group is disputed and is not presented as a current fix.
When an ambiguous same-month group has multiple snapshots, KB/CVE/product applicability present in
only some snapshots is reported as disputed with a revision-conflict reference; it is not presented
as a current remediation or as superseded, because the order is unknown. A single snapshot has no
revision-order ambiguity. This does not resolve historical applicability beyond the loaded snapshots.
For each queried CVE and source kind, lookup card metadata uses only facts on which all selected
active cards agree. A disagreement in title, stated CWE, or severity context (including absent versus
present) withholds that field and emits a stable `CARD_FACT_CONFLICT` warning naming the fields.
Keep agreeing fields, all source cards/raw snapshots, and all existing edges; do not select a metadata
winner by insertion order, digest, or an unverified revision number. CVRF and CSAF cards remain separate.
KB/CVE searches report the conflict, and derived context records it among its unknowns so a withheld
CWE cannot silently become a chosen rule hypothesis. This is conservative presentation within the
existing card shape, not a snapshot-provenance schema expansion or a resolution of all advisory ambiguity.
This is a bounded adapter acceptance, not full GT06 completion, complete historical MSRC coverage,
or evidence that a CVE was repaired in any particular function. The existing 32 MiB implementation
limit remains unchanged; captures exceeding limits fail explicitly.

## B4. Source conflict and update semantics

Advisory revision ordering is defined by provider tracking revision sequence and issued/updated fields when available; raw retrieval timestamp is NOT a substitute for advisory revision. Handle revocation: latest vendor revision may withdraw or narrow earlier product applicability; mark affected earlier links 'superseded' and retain source snapshot.

Unknown revision order (2026-12-24, issue #105 BUG-KBC-6). A missing or unreadable release date is unknown, never
"oldest". This rule covers every group of revisions: one release month in any CVRF dialect, or one CSAF publisher and
tracking id. The stricter native MSRC rule of B3.1 stays.
- The newest readable instant replaces every revision with an older readable instant.
- Revisions that share the newest instant and revisions without a readable one are ordered by the CSAF revision number,
  if each of them states a usable one; the highest number wins. Import order and retrieval time never decide.
- Different files with the same readable date and the same CSAF revision number are one revision to their publisher.
  One of them (the highest document id) stays active, as before; the others are listed as superseded, and a
  `REVISION_ORDER_UNKNOWN` line says that this is not a known order.
- If that leaves several revisions, all stay active. `REVISION_ORDER_UNKNOWN` names the groups (three, then the exact
  remaining count) and the search text prints it beside the rows. As in B3.1, a KB/CVE/product relation that not all of
  them state is disputed with a revision-conflict reference and a `REVISION_EDGE_CONFLICT` line; shared rows stay current.
- The timeline lists revisions without a readable date last, with `date_known` false.

This rule decides admission, not accounting: a coverage receipt still counts one document per CSAF group in the way
stored receipts do, because a saved search is refused when its recomputed receipt differs. A workspace that was indexed
before this rule can show such rows as disputed after the update. No stored document or saved context is rewritten.

Conflicts requiring review: same product ID mapped to incompatible releases; latest revisions with differing fixed build; vendor-remediation in one source and current known-not-affected in another; unparseable product groups; mismatched KB/article link type. Do not simply majority-vote three MSRC representations. Preserve source-lineage-group and conflict description.

Cross-document status conflict (2026-12-24, SPEC-32B section 3 "Cross-revision conflicts"). Admission compares every
vendor-remediation and vendor-association row of an active document with the negative product statuses ("known not
affected", "Not affected") of every other active document, for the exact same CVE and `scope_id`; no name or date
matching is added.
- A contradicted row becomes `disputed` with a `kbc.status-conflict` id. It gives no fix, no lead, no fixed build and
  no context card. A CVE lead gets no KB for pair proposals from it. A KB lead still names the KB the analyst asked for,
  without a fixed build: which files an update ships does not depend on the disputed statement. The row's own document,
  reference and bytes are unchanged.
- One `SOURCE_STATUS_CONFLICT` line per CVE, KB and fixing document names the fixing document and the contradicting
  documents by kind and full id (the first two in order, then the exact remaining count; at most 500 characters).
  `Lookup.status_conflicts` and the search result's `disputed[].contradicted_by` keep every document, status value and
  JSON pointer. The plain text prints each disputed row, and an answer that has only disputed rows says so instead of
  saying that the documents do not list the KB or CVE.
- Superseded revisions neither contradict nor are contradicted. Mention-only rows are untouched. A negative status in
  the row's own document stays the parser's in-document rule, shown with the same `contradicted_by` shape.
- Like competing revisions, the comparison uses the whole loaded index, so a search or saved investigation limited to
  the fixing document still shows counterevidence that is loaded but not selected. The context keeps the raw bytes of
  both documents, and the edge-set digest and context key change because the disputed row has another edge id. A
  contradicting document outside the saved scope is a source of the context as counterevidence only: `kb leads` does not
  list its unrelated CVEs as not applicable, because that document was never searched.
- `kb leads` reads the rows that name other products through the same admission (`ReverseIndex.admitted`), against the
  whole loaded index. A CVE whose row for another product is disputed stays on the not-applicable line as "disputed for
  PRODUCT", never as "PRODUCT only"; `products` keeps the undisputed ones and `disputed` the others, each complete. The
  line itself has at most 500 characters: each of the two lists names the products that fit and then the exact number
  of the others, so a long list never hides the dispute. A disputed row of the chosen product does not make the CVE
  inapplicable. Rows of a source that a newer revision replaced are listed as the context read them, in a report that is
  marked stale.
- A conflict says that two vendor statements disagree. It says nothing about whether the files are vulnerable or fixed.

Cross-source card conflict (2026-12-24). CVRF and CSAF cards of a CVE stay separate in every lookup. When both state a
CWE and the values differ, KB and CVE lookups add one `CARD_SOURCE_CONFLICT` line with each value, its source kind and
the id of a document that states it (then the exact number of further documents). A CWE that only one source states and
a different title wording are not conflicts. `CARD_FACT_CONFLICT` keeps its meaning: documents of one source kind
disagree. [SPEC-31-E](31-E-evidence-intent.md) E7 says which card a context may show.

Absence cases:
- known-no-links: only when all required source release documents in declared window fetched, parsed and indexed; label "No KB/CVE link observed in scanned scope" even then.
- index-partial: missing/rejected releases or active rate limit.
- provider-unavailable: network or schema unsupported.
- no-per-CVE-remediation: CVE exists but source did not explicitly include KB.
- not-observed: applicable when no source confirms a link, never a global negative assertion.

## B5. Reverse index SQLite materialization

Tables (cache-level, separate from project):
source_documents(doc_id PK, source_kind, uri, raw_sha, fetch_ts, schema_ver, parser_ver, revision, artifact_path, validation_state)
source_segments(segment_id PK, source_id, window_start, window_end, completed_at, release_count, processed_count, failure_count, resumable_cursor, query_digest)
products(product_scope_id PK, full canonical JSON, source_doc_id)
remediation_edges(edge_id PK, kb, cve, scope_id, semantics, source_doc_id, source_pointer, revision, release_id, release_ts)
edge_conflicts(edge_id, conflict_id, code, details)
Each raw source and normalized row immutable. Use a separate active-view table or query to select current vendor revision by source lineage; NEVER delete historical facts while representing latest state. Unique constraint on exact evidence identity and index on (kb,scope_id,cve), (cve,scope_id,kb), (source_doc_id,source_pointer), (release_id,revision). SQLite migrations are single-writer, explicitly versioned with backup. Source snapshots may be cached outside project as planned in 31-A.

## B6. Pure algorithm and complexity gates

~~~python
def reverse_lookup(kb, indexed_edges, coverage):
    claims = [e for e in indexed_edges if e.kb == kb]
    claims = resolve_current_vendor_revisions(claims)
    # Never convert a partial search's empty list to "KB has no CVEs".
    return LookupResult(edges=sorted(claims, key=stable_key),
                        coverage=coverage, status=derive_status(claims, coverage))
~~~

### B6.1. What a search result says about withheld and disputed rows (2026-12-24)

A `provided_files` or `mixed` search that withholds matching rows from an explicitly named superseded source carries
one `NAMED_SUPERSEDED` line: the first five source ids in lexical order, then the exact remaining count, at most 500
characters. The search JSON (`warnings`) and the plain text shared by the CLI and the desktop carry the line of the
product on screen; an old hit for another product does not add it, and `SOURCE_STATUS_CONFLICT` (B4) follows the same
rule. When the line is present the text must not say that the documents do not list the KB or CVE, because the named
document does. Status, exit code, coverage, active rows and cards are unchanged. A disputed row is labelled "Fix and
product status disagree" when a status contradicts it and "Revisions disagree" when only competing revisions do.

**Closing sentences.** The sentences under the rows come from one pure function, `service.closing_text`, over the lookup
of all products and the lookup on screen (the selected product, or all products again). A *current fix row* is a vendor
row that import accepted from an active revision: an undisputed edge or a disputed row. Mention-only rows, superseded
rows and vendor supersedence are not fix rows.

A sentence states what the lookup shows, never what a document lists. Three things that a checked document can contain
are in no lookup: a row that import rejected or withheld (B3.1, or a CVE that occurs twice), and, when only a replaced
revision is searched, its CVE entries without a KB and its supersedence statements. An empty lookup therefore means "no
usable row was found", not "the documents do not list it". The sentences about a missing row say "usable" or "that could
be used", and the sentences about disputed rows speak of the rows "that this search found". Each sentence is printed
only if its condition holds:

| Condition | Sentence |
|---|---|
| no product selected, several listed; KB lead with undisputed fix rows for at least two | "This update applies to several products. Choose ..." |
| no product selected, several listed; every other lead or state | "Several products are listed for this search. Choose ..." |
| undisputed fix rows for other products; CVE lead without a current fix row for the selected one | "In the documents checked, {CVE} has a usable current fix row for other products only." |
| undisputed fix rows of a KB lead for other products, for CVEs that have no current fix row of this KB for the selected one | the same with "for {CVEs}" (five, then the exact remaining count), then "This search did not look for other KBs." |
| undisputed fix rows for other products | "Rows for other products are left out of the leads for {product}." |
| no undisputed fix row for any product; one on screen is disputed | "Every current fix row that this search found for {lead} is disputed. ..." |
| no undisputed fix row for any product and no fix row on screen, but the lead has a row of any kind, a stated supersedence, or (CVE) a card | "In the documents checked, {lead} has no current fix row [for {product}] that could be used. That does not mean it has no security updates." A supersedence stated for the products on screen is named in the first sentence. |
| the same, and rows for other products are disputed | also "Every current fix row that this search found for other products is disputed." |
| no row of any kind, no supersedence, no card, and every requested document was checked | "No usable row for {lead} was found in the documents checked. That does not mean it has no security updates." |

For a selected product and one CVE this gives the following result. "None" stands for a superseded, mentioned or
withheld row and for no row at all. A KB lead can have several CVEs, and then the conditions above decide: one
undisputed fix row of any CVE, for any product, is enough to leave out the sentences about disputed and missing rows,
and the "for {CVEs}" sentence names each CVE of the cell "none / undisputed fix row", also when the selected product has
a fix row or a disputed row for another CVE of the KB.

| Selected product | another product has an undisputed fix row | other products have only disputed rows | other products: none |
|---|---|---|---|
| undisputed fix row | rows for other products are left out | no sentence | no sentence |
| disputed row | rows for other products are left out | every row found is disputed | every row found is disputed |
| none | usable row for other products only (KB lead: "for {CVEs}"), and rows are left out | no current fix row, and every row found for other products is disputed | no current fix row; if the lookup is empty, no usable row was found |

- A KB lookup holds no fix row of another KB. Its text therefore never says for which products a CVE is fixed: a
  different KB can fix the same CVE for the selected product, and a search for the CVE shows it.
- An incomplete search prints the same sentences about the rows it has, and never the last one.
- `tests/test_kbc_search_closing_text.py` checks every sentence against the authored facts for each combination of
  states of two products (current fix, disputed, superseded, mention only, withheld by import, not listed), with a CVE
  that another KB fixes, with a CVE that occurs twice and with a supersedence stated for either product, for KB and CVE
  leads, over all documents and over a replaced revision alone. A new sentence needs its condition there.

**Pair candidates of a CVE lead.** `kb pairs`, `kb plan` and `kb acquire` take the KBs of a CVE lead from the undisputed
current fix rows of the selected product. If there is none, they answer `unavailable` (exit 4) with the reason "no KB
with a usable fix row" and say whether the rows that were found are disputed or none could be used. This answer comes
before "file index not available offline" and before the request for a file name, because neither would help. Without a
selected product that the lead lists, a missing file index is still the first answer. A KB lead keeps its own KB (B4).

**No product chosen.** `kb components`, and with a file index `kb pairs`, `kb plan` and `kb acquire`, refuse an
investigation without a chosen product (exit 2). The message asks for the product and does not count the listed ones, or
it says that the investigation lists no product.

### B6.2. Supersedence stated by the vendor (2026-12-24)

The `supersedes` ids of a vendor row (MSRC `Supercedence`) are shown, not interpreted (SPEC-32 F02, A03).
- Every result group and search row (`edges[].supersedes`, `disputed[].supersedes`) carries the union its rows state.
- A KB lookup also returns `superseded_by`: for each update and product whose active, selected rows name the queried KB,
  the update, the product and every document pointer. The text prints one `SUPERSEDED_BY: KBx (vendor-stated)` line
  per entry. A `scope_id` filter and a finite document scope apply as they do to edges; superseded revisions are left out.
- It is information only. It adds no edge, product, exit code, pair, order or rank, and a KB that is known only because
  a newer update supersedes it stays `not_observed` with a sentence that says so and claims no more: the KB can also be
  mentioned in advisory text or listed as a fix by an older revision. Only direct statements are listed;
  a missing entry means that no selected document states one. CSAF rows have no supersedence field and get none.
- If the statements for one product lead from the queried KB back to itself, one `SUPERSEDENCE_CYCLE` warning lists the
  updates in KB order (ten, then the exact remaining count) and no order is derived (SPEC-31-C C7). Opposite statements
  for different products are not a cycle.

Bound parsing to 16 MiB per per-CVE body unless existing adapter cap is smaller (existing MSRC/NVD enrichment cap 4 MiB and remains unchanged); large monthly release bodies use a separate 64 MiB maximum pending verified fixture benchmarking. Maximum 600 vendor documents per initiated scan, max two concurrent metadata requests, response/body limit enforced while streaming, parser normalized object count cap 250k, recursion/depth cap 64, 30s individual request deadline and 15 minute single-scan budget; these are provisional budgets that require performance fixtures. Rate limiting/retry defaults must not weaken existing enrichment safeguards.

## B7. Acceptance examples and tests

Positive: same KB repairs two CVEs for product A, one of them repairs product B via a different KB. Query KB returns only linked product rows. Same product revision has duplicate exact source rows -> dedupe once; two vendor revisions -> retain both, newest active.

Negative: KB appears in advisory unrelated text only -> mention-only; NVD matching product CPE -> no KB edge; missing group identity -> unresolved scope; one monthly CVRF download fails -> partial coverage; unparseable month -> partial coverage; conflict across revs -> disputed; 304 with missing cached bytes -> error; provider 404 -> source missing, not an empty complete index; cancellation mid-window -> resumable cursor, no false completeness.

Offline replay: exact raw source snapshots and parser pins produce identical edge IDs/order and source pointers; verify no network module is invoked. Domain tests block PySide6 and urllib imports. Integration runs with recorded public official samples but CI does not depend on live vendor endpoints.

## B8. Research and handoff evidence

Before implementation: record MSRC endpoints discovered (URL/path, schema version, update method and date), at least one CVE with structured KB remediation, one multi-product example, one withdrawn/revised advisory, one large monthly document, and an explicit negative/unavailable case. Store trimmed licensed-safe fixture shapes without claiming full vendor coverage. Sources: https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API , https://msrc.microsoft.com/csaf , https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html .
