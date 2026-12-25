# Pilot: retained CVRF context fallback

Status: approved implementation scope, 2026-11-18; current-source candidate
implemented and locally qualified, 2026-11-28. Independent/full/platform gates
remain pending. Parent: PIL-integration-plan.md
sections 4, 7 and 8; KB source and field-provenance contracts remain authoritative.
This amendment changes an internal advisory port, not a persisted schema.

## Problem and scope

The real `kb import-pair` route attaches a source-bound `kb-context` to its project.
After comparison and ranking, `kb leads` can use that CVRF context, but pilot only
reads the CSAF store. A named CVRF-only CVE consequently returns no stored advisory.
Pilot shall consume eligible retained CVRF context through the existing owner-thread
project service, without opening another project or consulting a workspace cache.

The fallback is documentary candidate context. It does not establish binary product
membership, a fix boundary, or a changed function's relationship to a CVE. The project
bundle contains recorded import-time field bindings, not raw source objects or full
retrieval provenance. Every fallback context states that raw bytes and upstream
freshness were not reverified. Imported authenticity remains unestablished.

## Interfaces and ownership

`pilot/sources/kb_context.py` owns bounded capture and a pure adapter:

- `capture(service, enrichment, project=None, budget=...) -> ContextSnapshot`: reads only the
  already-owned project store. The result contains immutable validated current heads,
  plain warnings, and `digest: str | None` for the retained context state.
- `ContextSnapshot.cves`: sorted CVEs with a usable card (CVRF, or CSAF where no CVRF card
  exists; amendment of 2026-12-24 below). An unavailable snapshot supplies none;
  unavailable evidence is unknown, never a negative assertion.
- `fallback_facts_ids(snapshot, csaf_cves, selected)`: exact recorded source SHA-256
  values behind the selected fallback cards. Stored CSAF overlap contributes no vote.
- `available_cves(snapshot, csaf_cves, csaf_readable=...)`: shared pure universe for
  collection and stored-result comparison. Both helpers accept `csaf_readable=False`
  to suppress fallback when the CSAF universe could not be fully read.
- `ProjectAdvisorySource`: composes the existing `StoredAdvisorySource` with the
  captured fallback; offers `context(cve, assume_applies=False)`, the existing source
  methods, and optional `kb_link_digest` for the localization identity.

`pilot/ports.py` describes the non-persisted `AdvisoryRuleView` (hypotheses and anchors).
An existing `IntelligenceReport` satisfies this structural view. CVRF uses an honest
small view; it never fabricates CSAF schema, publisher, tracking or raw-path metadata.
`collect.py` combines the CVE universe and contexts. `service.py` records the adapter's
optional digest in the existing `PilotInputs.kb_link_digest`, defaulting to `None`.

The current-input integration in `pilot/current_inputs.py`, `pilot/store.py`,
`pilot/cli.py`, `ui_leads.py` and `report2/adapters.py` must consume this same
capture/identity seam before the combined feature is qualified as fresh on read.

## Admission, revision and integrity

Capture checks the row's verified canonical body, project guard, `kb` run marker,
kind, `kb-context:<context_key>` ID/input key, successful status and explicit stale
flag. The original guard's raw digest was made over a different serialization and
must not be compared with the canonical storage-body digest. Each retained context
must match its context-key formula and source document IDs. Fields used as evidence
must have complete `CardFactRef` bindings to the same CVE, source SHA, document,
field value and supported original JSON field location.

Strict retained JSON amendment, 2026-11-27 America/Vancouver: after the aggregate
byte/storage-class preflight and row checksum checks, validate the original bounded
`body_json` with the existing strict JSON decoder before semantic model admission.
Duplicate object members at any depth, including equivalent escaped spellings,
are ambiguous even when the last value would produce a valid context. Non-finite
numbers, unsupported nesting and invalid Unicode follow the same strict decoder
contract. Such a row withholds the CVRF fallback with a fixed plain warning and
cannot revive an older context. Do not alter, repair or rewrite the retained row
or historical assessment. The shared enrichment reader remains unchanged; valid
JSON formatting variations and valid context identities retain their behavior.

Select maximum `base_revision` **within each investigation before CVE or pair
filtering**. Revisions of separate investigations are not comparable. A newer empty
context withdraws earlier cards; a newer invalid, stale or differently oriented head
cannot cause fallback to an older head. Divergent heads at the same revision,
conflicting retained monthly source revisions, or different current card values for
the same CVE are ambiguous and withheld. A withdrawn CVE is not revived by an older
retained copy in another investigation. Where corruption prevents safe grouping,
withhold the CVRF channel and retain a plain reason; valid CSAF remains usable.
An explicitly named withdrawn CVE keeps the existing not-found exit code but says
that a newer context withdrew the card and the older records remain historical.

Legacy contexts without exact field bindings remain readable elsewhere but cannot
be promoted into pilot source evidence. Recompute CWE profiles and hypotheses using
the current `IntelligenceRules.interpret` over admitted fields; never trust persisted
derived profiles as executable rule input. Preserve native pointer casing, e.g.
`/Vulnerability/0/Title/Value` and `/Vulnerability/0/CWE/0/ID`.

## Combination, uncertainty and identity

CSAF takes precedence whenever its retained document universe lists the CVE,
including a superseded revision whose later revision withdrew it. Its applicability,
negative/conflict gates, hypotheses and observations stay authoritative for this
adapter. A retained CVRF overlap is disclosed; it cannot override CSAF or supply
extra independent support. An unreadable CSAF store leaves its overlap universe
unknown and cannot authorize CVRF fallback; independently usable CSAF results remain
available. CVRF-only cards have unknown mapping and applicability on both sides,
no code-locality anchors, and gate `unverified`. The existing explicit
analyst assumption may produce `asserted`, with its normal recorded limitation.

Every CVRF observation is vendor text (`D_vendor_text`, `E-TEXT`, context role),
with the actual recorded source SHA and field pointer. Duplicate agreeing bindings
retain provenance but do not add a rule, origin component or tier. Missing title/CWE
does not invent one. Current classification disagreement and unknowns remain visible.

The context digest is domain separated and covers retained head identity, pair and
unavailable/ambiguous state. It changes on replacement, withdrawal, removal or loss
of integrity. No rows means `None`. Current source SHA values join
`advisory_facts_ids`; the existing 64-source maximum is enforced, never truncated.
Global context invalidation is deliberately conservative in this first slice.

### Current assessment comparison (2026-11-18 combined follow-up)

The shared owner-thread `pilot/current_inputs.py` capture must call this module's
`capture` with the exact project snapshot being checked. Compare its digest with
the stored `kb_link_digest` on CLI reads/publication, desktop reads/publication
and action-time navigation, and report lead export through their existing shared
check. Replacement, withdrawal, removal, corruption and an unavailable context
change that identity even when CSAF covers every selected CVE. The result and its
source evidence remain readable as historical data; those reads rewrite neither.

Use `available_cves` for the same combined universe as collection and
`fallback_facts_ids` for selected CVRF-only source identities. Preserve CSAF's
tracking-group revision identities and precedence. At or below P-03 the assessment
must cover the complete admitted universe; above P-03 its recorded explicit subset
is valid, but the context digest still covers all retained context. A named subset
must not conceal drift in another card or investigation.

Distinguish complete verified CSAF identity recovery from permission to fall back
to CVRF. A missing derived facts cache may be recovered from verified source bytes
and keep a CSAF-only receipt current. Any AdvisoryStore warning suppresses CVRF
fallback, matching collection, so such recovery cannot authorize an uncertain
negative/overlap decision. Missing/unreadable required CSAF remains stale under
the existing current-input policy. With no retained rows, `kb_link_digest` remains
`None` and existing CSAF-only identities keep their behavior.

The capture returns immutable data. Per-assessment comparison may run after the
store closes and must not read SQLite, reopen a project, import Qt, consult a
workspace or fetch a source. Source limits stay those of the existing bridge and
advisory readers; this follow-up makes no total store responsiveness claim.

## Budgets and lifecycle

Before body loading, cap the metadata scan at 1,001 rows and refuse more than 1,000
retained rows or 16 MiB combined stored-field bytes across all selected rows. This
stricter combined limit includes bodies and every text/metadata column, measured as
`length(CAST(column AS BLOB))`, including UTF-8 and bytes following embedded NULs.
Integer metadata contributes its SQLite text-form byte length. The limit is checked
using scalar SQL lengths before the shared reader loads any full row; individual
rows do not receive independent budgets. Bound decoded structure to 100,000 nodes,
depth 32, 4,096 cards and 16,384 field refs across the captured rows. These bounds
limit admission, not completeness claims. Exceeding them leaves CVRF unavailable
with a limit reason; it does not select a convenient prefix. Check cooperative
cancellation before reads and throughout loops. Pure adaptation accepts immutable
snapshots and reaches no SQLite connection, Qt object, network or target process.

## Acceptance and evidence

Red-first controls cover the actual authored KB import/pair/analysis/rank/pilot
journey, exact native field references, rule recomputation, unknown applicability,
duplicate invariance, CSAF negative/conflict/withdrawal precedence, old row
compatibility, corrupt/missing/forged bindings, wrong ownership, swapped pairs,
newest invalid/withdrawn heads, independent investigations, bounded/cancelled
capture, source identity drift, and no extra project open or external execution.
Current-source subprocess CLI output and desktop stored-result reading are checked
separately. No fixture or offscreen test is native/manual or live-provider acceptance.
Retain failed runs and qualification receipts; independent combined review precedes
remote publication.

## Corrupt SQLite storage classes — 2026-11-18 review amendment

SQLite's retained column declarations are not proof of the primitive values returned
by a read. Before loading bodies through the shared enrichment service, the bounded
metadata scan validates text/integer storage classes for every selected context row,
including ID, body, checksum, guards, revision, status and stale flag. BLOB, NULL or
numeric values in incompatible fields withhold the complete CVRF fallback with a
plain warning; they must not raise an uncaught decoding or identity-encoding error.
Body loading is not attempted after this preflight refusal.

Unavailable-state identity includes only normalized, bounded metadata primitives;
BLOB or real values are represented with explicit type tags and deterministic textual
encodings. Untrusted database objects never pass directly to the identity encoder.
No malformed row becomes evidence, and older cards remain withheld. Existing valid
context identities and the shared enrichment schema/reader remain unchanged. Controls
retain the independent BLOB failures and exercise real SQL NULL/numeric neighbors,
deterministic refusal, no named leads, and restoration of unchanged valid context.

The follow-up metadata-budget review confirmed that the original body-only byte
limit did not constrain other full-row fields. The combined budget above replaces
that body-only allowance; a valid body near 16 MiB may now be refused once its row
metadata is counted. Valid admitted context identities remain unchanged. Controls
cover each variable text column, UTF-8/NUL byte accounting, aggregate multiple rows,
and acceptance exactly at the complete selected-row budget with refusal one byte
below it. Preserve the independent metadata-budget failures separately from the
earlier storage-class qualification.

## CSAF cards and CVEs without a usable card (2026-12-24 amendment)

The KB feature shows the CSAF card of a CVE when only CSAF states a fix for the selected
product, and no card when the fix rows are disputed between documents. Pilot read only
CVRF cards, so such a CVE left the Leads without a word while the advisory channel said
that no eligible context was retained.

**CSAF cards.** A retained CSAF card is fallback context under the same admission,
integrity, revision and precedence rules as a CVRF card, with its own recorded source
digest, its native pointers (for example `/vulnerabilities/0/cwe/id`), the observation
reference kind `csaf-card-fact` and the hypothesis basis `explicit-csaf-cwe`. It is a card
of a stored investigation, not an advisory of the project's CSAF store: it carries no
product mapping, no applicability and no code-locality anchor. Its gate is `unverified`,
or `asserted` under the explicit analyst assumption, and never `applies`. The project's
own CSAF store still takes precedence for every CVE it lists.

**One card per CVE.** A CVRF card is used where one exists. A CSAF card of another
retained context then adds no observation, source or vote; if both state a CWE and the two
differ, the context says so. Disagreeing CVRF cards still withhold the whole fallback.
Disagreeing CSAF cards withhold only their own CVE, because CSAF documents are separate
sources and not revisions of one month.

**No silent omission.** `ContextSnapshot.left_out` lists each CVE a current context names
without a card, with the reason of that context. Contexts that give different reasons each
state their own: a sentence is about one context, and none of them hides another one.

The reason is what `missing_card_reason(row, coverage, product)` returns, a pure function
over three recorded facts:

- **row**: what the context's unknowns say about the CVE. If they say several things, the
  first in the order of the table counts. `kbcorrelation.context.build_bundle` owns the
  words of these lines, so a line is read by its code or its structure, only the CVE
  identifier is copied from it, and a line this build does not know is row `none`;
- **coverage**: `complete`, `partial`, `nothing` or `unrecorded`, from `context.coverage`
  (table below);
- **product**: whether a product was selected (`scope_id`). If so, "found" reads "found for
  the selected product".

"Current fix row" and "found" mean what they mean in the KB search (SPEC-31-B B6.1): a vendor
row that names a KB, that the import accepted, from a revision that no newer one replaces. A
vendor fix without a KB number, a row the import withheld and a fix for a product that was not
selected leave no trace in a context, so no reason says that a document has no fix or no text
for the CVE.

### Truth table

| Row | What was true when the context was made | Reason | Also true when |
| --- | --- | --- | --- |
| `disputed` | the search found fix rows for the CVE (and product), all of them disputed | every current fix row found in the documents checked is disputed | the same documents hold an undisputed fix for another product; a document that was not checked holds one |
| `kb-disputed` | the searched KB has a disputed row for the CVE (and product) and no undisputed one | a vendor fix row for the selected KB is disputed | another KB of the CVE has an undisputed fix |
| `unplaced` | an undisputed row exists, and no card has a JSON place in its source | no advisory card could be tied to an exact place in a source document | there is no card at all |
| `no-row`, this build | the search found no fix row for the CVE (and product) | no undisputed current fix row was found in the documents checked | the document lists the CVE with its text, or fixes it for another product, or without a KB number |
| `no-row`, released build (0.1.0-beta) | the same line, also written when a row exists and is disputed; no conflict is recorded | the same words | the only row is disputed |
| `conflict` | only a `SOURCE_STATUS_CONFLICT` line names the CVE | the retained documents disagree about a vendor fix row | another row of the CVE is undisputed |
| `none` | the CVE is the lead, or a line names it in words this build does not know | the retained context records no advisory card | always |

| Coverage | Recorded in `context.coverage` | Added to the reason |
| --- | --- | --- |
| `complete` | every requested document was inspected (also in an old cache) | nothing |
| `partial` | `partial_in_scope`, and a requested document was not inspected | "; not every requested document was checked" |
| `nothing` | `not_searched` | for `no-row` and `none` the reason is only "no document in the requested scope was checked"; any other row contradicts the record and is treated as `unrecorded` |
| `unrecorded` | no record (an older context), `unknown_scope`, or a record that contradicts itself | "; complete document coverage is not recorded" |

`tests/test_pilot_kb_missing_card_reasons.py` pins every cell of the function and checks every
sentence of real contexts, of this build and as the released build kept them, against what the
authored documents hold.

One more reason comes from several contexts and so from no one search: "the retained CSAF
cards disagree".

**A recorded conflict is always disclosed.** A `SOURCE_STATUS_CONFLICT` line of a current
context means that its documents disagree about a vendor fix row of that CVE. If the reason of
the same context is not itself a dispute (`disputed`, `kb-disputed`, `conflict`), for example
because the CVE has a card through another row, the conflict is a statement of its own
(`ContextSnapshot.conflicts`): in the limitations of the CVE when it has a context in this run,
from a retained card or from stored CSAF and whatever its gate, else in the assessment's
`limitations`. A context of the released build records no such line, so its silence is no
statement that the documents agree.

A CVE that is only mentioned in advisory text was not selected and is not listed. For a CVE
that no other context and no stored CSAF advisory covers:

- it gets no CVE context, no gate and no lead, and an assumption cannot give it one;
- the advisory channel is `partial` when other CVEs are usable, else `not-run` (`failed`
  when a newer context withdrew an earlier card, as before), with the CVE and the reason, or
  a count when there are several;
- the assessment's `limitations` name the CVEs, at most three per reason and then a count,
  and say that this is unknown and not a negative result. This alone does not make the
  result `partial`: the code evidence and every listed CVE were assessed;
- the desktop shows the channel reason below the "No advisory is loaded" text;
- naming it with `--cve` stays exit code 4 and states the reason (`kb-context-no-card`).
  The reason of the newest context goes before the general withdrawal message.

When another context or the CSAF store does cover the CVE, its context records the reasons
and the conflict among its limitations. A gate from stored CSAF is not changed by them: that
advisory was matched to these two files, and the retained context was not. The gate
`applies` is the only one that puts no caution above its leads. When a retained context
records a dispute about the vendor fix (a reason that is a dispute, or the conflict), the same
sentence therefore also stands above the ranked list of that CVE in `pilot leads`, in the
Markdown export and among the desktop's context banners, and beside "gate applies" in the
statement of each of its leads in the analysis report. It moves no lead, class or rank.
