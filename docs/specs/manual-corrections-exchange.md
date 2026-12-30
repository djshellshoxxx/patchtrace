# Manual corrections and review state from the command line: `corrections-exchange/1`

Status: implemented 2026-11-16 (slice CLI-B, findings F-T14 and F-F16). Evidence class of every test named here: hermetic,
on the synthetic sample project (`ProjectService.sample`). Nothing in this file is live evidence; no analysis engine,
no real Windows binary and no network is involved.

Code: `src/patchtrace/corrections_exchange.py` (contract, export, import plan; no CLI, no Qt),
`src/patchtrace/corrections_cli.py`, `src/patchtrace/review_cli.py` (dispatchers), `src/patchtrace/cli_commands/corrections.py`
and `review.py` (registry adapters). Schema: `docs/schemas/corrections/CorrectionsExchange.json`
(`tools/generate_corrections_schemas.py`). Tests: `tests/test_corrections_cli.py`, `tests/test_review_cli.py`.
Help: `docs/help/79-cli-corrections.md`, `docs/help/80-cli-review.md`. Section 9: `src/patchtrace/service.py`,
`tests/test_service_reimport_corrections.py`.

## 1. Purpose and limits

An analyst corrects function relations in the desktop (`Correct match`). Until this slice those corrections, and the
review state of matches and findings, could not be listed, moved to another copy of the project, kept under version
control or set without the desktop. Two verbs close that gap: `patchtrace corrections` and `patchtrace review`.

Every write goes through `ProjectService` (`correct_match`, `restore_match_override`, `review_match`,
`review_finding`, `annotate`, `save`); nothing here edits the project database or the model records directly, so
the service's rules (one function belongs to one match, category and side rules, staleness of findings and of the
unified result key) stay the single validation path. Never done by either verb: executing a target, any network
request, any prompt (consent and confirmation are flags), any Qt import.

## 2. What a manual correction is in a project

`ProjectService.correct_match(match_id, older_ids, newer_ids, category, reason)` replaces the relation `match_id`
with a relation that has `manual: true`, the chosen functions, the category and the analyst's reason. Every other
relation that held one of the chosen functions loses it; what is left of such a relation becomes an `unmatched`
remainder. The service also appends a `match-override` annotation that holds the replaced relations, and marks every
earlier annotation and every finding stale.

Consequences this contract is built on:

- The effective corrections of a project are its relations with `manual: true`, in stored order. That is what
  `patchtrace unified run PROJECT --sources manual` consumes, what the desktop lists and what this contract exchanges.
- Only the latest correction has an active (not stale) `match-override` annotation, so only the latest correction
  can be restored by `restore_match_override`. This is the service's rule and the desktop's `Undo match correction`
  behaves the same way.
- Function, match and annotation identifiers are random per project. Two projects made from the same two files
  share SHA-256 values and function addresses, never identifiers.

## 3. The document

One JSON object. Written by `corrections export` as UTF-8, ASCII-only (`\uXXXX` escapes, so a bidirectional or
zero-width character in a name or a note is visible in a diff tool), keys sorted, two-space indent, one trailing
newline. No export time, no host name, no path: the same project state gives the same bytes.

| Field | Type | Rule |
|---|---|---|
| `contract` | string | exactly `corrections-exchange/1` |
| `pair.older_sha256`, `pair.newer_sha256` | 64 lower-case hex | SHA-256 of the two input files. The two role-named fields are the orientation at export |
| `corrections` | list, at most 2 000 | the relations with `manual: true`, in stored order |
| `corrections[].category` | string | a `FunctionMatch.category` value (read from the model) |
| `corrections[].note` | string, 1 to 32 767 characters, not blank | the analyst's reason (`FunctionMatch.reason`) |
| `corrections[].older`, `.newer` | list of members, at most 256 each, at least one member in total | the chosen functions per side, in stored order |
| member `address` | string, at most 64 characters; absent when the project stores none | the function's address as stored (hex text) |
| member `name` | string, at most 4 096 characters (longer names are cut at export) | the function's name: a reader's check, never the identity |
| member `id` | string, at most 128 characters, optional | the function identifier as stored in the exporting project: a reader's check, never used to resolve |
| `review` | object, present only with `--include-review` | review state, see below |
| `review.matches[]` | at most 100 000 | every relation whose review state is not `unreviewed`: `older`, `newer` (members), `status` (a `FunctionMatch.review` value) |
| `review.findings[]` | at most 10 000 | every finding whose review state is not `unreviewed` or that has an analyst conclusion: `id` (as stored), `digest`, `summary` (cut at 4 096), `status` (a `Finding.review` value), `conclusion` (at most 32 767) |

Unknown fields, wrong types and values outside these bounds are refused (strict model, `extra: forbid`).

Function identity is (side, address): the side is the list the member stands in, the address is compared as a
number after the same hex parsing the unified engine's manual adapter uses (`unified.addressing.parse_va_text`).
Finding identity requires the exact stored ID and SHA-256 of canonical JSON containing provider, model, prompt version, full interpretation context and full finding (excluding mutable review, analyst conclusion and stale flag).
The stale flag of the context is in the digest as it stood at export. An import accepts the digest with either value
of that flag (2026-12-30): every correction, undo and new result sets it, and the claim and its evidence stay the same.

Not in the document, by design: the replaced relations and the remainders (history, not state), match and
annotation identifiers, timestamps, analyst notes that are not correction reasons, code.

## 4. Import rules

All of them are checked, in this order, before the first write. Any refusal is exit 2, names the rule, and leaves
the project unchanged.

1. The file is a regular file of at most 16 MiB, valid UTF-8 and strict JSON, read with the project's
   `persistence.strict_json`: duplicate keys (NFC-folded), `NaN`, `Infinity`, numbers that overflow, more than 128
   nesting levels, unpaired surrogates and data after the document are refused. `PT-CORR-JSON`.
2. The document validates against the contract model. `PT-CORR-CONTRACT`.
3. Pair identity: both SHA-256 values equal the target project's. If they are equal the other way round the
   refusal says so (`PT-CORR-ORIENTATION`); a correction is never mirrored silently. Any other difference is
   `PT-CORR-PAIR`.
4. Every member resolves: it has an address the parser accepts and exactly one function on that side of the target
   project has that address. A member without an address, with no function or with several is `PT-CORR-MEMBER`
   and refuses the whole document. This is the import side of the rule the unified engine applies when it reads
   corrections (`manual/5`, PR #188: a correction with an unresolved member is dropped as a whole); refusing here
   means an import never stores a correction that the engine would then discard for an address it cannot read.
   A different name at the same address is not a refusal: it is reported as a warning (the first 20, then a count).
5. No function is named twice in the corrections of one document. `PT-CORR-DUPLICATE`.
6. Per correction, in document order, against the state the earlier corrections of the document produce:
   - already present: the project has a `manual` relation with the same older set, the same newer set, the same
     category and the same note. Counted, nothing to do.
   - conflict: one of the members is part of a different `manual` relation. `PT-CORR-CONFLICT`; an import never
     overwrites an analyst's existing correction. The message names both and the entry to leave out of the document;
     undoing the project's own correction is a way out only while it is the latest one.
   - otherwise the correction is applied with `ProjectService.correct_match`. The relation it replaces is the one
     that holds the first older member (the first newer member when the older list is empty). A refusal by the
     service (for example `split` without exactly one older function) is `PT-CORR-INVALID` with the service's text.
7. Review state, when the document has it, after the corrections: a relation is found by its exact older and newer
   member sets, a finding by its stored ID and complete evidence/context digest. No match
   is `PT-CORR-REVIEW`, which names the entry with its functions or its summary. A state that already equals the
   document's is counted as already present; other states are set with `review_match` and `review_finding`. States
   the document does not name are left alone.
   - conflict (2026-12-30): the project already has an analyst's state that the document has differently. That is a
     relation review that an analyst set (the `needs-review` that normalization puts on the relations of an
     abstention group is no analyst state, section 9), a finding review other than `unreviewed`, or a stored
     analyst conclusion. A relation that an analyst accepted and that a correction of the document replaces is a
     conflict too, also when the correction is about the same functions. `PT-CORR-CONFLICT` refuses the whole document and names each relation and finding with the
     stored and the document's value (the first 20, then a count): the earlier rule replaced the later decision of
     the analyst and only counted it.
   - `--replace-reviews` lets the document win, for a deliberate restore. A stored conclusion is still kept when the
     document's conclusion is empty, and a warning names it: an empty field erases nothing.
   - The other way to import is a copy of the document without the entries that the message lists. The import
     computes them and gives each with its list, its position counted from 1 and its functions or summary; without all
     of them the document imports. They are: every entry of `corrections` that names a function of an accepted
     relation in conflict (there can be several); every entry of `review.matches` for a relation that exists only
     through these corrections, that is the corrected relation and the `unmatched` remainders of the relations they
     take functions from; and every entry of `review` that is itself in conflict. The message lists the first 20,
     reviews before corrections, then a count. Without those 20 the next import is refused with the rest, again as a
     conflict.
   - The same `needs-review` in the document is no statement of an analyst either. `corrections export
     --include-review` writes states as they stand (section 9), so it cannot be told from a mark that nobody set.
     For an abstention row of this project that an analyst accepted or rejected it changes nothing, also with
     `--replace-reviews`; it is no conflict and counts as already present, and a warning names the relation.
   - The end of a review as rejected or needs-review on a relation that a correction replaces is no conflict,
     because correcting such a relation is what the review asks for. It is listed with the other changes. When the
     document also names a state for the corrected relation, the rule above compares the two states.

Guarantee (all or nothing). The service has no batch operation and commits once per call, so rule 6 and 7 run
against an in-memory candidate: a second `ProjectService` over a copy of the project whose store validates exactly
as `ProjectStore.save` does (`persistence.validate_project`) and writes nothing. Only when the whole document went
through is the result committed, once, with `ProjectService.save()`: one `ProjectStore.save`, one SQLite
transaction. Validation and cancellation before commit leave the previous snapshot intact. A failure after the transaction committed may leave the complete new snapshot present; the open service reloads persisted state rather than falsely claiming rollback. A document invalid at any entry applies none. Planning is bounded by the source-size and aggregate copy-work limits below. Cancellation is checked during review/correction loops and immediately before commit.


Idempotent. Importing the same document again finds every correction and review state already present, writes
nothing (the project revision and the database bytes do not change) and exits 0.

`--dry-run` runs every rule, reports the same counts with `written: false` and writes nothing.

What "writes nothing" and "leaves the project unchanged" mean. Every leaf opens a `ProjectStore` and loads with `recover_interrupted=False`, with no legacy raw cleanup or interrupted-run repair. Read-only leaves, dry runs and refusals change no project file except the advisory lock file, which records the current process. The desktop's recovery policy is unchanged.

What an import reproduces, and what it does not. It reproduces the manual relations: members, category, note, and
with `review` the review states. Exporting the target afterwards gives the same bytes as the imported document when
both projects store the same function identifiers (a copy or a restored backup), and corrections apart from
the `id` reader fields when the target was created independently from the same two files. Finding reviews require a copy with unchanged finding identity and evidence. It does not reproduce
history: a relation that the source project dissolved on the way and did not end up correcting stays as the target
has it, identifiers of the corrected relations are the target's, and after an import of several corrections only
the last one can be undone (section 2).

Untrusted text. Notes, names, summaries and conclusions are data: bounded as in section 3, stored unchanged through
the service (never formatted, interpreted or executed), written to the export as ASCII JSON, and printed in text
output through `hostile_text.escape_text` per field, so a control, bidirectional or line-break character can
neither restyle a terminal nor forge a table row.

## 5. `patchtrace corrections`

| Leaf | Does | Writes |
|---|---|---|
| `corrections list PROJECT [--json]` | the manual relations: category, review state, members, note, and for the latest one the annotation that can be undone | nothing |
| `corrections export PROJECT --out FILE [--include-review] [--json]` | writes the document | `FILE` only |
| `corrections import PROJECT FILE [--dry-run] [--replace-reviews] [--json]` | applies a document under the rules of section 4 | the project, one commit |
| `corrections undo PROJECT [--annotation ID] [--json]` | `restore_match_override`: puts back the relations the correction replaced; default is the latest active correction, as the desktop does | the project |

Export writes atomically: a temporary file in the destination directory, flushed and synced, then an exclusive hard link. An
existing destination with the same bytes is left alone (`written: false`); an existing destination with different
bytes is refused (`PT-CORR-EXISTS`, exit 2) ; a destination that is a directory, or that lies inside
the project directory, is refused (`PT-CORR-OUTPUT`, exit 2). A write failure is exit 3 and leaves a previous file
unchanged. A correction with a member that has no usable address is exported as stored and named in a warning,
because no import will accept it.

JSON results (the `result` of the `enrichment-cli/1` envelope):

- `list`: `pair`, `corrections[]` (`index`, `match_id`, `category`, `review`, `note`, `older`, `newer`,
  `annotation_id`, `undoable`), `superseded_records` (stale `match-override` annotations).
- `export`: `contract`, `path`, `bytes`, `sha256`, `corrections`, `review` (`matches`, `findings` counts, or null),
  `written`.
- `import`: `contract`, `dry_run`, `written`, `corrections` and `review.matches`, `review.findings` (each
  `total`, `new`, `already_present`; `review` null when the document has none), `changes[]` (`index`, `action`
  `apply` or `already-present`, `category`, `older`, `newer` names), `review_changes[]`, `revision` (`before`,
  `after`). `review_changes[]` holds every review state that the import changes, and nothing for a state already
  present: `kind` `relation` (`older`, `newer` names) or `finding` (`id`, `summary`), `status` (`before`, `after`;
  `after` is null when a correction takes the relation apart) with `correction` (the review ends because a
  correction replaces the relation), for a finding `conclusion` (`before`, `after`, and
  `document`, the text of the document), and `replaces` (an analyst's state gives way; true only with
  `--replace-reviews`). Text output has one line for each. A dry run reports the same list.
- `undo`: `annotation_id`, `match_id`, `restored_relations`, `revision`.

Exit codes: 0 done (also: nothing to import because everything is present); 2 invalid arguments, a project that
cannot be opened, every refusal of section 4, `PT-CORR-EXISTS`, `PT-CORR-OUTPUT`, a correction the
service will not restore; 3 storage, lock or write failure; 4 nothing to report (`list` with no manual correction, `undo`
with no active correction); 5 cancelled.

## 6. `patchtrace review`

| Leaf | Wraps | Changes |
|---|---|---|
| `review match PROJECT --match ID --status STATUS [--json]` | `review_match` | the review state of that relation |
| `review finding PROJECT --finding ID --status STATUS [--conclusion TEXT] [--json]` | `review_finding` | the review state of that finding and, when `--conclusion` is given, its analyst conclusion |
| `review note PROJECT --target ID --text TEXT [--kind KIND] [--json]` | `annotate` | appends one annotation |

`STATUS` choices are read from `FunctionMatch.review` and `Finding.review`; `KIND` choices from
`AnalystAnnotation.kind` without the two kinds the service writes itself (`match-override`, `validation`); the
default is `note`. Without `--conclusion` the stored conclusion is kept (the service call would otherwise erase it);
`--conclusion ""` clears it. `--text` must not be blank and both texts are bounded at 32 767 characters. The target
of a note must be an identifier the project owns (the store's rule). None of the three marks anything stale or
changes the project revision.

JSON results: `match`: `match_id`, `status`, `previous`; `finding`: `finding_id`, `status`, `previous`,
`conclusion`; `note`: `annotation_id`, `target_id`, `kind`. Exit codes: 0 done; 2 invalid arguments, unknown
identifier, a project that cannot be opened; 3 storage failure or locked project; 5 cancelled.

## 7. Service gaps recorded by this slice (not changed here)

- No batch apply: `ProjectService` commits once per call. The all-or-nothing guarantee is built in
  `corrections_exchange.py` as described in section 4.
- `review_finding(finding_id, status)` without a conclusion erases the stored conclusion; the CLI passes the stored
  one back.
- Only the latest correction can be restored (every correction marks all earlier annotations stale).

## 8. Open

- Live use on a project analysed by a real engine is UNVERIFIED by this slice.
- No desktop control imports or exports a document yet.
- Carrying corrections forward into a new result automatically is an open owner decision; section 9 only saves them.

## 9. Corrections and reviews that a new result replaces (2026-12-24)

Applying a completed analysis or an imported Ghidriff JSON (`ProjectService.apply_import`, and through it
`import_diff`, `apply_analysis`, `project import-json`, `compare --force` and the desktop) replaces every relation of
the project. Manual relations and relation review states therefore do not exist on the new result, and the
`match-override` records become stale, so `undo` cannot bring them back either. They must not be lost silently.

- When at least one current relation is `manual` or has a review state an analyst set, the service writes a
  `corrections-exchange/1` document of them to `runs/<new run id>/superseded-corrections.json` before it commits the
  new result. Nothing is written when there is no such relation.
- A review state an analyst set is every state other than `unreviewed`, with one exception: `needs-review` on an
  abstention row (`normalization.is_abstention`: the one-sided `ambiguous` relations of a Ghidriff one-to-many group,
  architecture.md, SPEC-31 A-32). Normalization creates those rows with that state, so it is part of the replaced
  result and a new result sets its own. Such a row is neither counted nor saved, and it cannot make the saved
  document unimportable or refuse a new result. An abstention row the analyst accepted or rejected is counted and
  saved. `corrections export --include-review` is not affected: it exports the state as it stands (section 3).
- The document is the one of section 3 with `review` present. `review.findings` is always empty: finding reviews are
  not replaced, they stay in the project and are marked stale. The 16 MiB bound applies to the document, not to the
  project snapshot, so a large project can save its corrections although `corrections export` and `corrections import`
  refuse it.
- Publication is atomic and exclusive: synced temporary file in the run directory, hard link, then read-only. An
  existing file of that name is never replaced.
- Order and failure. The document exists before the snapshot transaction starts. If it cannot be written
  (`PT-STORAGE`) or does not fit the contract bounds (`PT-CORR-LIMIT`), the new result is not applied: the project
  keeps its relations, corrections and reviews, and the raw result stays where the caller's rules keep it (the
  source file of an import, `runs/quarantine-<id>` for `compare` and the desktop). When one relation is the cause, the refusal
  names its id and its first function (escaped and bounded) and what unblocks the new result: setting the review back to
  `unreviewed`; undoing the correction, but only when it is the latest one (section 2) and replaced no earlier one,
  which undo would bring back; or correcting the relation again with other functions than the one that does not fit.
  That function becomes an `unmatched` remainder, which is not saved. Repeating the correction with the same
  functions does not help when a function itself is out of bounds, for example an address over 64 characters.
  If the commit fails, the document of that attempt
  is removed; if the snapshot was committed, or its state cannot be determined, the document is kept.
- Nothing is applied to the new result. A new engine run may relate functions differently, so the analyst decides:
  `patchtrace corrections import PROJECT PROJECT/runs/<id>/superseded-corrections.json` follows section 4 and refuses
  the whole document when one relation no longer fits or was reviewed differently on the new result.
- A saved document can hold more than one import takes, because the planning work of section 4 grows with the project:
  `corrections_exchange.import_capacity(project)` is the most entries (corrections plus relation reviews) one import
  accepts at that size, 0 for a snapshot over 16 MiB. `plan_import` applies the same rule. The warning of
  `project import-json` and `compare --force`, and the analysis log of the desktop (all from
  `project_cli.import_advice`), give the import command only when the document is within that capacity.
  Otherwise it says that the file cannot be applied as it stands, with both numbers and the way out (edited copies
  with fewer entries, corrections before reviews, and by hand an entry that is refused alone), or that no import accepts
  a project of this size. The capacity is an upper bound: each applied correction makes the project larger by the
  relation it replaces, function bodies included. So a document close to it can still be refused, and just under 16 MiB
  a document with one entry too, which cannot be split. The warning therefore names the same way out beside the command,
  for a refusal with `PT-CORR-LIMIT`.
- `ProjectService.superseded_by_import()` returns what would be replaced if a result were applied now
  (`SupersededCorrections`: `corrections`, `reviewed_matches`; a relation that is both counts in both), or `None`. It
  reads memory only, so a caller can ask before it starts an analysis. `apply_import`, `import_diff` and
  `apply_analysis` return the same record with `path` (project-relative) and `sha256` set, or `None`.
- The desktop asks with both counts before it starts a comparison or an import, and the analysis log names the counts
  and the document afterwards, also when the commit succeeded but the save reported an error (ui.md, "Replacing
  corrected results").
- The document lives under `runs/`, so `project backup` copies it. The snapshot does not refer to it: no persisted
  contract changes, and older projects open unchanged.
- Notes, bookmarks and finding reviews are not in the document. They stay in the project; section 10 says how each keeps
  the function it is about.

## 10. The function pair of a note, bookmark or finding (2026-12-24)

An annotation and a finding name a match or a function by its project-owned ID. A new result creates every match and
function again with new IDs, and a correction removes the matches it takes functions from. Until this amendment the ID
was all that a saved note had, so its text survived without the function it was about, and nothing said so.
`note_functions.py` (pure, no Qt) is the one place that records and compares functions.

### 10.1 The identity record

- While a note is current (not stale), its target is unchanged in the same snapshot since the note was written: every
  operation that changes the functions of a match also marks all annotations stale (`ProjectService._invalidate`). The
  snapshot itself therefore says which functions of which run a current note is about, and no record is needed.
- The exception is a bookmark on evidence. An evidence ID depends on the function, its side and its text, not on the match,
  so an interpretation made after a correction can hold the same evidence for another pair. When an interpretation of an
  earlier state holds the evidence, the record is written together with the bookmark (`record_evidence`). It has the pair of
  the interpretation the evidence was selected in, which the desktop passes on. `review note` cannot know it: there the
  record has a pair only when every interpretation that holds the evidence, the current one included, is about the same
  functions, on whatever match; otherwise it is empty (amended 2026-12-25: the current interpretation has no precedence,
  because that would be a guess).
- `_invalidate` runs before the matches change. For every note and bookmark on a match, a function or evidence, and for
  every interpretation context, that is still current, it first appends one identity record. The record, the stale marks
  and the change are one snapshot and one commit. A target has one record, also when two interpretations share one context;
  a later change or interpretation never rewrites it.
- The record is an ordinary `AnalystAnnotation` with `kind: "validation"` and `stale: true`. `target_id` is the ID of the
  note, or of the context for its findings and evidence. `text` is JSON: `action` = `record-functions`, `origin` =
  `project` or `history` (10.3), and `pairs` (empty when the pair is not known): per match `match_id`, `run_id`, and for
  `older` and `newer` the artifact `sha256` and the `functions` with `id`, `name`, `address` (or null) and
  `address_space`. Readers ignore other keys, use the first readable record of a target, and treat an unreadable one as
  absent.
- Storage choice. The v1 models refuse unknown fields (schemas.md), so a new field on `AnalystAnnotation` would stop an
  older release from opening the project. A stale annotation may already target an ID that is not in the project, so an
  older release opens, edits, exports and backs up a project with these records; it lists them as validation records.
  `corrections-exchange/1` is unchanged. A file beside the snapshot was rejected: it would not be part of the commit.
- Identity records are never shown as annotations: not in the desktop, the report or the search, and `project info` does
  not count them.

### 10.2 Where a note is now

`ProjectService.note_places()` gives each note and bookmark one state. It depends on the project snapshot only, so the
desktop, the exact report preview, the written report and the search agree.

| State | When | Shown |
|---|---|---|
| `current` | the target is a match or function of the project and the match holds the functions of the record (or the note is not stale) | on the match |
| `changed` | the target is still in the project, but its match now holds other functions, because it was corrected itself, or what it held is not recorded | on the match, with the recorded pair or `function not recorded` (`function pair not recorded` when the note is about one known function) |
| `carried` | the target is gone and exactly one current match holds exactly the recorded pair | on that match, marked as carried from an earlier result, or as written on the same pair of this result (see below) |
| `detached` | the target is gone and no match, or more than one, holds the pair, or nothing is recorded | in one list of notes without a current function, with the recorded names, addresses, file hashes and run; a bookmark whose pair is not recorded still names the function of its evidence, when an interpretation has it recorded |
| `other` | the target is not a function: a finding, an artifact, a run | where it was |

- The same pair means: the same two files by SHA-256, and in each file the same set of addresses in the same address
  space. An address that is missing or not hexadecimal matches nothing. A name is never compared, neither to find a match
  nor to refuse one; when the names differ, the recorded ones are shown.
- Which file is called older is not part of the pair (amended 2026-12-25). An orientation swap keeps every match and its
  functions, so it never moves a note, whether it was written on the match or carried to it, and there is nothing to count.
  A result imported after the swap gets the note when each function is in its own file again; the same two addresses, each
  in the other file, are another pair. When the pair was recorded with the sides the other way round, it is shown with
  `before older and newer were exchanged`, also when both sides read the same. A note about one function names the side the
  function is on now.
- In a project of two identical files the sides cannot be told apart, so two matches that pair the same two addresses
  crosswise count as two holders of one pair.
- `carried` does not always mean an earlier result (amended 2026-12-25). Two corrections in one result can remove the match
  of a note and create another one with the same pair. When the recorded run is the run of the match that shows the note, the
  desktop and the search say `written on the same function pair of this result, before a match was corrected or a
  correction undone`; otherwise `carried from an earlier result, run <first 8 characters>`.
- The search indexes the recorded names and addresses with every note that is not `current`, also when the match that shows
  it reads the same.
- A bookmark on evidence is about the function of that evidence, in the match of the interpretation it was made on (10.1).
  A later interpretation that holds the same evidence changes nothing, and neither does one that was started before a
  correction and is added after the bookmark: the pair is recorded before it is added (2026-12-25).
- When a match is corrected, the notes written on it stay (`changed`). A note that was carried to it has no target in the
  project, so it goes by its pair: it becomes `detached`, is counted (10.4), and returns when the correction is undone.
- A stale finding shows the pairs of its matches and whether each pair is in the current result. The finding stays stale:
  the same pair does not make a hypothesis about an earlier result current.

### 10.3 Projects of earlier releases

A stale note or context without a record comes from an earlier release. The history table keeps the last snapshot of every
revision, so `ProjectService.open` looks there: for a context in its own revision, for a note in the first revision whose
last snapshot is not older than the note, and it accepts a snapshot only when the note is current in it and the stored
hash is right.

A bookmark on evidence is looked up like a note. An earlier release did not store in which finding the evidence was
selected, so its pair is recovered only when all interpretations of that snapshot that hold the evidence are about the
same functions, the interpretation that was current then included (amended 2026-12-25). An interpretation with a later
time than the bookmark is not asked, because the bookmark cannot be about it. When they differ, or when the pair of one is
not known, the record is empty and the bookmark says `function pair not recorded` with the function of its evidence, which
is the same in all of them. The same rule holds for a bookmark of an earlier release that is still current when this
release opens the project, and, for the earlier interpretations alone, as long as the read limit below keeps the
bookmark's own snapshot unread.

When reading fails part of the way, what was found is kept and the next open looks for the rest. The recovered records
(`origin: "history"`) are added in memory, so opening writes nothing and the next commit stores them. A report and a
backup made before that commit use the same records.

At most 256 MiB of snapshots are read (`MAX_RECOVERY_BYTES`), and 64 MiB more to look for a note whose time does not fit
the history (`MAX_SEARCH_BYTES`). When a note is not found, an empty record is kept so that later opens do not read the
history again; when the first limit was reached, nothing is recorded and the next open continues. Either way the note says
`function not recorded`, a bookmark on evidence `function pair not recorded` when the function is known.

Measured on 2026-12-24 on a shared 4-core Linux machine with 5,004 matches: opening an older project with five snapshots
of 8.4 MiB to read took 1.64 s instead of 1.18 s; placing its notes took 0.04 s.

### 10.4 What the analyst is told

- The desktop question of section 9 also gives the number of notes and bookmarks on function matches and says what happens
  to them. Notes alone are no reason to ask, because none is lost.
- After a new result, the analysis log, `project import-json` and `compare` state how many notes and bookmarks were on the
  replaced matches, how many are on the same pair of the new result, how many have no current function, and how many
  earlier notes have their function again. The commands add `notes` to the result (`on_replaced_matches`,
  `on_the_same_pair`, `without_a_current_function`, `with_a_function_again`) when there were any, and a warning when one
  has no current function.
- A correction, its undo, and `corrections import` and `corrections undo` say how many notes have no current function after
  the change, and nothing when there are none. A dry run says how many would.
- When it is not known whether the result was committed, the log says that the notes stay in the project either way, with
  their number, and not where they are.

## 2026-11-16 implementation amendments
Read-only operations, dry runs, and refusal paths open `ProjectStore` and call `load(recover_interrupted=False)`; they never repair interrupted runs or perform raw cleanup. Lock contention is exit 3, consistent with project/compare CLI. Exports are immutable create-only publications (synced temporary bytes, exclusive link); existing identical content is a no-op, different content is refused. The unshipped `--force` proposal is withdrawn.
Import plans bind the exact original project state by canonical SHA-256; intervening edits invalidate the plan before any write. Every review target appears at most once; duplicates are refused, including aliases resolving to the same target. Cancellation is checked during all apply loops and immediately before publication. Each import caps original serialized project size at 16MiB and estimated aggregate copy work (serialized bytes times total requested corrections/reviews, minimum 1) at 64MiB, with a typed refusal and no partial application. Exported documents are capped at 16MiB, identical to input size. These are deterministic operational limits, not performance claims.
Finding review exchange requires both exact stored finding ID and a digest of the complete original finding claim/evidence and provider context (excluding mutable review state and conclusion); unmatched identities are refused rather than guessing equivalence across independent analyses. Corrections continue to resolve member addresses only within the exact ordered binary pair.

Candidate saves also charge actual serialized candidate bytes against a cumulative 64MiB budget and refuse any candidate over 16MiB, including growth from correction history.

Export also refuses source snapshots over 16MiB before constructing exchange arrays. Canonical source and output encoding stop at their byte budgets; model serialization still visits the existing in-memory project.
