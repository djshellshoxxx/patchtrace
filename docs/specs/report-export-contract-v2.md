# Report and export contract v2 (SPEC-50)

Status: built 2026-11-04 on branch worktree-agent-a08eaf3099bc100fb: RPT2-1..RPT2-5 and the CLI half of RPT2-6 (`patchtrace export`, `report2/export_vm.py`); integrated 2026-11-04: `report2/adapters.py` (`collect_from_service`: engine_evidence, advisories, build_facts, leads and a staleness-correct unified reference; `series` stays absent because an `nway/1` series lives in a series folder, not in a project), `patchtrace export --report-version 2` and the Export dialog controls (Contract, Profile, Sections, hint; tooltip ids `export.contract`, `export.profile`, `export.sections`). The dialog preview of report/2 differs from the written file only in `generated_at` and `content_digest`. Source re-check 2026-11-04: `curl` to www.w3.org/TR/CSP3/, spec.commonmark.org/0.31.2/ and arxiv.org/abs/2111.00169 failed (proxy CONNECT tunnel 403), so every `[unverified: host blocked]` claim below stays unverified; the escaping and CSP design do not depend on them beyond what the tests prove locally. Deviations from 7.3 recorded in `report2/text.py`: U+FFFD by regex (`encode('utf-8','replace')` writes `?`), every Cf character and U+2028/U+2029 count as controls, CRLF folds to LF in verbatim text, code/assembly cap 1 MiB (`CAP_CODE`), `\n`/`\t` outside verbatim text become `?`. Additive contract fields: `EngineEvidence.limitations`, `Advisory.kev_listed`. Spec text otherwise as written 2026-10-14 (Program E, E-1). Additive over `docs/specs/architecture.md` "Reports" and `src/patchtrace/reports.py` (`export_project`, `_snapshot`, `_render`, `_clean`, `_redact`, `_markdown_escape`, `_cell`), `ExportManifest` in `src/patchtrace/models.py`, and the UI export dialog (`docs/specs/ui.md` line 15). Report contract v1 output stays byte-for-byte producible: v2 is opt-in until the GUI and CLI default is switched by the owner.

Source-access note: `www.w3.org`, `spec.commonmark.org` and `arxiv.org` were not reachable from the sandbox on 2026-10-14 (DNS failure). Standards claims below are `[unverified: host blocked]` and must be re-checked in the build slice. Code claims were read from this repository on 2026-10-14; two defects found in `reports.py` were reproduced locally (section 6).

## 1. Verdict and scope

Build: a `report/2` contract with (a) a versioned envelope (`report_version`, `content_digest`, `sections_present`), (b) explicit provenance and consent blocks, (c) new optional sections for engine evidence (D5), series, unified result references, build facts (SPEC-26 D2), symbol mode (GHR), advisory citations (CSAF/KB) and leads (FAB), (d) a **calibration display level** computed by the exporter, always `ordinal` unless a valid calibration artifact permits more, (e) a redaction profile and a per-format **escaping matrix** with fixed normalization of untrusted text, (f) a fix for two reproduced defects (lone-surrogate crash; unneutralized bidi controls).

Not built: PDF/DOCX/SARIF/CSV exporters (CSV would need formula-injection guards; listed as a future format, section 8), AI-written narrative (separate spec, rank 6 of the 2026-10-14 gap audit), automatic upload or publishing of any report, signing of reports, any new network behaviour. Reports derive only from persisted project snapshots (unchanged rule).

## 2. Sources and facts

| claim | source | retrieved | confidence |
|---|---|---|---|
| v1 JSON has `schema_version: 1`, stable key order (`sort_keys=True`), `ensure_ascii=False`, 20 MiB cap, atomic write via sibling temp then `os.replace`; formats `json | html | md` | `src/patchtrace/reports.py` | 2026-10-14 | high |
| v1 HTML escapes all values with `html.escape`, sets a CSP meta `default-src 'none'; style-src 'unsafe-inline'`, no scripts or external assets; Markdown escapes `\ ` * _ { } [ ] ( ) # + . ! | > ~ : -` after HTML-escaping, tables flatten whitespace via `_cell` | same | 2026-10-14 | high |
| Defaults: code excluded, notes included, raw provider text excluded, absolute source paths redacted; `_Verbatim` marks code and evidence text (credentials redacted, paths kept) | same; `docs/specs/architecture.md` line 49 | 2026-10-14 | high |
| `ui.md` line 15: "no separate redaction controls exist yet (future work)" | `docs/specs/ui.md` | 2026-10-14 | high |
| **Defect 1 (reproduced)**: `json.dumps(..., ensure_ascii=False)` followed by `.encode('utf-8')` raises `UnicodeEncodeError` for a lone surrogate (`'x\ud800y'`); `export_project` catches only `OSError` around the write, so the error escapes as a non-`ExportError`. Whether upstream model validation prevents such strings in a persisted project was not established | local run of Python 3.12 against `reports.py` helpers, 2026-10-14 | 2026-10-14 | high that the encode fails; reachability [unverified] |
| **Defect 2 (reproduced)**: `_markdown_escape('‮evil')` returns the string unchanged; bidi control characters pass through all three formats | same local run | 2026-10-14 | high |
| `calibration.policy.display_level()` returns `'ordinal' | 'bands' | 'numeric'`, and `'ordinal'` whenever no valid loaded artifact with passing gates exists (also on any exception); no artifact ships yet | `src/patchtrace/calibration/policy.py`, `calibration/__init__.py` | 2026-10-14 | high |
| Engine evidence verdicts `corroborated | contested | single-engine | insufficient`, tiers `high | moderate | low | unassessed`, an index capped at 83 described as "uncalibrated triage aid"; absence is not contradiction; upstream similarity values are never used | `src/patchtrace/secondary/evidence.py` | 2026-10-14 | high |
| `ranking` export is `attention/1` with a config digest, input digest, stale flag and the note "Attention scores prioritize research; they do not establish exploitability or CVE relevance." | `reports.py` `_ranking_section` | 2026-10-14 | high |
| `ExportManifest(Record)` has `extra='forbid'`, `schema_version: Literal[1]`, fields `project_id, revision, format, sha256, finding_ids, include_code, include_notes, created` | `src/patchtrace/models.py` | 2026-10-14 | high |
| Bidirectional control characters can make source and rendered text diverge ("Trojan Source", arXiv 2111.00169) | https://arxiv.org/abs/2111.00169 | host blocked | [unverified: host blocked] |
| CSP3 allows hash sources for inline `<style>`; delivery via `<meta http-equiv>` is supported but `frame-ancestors`, `report-uri` and `sandbox` are not honoured there | https://www.w3.org/TR/CSP3/ | host blocked | [unverified: host blocked] |
| CommonMark: a closing code fence must use at least as many fence characters as the opening one; raw HTML is passed through by default; extended autolinks (GFM) turn bare `https://` text into links | https://spec.commonmark.org/0.31.2/ ; GitHub Flavored Markdown spec | host blocked | [unverified: host blocked] |

## 3. Standalone baseline versus PatchTrace value

Standalone: Ghidriff writes `.ghidriff.md/json` and an HTML side-by-side view with no provenance, no consent record, no stale marking and no escaping guarantees; BinDiff writes its own database; none carry a combined verdict.

PatchTrace adds a single exported artifact that: names the older and newer file hashes and orientation; carries every channel (Ghidriff match, secondary engine rows, ranking, advisory claims, build facts) **side by side, never merged or averaged**; states what was not run; records consent, symbol mode and tool pins; marks stale content; and is safe to open in a browser or paste into an issue tracker even when function names, strings and advisory text were hostile. Workflows: a triage hand-off to a colleague (share profile: no code, no paths, no notes); an evidence appendix for a vulnerability write-up (local profile with code); a regression record that a later PatchTrace run can diff (v2 `content_digest` and sorted keys).

## 4. Cross-feature links

| Section / anchor | Direction | Producer track | Rule in the export |
|---|---|---|---|
| `engine_evidence` rows (verdict, tier, supporting/contradicting/missing engines, alternative ranks) | consume | SPEC-28/C6 `secondary/evidence.py` | Engines listed separately; `missing` is "unknown", never a negative vote; shared-origin engines noted once in `limitations` |
| `change_ranking` (`attention/1`) | consume (existing) | SPEC-07 | Key stays; add `display_label: "attention index (ordinal)"` |
| `build_facts` (file/product version, PDB GUID/age, signer, manifest level) | consume | SPEC-26 D2 | Facts with `source` and `claim_level: observed-in-file`; timestamps tagged "claimed" |
| `symbols` (mode, servers contacted, staged PDB hashes, launcher version) | consume | GHR | Always present when a run exists; `servers` empty unless `online` |
| `advisories` (CVE, KB, CWE, vendor phrase) | consume | KB-CVE, CSAF, KEV | `claim_level: vendor-claim`; text inert; CVE/KB ids pass a strict regex before display; KEV flag shown as external context, not as a finding |
| `series` (N-way chains, gaps) | consume | SPEC-09 | Orientation by ordinal; gaps shown as unknown |
| `unified_result` (reference only) | consume | SPEC-31 | `{result_id, manifest_sha256, engines, status}`; bulk data stays on disk |
| `leads` | consume | FAB | Each lead lists its independent channels; never a combined number |
| report `tool` and `provenance` | emit | WIN policy | PatchTrace version, release tag, signed state of the running build |

## 5. Synergy test

Fixture: a synthetic project with two matches. Match A: Ghidriff matched; BinDiff agrees; rz-diff absent; the hostile function name is `‮gnidnuf<script>alert(1)</script>\n# Injected`. Match B: BinDiff disagrees. Plus an advisory citation whose text contains `[click](https://evil.example/x)` and a bare `https://evil.example/y`, a build-facts block whose vendor string contains `<b>`, and a calibration directory containing no artifact.

Expected `report/2` JSON: `calibration.display_level == "ordinal"`, no `shown_p` anywhere; match A `verdict: corroborated`, `missing_engines: ["rz-diff"]` labelled unknown; match B `verdict: contested`; `sections_present` lists exactly the sections with data; hostile name appears with U+202E rendered as the visible token `<U+202E>` and the newline flattened in headings and cells. Expected HTML: no `<script`, no `href=`, no attribute built from data, one `<style>` covered by a CSP hash. Expected Markdown: the heading is a single line, the advisory text is inside a code fence longer than any backtick run it contains, no live link or autolink, table rows intact. The combined export shows the contested match B and the corroborated match A together with hostile text neutralized; no single channel (ranking only, evidence only, escaping only) proves all three. Tests: `test_report2_synergy_hostile_names_and_channels`, `test_report2_display_level_ordinal_without_artifact`, `test_report2_markdown_has_no_live_links`.

## 6. Traps and guards

| Trap | Guard |
|---|---|
| Uncalibrated number shown as vulnerability confidence | The exporter calls `calibration.display_level()` itself and caps any caller request; `ordinal` removes every numeric probability field; `evidence_index` and `attention` values are exported only under keys `ordinal_index` / `attention_index` with the fixed note; `bands`/`numeric` additionally require `model_id`, artifact digest and gates in the `calibration` block or the numbers are dropped |
| Averaging engines or channels | No cross-engine aggregate field exists in the schema; a test asserts no key named `mean`, `average`, `combined_score`, `confidence` under `engine_evidence` |
| Missing treated as negative | Each channel row has `state: present | absent | not_run | not_comparable`; `absent` and `not_run` render as "unknown" |
| Markdown injection (headings, lists, links, HTML, autolinks, fences) | Escaping matrix (7.4); evidence and code only inside fences with computed fence length; `:` escaping already defeats bare autolinks and stays |
| HTML injection | All untrusted text via `html.escape(quote=True)`; no untrusted value in any attribute except generated ids matching `^[a-z0-9-]{1,64}$`; no `href`, `src`, `srcset`, `style=`, event attributes; CSP by hash (no `unsafe-inline`) plus `<meta name="referrer" content="no-referrer">` |
| Bidi and control-character spoofing (Defect 2) | Normalization (7.3): replace bidi controls with visible `<U+XXXX>` tokens, strip other C0/C1 controls except `\n`/`\t` in verbatim blocks |
| Lone surrogates crash the export (Defect 1) | Normalize with `encode('utf-8', 'replace')` round-trip (U+FFFD) before serialization; catch `UnicodeError` and raise `ExportError('PT-EXPORT-ENCODING')`; regression test with `'x\ud800y'` |
| Secrets and paths leaking | Existing `_redact` stays; add `redaction.profile`; redaction report lists counts per rule, never matched text |
| Microsoft-derived data leaving the machine | Share profile excludes code, assembly, PDB names beyond basename, original paths; the local profile warns once in the dialog; reports never embed binaries or PDBs |
| Report presented as current when stale | Per-section `stale: bool` and top-level `stale_sections`; stale content is labelled, never omitted silently |
| Hash of report depends on time | `content_digest` is computed over canonical JSON with `generated_at` and `created` removed |
| Oversize | 20 MiB cap kept; per-section caps (7.3); truncation recorded as `truncated: {section, omitted_count}` |

## 7. Contracts

### 7.1 Envelope (JSON; v1 keys unchanged, new keys additive)

Top level keeps every v1 key (`schema_version: 1`, `project_id`, `name`, `revision`, `created`, `sample`, `limitations`, `selection`, `artifacts`, `analysis_runs`, `matches`, `interpretations`, `change_ranking`, `annotations`) and adds: `report_version: 2`, `content_digest` (SHA-256 hex of canonical JSON without `generated_at`, `created`, `content_digest`), `generated_at`, `sections_present: [str]`, `stale_sections: [str]`, `tool` {`name`, `version`, `release_tag | null`, `signed: "yes"|"no"|"unknown"`}, `orientation` {`older_sha256`, `newer_sha256`}, `calibration`, `redaction`, `provenance`, `unknowns: [str]` (human-readable list of what was not run: engines absent, advisories not fetched, build facts not parsed), and any of the optional sections below. A v1 consumer that ignores unknown keys keeps working. Both report versions, additive (2026-12-24; rules in manual-corrections-exchange.md section 10): a note or bookmark whose functions were recorded gets `placement` (`current`, `changed`, `carried`, `detached`), `current_match_id` (or null), `recorded_functions` (or null) and, when it is about one function, `recorded_function` with the side as recorded (without a recorded pair, the side in the match that shows it, if any); a stale finding gets `recorded_functions`, a list of pairs each with `current_match_id`, empty when nothing is recorded. `sides_exchanged: true` stands beside a recorded pair, and only then, when its older file is the newer one now (2026-12-25). When at least one note in the report is not `current`, `limitations` gets one line with the counts, and Markdown and HTML get the table "Analyst notes on replaced or unrecorded function pairs". For a note or bookmark on evidence whose pair is not recorded, on a match with `placement` `changed`, `present_pair` says what the interpretations it can come from allow: `possible` when one of them is current, has no recorded pair, or has the pair the match holds now; `excluded` when each has another recorded pair. An `excluded` one counts as about an earlier state. A `possible` one is in the table, and a `limitations` line of its own gives the number of such notes and bookmarks instead (2026-12-25). The identity records themselves are not listed. A report of a project in which nothing was replaced keeps its bytes when no findings are selected. With `finding_ids` the notes and bookmarks on the matches of the selected findings are in the report, by the match they were written on or the one that shows them now. That includes bookmarks on the evidence of such a match, whichever finding they were made in; until 2026-12-24 a report of selected findings left out every bookmark on evidence. A note on evidence whose pair is not recorded is in the report when a selected finding cites that evidence or is about the match of one of the interpretations the note can come from. `analysis_runs[].settings` allow-list (`SAFE_SETTING_KEYS`) gains `symbol_mode`, `symbol_servers`, `symbol_input_digest`, `launcher_version` (GHR) with validators.

### 7.2 Optional sections (Pydantic models in new `src/patchtrace/report2/contracts.py`, all `extra='forbid'`, frozen)

- `calibration`: `display_level: Literal['ordinal','bands','numeric']`, `profile: str | None`, `model_id: str | None`, `artifact_digest: str | None`, `gates: dict[str,str] | None`, `note` (fixed). Invariant validator: `display_level == 'ordinal'` implies the other four are `None`.
- `engine_evidence`: `engines: list[{name, version}]`, `rows: list[EvidenceRow]` with `match_id`, `verdict`, `tier`, `channels: list[{engine, state, note}]`, `alternative_ranks`, `limitations`, `ordinal_index: int | None` (present only if the option `include_ordinal_index` is on; default off), `explanation`.
- `series`: `builds: [{ordinal, label, sha256}]`, `pairs`, `chains` summaries, `gaps`.
- `unified_result`: `{result_id, manifest_sha256, engines, status, stale}`.
- `build_facts`: `[{side, fact, value, source, claim_level, truncated}]` with `fact` from a closed list (`file_version`, `product_version`, `original_filename`, `pdb_guid_age`, `signer_subject`, `timestamp_claim`, `manifest_exec_level`, ...).
- `symbols`: `{mode, servers: [str], staged: [{pdb_name, guid_age, sha256}], launcher_version, consent: {...}|null}`.
- `advisories`: `[{kind: 'cve'|'kb'|'cwe'|'phrase', id, vendor, url_text, fetched_at, snapshot_digest, claim_level: 'vendor-claim', text, truncated}]` Id grammars (full match, ASCII digits only, case-sensitive; any other id refuses the export with `PT-EXPORT-SECTION`): `cve` `CVE-[0-9]{4}-[0-9]{4,19}`, `kb` `KB[0-9]{4,10}` (the canonical `kb-syntax/1` id of `kbcorrelation/ids.py`; amendment A-1, section 12), `cwe` `CWE-[0-9]{1,6}`; a `phrase` id is free normalized text.
- `leads`: `[{lead_id, kind, channels: [str], statement, evidence_ids}]`.
- `redaction`: `{profile: 'local'|'share'|'custom', paths: bool, code: bool, notes: bool, urls: 'text'|'defanged'|'removed', rules_applied: {rule: count}}`.

### 7.3 Normalization and caps (applied once, before any renderer; function `normalize_text(value, *, verbatim=False, max_chars)`)

1. Round-trip through UTF-8 with `replace` (lone surrogates to U+FFFD); 2. NFC is **not** applied (identifiers must stay byte-faithful); 3. bidi controls U+200E, U+200F, U+202A-U+202E, U+2066-U+2069 and U+061C replaced by `<U+XXXX>` tokens; 4. other C0/C1 controls and U+FEFF replaced by `?` except `\n` and `\t`, which are kept only when `verbatim=True`; 5. length caps: names 512, evidence text 8192, advisory text 4096, notes 16384 characters, with a trailing marker `[truncated N chars]`; 6. section caps: 10000 matches, 1000 advisories, 5000 build facts, 2000 evidence rows (rest summarized as `truncated`). Applied to JSON values too (so JSON consumers also receive neutralized text); the original is not recoverable from the report, by design, and the report states `normalization: "report/2 text normalization applied"`.

### 7.4 Escaping matrix (one function per cell, exhaustively tested)

| Context | Untrusted source classes | Treatment |
|---|---|---|
| JSON string | all | `json.dumps(..., ensure_ascii=False, sort_keys=True)` after 7.3; no further escaping |
| HTML text node | all | 7.3 then `html.escape(quote=True)`; newlines become `<br>` only in generated structure, not from data |
| HTML attribute | none allowed | only generated ids; test greps output for `=\"` followed by data |
| HTML `<pre>` evidence | code, assembly, evidence text | `html.escape`; no syntax highlighting markup from data |
| Markdown heading | summaries, names | 7.3, whitespace collapsed to one line, `_markdown_escape` |
| Markdown table cell | names, evidence, notes | `_cell` (collapse whitespace, escape, replace `|` with `\|`) |
| Markdown paragraph | explanations | 7.3 then `_markdown_escape` |
| Markdown fenced block | code, assembly, advisory text, JSON appendix | fence = backtick run of `max(3, longest_run_in_text + 1)`, info string empty, text unescaped but 7.3 applied |
| Displayed URL | advisory and source URLs | shown as inert text; `urls: defanged` replaces `http` with `hxxp` and `.` with `[.]`; never a link |
| Filename in export path | project name | existing destination handling; reserved Windows names rejected |

### 7.5 Error codes and exit mapping

`PT-EXPORT` (existing prefix kept): `PT-EXPORT-FORMAT`, `PT-EXPORT-INPUT` (malformed enrichment or section input; existing messages kept), `PT-EXPORT-SIZE`, `PT-EXPORT-IO`, new `PT-EXPORT-ENCODING`, `PT-EXPORT-CONTRACT` (unknown `report_version` requested), `PT-EXPORT-SECTION` (section failed validation; the export is refused, never silently dropped).

### 7.6 Manifest and versioning

`ExportManifest` gains additive fields with defaults: `report_version: Literal[1,2] = 1`, `content_digest: str | None = None`, `sections: list[str] = []`, `redaction_profile: str = 'local'`. Because `extra='forbid'`, a v1 reader rejects v2 manifests (fails closed, matching "future schema versions fail closed"); regenerate `docs/schemas/ExportManifest.json` with `tools/generate_schemas.py`. `export_project(..., report_version: int = 1, sections: SectionInputs | None = None, redaction: RedactionProfile | None = None)` keeps positional compatibility. Cache/digest inputs: none (exports are not cached). Size/time: 20 MiB, expected under 2 s for 10000 matches without code.

## 8. CLI and GUI

CLI: `patchtrace export <project> --format json|md|html --report-version 1|2 --profile local|share --include-code --include-notes --finding <id>... --out <path> [--include-ordinal-index] [--urls text|defanged|removed]`; envelope `enrichment-cli/1` with the manifest as `data`; exit codes 0, 2 invalid arguments, 3 export failure, 4 nothing to export, 5 cancelled. `share` profile forces code off, notes off, paths removed, urls defanged. (This command is the first of the "export" family the CLI umbrella spec lists as undecided; the build slice implements only this subcommand.)

GUI (Export dialog in the main window, `ui.py` export dialog; no new window): add a "Contract" combo (`Report v1 (current)`, `Report v2`), a "Profile" combo (`Local analysis`, `Share with others`), and a checklist of sections with counts (checked when data exists, disabled with reason when not: "Not available: no secondary engine ran."). A read-only preview pane (`QPlainTextEdit`, plain text, never rich text) shows the exact bytes to be written, truncated at 200 KiB with the note "Preview truncated; the file will contain the full report." Keyboard: Tab order contract, profile, sections, preview, Export; Enter activates Export only when focus is on the button. Accessible names `export.contract`, `export.profile`, `export.sections`, `export.preview`; tooltip ids with the same stems (WHAT/WHY/SOURCE). Copy: share-profile hint "Share profile removes code, notes and file paths and writes web addresses as inert text."; local-profile warning shown once per dialog "This report may contain code and file names from the binaries you analysed. Do not publish Microsoft-derived content."; calibration line in every report header "Scores are ordinal triage indices, not probabilities of a vulnerability." States: empty project "Nothing to export: no matches yet."; error "Export failed: <code>. The previous file, if any, is unchanged." Pitfalls: build the preview off the GUI thread for 10000 matches; a `QPlainTextEdit` with 20 MiB text freezes the UI, so the preview is capped as above. Offscreen tests: dialog model is a pure view-model (`export_vm.py`); 20x repeat.

## 9. Slice plan

| Slice | Scope | Exclusive files | Depends | Tier | Size | Gate | Fallback |
|---|---|---|---|---|---|---|---|
| RPT2-1 | `normalize_text`, escaping functions, fence helper, defect fixes | `src/patchtrace/report2/__init__.py`, `text.py`, `tests/test_report2_text.py` | none | sonnet (property tests) | S | hypothesis: no output contains raw bidi controls, `<`, live links; lone-surrogate regression red then green | ship fixes only |
| RPT2-2 | Contracts and `calibration` computation | `report2/contracts.py`, `calibration_block.py`, tests | RPT2-1 | sonnet | S | ordinal invariant validator tests; no artifact gives `ordinal` | none |
| RPT2-3 | Renderers v2 (json, md, html) and digest | `report2/render_json.py`, `render_md.py`, `render_html.py`, goldens under `tests/golden/report2/` | RPT2-1, RPT2-2 | sonnet | M | synergy test, golden files LF-pinned, CSP hash test | json only |
| RPT2-4 | Section builders (engine evidence, series, unified ref, symbols, build facts, advisories, leads) behind Protocol ports; each returns `None` when the producer track is absent | `report2/sections/*.py`, tests | RPT2-2; producer tracks optional | sonnet | M | each builder tested with fake ports; absent producer gives `unknowns` entry | subset |
| RPT2-5 | Integrate into `reports.export_project` and `ExportManifest` | `reports.py`, `models.py` (single-line additive fields), `docs/schemas/ExportManifest.json` regen | RPT2-3 | sonnet | S | all existing report tests unchanged and green; v1 output byte-identical | none |
| RPT2-6 | CLI `export` subcommand and GUI dialog | `cli.py` hunk, `export_vm.py`, `ui.py` export dialog (serialized by the integration owner), tooltips, tests | RPT2-5 | sonnet | M | offscreen tests, 20x repeat | CLI only |

## 10. Amendments, test and QA plan

Amendments: `docs/specs/architecture.md` "Reports": add the `report/2` paragraph and defect fixes; `docs/specs/ui.md` line 15: replace "no separate redaction controls exist yet" with the profile controls; `docs/specs/schemas.md` ExportManifest row; `docs/specs/multi-engine-evidence-panel.md` D5 ("evidence status in exported reports: later slice") now points to `engine_evidence`; the "What NOT to claim" section of `docs/specs/unified-engine/07-ui-and-cli.md` (present in the shared main checkout's newer copy, section 11 there; this worktree's older copy lacks it, re-check on the integration branch) should govern the export header wording; `docs/specs/calibration-corpus-and-model.md` section 10.3: exports carry the calibration block defined here; `docs/modules.md`: new package `report2/`; `tasks/todo.md`: add RPT2 rows. Registry untouched (program-e excluded).

Tests: goldens (JSON, MD, HTML) for the synergy fixture; hypothesis properties over arbitrary Unicode (including surrogates, bidi, fence runs, `|`, `<`, `]()`): output encodes to UTF-8, contains no raw bidi controls, Markdown renders (parsed by a tiny in-test checker) without links, headings or HTML introduced by data; HTML parsed with `html.parser` shows no `script`/`a` tags and no attribute whose value derives from data; `content_digest` stable across two runs and across LF/CRLF checkout of goldens; v1 byte-identical regression against a frozen v1 golden; size cap behaviour; atomic write failure leaves the previous file. Windows pitfalls: `.gitattributes` pinning LF for goldens, `os.replace` on a file held open by a viewer (existing error path), destination names with reserved device names, `PYTEST_CURRENT_TEST` length (short ids). Live or manual gates reported separately: opening the HTML in Edge/Firefox with the console open (no CSP violations from the hash), rendering the Markdown on GitHub and in VS Code preview, screen-reader pass of the dialog, DPI 200%.

## 11. Open questions (defaults, none blocking)

1. May the 0..83 evidence index appear at all? Default no (opt-in `--include-ordinal-index`, off, as in unified-engine D1).
2. Make v2 the default? Default: after one release cycle and owner approval; v1 remains selectable.
3. Defang URLs by default in the `local` profile? Default `text` (inert) locally, `defanged` in `share`.
4. Include `raw_response` of providers? Default never (unchanged); a future AI-narrative spec decides.
5. Add CSV for the ranking table? Default no; if added, prefix cells starting with `=`, `+`, `-`, `@`, tab or CR with a single quote and test it.

## 12. Dated amendments

| id | date | section | change | reason |
|---|---|---|---|---|
| A-1 | 2026-11-11 | 7.2 `advisories` | The `kb` id grammar is `KB[0-9]{4,10}` (was `KB` + 6-8 digits in `report2/contracts.py`; the spec text named no width). Widening only: every id accepted before is still accepted. `report2/contracts.py` keeps its own copy of the pattern (`KB_ID_PATTERN`) because a contract module does not import another feature; `tests/test_report2_contracts.py` pins it to `kbcorrelation.ids.KB_PATTERN`. No JSON schema file carries the pattern (model validator). | Audit finding KBA-07 (`docs/qa/audit-kb-correlation-20261107.md`): `kb-syntax/1` canonical ids are 4-10 digits, so one canonical id outside 6-8 digits would have refused the whole export once KB advisories are exported. |
| A-2 | 2026-11-11 | 7.2 `advisories`, RPT2-6 adapters | `collect_from_service` also exports the KB context a project carries (the `kb-context` rows that `kb import-pair` and `kb attach` write). The bundle `kb explain` and `kb export` use (the last by `(base_revision, context_key)`) gives one `kb` record when the lead is a KB and one `cve` record per card, appended after the CSAF-store records (`report2/kb_context.py`, read by `adapters._kb_context`). `snapshot_digest` is the SHA-256 of the one source document a record rests on: for a card the document its `cve` field reference names (a bundle without field references: the context's only source), for the KB the context's only source. When more than one document qualifies (or none) it is `null`, the record text lists the documents (the first 4, then a count) and `unknowns` says so. `vendor`, `url_text` and `fetched_at` stay empty because the bundle names its sources by digest only (`unknowns` says so: unknown, not absent). `kev_listed` stays null because the card has no named KEV snapshot; no catalog is read at export (A-3). Every record text ends with the context's limitation (`kbcorrelation.context.LIMITATION`). Each stored field is neutralized to one line and capped (1000 characters; a source label 64) before it enters the record text, so stored text cannot forge a line of a record and the limitation is never cut off by the 4096 cap; the text then takes the usual advisory path (7.3, fenced in Markdown, escaped in HTML). A lead that is not a KB gives no `kb` record and one `unknowns` line (the project stores no KB id for it). A context that fails validation, whose `kb` lead is not a canonical id, or that was prepared for another file pair than the project's gives no record and one `unknowns` line; the CSAF records are unaffected and the export is not refused. The context's own unknowns (the first 5) are restated in `unknowns`. The read creates no table and writes nothing. A project without `kb-context` rows exports exactly what it did before. No contract field and no schema changes. | The consolidated report omitted the KB chain; `kb export` wrote a separate file (inventory D-T12, feature D-F20). |

### A-3: advisory uncertainty precision
A failed CSAF producer omits only its records; KB records may still appear. Missing pair identity is reported as unrecorded, separately from a mismatching pair. KB cards do not carry a named KEV snapshot, so their exported `kev_listed` is always unknown (`null`), including legacy non-default values.

### A-4: current PIL evidence at export (2026-11-18)

The stored PIL leads adapter uses `pilot.current_inputs` on the existing project
connection, just as the CLI and desktop loaders do. Project revision, changed or
unavailable advisory/KEV inputs, and the shared identity checks cannot be skipped
by a report-specific partial input map. A stale assessment contributes no lead
records or lead navigation to the report; `unknowns` explicitly says that the
stored PIL result is stale and its leads were omitted. A current assessment still
exports through the existing section builder and layout. This freshness read does
not recompute, rewrite or erase the historical assessment or source evidence.
Checking the local KEV identity of a PIL assessment does not add KEV claims to the
separate KB advisory records in A-3. No report schema or layout changes.

### A-5: withheld values and contradictions in `cve` records (2026-12-24)

A `cve` record of the KB context (A-2) says why its title or CWE is empty: withheld because the sources disagree,
withheld because its place in the source could not be located, or not stated in the source of the card. It no longer
says "not stated by the vendor", which was false when a source stated a value that the context withheld
([SPEC-31-E](kb-cve/31-E-evidence-intent.md) E7). The stored `CARD_SOURCE_CONFLICT`, `CARD_FACT_CONFLICT` and
`SOURCE_STATUS_CONFLICT` lines of the CVE follow as `Conflict:` lines, because `unknowns` restates only the first five
context unknowns. Whole lines are listed while the 4096 cap leaves room, then the exact number left out, so the
limitation still ends every record. No report schema or layout changes.

### A-6: notes off means no analyst free text (2026-12-24)

`include_notes = false` (the choice of the analyst in v1 and v2, forced by the `share` profile) covers every place where
the analyst typed free text: annotations (notes, bookmarks, correction records), `analyst_conclusion`, and the reason of
a manual correction. The reason is also stored as `FunctionMatch.reason`, so `matches[].reason` of a match with
`manual: true` is exported as the fixed text `analyst correction (reason withheld)`. `manual`, `quality`, `category` and
the review state stay: a reader sees that the pairing is a correction, not why. The reason of a match that is not manual
is an import's note (tool text) and stays. This is the one intended change of v1 bytes, and only for a project that has a
correction and is exported without notes. The project name and the file names of the two binaries are not notes; they stay
in every report.

### A-7: one credential rule set (2026-12-24)

The report and the log redactor share `diagnostics.redact_credentials(text, marker, style=...)`; there is no second list.
The bare shapes are the same for every text: URL userinfo, `--password x`, SAS `sig=` values, GitHub, AWS, `sk-`, Slack and
JWT values. Header and assignment rules depend on the kind of text, because the log rule hides the rest of the line and a
report is prose about code:

- `log`: whole header values. New for all three kinds: `=>` is a separator, `passwd` a label behind `-`, `_` or a marker
  (`/etc/passwd: x` is a file), and neither a separator nor the next such flag is the value of a flag (`--password = x`,
  `--token : x`, `--password --token x`).
- `prose` (names, notes, conclusions, reasons, findings, errors) and `code` (function code, assembly, evidence text): the value
  alone, whatever follows it, so `password: x9 (prod VPN)` loses `x9` and keeps the remark. Values are recognised after
  `authorization`, `api_key`, `access_key`, `secret_key`, `access_token`, `password`, `passwd`, `secret` and `token` with `=`, `:`,
  `:=`, `=>` or a `==` without a space on both sides; after an `Authorization` scheme or `bearer`; and in `Cookie` pairs. A value can be quoted, in every place.

Prose and code hide every value that the log rules or the patterns before A-7 hide, except in this closed list of forms that
only name a credential. Behind the name of a flag (`--token : x`) only the first two forms count.

| Form | Example that stays | Where |
| --- | --- | --- |
| printf conversions and nothing else | `password=%s&token=%s`, not `%Summer2024!` | all |
| a comparison with a space on both sides; in code also one inside a condition | `password == NULL`, `if (token==param_1)` | all |
| a call whose name reads like an API (a camel hump, `_`, `::` or only lower-case letters), with `(` directly behind it | `token = OpenProcessToken(...)`, not `Winter(2024)` | `secret`, `token`, `authorization`; in code all labels |
| a number of up to 5 digits, a hexadecimal one, `NULL`, `none`, `true`, `false`; a CVE, CWE or KB id; a `FUN_`, `DAT_` ... name | `token = 0x3e7` | `token`, `authorization` |
| a sentence: a word of letters, then a space and more text; behind `authorization:` the next word must not hold a digit and 8 characters | `The access token: the process token ...` | `token:`, `authorization:`; in a string literal of code all labels |
| an ordinary word behind `bearer` or a scheme | `bearer tokens are checked` | all |
| behind `Cookie:` a value without `=`: a word without a digit, or what follows a comma | `cookie: the value is random` | all |
| a C statement, outside string literals and comments: the names of a decompiler, a cast, a dereference, a call, a keyword, or an assignment that ends in `;` or, at the end of its line, in an operator | `password = param_2;`, `token: iVar1 = 0;` | `code` |

Everything else in code stays byte for byte. `tests/test_report_credentials.py` generates labels, separators, secrets, remarks
and wrappers and compares with this rule, and compares free mixtures with the log rules and the old patterns.

A hidden value is written as `[REDACTED]`, which `redaction.rules_applied.credential` counts; an address with userinfo is
written as `[CREDENTIAL URL REDACTED]` as a whole. Redaction works on patterns and is best effort: a secret that has none
of these forms stays, and so does the second word of a value with spaces that has no quotes.

What A-7 hides does not depend on paths: a value in quotes ends at its closing quote, one without quotes after one word.
A path in or beside such a value is the business of A-8, "A path in a credential value". In prose and code a label whose
value is only the word `bearer` names no value, so the text in front of it stays: `Seen in x: secret=bearer the, token=q1`
lost `Seen in x: secret=` without a marker (2026-12-25). It stays behind an earlier value too (2026-12-30):
`password=x1 fails. The secret: bearer auth is new.` lost everything from `password` up to `bearer`, across lines as well.
In prose a label that is a part of an earlier value goes with it (`password=x1;secret=bearer` leaves `bearer`); in code
the value ends in front of that label (`[REDACTED];secret=bearer`).
A `bearer` that ends such a value is still followed by its own value (2026-12-30): of `token: bearer`, a line break and
`password=bearer x1` nothing of `x1` stays. A limit: a flag without a space in front of it, directly behind the value of
another flag, is no flag, and the word behind it stays (`--password x1;--token x2` leaves `x2`).

### A-8: the start of a path is a pattern, its end is a rule (2026-12-24)

`path_redaction.redact_paths` (pure, no Qt) replaces the two path patterns of `reports.py`. A path in prose has no end
marker, and no list of words or file extensions can supply one: `U.S. Bank`, `Theresa May` and `Node.js Foundation` are
names. So only the start is recognised, and each path is replaced by one `[PATH REDACTED]`:

| | path in quotes (`"`, `'`, `` ` ``, `<>`, typographic) | any other path |
| --- | --- | --- |
| `share` | up to the closing quote | up to the end of the line; the rest of a sentence is lost |
| `local` | up to the closing quote | up to the first space after its last separator |

The **last separator** is the last `\` or `/`, of either kind (`D:\work\Contoso Legal Ltd/src/x.c`), before the first of
these: the end of the line, a `"`, `“`, `”`, `«` or `»`, a backtick, `<`, `>`, `|`, and the start of the next path, web address,
registry key or escape run. One that stands alone between spaces does not count (`1 / 2`, the `\` of a continued shell line).
A stop inside a name in quotes (`C:\"a|b"\x`) does not count.
The next path starts at one of the starts below behind a space, a quote or one of `( [ { < > = : , ; |`.

Quotes that a shell needs around one name directly behind a separator belong to the path (2026-12-25):
`C:\"Contoso Ltd"\x.dll` and `~/'Contoso Ltd'/x` go whole, in both profiles. The name starts with a letter, a digit or `_`, or with
up to four of `. $ ~ % (` and then one of those. Behind its closing quote stands a separator, a space, the end, or one of
`, ; : . ) ] } & | < >`, the other plain quote, a backtick or a typographic closing quote (2026-12-30: `` `C:/"Contoso Ltd"` ``,
`sh -c "cat ~/'Ann Lee'"`). With any other mark there the path stays (`**C:/"Contoso Ltd"**`, `C:/"Contoso Ltd"!`).

**Quotes in escaped text** (2026-12-30). JSON, C and Python write a quote as `\"`, and once more escaped as `\\\"`. So the backslashes
before both quotes of a name count. Behind a `\` these pairs (opening, closing) can be a name: 1 and 0, 2 and 0 or 1, 3 and 1, 4 and
0 or 3, 5 and 1, 7 and 3 (`C:\\Users\\\"Ann Lee\"`). Directly behind a `/` both have the same number, 0, 1 or 3
(`/home/\"Ann Lee\"`). No other pair counts (`(\"word\")`, `"%s:\"%s\"\n"`).

A quote with 1, 3 or 7 can also close the quotes around the path, and the next one ends the string:
`"open \"C:\\a.dll\". Access is denied."`. It does, and the sentence stays, when the escaping of the text explains all of its
backslashes, so that none is a separator. The last separator before it tells how often the text was escaped (`\\` once, `\\\\`
twice), and so does an escaped quote directly in front of the path. A `/` does not tell. There the last quote in front of the
path does, and a separator behind the name makes it a name in any case (`\"D:/a\"b c"\x\"`).

A name in quotes also makes a root of a single `/` (`/"Contoso Ltd"/x`), but only where a word starts: at the start, or behind a
space, an opening typographic quote or one of `= : , ; ( [ { | & @`. So `` `null`/"empty" ``, `(a)/'b'` and `**a**/"b"` stay.

**Two readings** (2026-12-25). A quote behind a separator can also be the closing quote of the path (`"C:\a\" or "D:\b"`), and a
path that is joined to a registry key can also be a part of the key. A wrong guess would move the start of every path behind
it. A text with a registry key or with a name in quotes is therefore read twice, once with each meaning, and what either
reading finds goes. So the names in quotes only add to what is removed, and any other text is read once, with the second
meanings. The price is a few words between two quoted items: `copy C:\"Contoso Ltd"\src\x.dll or "D:\y"` loses `or` as well.

**What can stay of a path in a `local` report**: of an unquoted path the words after that first space, and nothing before it.

- Of a last name with spaces its later words: `C:\Clients\Contoso Legal Ltd` leaves `Legal Ltd`, `/home/Ann Lee` leaves `Lee`.
- When a folder name holds one of the ends above, the words on both sides of it: `/home/Ann "Buzz" Smith/x.dll` leaves
  `"Buzz" Smith/x.dll`, and `/home/Ann Lee $Smith/x.dll`, where `$Smith/` reads as the start of a path, leaves `Lee`.

One word that is joined to the next path or web address goes as well: `C:\Users\Ann Lee;D:\x` leaves only the `;`, and
`old=C:\a.dll new=C:\b.dll` loses `new`. The patterns before A-8 removed that word too.
`tests/test_report_paths.py` generates paths with natural names, with one kind of separator or both, in many sentences and
behind many switches, and compares the whole text with this rule, for both profiles. It also mixes roots, separators and
punctuation freely, registry keys with a path joined to them included, and compares with the patterns before A-8: no word
that they removed comes back.

**A path in a credential value** (2026-12-25). The credential rules take one word as the value, which can be only the start of
a path (`token: C:\Users\Ann Lee\key.txt`). So the paths are looked for twice: in the text that the credential rules leave, and in the
text before them, there with the first meanings of "Two readings" only. The result (2026-12-30) removes everything that the
credential rules and then the path rules remove, and of a path that only the second search finds, because a value holds its root
or stands beside it, the rest too. The marker of a value that holds the root stands for the path: `token: [REDACTED]`.

That is not everything that the path rules alone remove from the text before. A path that the first search finds ends where
the text without the values ends it, and a `/` in a hidden value does not lengthen it. So in `local`
`see /home/Ann Lee token=ab/cd now` leaves `Lee`, as it does without the token. In detail:

- a value in quotes ends at its closing quote, and a path behind it is a path of its own
  (`password='x' as contoso\ann.lee` gives `[REDACTED] as [PATH REDACTED]` in `share`);
- a path directly behind the path in the value goes as well (`token: C:\my keys\x(\Users\Ann Lee\x)`);
- a value inside a path belongs to the path (`\work\password=x Ann Lee\y.dll`);
- a value without quotes takes the word behind an escaped line break as well, because it is one word up to the next space
  (`password=x1\nCheck the read/write access` leaves `[REDACTED] the read/write access`).

**Starts.** Drive (`C:\`, `C:/`, `C:x\y`), UNC (`\\server`, `//server/share`), `\\?\`, `\??\`, `\Users\...`,
`\Device\HarddiskVolumeN\...` and any other `\Name\name`, any `/name`, `~/`, `~user/`, `./`, `../`, environment forms
(`%X%\`, `!X!\`, `$X/`, `${X}/`, `$(X)/`, `$env:X\`), `user@host:` before a path with a `/`, a percent-encoded drive, server,
home directory or `file:`; the addresses `file:`, `smb:`, `cifs:`, `nfs:`, `afp:`, `ssh:`, `sftp:`, `scp:`, `dav:`, `rsync:`,
`svn:`, `vscode:` and every scheme with a `+` (`git+file:`, `svn+ssh:`, also `git+https:`). The `//` of any other scheme
starts a path as well; then the name of the scheme stays. A name can start with a dot (`../.ssh/x`). Each of these starts
also counts directly behind a compiler or command switch (`-I/home/x`, `-I//server/x`, `-LC:\x`, `-I..\x`, `/I"C:\x"`,
`--out=/x`); `/IC:\x` goes as a whole. The `+` or `-` of a diff line before an address changes nothing (`+git+ssh://host/x`
is a path, `-https://host/x` a web address).

**Not a path, so it stays:** a web address (`http`, `https`, `hxxp`, `ftp`, `ws`, `git`, or a host name with a public
suffix), a registry key, an NT object or account name, a run of byte or character escapes (`\x41\x42`, `\u0041`, `\0\0`,
`\r\n`; a capital `\U` needs eight digits, as in C and Python), a one-letter switch or one of a closed list of Microsoft tool switches (`/GS`, `/O2`, `/guard:cf`), `</b>`,
`n /= 2`, `and/or`, a `/` between two quoted words (`` `a`/`b` ``) or between a closing bracket and a quoted word, any other
root with its closing quote directly behind it (`` `C:\` ``). Inside a web address a drive path is removed, a home directory behind `=`, `,`, `;`, `(` or `)`, and
`~/` or `file:` behind `=`, also percent-encoded; in `local` the address before it stays, and of an encoded one also the next
parameters. A path that is joined to a registry key or an object name is removed and the key stays
(`HKCU\...\Run\Updater=C:\Users\...`, `...\Layers\C:\Users\...`): behind a backslash of the key a drive with a separator, `\\server`, `\??\`, `~/`
or an environment form, behind one of `= : , ; ( [ { '` each of the starts above. An escape run in that place stays
(`HKLM\Software\Qx=\x41\x42`), and so does a second key or object name, with the path that is joined to it removed (2026-12-30:
`HKLM:\Software\A,HKLM:\Software\B=C:\x`, `\Registry\Machine\A;\Registry\User\B`), also when an escape run or a web address
stands between the two (`HKLM:\A=\x41\x42,HKLM:\B`, `HKLM:\A=https://h/x,HKLM:\B`) or a letter and a colon end a name or a
format (`\Driver\e1d:\Device\X`, `HKLM\A=%d:HKLM\B`) or a line in front of the next key or address (`HKLM\\n:\nHKLM\\B`);
`HKLM\A=d:BUILTIN\B` still reads as a drive, and so does a letter and a colon in front of a line break and an object name or any
other word (`\Driver\\d:\n\\Device\\X`). `\\server` counts in a key only with more
backslashes than the key itself has between two names, so a key that was escaped twice stays (`HKLM\\\\Software\\\\Qx`).
Twice as many directly behind a name are a separator and the first backslash of a `\name`, so they stay as well
(`SERIALCOMM\\Device\Serial0`, in JSON `SERIALCOMM\\\\Device\\Serial0`).

**A line break in escaped text** (2026-12-30). In JSON or in a string literal a line break is `\n`, and only the text around it can
tell its backslash from a separator. One rule decides. The start of a path is looked for in a copy of the text in which the escape of
a line break, of a tab or of a mark is blank and the code of a letter is a letter. The copy counts only when every backslash of the
place reads as in a text that was escaped as often: once, twice or three times, the most that fits. Else each backslash there can be a
separator and each `\n`, `\r` or `\t` a line break. Where a path ends, the text itself says, by the rules above. The places are:

- what stands behind the root of a registry key, an object name or an account name, up to the end of the key match, in both
  profiles. The key can be escaped more often than the text around it (`'HKLM\\\\A'\n/srv/Ann Lee/x`: `repr` wrote the key, JSON the text);
- a web address that held a credential, up to its end, in both profiles;
- in `local`, in the search that reads the credential values too, the line behind an escape that would be the start of a path, alone
  or behind a `/` that is the whole path (`Set-Cookie: a=b; path=/\r\nLocation: x`). The backslashes of that escape tell how often.
  Behind a longer path (`path=/app/\r\nLocation: x`) the words after the line break can still be taken for a part of it and go.
  What `local` keeps at the start of a line can stay there too, whole or in part: a relative path, an account name, `bob@nas:Ann Lee/x`.

So a line break alone starts no path there, and what stands behind it reads as at the start of a line. `HKLM\\A\\\nthe and/or check`,
`HKLM\\A\n$items\nThe read/write check`, `HKLM\\A\n/GS\nThe read/write check` and `HKLM\\A\nHKLM\\B\r\nhttps://h/x` stay, and
`password='x'.\nCheck the read/write access` loses only the value. `HKLM\\A\n-I/srv/Ann Lee/x`, `HKLM\A\n/srv/Ann Lee/x` and, escaped
twice, `HKLM\\\\A\\n\\\\\\\\nas01\\\\Ann Lee\\\\x` lose the path, and so does `password='x'\notes\Ann Lee\x`, because `\A` is no
escape. In the copy `\\` is one separator, so `local` keeps a relative name (`HKLM\\A\ntests\\test_x.py`), as it does in plain text.

**Time** (2026-12-30). The rules of A-7 and A-8 take time in proportion to the length of a text, whatever it holds. The hostile
texts of `tests/test_report_paths.py` and `tests/test_report_credentials.py` check it: at most 3 s for 128 KiB with credentials
and paths, in each profile. A pattern in which two parts can match the same characters, or a search that starts again
at every hit, breaks this rule.

**Limits, stated instead of hidden:**

- `local`, unquoted: a `\` or `/` later in the sentence reads as a part of the path, so the words up to it are lost
  (`C:\a\b.dll drops the read/write check` leaves `check`), and so is a web address without a scheme or `www.`. Nothing tells
  this sentence from the folder `Contoso Legal Ltd/src`. Quotes around the path keep the sentence.
- An apostrophe before a space reads as the closing quote inside single quotes (`'C:\x\Smiths' Bakery'` leaves `Bakery'`).
  `share` takes the last single quote of the line instead, which can remove words between two quoted items.
- `local` keeps relative paths without a dot (`Contoso\case\x.dll`, `src/net/x.c`, also `DOMAIN\user`). `share` removes them:
  with `\` from the capitalised words before the first separator or from the opening quote; with `/` only when a file with
  an extension follows on the line. Lower-case words directly before an unquoted relative path can stay (`see contoso
  legal\case x` leaves `contoso`), and so does a relative `/` path without an extension.
- A registry key or an object name can read as a path, and then goes, when something in front of it changes its start: the
  `-` of a removed line of a diff (`-HKLM\Software\Foo` leaves `-HKLM`), a `~`, `$`, `/` or `.`, a web address without a space
  (`https://h/x,HKLM:\Software\y` leaves `HKLM:`), or a second backslash (`\\Registry\\Machine\\x` in escaped text).
- **Harmless text that can be lost in escaped text.** The rules cannot always tell a line break from a separator, and what is ambiguous
  is hidden. So harmless text behind an escaped line break, above all behind a hidden value, a key, a variable or a word in quotes, can
  be lost: in `local` and in v1 up to the last separator, in `share` to the end of the line, and more often in text that was
  escaped twice or more. An escaped quote reads as a separator in the same way. Some examples, not a complete list:
  `HKLM\\A\nC:\nThe read/write check` leaves `HKLM\\A\n[PATH REDACTED] check`, `$items\nThe read/write check` leaves `[PATH REDACTED] check`,
  `\"see C:\\a.dll is gone\"` leaves nothing of `is gone`, the `\\` of a name reads as the start of a server where no key reaches it
  (`see tests\\test_x.py` and `NT AUTHORITY\\SYSTEM` lose the second name), and `share` takes the rest of
  `No module named 'foo'\nThe next line`.
- **Paths that can stay visible**, in both profiles where nothing else is said. By class, with examples:
  - *Directly behind an escape*, where none of the places above reaches: a path that starts with `/`, `//`, `~user/`, a percent code,
    `$HOME/`, a switch or a drive without a separator (`\n/srv/Ann Lee/x`, `HKLM\\Foo now\n/srv/Ann Lee/x`, `\nC:Ann Lee\\x`, in
    `share` also `password='x'\n/srv/Ann Lee/x`). `share` removes the last three when a word stands directly in front of the escape,
    and both profiles do behind a colon. The folders `/home/` and `/Users/` count there in both. Behind a key or a value some stay as well (`HKLM\\A\x0a/srv/Ann Lee/x`,
    `HKLM\A\n-I/srv/Ann Lee/x`, in `local` `password='x'\n$HOME/Ann Lee/x`).
  - *Names that read as escapes*: each folder of the path starts with the letter of one (`HKLM\\Foo=%TEMP%\new\net.txt`, in `local`
    also `password='x'\new\net.txt`), or the path is joined to a run of byte escapes (`\x41\x42/srv/Ann Lee/x`).
  - *Parts of a key*: what stands directly behind a separator of a key and is none of the roots that count there
    (`HKLM\-I/srv/Ann Lee/x`, `HKLM\..\Ann Lee\x`, `HKLM\C:Ann Lee\x`), or directly behind a name of it (`HKLM\A/srv/Ann Lee/x`), a switch that is joined to
    a key (`HKCU\...\Run\x=-I/srv/Ann Lee/x`, but not `...\x=--out=/srv/Ann Lee/x`), and in `share` a relative path that is joined to
    one (`HKCU\...\Run\x=Contoso\y.dll`).
  - *Behind a web address that held a credential*: the address is one word, so a path in it or joined to it can lose only its
    first word (`https://bob:x@h/x;/srv/Ann Lee/x` leaves `Lee/x`).
  - *Several literals*: a folder name in quotes, or a path beside it, when the quotes and the separators were escaped by different
    literals or three times and more, and any path behind a line break in text that was escaped more than three times.
  - *No start that counts*: a path on a drive without a separator and without a `\` (`C:name/name`), and one on a host whose first
    folder has a space or a bracket (`bob@nas:Ann Lee/x`).
- Quotes around the first part of a path hide its start: `"$HOME"/"Contoso Ltd"/x` and `"%APPDATA%"\Contoso Ltd\x` stay in both
  profiles, because the same `/` stands between two quoted words. An escaped quote directly behind the `/` that starts a path
  (`/\"Contoso Ltd\"/x`) hides it too. A letter directly behind a name in quotes
  (`C:\"Contoso Ltd"foo\x.exe`) is not covered either: `local` keeps such a path, `share` keeps its start.
- A lone or odd quote moves the end of a path. Then words that stand between two quotes can go or stay with it.
- `share`: a credential value that reads as the start of a relative path (`token=private\nCompleted 72`, also in single quotes:
  `token='private'\nCompleted 72`) takes the rest of its line.
- After a drive letter an escape is a path (`C:\x41\x42`). A line number after a path stays (`:12:5`), a symbol after `!` goes.
- A file name or a project name without a separator is not a path and stays.

The row "Local paths" of the readable report states the rule of its profile. `interpretations[].endpoint` is `[URL REMOVED]`
in `share`, because it can name a private host. Code, assembly and evidence text keep their paths (7.3), and so does
advisory text, which quotes a vendor. An address that held a credential is written as `[CREDENTIAL URL REDACTED]`; what follows
one of a file or a host (`ssh:`, `smb:`) is treated like the path it is, so no later word of its folder stays. A web address
(`https:`) ends at its first space or, in escaped text, at a line break, and what stands behind that is read as any other text.

A correction record inside `annotations[].text` is redacted field by field, so it stays valid JSON.

v1 reports use the `local` rules. Their bytes change where the old patterns left a part of a path, or removed a web address,
an escape run or a function name after a path.

### A-9: the `urls` choice covers the whole report (2026-12-24)

Before A-8 every web address of the snapshot was removed by accident, so `urls` was visible only in `advisories[].url_text`.
`defanged` and `removed` now apply to every string that an analyst or a tool wrote: findings, notes, reasons, errors,
optional sections and `unknowns`. Code, evidence text and advisory text keep theirs, and the row "Web addresses" says so. The
optional sections and `unknowns` also pass the rules of A-7 and A-8, and `rules_applied` counts the markers of all of them.

### A-10: "left out by choice" is not "none" (2026-12-24)

A section that holds data but was unticked in the Export dialog reaches `build_report` as `SectionInputs.excluded` (key and
number of stored records, including those a cap cut). `unknowns` then says `<section> left out by choice; the project holds
N record(s).` in place of the sentence for a section without data, and the section's own notes and `truncated` record
leave with it. A producer's note names its section in a field (`inputs.SectionNote`), not by the prefix of its text,
which stays as it was. Unticking Symbols now has an effect: the section is not rebuilt from the run, and the symbol keys
of `analysis_runs[].settings` (mode, staged PDB names, input digest, launcher version, download consent) are left out
too. The command line has no option to leave out a section. The contract fields do not change.

### A-11: the selection and the row caps are visible (2026-12-24)

- "Only selected findings" (`finding_ids`) keeps an annotation on an evidence record that is itself in the report, in v1
  and v2. A bookmark on evidence that no selected finding cites leaves with that evidence.
- `engine_evidence` holds the rows of the exported matches only, filtered before the 2000-row cap. `unknowns` states the
  selection: findings and matches in the report, engine evidence rows left out, and the sections that ignore it.
- A section above its cap is named with "N of M rows are left out" in the front matter of Markdown and HTML and beside the
  section itself; `truncated` was visible only in the JSON appendix.
- Match ids are random, so the first 2000 evidence rows were a random part. Above the cap contested rows are kept first,
  then by match id; the kept rows stay in their order, and the section's `limitations` gives the shown and the total number
  of rows per verdict. Reports below the cap do not change.

### A-12: a large project gets a report (2026-12-24)

Section 7.3 item 6 caps `matches` at 10000 rows, and 7.6 caps a report at 20 MiB; the first cap was never applied. In v2:

- At most 10000 matches are exported. When the JSON form without function code is still larger than 20 MiB, the match list is
  shortened until it fits. The JSON size decides for all three formats, so they hold the same rows.
- Kept first: corrected matches, then reviewed or annotated ones, matches a finding cites, contested ones, other changed
  ones (by the rank of the exported ranking when there is one) and unchanged ones; ties by id. The kept matches are written
  in id order. Ranking entries and evidence rows of a match that left go with it. Each cut has its `truncated` record.
- The list is shortened by the known size of each row, not by an average, because changed matches come first and can be
  much larger than unchanged ones. A report is normally built twice, and at most five times: the reserve grows with each
  attempt, and the fourth shortening keeps no match.
- Markdown and HTML leave out the JSON appendix when the report would exceed 20 MiB with it, say so, and point to the JSON
  format.
- A report with function code is not shortened below 10000 matches: `PT-EXPORT-SIZE` refuses it and names the export
  without function code.

v1 is unchanged except for the text of its refusal, which now names Report v2. Measured on synthetic projects (4 shared
cores, other work running): 10,000 pairs, each v2 format in 3 to 5 s (13.3, 15.3 and 3.3 MiB); 16,000 pairs, each in 6 to 8 s
with 6000 matches left out, v1 refused; 16,000 pairs of which the first 2000 have 300 callers each, JSON in 14 s with two
builds and 1113 matches (19.9 MiB). The 2 s of 7.6 are not reached.

### A-13: the command line exports the stored ranking (2026-12-24)

`patchtrace export` passes the current ranking of the default profile (`pipeline.load_default`, with the profile name and
digest) to v1 and v2, as the desktop does; before, `change_ranking` was always null there. A ranking that is stale, computed by
an older algorithm, incomplete, unreadable or made with other settings is not exported. The reason goes to the `warnings`
of the command output (v1 has no field for it) and in v2 also to `unknowns`. A v2 report without `change_ranking`, from any
caller, says `Change ranking not included: no current ranking was supplied to this export.` The command only reads: it does
not create the enrichment tables.

### A-14: changed inputs and retained disputes in leads (2026-12-24)

When the stored PIL result is stale, the `leads` line of `unknowns` (A-4) names the changed inputs in the words that
`patchtrace pilot leads` and the dock use. A lead whose CVE has a retained vendor dispute states it beside the gate in
its own statement, because a reader can meet one lead without the CVE record. The gate itself does not change. No
report schema or layout changes.

### A-15: the Export dialog builds off the GUI thread and writes what it showed (2026-12-24)

- The dialog renders one report in memory per state of its choices, on a worker thread, after a short debounce. The
  build of a superseded state, and of a closed dialog, is stopped and its result discarded. The build thread is not a
  daemon: the process does not finalize the interpreter while it still runs.
- The preview shows the first 200 KiB of that build followed by the section 8 note. Write stays disabled until the
  shown build matches the current choices; a refusal (for example `PT-EXPORT-SIZE`) is shown in its place.
- Write publishes the bytes of that build, so the file equals the preview up to the cap and `generated_at` is the time
  of the build. The attention ranking is given to the dialog when it opens, so both contain it.
- Before the job starts, the owning thread compares the hash of the committed snapshot with the one the dialog opened on
  and applies the destination checks. The job then loads and verifies that snapshot through its own read-only
  connection (2026-12-30; the owning thread did it before, 2 to 3 s without an answer at 10,000 function pairs),
  compares the hash again and repeats the destination checks. If the snapshot is not the one the dialog opened on,
  nothing is written and the dialog's caller says so. If it does not load, the job reports that and writes nothing.
- Writing is a cancellable job. Cancel before the replace step removes the staging file and leaves the destination as
  it was. `render_report` and `write_report` in `reports.py` are the two halves of `export_project`; report content,
  redaction and the CLI are unchanged.

### A-16: the Export dialog reads no project file on the GUI thread (2026-12-30)

Opening the dialog reads nothing for the sections. When it first shows Report v2, the owner thread takes only what needs the project store: the rows of the section producers and, for the unified result, the captured plan inputs and pointer rows (`adapters.capture_from_service`). Every file of the project is read by the function that it returns, on a worker, with the same verified readers, refusals and notes: the normalized advisory facts (or the source bytes they are recomputed from), the manifest and assessment of the stored pilot result and the files that decide whether it is current, the build facts of both inputs, and the input files, raw output and stored parts behind the unified result. The reconciliation and assessment of the stored engine sets, which is computation over all matches, runs there too. A file that changes between the two halves meets the same hash checks as before. The dialog reads once; Report v1 has no sections and reads nothing. A panel can store a result while the dialog is open. When the worker is done, the rows are therefore compared with those that it started from (`adapters.stored_rows`), and rows and files are read again if one was written meanwhile: an old row beside new files would read as a damaged result. Until it has arrived, Report v2 shows one disabled row `Reading stored results…` in place of the sections, no count and no preview, and Write is disabled. Closing the dialog ends the read between two producers or two chunks of an input file. If it fails as a whole, the log names the class of the error and Report v2 has no stored sections, as when the collection failed before. `collect_from_service` (the command line) reads in one call and returns the same sections.
