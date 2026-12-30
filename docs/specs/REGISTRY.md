# Spec registry

Canonical alias for every spec file under `docs/specs/`: the number each file's own text declares, its canonical alias, its status, and the code that owns it. Read this before you cite a spec number. Source files are not edited here. Where a title or prose uses another number, the alias in this file wins.

**Status refresh, 2026-10-14 (branch `work/a`, 430d690).** Statuses and basis columns of Tables A and B were re-checked against code for SPEC-07h, 10, 10b, 11, 30, 31 (README and parts 02 to 08), 34, 35, 36 and the Table B rows (ledger findings F2 to F5 and F10 in `docs/specs/program-e/OUTSTANDING-specs-ledger.md`); SPEC-37 is not started. File lists and PR numbers in the snapshot below are historical.

**Row refresh, 2026-11-04 (docs drift pass, checked against the tree at 25b2ac8).** Rows changed: `unified-engine/README.md`, `01-architecture.md`, `02-data-model.md`, `06-adapters.md`, `07-ui-and-cli.md`, `08-evaluation.md`, `gui-framework.md`, `anchor-fabric.md`, `kev-exploitation-context.md` (status draft to partial), `yara-x-rule-workflow.md` (status draft to partial), eight `docs/specs/kb/*` rows (note only), `unified-engine/10-amendments.md` (basis only). Open collision, not changed: `panels/graph-inspection.md` declares SPEC-47 (panel), which is the YARA-X alias; owner decision needed. Other rows were not re-verified in this pass.

**Snapshot, 2026-10-14.** `main` = `1560531c7522b10fa5d18ef744ac5a068936ef31`. Its checks (qa on ubuntu and windows, linux-smoke on 22.04 and 24.04, linux-package, release) all succeeded. Open PRs: #40 (SPEC-34, KB/CVE; checks green), #41 (SPEC-37, KB patch search; checks green), #42 (draft, Phase D wave 0 with SPEC-32 and SPEC-33; linux-smoke queued, one native check in progress), #43 (PT-WB workbench; checks green). Table B lists files that exist only on those branches. Re-check GitHub before relying on any row.

## 1. Citation rule

Cite a spec as **repository path plus canonical alias**, for example `docs/specs/three-tool-evidence-adapters.md` (SPEC-36). Never cite a bare number that another document also uses.

1. The alias in this file wins over the number in a document's title or prose. A retired number is never reused.
2. Sub-specs and annexes keep the parent number plus a suffix: `SPEC-07h`, `SPEC-09b`, `SPEC-10b`, SPEC-26 parts B and D, `SPEC-31/00` to `SPEC-31/10`, `KBC-A` to `KBC-H` (SPEC-34 slices), `KPS-A` to `KPS-E` (SPEC-37 annexes), `PT-WB-01` to `PT-WB-04`.
3. Non-numeric families keep their prefix: `SPEC-DA-01`, `SPEC-QB-01/02`, `SPEC-RD-01/02`.
4. A new spec file takes the next free number, currently **SPEC-56** (SPEC-41 to SPEC-55 are allocated: 46 KEV, 47 YARA-X, 49 BinExport/Ghidra-host decision and 55 non-goals come from instance C), and is added to this file in the same change. SPEC-12 to SPEC-25 are reserved for the planning package in `docs/plans/ghidra-semantic-runtime-roadmap.md`; no spec file may use them.
5. Status. **draft**: a proposal or methodology not yet approved to build. **approved**: developer-ready, with no functional code on main. **partial**: some functional scope is built on main and some is open. **built**: functional scope is on main and only external acceptance (native Windows, live tools, manual GUI) is open. The basis is the file's own Status line, checked against `tasks/todo.md` at the snapshot.
6. Numbers marked *proposed* are recommendations for the owner to confirm. Until confirmed, cite the file by path.
7. `tests/test_spec_registry.py` fails when a file under `docs/specs/` (recursive, `program-e/` excluded) is not cited here by its backticked path.

## 2. Table A: spec files on main (1560531)

| File | Number declared in its own text | Canonical alias | Status | Owner (code package) | Basis and open items |
|---|---|---|---|---|---|
| `docs/specs/REGISTRY.md` | none (this index) | REGISTRY | n/a | none | Index of this table |
| `docs/specs/INDEX.md` | none (listing) | INDEX | n/a | none | Generated file listing with SPEC and status; this registry wins on conflict |
| `docs/specs/architecture.md` | SPEC-01 (title) | SPEC-01 | built | ingestion.py, backend.py, jobs.py, persistence.py, service.py, models.py | Core pipeline is on main |
| `docs/specs/ghidriff-timeout-progress.md` | SPEC-01a (title) | SPEC-01a | partial | jobs.py, backend_progress.py, backend.py, ui.py, ui_job_events.py | PT-TIMEOUT-1: bounded progress, active deadline, actionable timeout and process receipt; open: timeout-entry validation/presets and native Windows input-pair acceptance |
| `docs/specs/schemas.md` | SPEC-02 (title) | SPEC-02 | built | models.py; generated schemas (tools/generate_schemas.py) | Contracts and schema generation on main |
| `docs/specs/verification.md` | SPEC-03 (title) | SPEC-03 | built | tests/ and docs/qa.md (process) | Requirements and audit record; full code audit done 2026-10-12 |
| `docs/specs/ui.md` | SPEC-04 (title) | SPEC-04 | built | ui.py | Clean Windows GUI acceptance still open (external) |
| `docs/specs/runtime-discovery.md` | SPEC-05 (title) | SPEC-05 | built | runtime_discovery.py | Read-only discovery; pre-fills paths only |
| `docs/specs/offline-backend-installer.md` | SPEC-06 (title) | SPEC-06 | partial | offline_bundle.py; packaging tools | Verifier built; no real relocatable payload yet (tasks/todo.md) |
| `docs/specs/enrichment.md` | SPEC-07 (title) | SPEC-07 | partial | enrichment/ (contracts, identity, views, signals, ranking, wil, cve, intelligence, cache, pipeline, storage, profiles) | Phase 2 built; open: 500 ms cache-hit objective (measured 3.1 s), 10k-pair UI gate, handoff-package validation |
| `docs/specs/enrichment-hardening-backlog.md` | SPEC-07h (title) | SPEC-07h | partial | enrichment/cache.py, storage.py, intelligence.py, cve.py | H1-H6, H8, H9, H11-H13 built; H2 pre-prune verified backup (verified_backup.py), H8 legacy cleanup (raw_cleanup.py) and H10 live NVD probe (tools/live_nvd_probe.py, live-nvd workflow) are built; open: first live run and the H7 default flip after Windows CI |
| `docs/specs/acquisition.md` | SPEC-08 (title) | SPEC-08 | partial | acquisition/ (contracts, winbindex, transport, quarantine, delta); ui.py AcquisitionDialog | Open: msdelta on Windows |
| `docs/specs/nway.md` | SPEC-09 (title) | SPEC-09 | built | nway/ (contracts, graph, series) | 3b built; native three-build CI is acceptance only |
| `docs/specs/series-window.md` | SPEC-09b (title) | SPEC-09b | partial | nway/view_model.py, nway/pair_access.py, ui_series.py | Read-only window built; open: open-pair live-project path |
| `docs/specs/bindiff-adapter.md` | SPEC-10 (title) | SPEC-10 | partial | secondary/bindiff.py, bindiff_probe.py, bindiff_inputs.py, bindiff_run.py | Import, probe, run and reconciliation display built (secondary/evidence_view.py, ui_evidence.py, ui_engine_setup.py); open: external acceptance only (live BinDiff run, human goldens) |
| `docs/specs/binexport2-support.md` | SPEC-10b (title); cites SPEC-10 | SPEC-10b | built | secondary/binexport*.py, cli_binexport.py, tools/fuzz_binexport.py | All functional slices built; open: CI/human acceptance only (nightly fuzz evidence, Windows memory-cap run, human goldens) |
| `docs/specs/secondary-engine.md` | SPEC-11 (title) | SPEC-11 | partial | secondary/rzdiff.py, registry.py, engine_env.py | rz-diff runner, parser and reconciliation display built (live-rizin workflow and tools/live_rzdiff_check.py exist); open: first live rizin evidence and external acceptance |
| `docs/specs/multi-engine-orchestration.md` | SPEC-28 (title) | SPEC-28 | partial | secondary/runs.py, registry.py, scheduler.py, store.py, cli_run.py | P1-P5 built; open: C2 live workflow, adapters emitting alternatives |
| `docs/specs/bindiff-execution.md` | SPEC-29 (title); cites SPEC-28, SPEC-10 | SPEC-29 | partial | secondary/bindiff_probe.py, bindiff_inputs.py, bindiff_run.py, cli_bindiff.py; tools/provision_bindiff.py | P1-P5 built; open: P6 live Linux and Windows run, real-driver pair |
| `docs/specs/multi-engine-evidence-calibration.md` | SPEC-27 (title) | SPEC-27 | partial | secondary/reconcile.py, evidence.py; calibration/ (runtime) | Self-declared "experimental"; index not calibrated |
| `docs/specs/multi-engine-evidence-panel.md` | SPEC-28 (title) | SPEC-38 (proposed; collision) | partial | secondary/evidence_view.py, evidence_panel_service.py; ui_evidence.py | C6-1 to C6-4 built; open: C8 manual gates, D5 export status |
| `docs/specs/gui-preflight-inspection.md` | SPEC-26 (title, "proposal") | SPEC-26 (parent; parts A, C, E) | partial | ui.py, tooltips.py, ui_inspection.py, preflight.py, artifact_inspection.py | Self-declared "IN PROGRESS"; part E open |
| `docs/specs/byte-representations.md` | SPEC-26 requirement B (title) | SPEC-26-B | partial | representations/, raw_view.py, artifact_bytes.py, ui_raw_paging.py | Hex, Binary and Base64 built; async paging authored with affected offscreen tests; open: verified function extents and current-head hosted/native acceptance. Persisted results withdrawn by Program E decision. |
| `docs/specs/pe-overview.md` | SPEC-26 requirement D (title) | SPEC-26-D | partial | pe_overview/ (authenticode.py is Windows-only); artifact_inspection.py | Preliminary PE inspection built; open: signed and trusted Windows acceptance, version info, persistence keyed by hash |
| `docs/specs/patch-intent-localization-engine.md` | SPEC-30 (title); cites SPEC-28, SPEC-29 | SPEC-30 | partial | pilot/ (contracts, sources, rules, fusion, quality, tiers, ranking, why, service) | PIL-A1/A2/A3/B1/B2 built as pilot/1 (docs/modules.md); advisory side uses intelligence/; open: GUI, calibration gate, reports |
| `docs/specs/program-e/pilot-retained-cvrf-context.md` | none (PIL amendment) | SPEC-30 retained-context amendment | approved | pilot/sources/kb_context.py, pilot/current_inputs.py and existing collector/reader adapters | Current-source candidate locally qualified, 2026-11-28; exact field provenance, bounded retained rows, CSAF precedence and stale-result handling; independent/full/platform gates pending, no schema migration or live attribution claim |
| `docs/specs/csaf-cve-interpretation-engine.md` | SPEC-28 (title) | SPEC-35 (renamed) | partial | intelligence/ (anchors, explain, hypotheses, lexicon, reports, storage, cli); intelligence/csaf/ (contracts, discovery, transport, validate, normalize, applicability, identity) | 28a/28b contract built in intelligence/csaf/; other modules under intelligence/ present; open: items the spec defers |
| `docs/specs/three-tool-evidence-adapters.md` | SPEC-29 (title) | SPEC-36 (renamed) | partial | intelligence/tools/ (common, capa, floss, diec, normalize, delta, process, runner, store, cli, pins); tools/provision_intel_tools.py | tool-evidence/1: contracts, parsers, normalize, delta, runner, store, CLI and provisioning built; open: live runs, DiE value gate (no false-lead-reduction claim) |
| `docs/specs/calibration-corpus-and-model.md` | "SPEC-28 (proposed number)" (title) | SPEC-39 (proposed; collision) | draft | calibration/ (runtime, ships); tools/calibration/ (dev, never ships) | "DRAFT methodology"; C9-0 ratification open |
| `docs/specs/diaphora-optional-engine.md` | SPEC-DA-01 | SPEC-DA-01 | partial | diaphora/ (contracts, sqlite_guard, result_import, address_map, provenance, bridge, service, cli); cli_commands/diaphora.py | Mode A result import built (synthetic fixtures only); open: export-DB import, signals, context, GUI, Mode B/C |
| `docs/specs/program-e/GDE-integration-plan.md` | none (plan; spec id unassigned) | GDE (unnumbered) | deferred | none; planned guide/ (contract guide-lesson/1) | Guided RE teacher: authored lessons, closed predicate vocabulary, static hint ladder; no code; deferred until the GUI panel registry and anchor work land; listed as a non-goal for the alpha |
| `docs/specs/qbindiff-inspired-matching.md` | SPEC-QB-01 | SPEC-QB-01 | draft | none on main; planned matching/ | "Proposed; not implemented" |
| `docs/specs/qbindiff-modular-integration.md` | SPEC-QB-02 | SPEC-QB-02 | draft | none on main | Proposed companion to SPEC-QB-01 |
| `docs/specs/radiff2-inspired-comparison.md` | SPEC-RD-01 | SPEC-RD-01 | draft | none on main; planned comparison/ | "Proposed; no feature claimed implemented" |
| `docs/specs/radiff2-modular-integration.md` | SPEC-RD-02 | SPEC-RD-02 | draft | none on main | Proposed companion to SPEC-RD-01 |
| `docs/specs/windows-acceptance-and-milestone-builds.md` | none (self-described "draft spec") | SPEC-40 (proposed; unnumbered) | draft | packaging: tools/build_windows.py, tools/build_linux.py, tools/frozen_smoke.py | Sections marked (new) not implemented; QA concurrency, required upload, downloaded Windows artifact validation and native-matrix original Ghidra archive verification with strict entire-value pin validation have source/fixture regressions; exact-source hosted cold/warm cache, native and manual acceptance remain separate |
| `docs/specs/completeness-audit.md` | none (cites SPEC-05, SPEC-07) | none (audit; cite by path) | n/a | none | Audit; its per-row statuses are stale (handoff B4) |
| `docs/specs/kev-exploitation-context.md` | SPEC-46 (title) | SPEC-46 | partial | kev/ (contracts, limits, parse, join, store, transport, service, kb_adapter, panel, report, view_model, project_context, teach, ports); ui_kev.py, ui_kev_model.py | Code on main: kev/ and ui_kev.py (K1a, K1b, K2, K4 built per tasks/todo.md and docs/modules.md); tests/test_kev_*.py, tests/test_ui_kev_panel.py. Open items per the K sections of tasks/todo.md. The file's own Status line (2026-10-14, 'no KEV code on main') predates this code. |
| `docs/specs/yara-x-rule-workflow.md` | SPEC-47 (title) | SPEC-47 | partial | rules/ (contracts, limits, errors, ports, features, gates, candidates, masks, window, engine, runner, store, export, actions, matrix, synth, live, worker, view, view_model, panel, panel_service, qt_panel; adapters/) | Code on main: rules/ package (R3 candidates and R4 byte windows built per tasks/todo.md); tests/test_rules_*.py, tests/test_ui_rules_panel.py. Open: live evidence on real binaries, Windows CI, R3/R4 open items in tasks/todo.md. The file's own Status line (2026-10-14, 'no src/patchtrace/rules/ package') predates this code. |
| `docs/specs/binexport-producer-ghidra-host.md` | SPEC-49 (title) | SPEC-49 | draft | src/patchtrace/unified/extract/ (S1 extractor), secondary/binexport*.py | ADR draft: who produces BinExport2 |
| `docs/specs/non-goals.md` | SPEC-55 (title) | SPEC-55 | draft | none (decision record) | Non-goals and deferred decisions; ratification by the owner open |
| `docs/specs/unified-engine/README.md` | SPEC-31 (title) | SPEC-31 | partial | unified/ (contracts, keys, limits, store, extract, ir, facts, ladder, fusion, sources, pipeline, worker, cli, read_model, registry); tools/unified/ | Built and unit-tested: S0a, S0b, S1, S2, S3/S3b, S4a, S4b (`ui_unified.py`, `unified/panel.py`), S5, S6a, S6b, S6c (evaluators for G-U1..G-U7, G-U8 UI-policy check), UE-R3 decompile part (`decomp.jsonl.gz`); `unified/enabled` checkbox built, default OFF. Open: live gates G-U1..G-U8 never run live (no verdict on real data); BinDiff pin unverified (`tools/unified/bindiff_pin.py`, trust-on-first-use); flag stays OFF until gates pass (U-05). Checked 2026-11-04 against the tree at 25b2ac8. |
| `docs/specs/unified-engine/00-decisions.md` | SPEC-31 / 00 | SPEC-31/00 | draft | planned unified/ | Contract-freeze draft; base cb25132 |
| `docs/specs/unified-engine/01-architecture.md` | SPEC-31 / 01 | SPEC-31/01 | partial | unified/ (layers; import DAG enforced by `tests/test_unified_import_dag.py`) | Layers implemented in `unified/` (S0a to S6c, see README status); import DAG test present. Design text describes the target where it says planned. |
| `docs/specs/unified-engine/02-data-model.md` | SPEC-31 / 02 | SPEC-31/02 | partial | unified/ (contracts, limits, keys, registry, store) | S0a built (unified/contracts.py, keys.py, limits.py, store.py; tests/test_unified_contracts.py, test_unified_keys.py, test_unified_store.py); registry.py present; contracts also in docs/schemas/unified/ |
| `docs/specs/unified-engine/03-extraction.md` | SPEC-31 / 03 | SPEC-31/03 | partial | planned unified/extract/, unified/ir/ | S1 and S3b built (unified/extract/, unified/ir/); remainder planned |
| `docs/specs/unified-engine/04-matching-pipeline.md` | SPEC-31 / 04 | SPEC-31/04 | partial | planned unified/ladder/ | S2 and S5 built (unified/ladder/ incl. residual.py); remainder planned |
| `docs/specs/unified-engine/05-fusion-and-noise.md` | SPEC-31 / 05 | SPEC-31/05 | partial | planned unified/fusion/, unified/facts/ | S0b fusion and S3 facts built (unified/fusion/, unified/facts/) |
| `docs/specs/unified-engine/06-adapters.md` | SPEC-31 / 06 | SPEC-31/06 | partial | unified/sources/ (ghidriff.py, manual.py, secondary.py, ladder.py) | Sources built (unified/sources/ghidriff.py, manual.py, secondary.py; tests/test_unified_sources.py). Diaphora source (`unified/sources/diaphora.py`, A-13) not built. |
| `docs/specs/unified-engine/07-ui-and-cli.md` | SPEC-31 / 07 | SPEC-31/07 | partial | unified/cli.py, unified/read_model.py, unified/panel.py; ui_unified.py | unified/cli.py and S4a read model built; S4b Qt panel built (`ui_unified.py`, `unified/panel.py`; tests/test_ui_unified*.py, tests/test_unified_panel_spec.py); flag `unified/enabled` is a checkbox in the Unified panel, default OFF. Open: manual Windows accessibility pass and UE-R8 (13-remaining-work-plan.md). |
| `docs/specs/unified-engine/08-evaluation.md` | SPEC-31 / 08 | SPEC-31/08 | partial | tools/unified/ (corpus, mutations, bench.py, parity.py, gates_u.py, evaluators.py, outcomes.py, rowgates.py, live_pairs.py) | S6a corpus and gates built; S6b/S6c evaluators G-U1..G-U7 and G-U8 UI-policy check built (tools/unified/evaluators.py, outcomes.py, rowgates.py, gates_u.py, live_pairs.py). No gate has run live. |
| `docs/specs/unified-engine/09-licensing.md` | SPEC-31 / 09 | SPEC-31/09 | draft | none (licence notices) | Notices per technique source |
| `docs/specs/unified-engine/10-amendments.md` | SPEC-31 / 10 | SPEC-31/10 | draft | none (edits to other specs, per slice) | none (edits to other specs, per slice). Status lines for A-01, A-01b, A-03, A-06, A-09, A-10, A-11 applied 2026-11-04; A-14 open (target under docs/plans/). |
| `docs/specs/ai-provider-interpretation.md` | none (SPEC-41 assigned) | SPEC-41 | draft | providers.py, interpretation.py, evidence.py | Documents loopback Ollama and HTTPS OpenAI-compatible transports, validation and AI-text rules; findings: loopback check differs on CPython 3.12 vs 3.13, 'no new claims' is prompt-only, transport errors escape unclassified (Haiku draft, probes run) |
| `docs/specs/network-egress-privacy.md` | none (SPEC-42 assigned) | SPEC-42 | draft | acquisition/transport.py, enrichment/intelligence.py, intelligence/csaf/transport.py, providers.py, netutil.py, tools/provision_*.py | 18-row network inventory (hosts, consent, caps), explicit no-telemetry and no-auto-update statements, user-facing privacy text; consent-test gaps listed (Haiku draft) |
| `docs/specs/app-settings.md` | none (SPEC-43 requested) | SPEC-43 | draft | ui.py, ui_evidence.py, ui_series.py, ui_engine_setup.py, enrichment/profiles.py | 27 QSettings keys and profile fields inventoried (Haiku draft, code-checked); section 8 proposals pending owner approval |
| `docs/specs/accessibility-baseline.md` | none (SPEC-45 proposed) | SPEC-45 | draft | ui.py, ui_evidence.py, ui_series.py, ui_engine_setup.py, tooltips.py | Application-wide accessibility, keyboard, DPI and English-only localization baseline; 54 controls without accessible names inventoried; AX-M1..M6 are owner/Windows gates (Haiku draft) |
| `docs/specs/cli-umbrella.md` | none (SPEC-44 proposed) | SPEC-44 | draft | cli.py, backend_cli.py, secondary/cli_*.py, intelligence/cli.py, intelligence/tools/cli.py, unified/cli.py | Umbrella CLI rules, per-verb flag tables and flag registry; doctor, export, import, show, project proposed not in the alpha (Haiku draft, flags checked against --help) |
| `docs/specs/cli-project-compare.md` | none | none assigned (cite by path) | partial | project_cli.py, compare_cli.py, cli_commands/project.py, cli_commands/compare.py | Headless project lifecycle (`patchtrace project`: create, info, runs, import-json, backup, swap, sample) and single-pair primary analysis (`patchtrace compare`). Integrated and independently reviewed 2026-11-16; `compare` verified with a hermetic fake backend; exact-head native/Windows acceptance remains separate |
| `docs/specs/cli-profile-doctor-runtime.md` | none | none assigned (cite by path) | partial | enrichment/profile_cli.py, doctor_cli.py, runtime_cli.py and cli_commands adapters | Profile, doctor and runtime implemented and independently reviewed; synthetic archive tests do not qualify a real installed backend |
| `docs/specs/version-provenance.md` | none | none assigned (cite by path) | partial | buildinfo.py, version_cli.py, cli_commands/version.py | Consumer recovery candidate: bounded source/build observations and strict frozen-record reader. Desktop record production and native packaged acceptance remain separate. |
| `docs/specs/manual-corrections-exchange.md` | none | none assigned (cite by path) | implemented | corrections_exchange.py, corrections_cli.py, review_cli.py and cli_commands adapters | Bounded transactional imports, exclusive exports and headless review; independently reviewed 2026-11-16, exact-head release gates remain separate |
| `docs/specs/anchor-fabric.md` | none (SPEC-48 assigned) | SPEC-48 | partial | fabric/ (contracts, ids, origins, ports, memory, store, pins, convert, cli, related); ui_related.py | FAB-0, FAB-1, FAB-2, FAB-4 built; FAB-3 adoption built (pilot/origins.py and pilot/ports.py rebound to the fabric; no PIL publisher yet); FAB-5 read-only CLI built (fabric/cli.py, tests/test_fabric_cli.py); FAB-6 table-only related panel built (fabric/related.py, ui_related.py, tests/test_ui_related_panel.py). Open: CLI pin/unpin verbs, `--offset` paging, Windows CI. |
| `docs/specs/report-export-contract-v2.md` | none (SPEC-50 assigned; was RPT2) | SPEC-50 | draft | reports.py (v1 only); v2 not built | Promoted from program-e; draft for build, v2 opt-in |
| `docs/specs/unified-engine/12-features2-proposal.md` | SPEC-31 / 12 | SPEC-31/12 | proposal | none (text for the C9 owner, amendment A-07) | Proposal only; nothing built |
| `docs/specs/unified-engine/13-remaining-work-plan.md` | SPEC-31 / 13 | SPEC-31/13 | plan | none (plan only) | Slices UE-R1..UE-R13; how-to steps in `docs/handoff/unified-engine.md` |
| `docs/specs/panels/README.md` | none (index) | SPEC-54 (panels) | n/a | none | Index of per-panel specs, not a spec itself |
| `docs/specs/panels/related.md` | none (SPEC-54 panel) | SPEC-54 | proposed | fabric/panel.py, fabric/related.py, ui_related.py | FAB-6 `related` panel contract, written from the code |
| `docs/specs/panels/graph-inspection.md` | none (SPEC-47 panel) | SPEC-47 | built | callgraph/minimap.py, callgraph/minimap_qt.py, callgraph panel_data | Calls panel DOT export, call-site reveal, minimap |
| `docs/specs/kb/adapter-binding-spec.md` | none (KB gameplan) | SPEC-KB | draft | kbcorrelation/, kb adapters | KB adapters bound to the correlation port; written by the KB gameplan worker, partly on main (`kbcorrelation/`, see SPEC-34 row); scope of this file not re-verified 2026-11-04 |
| `docs/specs/kb/advisory-revision-and-snapshot-identity-spec.md` | none (KB gameplan) | SPEC-KB | draft | kbcorrelation/, kb adapters | Advisory revision and snapshot identity; written by the KB gameplan worker, partly on main (`kbcorrelation/`, see SPEC-34 row); scope of this file not re-verified 2026-11-04 |
| `docs/specs/kb/beta-budgets-help-and-acceptance-spec.md` | none (KB gameplan) | SPEC-KB | draft | kbcorrelation/, kb adapters | KB beta budgets, help and acceptance; written by the KB gameplan worker, partly on main (`kbcorrelation/`, see SPEC-34 row); scope of this file not re-verified 2026-11-04 |
| `docs/specs/kb/cve-to-function-matching-spec.md` | none (KB gameplan) | SPEC-KB | draft | kbcorrelation/, kb adapters | CVE-to-function matching; written by the KB gameplan worker, partly on main (`kbcorrelation/`, see SPEC-34 row); scope of this file not re-verified 2026-11-04 |
| `docs/specs/kb/leads-dock-lifecycle-spec.md` | none (KB gameplan) | SPEC-KB | draft | kbcorrelation/, kb adapters | Leads dock lifecycle; written by the KB gameplan worker, partly on main (`kbcorrelation/`, see SPEC-34 row); scope of this file not re-verified 2026-11-04 |
| `docs/specs/kb/live-acquisition-spec.md` | none (KB gameplan) | SPEC-KB | draft | kbcorrelation/, kb adapters | Live KB acquisition; written by the KB gameplan worker, partly on main (`kbcorrelation/`, see SPEC-34 row); scope of this file not re-verified 2026-11-04 |
| `docs/specs/kb/search-anchors-bridge-spec.md` | none (KB gameplan) | SPEC-KB | draft | kbcorrelation/, kb adapters | Search anchors bridge; written by the KB gameplan worker, partly on main (`kbcorrelation/`, see SPEC-34 row); scope of this file not re-verified 2026-11-04 |
| `docs/specs/kb/store-threading-spec.md` | none (KB gameplan) | SPEC-KB | draft | kbcorrelation/, kb adapters | KB store threading; written by the KB gameplan worker, partly on main (`kbcorrelation/`, see SPEC-34 row); scope of this file not re-verified 2026-11-04 |
| `docs/specs/kb/vendor-feeds-and-source-matrix-spec.md` | none (KB gameplan) | SPEC-KB | draft | kbcorrelation/, kb adapters | Vendor feeds and source matrix; written by the KB gameplan worker, partly on main (`kbcorrelation/`, see SPEC-34 row); scope of this file not re-verified 2026-11-04 |
| `docs/specs/pe-version-authenticode.md` | none (SPEC-51 assigned); part D2 of SPEC-26 | SPEC-51 | partial | pe_overview/ (resources.py, version_info.py, manifest.py built; authenticode.py Windows-only) | D2-1 and D2-2 built; open: DER and embedded-signature digest, catalog check, compare rows, CLI and GUI tab |
| `docs/specs/windows-release-signing-policy.md` | none (SPEC-52 assigned) | SPEC-52 | draft | none (policy); tools/build_windows.py, release workflow | Nothing is signed; owner decisions on a signing service are open |
| `docs/specs/ghidriff-launcher-symbols.md` | none (SPEC-53 assigned) | SPEC-53 | partial | symbols/ (modes, pdbid, staging, project); ghidriff_launch/ (ptlaunch.py data file, validate.py); backend.py; enrichment/cache.py; cli.py `series create` | GHR-1 to GHR-3 and CLI flags built (hermetic fake-ghidriff tests); open: Setup radios, Profiles value, diagnose lines, GHR-5 native air-gap matrix, GHR-6 |
| `docs/specs/gui-framework.md` | none (SPEC-54 assigned) | SPEC-54 | partial | gui/ (registry, anchors, projection, capabilities, state, text, shortcuts, theme_math, ports, cli); gui/qt/ (host, docks, commands, layout, theme); cli_commands/; panel_manifest.py; tooltips.py | Pure core built; Qt host layer built (gui/qt/host.py, docks.py, commands.py, layout.py; tests/test_gui_host*.py); Leads and Unified Qt panels built (ui_leads.py, ui_unified.py). Open: accessibility audit and remaining panels. |

PR #42 also modifies these main files: `bindiff-execution.md`, `binexport2-support.md`, `csaf-cve-interpretation-engine.md`, `enrichment.md`, `enrichment-hardening-backlog.md`, `multi-engine-evidence-panel.md`, `three-tool-evidence-adapters.md`, and every file under `unified-engine/`. The rows above describe main; PR #42 may change their status when it merges.

## 3. Collisions and decisions

| Number | Claimed by (declared text) | Decision | Canonical aliases |
|---|---|---|---|
| SPEC-28 | `multi-engine-orchestration.md` (title); `multi-engine-evidence-panel.md` (title); `csaf-cve-interpretation-engine.md` (title); `calibration-corpus-and-model.md` ("proposed number") | SPEC-28 stays multi-engine orchestration. CSAF moves to SPEC-35. The evidence panel gets SPEC-38 (proposed). Calibration gets SPEC-39 (proposed). | SPEC-28, SPEC-35, SPEC-38, SPEC-39 |
| SPEC-29 | `bindiff-execution.md` (title, C4); `three-tool-evidence-adapters.md` (title) | SPEC-29 stays BinDiff execution, the number used by the code, the tracker and `docs/modules.md`. The three-tool suite moves to SPEC-36. | SPEC-29, SPEC-36 |
| SPEC-31 | `unified-engine/` (main; unified diff engine); `kb-cve-correlation-and-acquisition.md` and `kb-cve/` (PR #40, title "SPEC-31") | SPEC-31 is the unified diff engine. KB/CVE correlation moves to SPEC-34, with slices KBC-A to KBC-H. | SPEC-31, SPEC-34 |
| SPEC-32 | `known-answer-corpus.md` (PR #42, title); `kb-patch-search-and-pair-resolution.md` and annexes 32A to 32E (PR #41, title) | SPEC-32 is the known-answer corpus. KB patch search moves to SPEC-37, with annexes KPS-A to KPS-E. | SPEC-32, SPEC-37 |
| SPEC-33 | `tier-w-local-corpus.md` (PR #42) only | Not a collision. SPEC-33 is the Tier W local-only corpus. | SPEC-33 |
| SPEC-26 | `gui-preflight-inspection.md` (parent); `byte-representations.md` (part B); `pe-overview.md` (part D) | Not a collision: parts of one requirement set. | SPEC-26, SPEC-26-B, SPEC-26-D |
| SPEC-07, SPEC-09, SPEC-10 | `enrichment-hardening-backlog.md`, `series-window.md`, `binexport2-support.md` | Sub-specs of a parent number. Not collisions. | SPEC-07h, SPEC-09b, SPEC-10b |
| SPEC-12 to SPEC-25 | `docs/plans/ghidra-semantic-runtime-roadmap.md` (planning package for SPEC-12; reserves 13 to 25) | Reserved. No spec file uses them. | reserved |
| none | `windows-acceptance-and-milestone-builds.md` | Unnumbered. Proposed SPEC-40. | SPEC-40 (proposed) |
| SPEC-38, SPEC-39, SPEC-40 | Unused in docs/ on main, and in the docs/specs and docs/plans trees of every open PR branch, at the snapshot | Proposed in order of need: 38 evidence panel (built), 39 calibration (draft), 40 Windows acceptance (draft). Next free: SPEC-41. | proposed |

Renames (the number in the old title is replaced by the canonical alias): the CSAF spec, titled SPEC-28, becomes SPEC-35; SPEC-29 three-tool becomes SPEC-36; SPEC-31 KB/CVE becomes SPEC-34; SPEC-32 KB patch search becomes SPEC-37. Plan slices follow their parent: in `docs/plans/csaf-patch-intelligence-implementation.md`, SPEC-28a and SPEC-28b are SPEC-35a and SPEC-35b; SPEC-29a, 29b and 29c are SPEC-36a, 36b and 36c; SPEC-30a to 30d keep their numbers.

## 4. Read-through map for old numbers

Specs, plans and research written before this registry use the old numbers. This registry does not edit them. Read a number by its context:

| Old text | Context marker | Read as |
|---|---|---|
| SPEC-28 | Engine-run records, secondary/registry, scheduler, run_engines, C0, C1, C2, C5, P1-P5, max_parallel, exit codes, failure isolation | SPEC-28 |
| SPEC-28 | Evidence panel: C6, evidence dock and view, ui_evidence, "SPEC-28 panel" | SPEC-38 |
| SPEC-28 | Calibration: C9, locked test, calibration gates, display level, "numbers before SPEC-28 gates" | SPEC-39 |
| SPEC-28 | CSAF: advisories, VEX, CSAF 2.0, normative parser, product applicability | SPEC-35 |
| SPEC-29 | BinDiff execution: C4, bindiff_*.py, pinned BinDiff | SPEC-29 |
| SPEC-29 | Three-tool suite: capa, FLOSS, DiE, intelligence/tools/ | SPEC-36 (slices 29a to 29c = SPEC-36a to 36c) |
| SPEC-31 | Unified diff engine: unified-engine/, unified/, slices S0a to S6, U-01 to U-10 | SPEC-31 |
| SPEC-31 | KB/CVE correlation: MSRC reverse index, acquisition packages, slices 31-A to 31-H | SPEC-34 (31-A to 31-H = KBC-A to KBC-H) |
| SPEC-32 | Known-answer corpus: Tier R, A-A, planted mutations | SPEC-32 |
| SPEC-32 | KB patch search: annexes 32A to 32E, pair resolution | SPEC-37 (32A to 32E = KPS-A to KPS-E) |

Examples. `docs/specs/patch-intent-localization-engine.md` line 6, "validated advisory facts (SPEC-28)", reads as SPEC-35. `docs/specs/unified-engine/05-fusion-and-noise.md`, "SPEC-28 owns calibration and display levels", reads as SPEC-39. `docs/specs/tier-w-local-corpus.md`, "calibration-corpus-and-model.md (SPEC-28/C9)", reads as SPEC-39. `docs/specs/unified-engine/10-amendments.md`, "multi-engine-evidence-panel.md (SPEC-28 panel)", reads as SPEC-38.

## 5. Table B: spec files that were on open PR branches at the 1560531 snapshot

These files were not on `main` at 1560531. As of 2026-10-14 (branch `work/a`, 430d690) they are in the tree and the test requires them; statuses were re-checked against code on that branch. They are listed so that the aliases in sections 3 and 4 have a registered target. Rows stay here to preserve the snapshot grouping.

| File | Number declared in its own text | Canonical alias | Status | Owner (code package) | Basis and open items |
|---|---|---|---|---|---|
| `docs/specs/kb-cve-correlation-and-acquisition.md` (PR #40) | SPEC-31 (title) | SPEC-34 | partial | kbcorrelation/ (contracts, ids, products, alias_catalog, index, cli_index, sources/) | K0 contracts, K1 sources and K1-K2 index built (docs/modules.md); open: acquisition packages, UI, workflow |
| `docs/specs/kb-cve/README.md` (PR #40) | SPEC-31 addenda index | SPEC-34 (index) | approved | none | Documentation only |
| `docs/specs/kb-cve/31-A-contracts-identity.md` (PR #40) | SPEC-31-A | KBC-A (SPEC-34) | approved | planned acquisition/ | Design only; contract kbcorrelation/1 |
| `docs/specs/kb-cve/31-B-msrc-reverse-index.md` (PR #40) | SPEC-31-B | KBC-B (SPEC-34) | approved | planned | Provider research required |
| `docs/specs/kb-cve/31-C-product-build-pairs.md` (PR #40) | SPEC-31-C | KBC-C (SPEC-34) | approved | planned | Implementation pending |
| `docs/specs/kb-cve/31-D-acquisition-packages.md` (PR #40) | SPEC-31-D | KBC-D (SPEC-34) | approved | planned acquisition/ | Optional advanced package support |
| `docs/specs/kb-cve/31-E-evidence-intent.md` (PR #40) | SPEC-31-E | KBC-E (SPEC-34) | approved | planned | Optional semantic mechanisms cite "SPEC-28/30"; read them per section 4 |
| `docs/specs/kb-cve/31-F-workflow-ui-persistence.md` (PR #40) | SPEC-31-F | KBC-F (SPEC-34) | approved | planned cli.py and ui.py seams | Depends on 31-A to 31-D |
| `docs/specs/kb-cve/31-G-components-discovery.md` (PR #40) | SPEC-31-G | KBC-G (SPEC-34) | approved | planned | Developer-ready |
| `docs/specs/kb-cve/31-H-tests-release.md` (PR #40) | SPEC-31-H | KBC-H (SPEC-34) | approved | planned test corpus | Developer-ready |
| `docs/specs/kb-patch-search-and-pair-resolution.md` (PR #41) | SPEC-32 (title) | SPEC-37 | approved | planned patch_search/service.py facade | Implementation not started; no patch_search package in the tree |
| `docs/specs/kb-patch-search-source-adapters.md` (PR #41) | SPEC-32A | KPS-A (SPEC-37) | approved | planned | Docs only |
| `docs/specs/kb-patch-search-pair-lifecycle.md` (PR #41) | SPEC-32B | KPS-B (SPEC-37) | approved | planned | Docs only |
| `docs/specs/kb-patch-search-ui-cli-contract.md` (PR #41) | SPEC-32C | KPS-C (SPEC-37) | approved | planned | Docs only |
| `docs/specs/kb-patch-search-qa-and-fixtures.md` (PR #41) | SPEC-32D | KPS-D (SPEC-37) | approved | planned | Docs only |
| `docs/specs/kb-patch-search-contract-blueprint.md` (PR #41) | SPEC-32E | KPS-E (SPEC-37) | approved | none (examples, not runtime code) | Examples for implementers |
| `docs/specs/known-answer-corpus.md` (PR #42) | SPEC-32 (title) | SPEC-32 | partial | corpus/ and docs/schemas/corpus/ (PR #42) | Partially built (tools/calibration/tier_r, tools/unified/corpus) |
| `docs/specs/tier-w-local-corpus.md` (PR #42) | SPEC-33 (title); refines "SPEC-28/C9" | SPEC-33 | partial | tools/calibration/ (dev only, never ships) | W1 built (tools/calibration/tier_w); exporters, labels, runner and CLI deferred |
| `docs/specs/unified-engine/11-review-log.md` (PR #42) | SPEC-31 review log | SPEC-31/11 | n/a | none | Review log, not a spec |
| `docs/specs/workbench/README.md` (PR #43) | PT-WB index (cites SPEC-29, SPEC-31) | PT-WB (index) | approved | none | Developer-ready design; no implementation |
| `docs/specs/workbench/01-search-fts5-rapidfuzz.md` (PR #43) | PT-WB-01 | PT-WB-01 | approved | none (planned search index) | Not implemented |
| `docs/specs/workbench/02-networkx-callgraph.md` (PR #43) | PT-WB-02 | PT-WB-02 | approved | none (planned) | Not implemented |
| `docs/specs/workbench/03-floss-strings.md` (PR #43) | PT-WB-03; "SPEC-29" means the three-tool suite | PT-WB-03 | partial | planned intelligence/tools/floss.py (SPEC-36) | Reuses the SPEC-36 FLOSS adapter |
| `docs/specs/workbench/04-quickwins.md` (PR #43) | PT-WB-QW | PT-WB-04 | draft | none | "Ranked proposals, not implementation" |

## 6. Workspace documentation reconciliation, 2026-11-06

This later draft registration does not refresh the historical tables or approve an implementation. The nonnumeric alias is proposed; cite the path until confirmed. SPEC-56 is not allocated here because the historical owner-action record already assigns it to PR #61.

| File | Proposed canonical alias | Status | Basis |
|---|---|---|---|
| `docs/specs/DOCKABLE-WORKSPACE-SPEC.md` | SPEC-DW-01 (proposed; cite by path) | draft | Compact adaptation of #183 at `ed70e6ddac449a42f843f1c60aa878416ab31727`; source baseline rechecked at candidate #235 `ccfe175d44a70947203c75bbd033a9a9e2633f0f`. Existing feature docks are present; independently dockable core sections, presets and durable workspace migration remain proposed. No runtime or release acceptance. |

## 7. CI specification registration, 2026-11-21

These entries describe implemented candidate scope, not qualification on main. They do not refresh the historical status tables or allocate a numeric SPEC identifier. The nonnumeric aliases are proposed; cite each specification by path until confirmed.

| File | Proposed canonical alias | Owner | Candidate scope and acceptance boundary |
|---|---|---|---|
| `docs/specs/pages-deployment-control.md` | SPEC-CI-PAGES-01 (proposed; cite by path) | `.github/workflows/pages.yml` | Push-head `[no deploy]` veto for Pages configuration and the deploy job, preserving unconditional tests/build/artifact flow and manual dispatch. Source checks cover the workflow contract; no hosted deployment acceptance is claimed. |
| `docs/specs/ci-action-pinning.md` | SPEC-CI-ACTIONS-01 (proposed; cite by path) | `.github/workflows/` and workflow contract tests | Direct remote Action references use reviewed full commit pins with release comments. Transitive references, CODEX-5 package hashes and exact-source hosted qualification remain separate gates. |
| `docs/specs/live-intel-probe-diagnostics.md` | SPEC-CI-INTEL-PROBES-01 (proposed; cite by path) | Live Intel acceptance harness and `build/live-status/` artifacts | Retain bounded, redacted diagnostics from existing version probes without additional processes or altered acceptance predicates. Controlled fixture checks do not establish native capa/FLOSS compatibility. |

## 8. Bounded follow-up specification registration, 2026-11-21

These entries describe the separate follow-up candidate and do not establish acceptance on main. The nonnumeric aliases are proposed; cite the specification paths until confirmed. Existing historical status entries remain unchanged.

| File | Proposed canonical alias | Owner | Candidate scope and acceptance boundary |
|---|---|---|---|
| `docs/specs/buildenv-header-help.md` | SPEC-BUILDENV-HEADER-HELP-01 (proposed; cite by path) | `buildenv/panel_model.py` and `buildenv/tooltip_entries.py` | Registered help for the five existing Build environment table headings. Labels, cells, comparison and tool execution are unchanged; native accessibility acceptance remains separate. |
| `docs/specs/pages-build-isolation-and-hashes.md` | SPEC-CI-PAGES-ISOLATION-01 (proposed; cite by path) | `.github/workflows/pages.yml` and `tools/site/requirements-ci.lock` | Complete hashed wheel closure and isolated site tests for CPython 3.12/Linux x86-64. Other package-install lanes, hosted acceptance and deployment remain separate gates. |
| `docs/specs/ci-pip-command-audit.md` | SPEC-CI-PIP-AUDIT-01 (proposed; cite by path) | `tools/ci_pip_install_audit.py` and its source-only tests | Parse actual workflow steps and audit explicit pip command boundaries; parser uncertainty is a hard failure. Broad CODEX-5 hash closure and hosted/native qualification remain separate. |
| `docs/specs/pilot-evaluation-tooling-hashes.md` | SPEC-CI-PILOT-HASHES-01 (proposed; cite by path) | `.github/workflows/pilot-eval.yml` and `tools/calibration/pilot/requirements-ci.lock` | Complete seven-wheel tooling closure for Linux CPython 3.12, selected from successful main QA. Separate editable application install, historical pilot acceptance, hosted/native and release gates remain open. |
| `docs/specs/sigstore-tooling-hashes.md` | SPEC-CI-SIGSTORE-HASHES-01 (proposed; cite by path) | `.github/workflows/backend-bundle.yml` vrfy and `tools/requirements-sigstore-ci.lock` | Same-version 31-wheel Linux CPython 3.12 tooling closure from an actual successful verifier install, with normal dependency and extra resolution. Signature operations, other installers, hosted/native and release gates remain separate. |
| `docs/specs/dependency-security-qualification.md` | SPEC-CI-DEPENDENCY-SECURITY-01 (proposed; cite by path) | `.github/workflows/dependency-security.yml`, `tools/dependency_security.py` and `tools/release_qualification.py` | Four native runtime/packaging dependency profiles and an unsuppressed static detector, with exact-source command, inventory and raw-evidence validation. Failed or incomplete scans remain blocking; source tests do not establish native, hosted or release acceptance. |

## 9. Panel completion specification registration, 2026-11-28

These amendments describe candidate implementation, not acceptance on main. Cite them by path; no new numeric SPEC aliases are allocated. The historical panel entries above remain unchanged.

| File | Contract basis | Owner | Candidate scope and acceptance boundary |
|---|---|---|---|
| `docs/specs/panels/graph-layout.md` | WB2 G6 layout amendment | `callgraph/layout.py`, `callgraph/panel_data.py`, `callgraph/panel_qt.py`, `gui/graph_view.py` and `gui/qt/canvas.py` | Bounded deterministic layered layout, directed routes, font-scaled rendering and stale-result refusal for the Calls panel. Existing graph evidence and export remain authoritative; exact-source hosted, native Windows DPI and accessibility acceptance remain separate. |
| `docs/specs/panels/strings-composition.md` | WB3 composition amendment | `strings/compose.py`, `strings/cli.py`, `strings/panel.py`, `strings/qt_panel.py` and `intelligence/tools/snapshot.py` | Shared CLI/dock comparison, explicit stored-source and anchor choices, owner-thread capture and atomic displayed-result ownership. Existing evidence and export contracts remain unchanged; exact-source hosted and native Windows accessibility acceptance remain separate. |

## PW-01 recovered implementation contract (2026-11-27)

| File | Alias | Owner | Scope |
|---|---|---|---|
| `docs/specs/kb-file-inventory-csv.md` | PW-01 | KB correlation inventory adapters | Bounded CSV and inert support links, immutable original-source replay, explicit filename selection, CLI and Qt. Synthetic acceptance does not establish live-source or release acceptance. |

## Extracted-bundle licence verifier registration (2026-12-24)

| File | Proposed canonical alias | Owner | Candidate scope and acceptance boundary |
|---|---|---|---|
| `docs/specs/bundle-licence-verifier.md` | SPEC-BUNDLE-LICENCE-VERIFY-01 (proposed; cite by path) | `tools/check_bundle_licences.py` | Offline presence and integrity check of licence files and the component inventory in an extracted backend bundle. Not a legal review. Real release artifacts and workflow wiring remain open. |

## Local package source inspection registration (2026-12-25)

| File | Contract basis | Owner | Candidate scope and acceptance boundary |
|---|---|---|---|
| `docs/specs/local-package-intake.md` | PW-02 under `docs/specs/kb-cve/31-D-acquisition-packages.md` (KBC-D, SPEC-34) | `acquisition/package_*` | Built: pure records, names, budget, worker accounting and read-only `package-source` inspection. Not built: extraction, staging, project import (sections 5 and 5.3) and their native acceptance. |
