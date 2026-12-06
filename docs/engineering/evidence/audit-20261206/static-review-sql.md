# Bounded S608 source review — 6 December 2026

Source: PR312 base 3c85b5f657ec07ad18e195cee0398ca1b03e49ca; current SQL files are unchanged. Original strict scanner artifact15697217050 contains36 S608 findings. This is source review, not a new scan, penetration test, or release qualification. All79 detector findings remain blocking under the existing policy.

The36 reported sites were inspected with their immediate value/identifier producers and ordinary call sites. No direct interpolation of a user-supplied SQL value was found in this bounded review. This does not prove absence of injection in every reachable path.

| Sites | Observed construction and boundary |
| --- | --- |
| diaphora/sqlite_guard.py: Snapshot.count/rows | Fixed SCHEMA table and column map; `_check` before query; values/limit bound separately. External SQLite is read-only and authorizer restricted. |
| enrichment/storage.py: _derived_rows/_delete; persistence.py: history pruning | Generated placeholders only; kinds/row identifiers bound as SQL parameters. Retention requires backup/ownership safeguards separately. |
| intelligence/tools/snapshot.py: _capture; pilot/sources/kb_context.py: capture | Column expressions originate in fixed local field definitions; kind and row-count limits are bound parameters; fixed local field caps are interpolated and byte budgets are enforced in Python. |
| kbcorrelation/inventory_store.py: 12 findings | Table names originate in INVENTORY_TABLE/SUPPORT_TABLE/_TABLES or literal docs; public wrappers pass those constants. UPDATE/DELETE trigger operations are fixed literals. Import identifiers, digests, sizes and JSON bodies are bound values. |
| kbcorrelation/store.py: _dictionary/_edges | Table/where strings are from fixed internal callers (kbs/cves/products; kbs.name=?/cves.name=?); user names and lookups are bound. |
| pilot/store.py: _holds/delete_results; unified/store.py: _trusted/delete_own | Only placeholder count is formatted; row IDs and kinds are parameters. No deletion/backup code was changed in this audit. |
| project_cli.py: _derived | Interpolated row limit is a module constant. |
| search/segment.py: _insert | Tables/columns come from checked TABLE_SETS and fixed column map; rows are passed to executemany. |
| search/service.py: five findings | Table choices, DOC_COLUMNS, bounded query fragments and column names are internal constants. Search text, filters, identities and limits are parameters; offsets are applied by in-memory slicing; `_in` only emits placeholders. |
| unified/ir/ingest.py: flush | Six fixed table choices with bound row values. |
| unified/ir/reader.py: _load_functions; unified/ir/schema.py: table_rows | Selected columns/order come from FN_COLUMNS/COLUMNS/_ORDER maps; unsupported table names cannot supply arbitrary SQL through the fixed-map access. |

Next engineering work: preserve those explicit boundaries and existing hostile-value/ownership tests if refactoring query construction. Do not merely switch formatting syntax to evade the detector, add noqa, or claim a successful strict scan from this context review. A legitimate policy disposition or behavior-preserving design still must satisfy the unchanged qualification requirements before promotion.
