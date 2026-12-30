# Calls panel: DOT export, call-site reveal and minimap (SPEC-26 slice)

Status: implemented contract for `graph.export_dot`, `graph.callsite` and `graph.minimap`. Extends the Calls panel
(WB2 G5/G6, `src/patchtrace/callgraph/`). Verified against the code on `claude/instance-d-gui`; the ChatGPT draft
`origin/chatgpt/panels-1:docs/specs/panels/graph.md` was used as input but is unverified and not authoritative.

## 1 DOT export (`graph.export_dot`)

- Exports the visible call graph (the current neighbourhood: seed, side, direction, depth, unresolved filter) as
  Graphviz DOT text through the existing `callgraph.dot.render_dot`. Labels are sanitised and escaped by that module
  (no Graphviz escape string can be formed from text), the output is byte-stable and capped at `MAX_EXPORT_BYTES`
  (2 MiB); over the cap the export is refused with `PT-GRAPH-EXPORT` before any dialog opens.
- Qt-free entry points in `callgraph/panel_data.py`: `dot_export(data, found)` (the `GraphExport` of what is shown),
  `dot_text(data, found)`.
- The file is written only to the path the user picks in a save dialog, through `export_json.write_export`
  (temp file then `os.replace`). Cancelling the dialog writes nothing. There is no default location, no auto-save,
  no Graphviz execution and no network. The suggested file name is content-derived (`callgraph-<sha12>.dot`), never
  taken from function names.
- Result and failures are shown in the status bar and announced; they never replace the committed call view.
- Disabled (with the reason in its tooltip) while there is no visible graph.

## 2 Call-site reveal (`graph.callsite`)

- New tab `Call sites` (after Diagram). Top table `Call edges`: the observed call edges (caller to callee) that touch
  the selected neighbour, or the seed when none is selected. Columns: Caller, Callee, Caller entry, Callee entry,
  Basis. Entry addresses are the function entry addresses Ghidriff lists (comparable within one side only); an unknown
  address reads `Unknown`, never 0.
- Selecting an edge row and pressing `Show call site` (or Enter in the edge table) reveals the call-site rows in the
  second table: every line of the stored decompiled text of the caller whose identifier token equals the callee
  (existing `find_call_site` rule, namespace stripped), at most 50 rows, each `Line`, `Text` (sanitised, 160 chars).
  A row is a text match, not a machine instruction address, and says so (`text match in decompiled code`). When no line
  matches: `Call site not found in the decompiled text (it may be inlined or renamed).` When the caller has no stored
  text: `No decompiled text is stored for the caller.`
- The reveal reads the immutable project copy on a worker (`graph-callsite` channel); a result for another edge, another
  project epoch or after shutdown is dropped.
- Evidence anchor: `Open` on an edge row emits a `function` anchor for the caller (pinned to run and revision) through
  the navigation port, so the code host shows the caller's stored text. A miss changes nothing. No new anchor kind.

## 3 Minimap (`graph.minimap`)

- Read-only overview of the diagram canvas: one dot per node, the focus node marked, and a rectangle for the part of the
  scene the canvas currently shows. Pure geometry in `callgraph/minimap.py` (`build_minimap`, `MinimapModel`,
  `to_scene`, `pan_target`), drawn by `callgraph/minimap_qt.py`.
- Mouse: a click or drag centres the canvas viewport there. Keyboard equivalent (minimap focused): arrows pan by a
  tenth of the scene, `+`/`-` zoom, `0` fits. `M` on the Diagram tab toggles the minimap; the `Minimap` toggle button
  does the same. Accessible description: `Viewport covers N percent of the diagram, centred at column C of 10, row R of 10.`
- No timers; it repaints on canvas scroll, range and graph changes only. Nothing in it is information that is not
  also in the Neighbours table.

## 4 States

All three use the panel's `StateView` (no project, no run, loading, cancelled, error, stale, partial). No-graph
disables Export DOT, hides the minimap and empties the call-site tables.

### Capped views (2026-12-24 amendment)

The visible neighbourhood's query cap remains a partial state when an independent
Changes-table task completes. The controller recomputes its capped state from
both current results; narrowing to an uncapped neighbourhood removes the old
query warning only when the Changes result is also uncapped. A truncated view
uses `The view is capped; some nodes or edges may be omitted.` What follows
depends on the cause: a narrowing suggestion only when the query reached a limit
of its own (more than 64 neighbours of one node, the node limit or the edge
limit), because no depth or focus brings back entries past the project cap; and
for the project cap `The call graph stops at 250,000 call-list entries, and this
project has more.`, unless E19 has just said it. With both causes both follow.
The view must not present a displayed-table count such as
`64 of 64` as the total of an incomplete graph. When another
headline of the partial state (E5, E11, E14 to E17 or E19) comes first, the
warning follows it. The loading, cancelled, error and stale states keep their own text.
When only the Changes table is capped, the text names that table and its own
counts (E18), not the neighbours.

### A function of one build only (2026-12-30 amendment, CG-2)

An added or a removed function has a stored record with call lists, but no call
change, so it has no row in the Changes table. Selecting it, a link to it and
Focus here therefore look for its record (`panel_data.seed_entry`), never for a
call change. With its record on the selected Side the views are filled as for any
other function, the detail shows the function itself, and no earlier row of the
Changes table stays selected.

| Key | Shown when |
|---|---|
| E20 | the match has a record in the newer build only and Side is Older |
| E21 | the match has a record in the older build only and Side is Newer |
| E4 | the match has no record on either side, or the neighbour chosen for Focus here has a name without a record on the selected Side |
| E22 | the neighbour chosen for Focus here has a name that several functions can have, and at least one of them has a record on the selected Side (2026-12-30, CG-1) |

The node of a name with several functions holds no record, also when one or all of
them changed, so E4 would be false for it (`panel_data.why_no_focus`). When none of
them has a record, E4 is true and stays. A name with a call count (`name-2`) is
judged by the name without it. E4 and E22 after Focus here are about the selected
neighbour: they go when another one is selected, and Focus here without a selected
neighbour says nothing. Open shows the reason that the node itself gives.

E20 and E21 name the Side to choose. They do not say that the function is absent
from the other build: a match without a counterpart does not prove that.

### Why the Neighbours table is empty (2026-12-24 amendment)

A finished query without a row to show gives exactly one of these reasons. It is
true for every combination of Side, Direction, Depth and Unresolved, for a view
that reached a query cap, and for a graph that reached the project cap of
250,000 call-list entries (GL-01, `snapshot.MAX_CLAIMS`):

| Key | Shown when |
|---|---|
| E14 | the query found direct neighbours and Unresolved is off, which hid every one of them |
| E5 | no stored list of the selected side names the function as caller or as callee |
| E15, E16 | no list names a caller (callee) and Direction is set to Callers (Callees), but names are stored under this name in the other direction |
| E19 | the lists name the function in the chosen Direction, but at least one of those entries lies past the project cap, so the graph does not hold it |
| E17 | the lists name the function in the chosen Direction and all of those entries were read, but none became a neighbour: it calls only itself, or same-named functions cannot be told apart |

A stored name is therefore never reported as absent because an option or a cap
excludes it. An import has a node only where an entry that was read names it;
without one it shows E5, E15, E16 or E19, not a read error. The project cap counts
the entries of the older side first, then those of the newer side, in stored
order. The lists identify functions by name, so E15 and E16 say that names are
stored under this name: they may belong to another function of the same name. The
reason is decided in `panel_data.query` from the stored lists
(`Neighbourhood.empty`) and worded in `view_model.STATE_TEXT`.

The Unresolved filter never removes the centre of the view: an import that is the
selected function keeps its resolved callers in the table and its place in the
diagram. A function reached only through a hidden name leaves the diagram and the
DOT export as well as the table, so the three always show the same functions.

Export DOT preserves the visible view's truncation and limitations and renders
the fixed partial warning as a DOT comment and graph label. A subsequent uncapped
view/export has no stale cap warning. Existing navigation, project epochs,
failure retention, output size limits and tooltip coverage remain in force.

### After an edit (2026-12-30 amendment)

Until this change an edit (a correction, an undo, a swap) emptied the panel until another match was selected, and a
match that was selected while the panel read the project was not shown either.

- The panel shows the function that it showed before. That can be another one than the match selected in the window:
  a function that was opened in the panel stays open as long as the window's own match does not change.
- When the edit removed that function, the panel shows the window's match if `Follow selection` is on, else nothing.
- `Back` keeps the functions that still exist. Another project or another run starts with neither.
- What is shown is what a panel shows that reads the edited project for the first time.

What the worker does after an edit: it reads the project (the window thread copies the lists only, not the records:
`models.shared_copy`), builds the graph and the call changes again and counts the callers. It does not parse the raw
output again when the file still has the recorded hash and the sides are the same (`raw_matches.KeptRaw`); a file that
changed is read, and reported, as before. A read that failed is not kept, so the next edit or Refresh reads the file
again.
