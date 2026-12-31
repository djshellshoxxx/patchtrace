# Desktop workflow (SPEC-04)

Default dark neutral palette, cyan accent, monospace 11-point code, text labels alongside status colors. Main window resizable to 1100x750 and usable on one monitor. QSplitter panes: navigator left, two code panes center, findings right, diagnostics bottom. Persist splitter/window geometry and code font size in OS settings only. View > Theme selects the dark palette or the system palette. Menus and toolbar have accessible labels and keyboard shortcuts.

Start controls: New (Ctrl+N) opens explicit older/newer/name/destination wizard; Open (Ctrl+O) validates database; Sample opens synthetic persisted project; Import opens Ghidriff JSON picker for current artifact pair; Setup displays backend configuration. Recent projects show up to eight distinct paths in most-recent-first order. Invalid stored entries are ignored. A missing or invalid last path opens the directory chooser at its default location. Cancel wizard performs no analysis. New validates paths then creates immutable copies. Swap before creation reverses selected inputs; after creation requires service invalidation. Drag/drop files into explicit older/newer controls if supported, never infer chronological order.

Workspace controls: Run requires pair plus valid backend and idle job. Import requires current project and idle job, preserves raw data and normalizes on background worker. Cancel enabled for active job, transitions to cancelling then cancelled. Search filters names/addresses. Typing in it rebuilds the list once, 150 ms after the last edit, because one rebuild takes about 0.4 s at 10,000 matches (`ui_search_box.py`); Enter, the clear button, another filter, and text set or cleared by the program apply at once. Until then the list, the selection and the drafts stay as shown, and a pending rebuild is dropped when the window closes and when another project's list is built. Category filter distinguishes modified/added/removed/ambiguous/split/merged/unmatched. Review filter separate. A new project, filter or order rebuilds the match list, and every refresh rebuilds the finding list; a refresh under the same filters changes only the match rows that changed ("Rows after an edit" below). The current row and every selected row that is still listed are restored in one selection change, so the number of selection changes per rebuild does not grow with the number of rows. The time does: Qt handles each separate block of selected rows on its own, so a selection of many scattered rows costs more than a contiguous one. Selection displays older/newer headers, code, assembly or metadata tabs. Missing code is labeled. Unified diff hunk list gives next/previous controls; paired text alignment inserts explicit gaps. Synchronized scrolling optional. Copy includes artifact/hash/run/function provenance. Correct Match dialog chooses exact existing function records, relationship and required reason; persists provenance and marks findings stale.

Findings panel: structured summaries/support/counterevidence/unknowns/alternatives; evidence IDs are selectable links to correct side and line. Stale evidence displays stale notice and raw immutable context, does not jump into current code. Review status selector and analyst note Save persist separately from model content. Bookmark selected evidence attaches analyst annotation. Findings table allows selection/navigation and inclusion in export. Job pane shows indeterminate progress when backend lacks counts, elapsed time and sanitized log tail. Errors are actionable dialogs plus persistent status; retry starts new run.

### Unsaved drafts

`ui_drafts.py` keeps unsaved analyst text in memory, one draft per project directory, project ID and target ID (a backup copy has the same project ID, so it is told apart by its directory): review status plus conclusion for a finding, and note text for the selected note target (a match or a finding). Refresh, search, filters, selection changes, job completion and project switches keep each draft and show it again when its target is shown again. A draft is never shown for, moved to or saved on another target or project. It is dropped after a successful save, or when the editors match the saved value again; a failed save keeps it. Nothing is written to the project, OS settings or layout state, so closing the application discards drafts.

- The note editor is disabled while no match or finding is selected as its target.
- When the saved review changed after a draft was started, the draft stays visible and Save finding review asks before it replaces the saved value. The question quotes the saved review as plain text and defaults to No.
- When a new result or a manual correction replaces the match of an unsaved note, the note text is written to the analysis log with the replaced match ID, as one entry. The log keeps its last 2,000 entries and drops them whole, so it never cuts the note; the next refresh writes the note again if later output has pushed it out.
- Leaving a target that has a draft reports in the status bar that the text is kept. This hint never replaces the error of a completed interpretation.

### Replacing corrected results (2026-12-24)

A completed comparison or a Ghidriff JSON import replaces every match of the project. The service saves the manual corrections and match reviews first and never applies them to the new result ([manual-corrections-exchange.md](manual-corrections-exchange.md), section 9). `ui_superseded.py` makes that visible:

- Run comparison (after the backend configuration check, before the job starts) and Import JSON (after the file is chosen) ask when `ProjectService.superseded_by_import()` reports something. The plain-text question shows both counts, says that the work is saved to a file and is NOT applied to the new result, and defaults to No. No starts nothing and changes nothing. There is no question when nothing would be lost; cancelling the file chooser asks nothing.
- After the result is applied, the analysis log names both counts and the project-relative path of the saved document. What follows the path is `project_cli.import_advice`, the words and the size check of `project import-json`: the import command only when one import can take the file, else the limit and the way out. When an import is possible at all, a second line says to close the project first.
- That check (`corrections_exchange.import_capacity`) runs on the GUI thread, only when something was replaced, right after `apply_import` on the same thread. It visits the whole project once. Measured on 2026-12-24 on a shared 4-core Linux machine (best of three; `apply_import` once), for the check, `apply_import` and the project copy that a worker would need: 0.13 s, 0.23 s and 0.06 s for 1,000 function pairs and 9.7 MiB; 0.20 s, 0.69 s and 0.21 s for 3,000 pairs and 13.3 MiB; 0.62 s, 5.6 s and 2.1 s for 20,000 pairs and 69 MiB. A worker would therefore save little or nothing.
- The service can raise after the snapshot was committed (manual-corrections-exchange.md, section 9). The error is shown as usual. When the project holds the new run, the log also gets the lines above and the window shows the new result. When the snapshot cannot be read back, the log says that it is not known whether the result was applied and says to reopen the project, and names both counts and the saved document when corrections or reviews were at risk; the window keeps showing the previous result.
- A refusal (`PT-STORAGE`, `PT-CORR-LIMIT`) shows the service's message and keeps the previous result. A refused import leaves no staged copy in the project. The output of a refused comparison is moved to `runs/quarantine-<id>` and recorded as a failed run, as `patchtrace compare` does, and the log names the kept file, which Import JSON accepts once the cause is removed. A run that did commit, or whose state is unknown, is never moved.

### Notes whose function match was replaced (2026-12-24)

Rules and storage: [manual-corrections-exchange.md](manual-corrections-exchange.md), section 10. `ProjectService` decides where a note is; `ui_notes.py` shows it.

- The annotations of a selected match include every note and bookmark that is on it now. One of an earlier result on exactly the same function pair is marked `carried from an earlier result, run <first 8 characters>`. When only corrections or their undo replaced its match, so that both are of one run, it says `written on the same function pair of this result, before a match was corrected or a correction undone` instead (2026-12-25). The recorded pair is added when it reads differently from the match, for example after the match was corrected, and `function not recorded` when it is not known; a note about one known function says `function pair not recorded` and gives the address. When older and newer were exchanged since, the recorded pair says so; an exchange never moves a note. A note or bookmark about one function, bookmarks on evidence included, says which function and on which side it is now. A bookmark is saved with the interpretation it was selected in, because another one can hold the same evidence for another pair.
- `Unattached notes (N)…` in the findings panel opens a read-only list of the notes and bookmarks without a current function: kind, time, recorded names and addresses, run, both file hashes and the text. It is disabled when there are none. A note is never shown on a match because of a similar name.
- A stale finding starts with the function pairs it was written about and says whether each pair is in the current result.
- The question before a new result also gives the number of notes and bookmarks on function matches. Notes alone do not raise the question, because they are kept. After the result is applied, the log gives that number and how many are on the same pair and how many have no current function. After a correction or its undo the log says it only when a note lost or regained its function. When the state of the commit is not known, the log only says that the notes stay in the project.

Interpret control enabled for selected matches and idle state; builds exact context first, opens preview with selected/omitted/unavailable records (each invisible or control character spelled as an escape, with their number; the request carries the original text) and estimated budget, provider/model/endpoint and session credential field. Send initiates explicit request; Cancel preview sends nothing. Running interpretation keeps controls responsive. No provider config required for comparison. Errors/raw malformed response inspectable without accepted finding promotion.

Setup dialog (Backend and desktop tab): external Python executable, Ghidra install directory, optional private Java home, symbol-server lookup opt-in (default off), comparison timeout, code font size, interpretation context budget and synchronized scroll; offline backend ZIP install and local discovery of existing tools run on background workers; diagnose versions without launching target. Saving with unsaved Profile editor edits prompts to save them first. There is no user-visible worker-count setting (future work; the single retained job worker is fixed). The theme is chosen under View > Theme, not in Setup. The provider kind, model, endpoint and session credential are entered in the interpretation context preview, not in Setup; kind, model and endpoint are remembered in OS settings, the credential never is. A Profiles tab manages analysis profiles. No automatic downloads. Help explains dependency setup and representative workflow.

Export dialog: choose Markdown/HTML/JSON, destination, selected/all findings, code default off, notes default on; exact preview before write, built off the GUI thread and shown up to 200 KiB with a note that says the file is complete; Write stays disabled until the preview matches the current choices; the write is a cancellable job that publishes the previewed bytes; success shows destination. Options are: include function code (default off), include analyst notes (default on) and only selected findings; Report v2 adds the Share with others profile and optional sections (SPEC-50 section 8, amendments A-6 to A-13). Without notes, the reason of a manual correction is withheld too. No raw model text unless separately explicitly included. Imported strings rendered as plain text throughout.

[Ghidriff progress](ghidriff-timeout-progress.md) (SPEC-01a): while its subprocess is active, the job status shows the last observed fixed stage, elapsed/effective timeout and time since output. Heartbeats do not append log lines or imply a completion percentage. An exact-worker relay rejects stale queued events; cancellation and terminal text take precedence over progress and the elapsed timer. Clear the subprocess summary before normalization and at each job start/finish.

Annotated layout: navigator corresponds to FunctionMatch; each code pane displays FunctionRecord tied to artifact ID; findings derives InterpretationRun; evidence links resolve AnalysisContext; diagnostics derives JobEvent. These boundaries prevent UI from owning analysis state.

GUI framework (Program E; planned, not built by slice GUI-F0; the behaviour above stays current until slices F3 to F7 land): the single main window hosts independent panels from one registry. Each feature declares a `PANEL` in its pure `panel.py`, and `PanelHost` (`gui/qt/host.py`, the one seam in `ui.py`) builds the dock shells, created eagerly with their content created lazily. Themes are dark and System, and high contrast is automatic: the stylesheet is removed and state is carried by text, glyph and border. The command palette (Ctrl+Shift+P) lists the panel commands, and View > Reset panel layout clears the stored layout and announces it. Asynchronous status messages are announced through `StatusAnnouncer` (`ctx.announce`), because a label's name-change event reaches UIA only when the label is focused. Glyphs in chips and badges are ASCII, and every state carries text, glyph and shape, never colour alone (the ASCII glyph rule). Consented workflows such as the KB wizard stay modal dialogs; their results go to docks. Two exceptions are recorded until migration M3 (slice F9): the Series window and the File overview dialog. Source: `docs/specs/program-e/GUI-integration-plan.md` sections 1, 8 and 10.

Export preview policy describes path redaction accurately: report text redacts source paths, while included code and evidence excerpts may retain original paths. Credential redaction still applies. The analyst reviews the exact preview before writing.

## Transactional project adoption (2026-11-05)

`MainWindow.set_service` delegates GUI-thread project adoption to `gui/qt/project_adoption.py`. Keep the previous service open until the incoming project has rendered and recent-project preferences/menu have updated. On render or preference/menu failure, restore the previous service and both prior recent-project values (including absent keys), attempt to restore its view, and close only the rejected incoming service. A failed rollback view reports a diagnostic while retaining the previous service. Successful adoption closes the previous service only after all view/preference work succeeds. Re-adopting the same service never closes it. The adopted project then bounds its history beside the window (`ProjectStore.prune_in_background`, [SPEC-07h](enrichment-hardening-backlog.md), "H2 beside the window"), so a click does not make a copy of the database; closing the project ends that thread first. This is local view ownership; no database/service object crosses threads and no KB-specific workflow is introduced.

Project creation destination preflight permits an absent directory, an empty directory, or a directory containing only one regular non-symlink `.patchtrace.lock` file. The persistent kernel-lock inode is intentionally retained by failed creation; the New and Acquisition dialogs and offline KB desktop creation share this read-only storage preflight so the user can retry without deleting it. Foreign entries, a lock directory/symlink, a symlink destination and filesystem inspection errors are refused. Preflight neither reads lock metadata nor infers availability from a PID/content, and never changes/deletes files. It is not a reservation: actual `ProjectStore` kernel-lock acquisition and existing-database checks remain authoritative and can still refuse a destination that changed or has an active writer. Retry qualification must retain the same lock inode, preserve contributor files and verify actual creation/reopening; a mocked successful button click alone is insufficient. The acquisition workflow and KB attachment intent use the same preflight, so deeper checks agree with the dialogs. No schema change.

### Time of an edit (2026-12-25)

A match review, a note, a finding review and a correction are saved on the window thread, each with one complete snapshot. The window does not answer until the save is done. Longest time without an answer at 10,000 function pairs (19 MiB snapshot), measured in the real window with a 50 ms timer on a shared 4-core Linux machine, range of the runs:

| Edit | Before | Now |
|---|---|---|
| Review a match | 4.7 to 5.2 s | 1.5 to 2.6 s |
| Save a note | 5.0 to 6.1 s | 0.9 to 1.2 s |
| Review a finding | 5.0 to 5.6 s | 1.0 to 1.2 s |
| Correct a match | 7.0 to 8.2 s | 2.5 to 3.5 s |
| Match review that makes the history's verified copy | 12.2 s | 2.1 s |
| Later match reviews with a full history | 6.1 to 7.6 s | 1.4 to 1.9 s |

The copy and the deletions behind it take about 5 s, then about 1 s per edit, on their own thread; the longest gap in the window meanwhile was 0.06 s without an edit. Edits made in that time took as long as others: with 140 snapshots in the history, six notes took 0.9 to 1.3 s each while the thread copied 2.6 GiB and deleted (5.7 s for one of them without the pauses between the deletions). There is one exception. Every save starts an unfinished copy again, so the fourth save during one copy waits for the rest of it, unless another program keeps it from ending. The status bar then reads `This save waits for a safety copy of the project database.`, painted before the window stops answering; afterwards the earlier text is back, or the message of the finished edit. With 140 snapshots (2.3 GiB) and hardly a pause between the notes that was 3.2 and 3.3 s, once in 9 and once in 12 notes; with a full history of 511 MiB no save of these runs waited.

A slow disk (2026-12-30, 17 MiB snapshot, full history of 511 MiB, reviews one second apart, writes of the process limited to 100 MB/s by the kernel, same machine): the reviews took 1.3 to 3.2 s while the copy was made, flushed and checked and old rows were deleted. Before the flush was taken out of the copy, two of ten took 6.6 and 9.0 s. Not measured on Windows, where the copy is flushed in one go ([SPEC-07h](enrichment-hardening-backlog.md), "H2 beside the window").

What remained then was the validation and the write of the whole project and, for a match review, a correction and an undo, the refresh of the window. The next section is about the refresh.

### Rows after an edit (2026-12-30)

A refresh used to build all rows of the match list again and to read the stored ranking again, also when one match had changed.

- The match list (`gui/qt/list_rows.py`, rows from `match_rows.py`) is built again for another project, filter or order. Otherwise only the rows that differ are changed, put in, taken out or moved. When that takes more than 64 removals and insertions (a moved row counts as both), the list is built again.
- Rows, texts, tips, order, current row, selection, widths and heights are those of a list built again.
- What the analyst does next also has the same result. After an edit the selection is one selection again, so the next current row (Next difference, go to match, an evidence link) replaces all of it. Qt closes a selection whenever a row comes or goes. A closed selection stays when another row becomes current, and Interpret selected matches would send the code of matches that the analyst had left.
- Two things differ. The list stays where the analyst scrolled it as long as the current row is in view; a rebuild put that row at the lower edge. A Shift click or Shift arrow after an earlier Shift selection starts at the row where that selection began, as it does when there was no edit; a rebuild made it start at the current row. It still does when the edit moved or removed the row where the selection began.
- The view lays out all rows again only when a row comes, goes, moves or takes another size, or when more than 16 rows change their text or tip.
- When the last listed match leaves the list and no finding is selected, the annotations of that match go too. They used to stay until the next selection.
- What is kept of the stored ranking between two edits: [SPEC-07](enrichment.md), section 10.

Longest time without an answer, 10,000 function pairs (21 MiB snapshot), old and new code in turn on the same shared 4-core Linux machine, which was busy with other work (load about 8). Range of the runs, median in brackets:

| Edit | Before | Now |
|---|---|---|
| Review a match, no ranking | 1.3 to 2.0 s (1.5) | 1.0 to 2.1 s (1.2) |
| Review a match, ranked project | 1.5 to 2.6 s (1.7) | 0.9 to 1.9 s (1.2) |
| Correct a match, no ranking | 2.0 to 2.6 s (2.5) | 1.2 to 2.7 s (1.6) |
| Correct a match, stored ranking current until then | 2.1 to 2.9 s (2.4) | 1.7 to 3.1 s (2.3) |
| Correct a match, stored ranking already outdated | 1.9 to 4.2 s (2.8) | 1.2 to 2.2 s (1.7) |
| Undo a correction, no ranking | 1.7 to 2.3 s (2.3) | 1.5 to 1.9 s (1.8) |
| Undo a correction, stored ranking stays outdated | 2.0 to 2.8 s (2.6) | 1.2 to 1.5 s (1.3) |
| Undo that makes the stored ranking current again | 3.4 to 5.8 s (4.8) | 1.8 to 3.3 s (2.3) |

The correction that makes a current ranking outdated gains the least: every row loses its score, so every text changes and the list is laid out again. In processor time it went from 1.8 to 1.5 s (medians). A note, a finding review and another filter or order cost as much as before; a filter or order change takes about 0.5 s of processor time.

What remains is the save (0.7 to 0.9 s of each edit) and, for a correction, one layout of all rows (0.2 to 0.3 s). The rest is spread over small parts and a full garbage collection of about 0.25 s that meets some edits. Not measured on Windows. Open panels add to these times: with evidence, unified, search and graph open together, a correction took 4.9 to 8.9 s before this change, which does not touch their readers. The next section is about them.

### Panels after an edit (2026-12-30)

The window thread was not the main cause. The panel workers held the interpreter lock for long, together with full garbage collections over all their new records, and they read everything again that an edit had not changed.

- Only shown panels do anything, once per edit, as before ([gui-framework.md](gui-framework.md), 1.3). A hidden panel is marked and catches up when it is shown.
- Graph: the function pairs of the raw output are parsed again only when the file or a side changed. Every load still checks the hash of the file, and a read that failed is repeated at the next load. The callers of all graph leads are counted together. One walk per lead had been the largest part of the time.
- Unified: the stored result is verified again on every load, now on the worker. Its rows are built again only when the stored result, the ranking, the registry of evidence sources or a limit changed. When the rows are the same, the table is not touched.
- Evidence: a stored engine result is validated once per content.
- The function shown by the Calls panel, the row of the evidence panel and the function of the unified panel stay after an edit. The host tells a panel the current match right after the edit. A match that the panel was told before does not move it off a row that the analyst chose there. The Calls panel used to show no function until another match was selected.
- A row that the program chooses is the only one chosen, also while the analyst still holds Ctrl or Shift, as after Ctrl+Z. Qt reads the keyboard there and would drop the row or add others. A click with Ctrl or Shift works as before.
- The workers pause the garbage collector and give way to the window more often.

Longest time without an answer and time until every panel is done, 10,000 function pairs, all four panels open, old and new code in turn, three runs each on a shared 4-core Linux machine (load 3 to 7):

| Action | Before | Now | All panels done, before | Now |
|---|---|---|---|---|
| Correct a match | 7.0 to 9.3 s | 1.5 to 2.9 s | 43 to 51 s | 7 to 11 s |
| Undo a correction | 7.3 to 10.2 s | 1.4 to 1.8 s | 42 to more than 60 s | 7 to 8 s |
| Review a match | 0.8 to 0.9 s | 0.7 to 0.9 s | 1 s | 1 s |
| Show the Calls panel | 1.1 to 1.3 s | 0.9 s | 32 to 41 s | 7 to 8 s |

When the Calls panel is opened, the memory blocks in use have more than doubled since the project was opened, so its first load ends with one full garbage collection ([SPEC-01](architecture.md), cost of a save); without that the gap was 0.2 to 0.3 s. The edits of these runs set off none. With only the evidence and unified panels open, the first edit of a session can set it off once, about 0.6 s.

The two input files of this project have 1 KB each. A load of the Unified panel no longer reads them, or the raw output, on the window thread: the worker reads and verifies them ([SPEC-31](unified-engine/07-ui-and-cli.md)), with the same refusals. A second generated project, 10,000 function pairs and two input files of 60 MB, one load of the shown panel, seven runs of each on the same machine (load about 7): the window thread spent 0.23 to 0.38 s in the load before and 4 to 8 ms after; the longest time without an answer was 0.23 to 0.38 s and is 24 to 27 ms; the load was complete after 0.55 to 0.70 s before and 0.55 to 0.57 s after.

The longest gap of an edit is now its save and the refresh of the match list. What the panels add after it was 0.2 to 0.3 s at a time in two separate runs. The same day, the loads of the project for Export Write and for a backup went to the worker of the job ([SPEC-01](architecture.md), project backup and project-backed report writes): Write 2.1 to 2.5 s before and 0.2 s now, backup 2.2 to 2.5 s before and 0.3 s now, two runs each. Not measured on Windows.

What stays: at 10,000 pairs the search panel refuses its snapshot with its size limit, as before, so its reader was not measured. The next paragraphs are about a match review.

A match review (2026-12-30) used to tell no panel anything, so the Calls panel kept the leads of a pair that had just been rejected until its next load, and a Search lead kept naming the earlier review. Both follow it now ([gui-framework.md](gui-framework.md), 1.3). No other panel shows anything that depends on a review status.

- Calls reads again only where the review changes what the graph reads: a pair that becomes rejected or stops being rejected, or a pair that the analyst made. It reads beside the view that is shown and does not parse the raw output again. The function, the way back, the selected rows and the keyboard focus stay. Only the parts of the neighbourhood that differ are filled again: a rejected pair changes the rows of the neighbour table, and the tree with its open branches and current item, the zoom of the diagram, the selected call and its call sites stay as they are. Where the graph differs, the tree and the diagram are filled again with the same branches open, the same item current and the same zoom. A function chosen while that read runs is shown at once, and the panel still says that it reads. If the read is cancelled, the panel says that a match review changed after the call lists were read, and offers Refresh, until a read succeeds or the review is taken back. If the call lists have arrived and Escape stops only the query of the shown function, the panel says the same about the call lists of that function, until that function or another one is queried again. When the review is taken back, the panel also does the work that the review had dropped: a function or an option that was chosen just before it. If the read of the call lists fails, the panel first shows the error with Retry, and that sentence from the next function on.
- Search reads nothing: its leads stay, and each names the review that its pair has now. It still refuses to open a lead whose inputs changed, as before.

The longest time without an answer is the save, as before. 10,000 function pairs with the Calls panel shown, three rounds of the same three reviews with old and new code in turn, same machine under other load (about 9): 0.7 to 0.9 s before and 0.7 to 1.0 s after. A rejection, or taking one back, is in the panel 3.3 to 4.0 s after the choice; before, not until the next load. Another review is done after 1.1 s, as before. Not measured on Windows.

### Export dialog (2026-12-30)

Opening the dialog took about 2.7 s at 10,000 pairs. It collected the report v2 sections on the window thread: both input files were read and parsed for the build facts, and hashed again to find the plan of the stored unified result, which was then resolved. Report v1, the default, uses none of it. Opening the dialog now reads nothing for the sections. When Report v2 is chosen, the window thread reads the rows of the project store and a worker reads the files: also the advisory facts and the stored pilot result, and it reconciles the stored engine sets ([SPEC-50](report-export-contract-v2.md), amendment A-16).

10,000 function pairs with a stored unified result, from the Export action until the dialog is painted, on the same machine (load about 5), old and new code:

| Inputs | Before | Now, first opening | Now, later openings |
|---|---|---|---|
| two files of 60 MB | 2.3 to 2.9 s | 0.45 s | 0.04 s |
| two files of 1 KB | 1.3 s first, then 0.4 s | 0.4 s | 0.05 s |

The table is for a project without engine sets and without a stored pilot result, and it was measured while the rows of the store were still read at the opening; that part now belongs to the choice of Report v2. With one BinDiff and one rz-diff set of 10,000 rows, reconciling them took 0.8 to 0.9 s on the window thread; the window thread now loads the sets in about 0.1 s (0.5 s the first time) and the worker does the rest. All of the window thread's share for such a project was 0.3 s (0.95 s the first time) on a loaded machine (about 11). The reading of a stored pilot result was not measured at this size.

What it costs: choosing Report v2 used to show the sections at once. It now says that it is reading for 0.3 to 0.4 s (1 KB files) or 2.5 s (60 MB files), with the window answering (longest gap under 0.1 s), and then builds the preview, which takes about 5 s at this size as before. The preview of Report v1 is ready after 7 to 8 s, against 8 to 10 s before. Not measured on Windows.

### Cancel desktop project creation

After the New wizard is accepted, the worker passes its cancellation event to the ordinary creation
checkpoints in [SPEC-01](architecture.md#ordinary-creation-read-checkpoints-2026-12-01). Cancel job and
window close request the same cooperative stop. The service checks before opening the store, during
artifact reads, and through the last checkpoint immediately before the first snapshot COMMIT. If the
request is observed there, the service rolls back its owned staging and the desktop reports Cancelled
without an error dialog. If the service reports a cleanup problem, the log includes a fixed diagnostic.
The current project and recent-project preferences stay in place while the window remains open.

Once the first snapshot commits, the worker closes its service and returns the directory. With no
pending cancellation, the GUI opens and adopts it on its own thread. A cancellation requested too late
for rollback leaves the project available at that directory and displays its location without adopting
it. Actual creation errors and close failures use the usual error dialog even when cancellation was
also requested. A window close waits for the worker to finish and releases the current service through
the normal shutdown path.
