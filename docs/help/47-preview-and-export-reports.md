# Preview and export reports

Choose **Export** or press `Ctrl+E` to produce a report from saved project data. The dialog is titled **Export report · review exact preview**.

1. Set **Format** to `md`, `html`, or `json` and choose a **Destination** file. The initial destination is `exports/report.md` within the project.
2. Choose **Contract** and **Profile** using the table below.
3. For **Report v2**, review **Sections**. Available sections show a count and a checkbox; unavailable sections show the reason. Uncheck any optional section you do not want.
4. For **Local analysis**, choose whether to **Include function code** and **Include analyst notes**.
5. Choose **Only selected findings (N)** when that scope is required. Select findings in the main workspace before opening Export; the option is disabled when none are selected. It limits findings, matches, ranking entries, notes, and engine evidence. Build facts, advisories, and leads are not limited; a Report v2 says so.
6. Read the final preview, then select **Write report**. The status bar reports **Report written:** followed by the destination after a successful write.

| Control | Choices and effect |
| --- | --- |
| **Contract** | **Report v1 (current)** is the default. **Report v2** adds versioned provenance and optional stored-evidence sections. |
| **Profile** | **Local analysis** is the default: code is initially excluded and notes included. **Share with others** selects Report v2, excludes code and notes, removes file paths together with the rest of their line, and makes web addresses inert (`hxxps://example[.]com`). The code and notes controls are disabled while sharing. |
| **Sections** | Available only for Report v2. Examples include Engine evidence, Unified result, Build facts, Symbols, Advisories, and Leads when their stored inputs exist. A missing section does not cause analysis to run. A section that you uncheck is named in the report as left out by choice, with its number of stored records. The Unified result section is a reference to the stored result, not its complete row set. |

A report without analyst notes holds no text that you typed about the analysis: no notes, bookmarks, conclusions or correction reasons. A corrected match stays marked as a correction, with **analyst correction (reason withheld)** in place of your reason. The project name and the file names of the two binaries remain.

Selecting **Report v1 (current)** while sharing returns the profile to **Local analysis** and displays an explanation. Review the options again after changing either choice.

For keyboard use, `Alt+C` focuses **Contract**, `Alt+P` focuses **Profile**, and `Alt+S` focuses **Sections**. Use `Tab`/`Shift+Tab` to follow the dialog's displayed order; disabled options are skipped. Use arrow keys to select a section and `Space` to toggle it. Enter in an option field does not write the report: focus **Write report**, then press `Enter` or `Space`. `Escape` closes the dialog without writing the chosen destination.

The preview reflects the selected format and options. It is built in the background, and **Write report** becomes available once it matches the current choices. The written file holds exactly the previewed build, including a Report v2 generation timestamp. A preview longer than 200 KiB is cut and ends with a note; the written file is still complete. Writing runs as a job that you can cancel. If the project changed while the dialog was open, nothing is written: export again.

Reports contain the project/artifact provenance, function relationships, findings and reviews selected by the export options, plus available ranking and optional v2 sections. Raw provider responses, API keys, and complete interpretation context payloads are excluded. Local paths and common credential forms are replaced by **[PATH REDACTED]** and **[REDACTED]** in ordinary report text; web addresses stay. Included code and evidence excerpts and advisory text can retain original paths.

What happens to the text around a path depends on the profile, because nothing marks where a path without quotes ends:

- **Share with others**: a path in quotes is removed up to its closing quote. A path without quotes is removed with everything after it on the same line, so the rest of a sentence can be missing. Put a path in quotes, or at the end of a line, to keep the words after it.
- **Local analysis**: a path in quotes is removed up to its closing quote. A path without quotes is removed up to the first space after the last `\` or `/` that follows on its line.
  - When the last name has spaces, the words after its first space remain: `C:\Clients\Contoso Legal Ltd` leaves `Legal Ltd`.
  - A later `\` or `/` in the sentence counts as a part of the path: `C:\a\b.dll drops the read/write check` leaves only `check`. One that stands alone between spaces, as in `1 / 2`, does not count.
  - The search for the last `\` or `/` ends at a double quote (straight or typographic), a backtick, `<`, `>`, `|`, and at the next path, web address, registry key or escape sequence. When a folder name holds one of these, words of it can remain: `/home/Ann "Buzz" Smith/x.dll` leaves `"Buzz" Smith/x.dll`.
  - A single word that is joined to the next path is removed too: `C:\Users\Ann Lee;D:\x` keeps only the `;`.
  - Put a path in double quotes to remove all of its names and to keep the words after it.
- Names that are not part of a path, such as the project name or a file name alone, remain in both.

Pattern matching is best effort: a local report also keeps relative paths such as `Contoso\case\x.dll`, and a share report can keep lower-case words directly before one. The share profile is not a guarantee of anonymity: inspect remaining names, evidence and project metadata before sharing.

A report has a size limit of 20 MiB. Report v2 without function code shortens its match list to fit: it keeps at most 10,000 matches, fewer when needed, and says how many rows were left out. Corrected, reviewed, annotated, cited, contested, and changed matches stay first. Markdown and HTML leave out their JSON appendix when it does not fit. If the dialog reports that a report exceeds 20 MiB, choose **Report v2** and clear **Include function code**.

When notes are included and a note was written on a match that was replaced or changed later, the report lists it under **Analyst notes on replaced or unrecorded function pairs**, with the functions it was written about and the match that holds the same pair now, if there is one. The limitations give the number of such notes. A note or bookmark on evidence that an earlier finding has too is in this list when it is not recorded which finding was meant. If it can be about the pair the match holds now, the limitations count it separately. A stale finding names the functions it was written about.

A report of selected findings has the notes and bookmarks on the matches of these findings. A bookmark on evidence of such a match is included too, also when you made it in another finding about the same match. When it is not recorded which function pair a note on evidence is about, the report of every finding it can be about has it.

HTML reports are self-contained escaped content without scripts. That export format is separate from raw Ghidriff JSON.

A report is not a full project backup and cannot substitute for the project’s database, inputs, and run files. A PatchTrace JSON report is also not automatically importable as a Ghidriff comparison.

**Write report** can create or overwrite the destination. Choose a new filename when preserving an earlier report matters. Project inputs, database, and internal run files are not report destinations. Cancelling the dialog does not write the chosen destination.

For command-line export, see [`patchtrace export`](75-cli-export.md). To preserve an editable project, see [backups](10-save-reopen-and-back-up.md).

Sources: `src/patchtrace/ui.py` (`ExportDialog`, `export_report`); `src/patchtrace/ui_export_v2.py`; `src/patchtrace/report2/{export_vm,options}.py`; `src/patchtrace/reports.py`; `docs/specs/report-export-contract-v2.md`.
