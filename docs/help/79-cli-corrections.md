# `patchtrace corrections`

List current manual relations with `patchtrace corrections list PROJECT --json`.
Export a reusable document outside the project directory:

```console
patchtrace corrections export PROJECT --out corrections.json --include-review --json
patchtrace corrections import PROJECT corrections.json --dry-run --json
patchtrace corrections import PROJECT corrections.json --json
patchtrace corrections undo PROJECT --json
```

Exports never replace existing different files; choose a new filename. Identical exports leave the destination unchanged. Import requires the exact ordered pair of binary hashes and unambiguous function addresses. It preserves different existing manual corrections and refuses conflicting documents. The same holds for reviews: when the project has another review of a relationship or finding than the document, or another written conclusion, the import changes nothing and names each one with both values (`PT-CORR-CONFLICT`). Then there are two ways:

- Import a copy of the document without the entries that the end of the message lists. Each is given with its list (`review.matches`, `review.findings` or `corrections`), its position counted from 1, and its functions or summary. Positions are those of the refused document, so remove the last ones first. When there are more than 20, the next import lists the rest in the same way.
- Restore what the document has: add `--replace-reviews`. Look at it with `--dry-run` first; the output lists every review with the old and the new value. A written conclusion stays when the document has none, and a warning says so.

A relationship that you accepted is also refused when a correction of the document replaces it, even when the correction is about the same two functions. The message then says that a correction replaces it, and the list has every correction that names one of its functions. It also has the reviews of relationships that exist only through these corrections: the corrected relationship, and what is left of the relationships that lost a function to it. With `--replace-reviews` the corrections are applied and your acceptance ends. A relationship that you rejected or marked needs-review can be corrected by a document without a conflict; your mark ends, and the output says so.

When the engine matches one function to several, PatchTrace marks each relationship needs-review itself. If you accepted or rejected such a relationship, needs-review in a document does not replace that, not even with `--replace-reviews`: a warning names the relationship. To set it back, use `patchtrace review match`.

Finding reviews require the original stored identity and unchanged claim/evidence; independent analyses can share corrections but cannot inherit finding approval by similar text.

Dry runs validate the whole document without saving or repairing interrupted jobs. Imports apply one transaction; repeated imports make no change. Documents and source/candidate snapshots are limited to 16MiB, with 64MiB cumulative planning work. Larger operations refuse without partial application. Cancellation before commit preserves the prior state; interruption after commit may leave the complete imported state. Undo restores the latest active manual correction or the record selected with `--annotation ID`.

A new comparison or a JSON import replaces the relations of a project. The corrections and relation reviews it replaces are saved as the same kind of document in `runs/<new run id>/superseded-corrections.json`; import that file to apply them to the new relations. If you reviewed some of the new relations in the meantime and decided differently, the import is refused as above.

A correction can take a function out of a match that has notes. `corrections import` and `corrections undo` then add a warning with the number of notes and bookmarks that have no current function after the change; a dry run says how many would. The notes stay in the project with the functions they were written about. See [your notes after a new result or a correction](09-review-and-correct-matches.md#your-notes-after-a-new-result-or-a-correction).

Exit codes: 0 success; 2 rejected input; 3 storage or lock failure; 4 no corrections to list/undo; 5 cancelled. `--json` emits one `enrichment-cli/1` envelope.
