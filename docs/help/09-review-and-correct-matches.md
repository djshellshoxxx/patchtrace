# Review and correct function relationships

A function relationship is an engine proposal or an analyst correction. Review the relationship independently of any interpretation attached to it.

Use the match review selector to record unreviewed, accepted, rejected, or needs-review. Accepting a relationship records your judgment; it does not automatically accept a finding.

To correct a relationship:

1. Select the match.
2. Choose `Correct match….`
3. Select the exact existing older and newer function records involved.
4. Choose the relationship.
5. Enter the required reason.
6. Select `Save correction.`
7. Inspect the resulting relationships and any stale findings.

For an added function, select newer records only. For a removed function, select older records only. Split and merged relationships involve the corresponding multiple-function selections. Use ambiguous or unmatched when the association remains unresolved.

Corrections operate within the relevant analysis run. They cannot borrow a function record from another run. Other relationships using the selected records are adjusted; unused remainders become unmatched.

The correction preserves its reason and prior relationships rather than rewriting raw backend output.

`Project → Undo latest match correction` restores the latest eligible correction. It is not a general undo for notes, reviews, or every project edit.

## Running the comparison again

A new comparison or a JSON import replaces every relationship in the project. Your corrections and your accepted, rejected or needs-review marks are not carried over to the new relationships, because the engine may pair the functions differently this time.

The desktop asks before it starts such a run or import and shows how many corrections and reviewed relationships are affected. `No` changes nothing.

They are not lost. Before the new result is saved, PatchTrace writes them to `superseded-corrections.json` in the directory of the new run: `runs/<run id>/superseded-corrections.json` inside the project. The analysis log names the file. If that file cannot be written, the new result is not applied and the project stays as it was. When one relationship is the cause, the message names it: undo its correction, or set its review back to unreviewed, and run again. Finding reviews and notes stay in the project and are marked stale; the next section says where you find them.

Undo reaches only the latest correction, and it brings back an earlier correction of the same relationship. If the correction that is named is an older one, correct that relationship again and select other functions than the one that does not fit. That function then becomes unmatched, and your correction of it is not saved.

When the engine matches one function to several, PatchTrace does not choose. It lists each function as its own ambiguous relationship and marks it needs-review itself. That mark is not your review, so it is not counted or saved, and the new result sets it again where it applies. If you accept or reject such a relationship, that is your review and it is saved.

To put them on the new result, close the project in the desktop, check what would change, then import:

```console
patchtrace corrections import PROJECT PROJECT/runs/<run id>/superseded-corrections.json --dry-run
patchtrace corrections import PROJECT PROJECT/runs/<run id>/superseded-corrections.json
```

The import is all or nothing. It is refused, with the reason, when a function or a reviewed relationship no longer exists in the new result. In that case correct a copy of the file, or repeat the corrections by hand.

It is also refused when you already reviewed a relationship on the new result and decided differently: your later review stays, and the message names each such relationship with both values. The same happens when you accepted a relationship that a saved correction replaces, even when the correction is about the same two functions. To keep the later reviews, remove these entries from a copy of the file and import the copy: the entry in `review`, or the one in `corrections` when the message says that a correction replaces the relationship. If the file also has a review of the corrected relationship, remove that entry in `review` too. To bring the saved ones back, add `--replace-reviews`; a saved correction then ends your acceptance of the relationship that it replaces. With `--dry-run` you see first what is replaced.

A large project limits how much one import can apply. An import of N corrections and reviews is accepted only while N times the size of the project data stays within 64 MiB, so a project with 4 MiB of data takes at most 16 at a time. If the saved file holds more, the analysis log (or the warning of `patchtrace project import-json` and `patchtrace compare --force`) says so and gives the number for your project. Then split the file: make copies outside the project, leave fewer entries of `corrections` and `review.matches` in each, and import the corrections before the reviews. Each correction makes the project larger while the import runs, because the project keeps the relationship it replaces, with the code of both functions. So a file close to that number can be refused too, and in a project just under 16 MiB even a single correction. If an import is refused with `PT-CORR-LIMIT`, use smaller parts, and repeat by hand an entry that is refused alone. A project with more than 16 MiB of data accepts no import at all; repeat the corrections and reviews by hand there. The saved file stays readable as a list of what they were.

See [patchtrace corrections](79-cli-corrections.md).

## Your notes after a new result or a correction

A new result replaces every relationship, and a correction can take a function out of a neighbouring one. PatchTrace records with each saved note and bookmark which two functions it was about: the names and addresses on both sides, the files and the run. It also does this for the matches of a finding.

- When the new result has exactly the same pair, the note is shown there and marked **carried from an earlier result**. The same pair means the same two files and the same address in each of them. The name does not count: a function with the same name at another address does not get the note.
- Corrections can also replace a relationship and bring the same pair back within one result. The note is then shown there as **written on the same function pair of this result**, because it does not come from an earlier one.
- When you correct the match itself, the notes you wrote on it stay there and say which pair they were recorded for. A note that is there only because the relationship has its pair does not stay: it belongs to that pair, so it goes to the list below until you undo the correction.
- When you swap older and newer, every note stays on its match. If the note names the recorded pair, it also says that this was before the exchange.
- Every other note is listed under **Unattached notes…** in the findings panel, with the functions it was written about. The button shows how many there are and is disabled when there are none.

The question before a new result gives the number of notes on function matches. After the result is applied, the analysis log says how many are on the same pair and how many have no current function. If you have notes but no corrections or reviews, there is no question, because no note is lost.

In a project from an earlier PatchTrace version the functions of old notes were not recorded. PatchTrace looks them up in the project's stored history. If they are not there, the note says **function not recorded**.

A bookmark on evidence is about one function, and two findings can cite the same evidence for different pairs. The desktop records which finding you selected. An earlier version did not, and [`patchtrace review note`](80-cli-review.md) cannot know it. When the findings differ, the bookmark names its function and says **function pair not recorded**, because PatchTrace does not guess.

## What becomes stale

A correction, correction undo, new comparison, import, or orientation change can make existing interpretations stale. Retained historical evidence must not silently navigate into unrelated current code.

Sources: `README.md,` “Correct matches and record your review”; `docs/specs/ui.md;` `docs/specs/manual-corrections-exchange.md;` `AGENTS.md.`
