# Detection rules panel

The **Detection rules** panel shows the proposed rules, the test grid and the saved rule versions for a project. It is a right dock, shown with `Ctrl+Shift+R`. It needs an open project.

The panel is empty until rules are proposed. Accept a changed-function pair in your review, close the project, and run `patchtrace rules propose` for that pair. A proposed rule is a draft. A person must read it and test it before it is used. A rule describes a pattern of one build. It does not show that the change fixes a flaw, or that a file is affected by one.

The panel has three tabs:

- **Proposed rules** lists candidates. Search by name, function or label. Each row shows its decision: `Proposed`, `Accepted`, `Rejected` or `Deferred`.
- **Test grid** shows how each build matched a rule version. Filter by build role, by result, or with **Unexpected results only**.
- **Saved rules** lists the stored rule versions.

In the features of a rule, `Not listed` for a string means that FLOSS does not list it as a static string, in that encoding, for that build. The file can still hold the same bytes, for example inside a longer string.

A byte pattern is counted in the executable sections of each build only. `0 in code` or `Not found in code` does not mean that the file does not hold those bytes: another section can, for example an embedded file in the resources.

`Not in the static import table` for an import means that the table that was read does not list it. Delay-load imports and imports that are resolved at run time are not read, so the build can still use that function. An import by ordinal is not matched to the same function imported by name.

`Not matched in this function` for a capability means that capa did not match it in the changed function of that build. The build can have the same capability in another function.

Buttons: **Copy rule text** copies the exact text of the selected rule. **Open pair** goes to the changed function that the rule came from.

The panel shows stored results. It does not propose, accept or test rules. Those steps belong to the command line:

- `patchtrace rules propose` creates candidates from one accepted changed-function pair. Nothing is accepted. When no current unified result classes the change as material, it stops until you confirm that yourself with `--confirm-material`; those candidates are marked unvetted. It says which evidence was not compared.
- `patchtrace rules decide` accepts, rejects, defers or archives one candidate. Accepting needs `--label` and stores a version. It writes no file.
- `patchtrace rules test` scans builds with one rule version.
- `patchtrace rules export` saves one version as a `.yar` file on your computer. Nothing is uploaded.

Test cells read `Match`, `No match`, `Timed out`, `Error` or `Not scanned`. A file that could not be read or was too large stays `Not scanned`. A match on a local test set does not show general selectivity. An unexpected result needs investigation, not a changed label.

The **Expectation** column reads `Expect match`, `Expect no match` or `No expectation`. For the two builds of the pair it reads `By rule direction` unless you set one: a rule should match the build it describes and not the other one.

`Grid stale: YARA-X version changed` in the **Tested** column means that the newest test of this version ran on another version of the rule engine than this release uses. The counts stay visible. Test the version again before you rely on them. The rule text is not affected.

See [`patchtrace rules`](71-cli-rules.md) for every verb.

Sources: `src/patchtrace/rules/panel.py`, `src/patchtrace/rules/qt_panel.py`, `src/patchtrace/rules/view_model.py`, `src/patchtrace/rules/cli.py`.
