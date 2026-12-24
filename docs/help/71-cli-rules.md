# `patchtrace rules`

This version cannot propose rules yet: it cannot read the evidence of a match, so `patchtrace rules propose` refuses every pair (exit code 2) and changes nothing. There is nothing to decide, test or export until it can. `patchtrace rules probe` works.

Detection rules are proposed from one accepted changed-function pair, tested against builds you name, and exported only when you ask. Proposing a rule does not accept it. Accepting a rule stores a version. It does not write a file.

```
patchtrace rules probe ...     # check that the rule engine starts here (no project needed)
patchtrace rules propose ...   # propose rules for one accepted changed-function pair (refused in this version)
patchtrace rules show ...      # show the stored candidates and versions, or one of them
patchtrace rules decide ...    # accept, reject, defer or archive ONE candidate
patchtrace rules test ...      # scan builds with ONE rule version: the grid of matches and expectations
patchtrace rules export ...    # save ONE rule version as a .yar file on this computer; nothing is uploaded
patchtrace rules history ...   # decisions, versions, tests and exports in time order
```

- `decide` with accept needs `--label`.
- A test cell reads `Match`, `No match`, `Timed out`, `Error` or `Not scanned`. A file that could not be read or was too large stays `Not scanned`.
- A match on a local test set does not show general selectivity.
- `test --expect FILE` reads a JSON object: the SHA-256 or the file name of a build, and `hit`, `no-hit` or `unknown`. A SHA-256 decides before a name. Keys that decided nothing are listed in the result.
- `test` reads the regular files directly in the folders of `--series` and `--clean-dir`. It does not follow links or enter subfolders, and says how many such entries it left out.
- `export` stops at findings such as a missing test, an unexpected result of any stored test, a rule you rejected later, or a stored test or decision that cannot be read, until you add `--with-warnings`. The findings are then written into the header of the file.

Desktop equivalent: the [Detection rules panel](28-detection-rules-panel.md). It shows proposed rules, the test grid and saved versions. It copies rule text and goes to the changed function. Decisions are made with `decide`.

Sources: `src/patchtrace/rules/cli.py`, `src/patchtrace/cli_commands/rules.py`, `src/patchtrace/rules/qt_panel.py`, top-level `patchtrace --help`.
