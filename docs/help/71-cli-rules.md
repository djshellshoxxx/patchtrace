# `patchtrace rules`

Detection rules are proposed from one accepted changed-function pair, tested against builds you name, and exported only when you ask. Proposing a rule does not accept it. Accepting a rule stores a version. It does not write a file.

```
patchtrace rules probe ...     # check that the rule engine starts here (no project needed)
patchtrace rules propose ...   # propose rules for one accepted changed-function pair; nothing is accepted
patchtrace rules show ...      # show the stored candidates and versions, or one of them
patchtrace rules decide ...    # accept, reject, defer or archive ONE candidate
patchtrace rules test ...      # scan builds with ONE rule version: the grid of matches and expectations
patchtrace rules export ...    # save ONE rule version as a .yar file on this computer; nothing is uploaded
patchtrace rules history ...   # decisions, versions, tests and exports in time order
```

## Propose rules for a pair

1. Accept the changed-function pair in the desktop or with [`patchtrace review`](80-cli-review.md). `patchtrace rank PROJECT --json` lists the `match_id` of each changed function.
2. Close the project in the desktop. A project that is open there is locked.
3. Run `patchtrace rules propose PROJECT --match ID`.

The command reads the two builds of the project and the stored results of capa, FLOSS and Detect It Easy. It does not start a tool, an analysis or a build, and it uses no network. It stores the candidates and changes nothing else.

- A candidate is a draft. A person must read it, decide and test it before it is used. A rule describes a pattern of one build. It does not show that the change fixes a flaw, or that a file is affected by one.
- The change must be material. A current [unified comparison](61-cli-unified.md) can class it so. When it does not, the command stops with exit code 2 and names `--confirm-material`. Use that flag only when you have checked the change yourself. The candidates are then marked `unvetted`.
- The command says which evidence it had. `Strings were not compared; differences in them are unknown` means that a stored FLOSS result is missing or could not be used, not that no string differs. Run [`patchtrace intel-tools`](62-cli-intel-tools.md) and propose again to add it.
- `Bytes are unavailable` means that no byte pattern could be made: for example, the size of the function is not known, or the build is packed. A rule can still come from strings and imports.
- `Not tied to the changed function` means that the rule looks only for strings that can come from any part of the file. A capability in the metadata of the rule does not change that.
- `newer-only in the FLOSS lists` on a string means that FLOSS lists it as a static string, in the encoding that the line names, for the newer build and not for the older one. The older file can still hold the same bytes, for example inside a longer string. `older-only` is the reverse.
- `newer-only in the executable sections` on a byte pattern means that the pattern was found in the code of the newer build and not in that of the older one. Other sections of the older file, for example an embedded file in the resources, are not counted and can hold the same bytes. `older-only` is the reverse.
- `newer-only in the static import table` on an import means that the static import table of the newer build lists it and that of the older one does not. Delay-load imports and imports that are resolved at run time are not read, so the older build can still use that function. An import by ordinal is not matched to the same function imported by name. `older-only` is the reverse.
- `newer-only in the changed function` on a capability means that capa matched it in the changed function of the newer build and not in that of the older one. The older build can have the same capability in another function. `older-only` is the reverse.
- `does not say which functions were evaluated` means that a stored capa result is from an earlier version of PatchTrace. A run with the same capa version and options reuses it from the cache. Run `patchtrace intel-tools run PROJECT --no-cache`, then propose again.
- `PT-RULE-STALE` means that the match belongs to an older analysis or that a build of the project cannot be read. Nothing is stored.

## The other steps

- `decide` with accept needs `--label`.
- A test cell reads `Match`, `No match`, `Timed out`, `Error` or `Not scanned`. A file that could not be read or was too large stays `Not scanned`.
- A match on a local test set does not show general selectivity.
- `test --expect FILE` reads a JSON object: the SHA-256 or the file name of a build, and `hit`, `no-hit` or `unknown`. A SHA-256 decides before a name. Keys that decided nothing are listed in the result.
- `test` reads the regular files directly in the folders of `--series` and `--clean-dir`. It does not follow links or enter subfolders, and says how many such entries it left out.
- `export` stops at findings such as a missing test, an unexpected result of any stored test, a rule you rejected later, or a stored test or decision that cannot be read, until you add `--with-warnings`. The findings are then written into the header of the file.

Desktop equivalent: the [Detection rules panel](28-detection-rules-panel.md). It shows proposed rules, the test grid and saved versions. It copies rule text and goes to the changed function. Decisions are made with `decide`.

Sources: `src/patchtrace/rules/cli.py`, `src/patchtrace/cli_commands/rules.py`, `src/patchtrace/rules/qt_panel.py`, top-level `patchtrace --help`.
