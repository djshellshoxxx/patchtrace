# `patchtrace review`

Review existing records through the same project service used by the desktop:

```console
patchtrace review match PROJECT --match ID --status accepted --json
patchtrace review finding PROJECT --finding ID --status needs-review --conclusion "Check the evidence" --json
patchtrace review note PROJECT --target ID --text "Analyst observation" --json
```

Use `--help` for allowed states and note kinds. A finding conclusion is preserved when omitted; an empty string clears it. Notes must be nonblank and at most 32767 characters. Targets must belong to the project. Service-owned correction and validation records cannot be created through the note command. Input text is data, never executed.

The target can be a piece of evidence. When several interpretations hold that evidence for different function pairs, the command does not know which one you mean. The note then keeps the function of the evidence, but no pair: the desktop and the search say **function pair not recorded**, and after a new result the note is listed without a current function. To keep the pair, bookmark the evidence of the finding in the desktop, or give the ID of the match as target.

Opening a project for these commands does not repair interrupted jobs. Invalid input changes no project state. Exit codes: 0 success; 2 invalid input; 3 storage or lock failure; 5 cancelled. `--json` emits one `enrichment-cli/1` envelope.
