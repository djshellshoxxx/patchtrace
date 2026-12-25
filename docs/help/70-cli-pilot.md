# `patchtrace pilot`

`leads` reads the verified local CISA KEV catalogue, if available. It reports a
CVE as listed (with the date added), not in that snapshot, or unknown when no
readable catalogue is available. This context does not change function order.
The catalogue snapshot is part of the result identity; `why` and `review`
detect changes to it. An older stored result with matching inputs may be reused.

Produces ordered, explained leads for changed function pairs. A lead is a place to look. The order follows explainable rules, not likelihood. A lead does not show that a function contains or fixes any CVE. The command reads stored results and sends nothing.

```
patchtrace pilot leads ...    # compute, store and list the leads of the project
patchtrace pilot why ...      # explain one lead from the stored result
patchtrace pilot review ...   # pin, dismiss or annotate a lead (append only)
```

Useful `leads` options include `--cve`, `--class` (`fit`, `review`, `partial`, `code`, `queue`), `--limit`, `--no-unified`, `--show-dismissed` and `--export`.

`review` appends a decision. It does not delete the lead or rewrite earlier evidence. Dismissing a lead does not mean its code was validated.

Desktop equivalent: the [Leads panel](31-leads-panel.md) (`Ctrl+Shift+L`).

## Continue a retained KB/CVE investigation

After the existing `kb import-pair` or `kb attach` workflow has attached advisory
context to a project, complete its comparison before preparing leads. Eligible
retained advisory cards can supply context for CVEs that no CSAF advisory stored
in the project lists. A CVRF card is used where there is one, else a CSAF card.
The project must retain the original field bindings and source digests; older
bundles without those bindings remain unknown.

```bash
patchtrace pilot leads PROJECT --cve CVE-2024-12345 --json
patchtrace pilot why PROJECT --candidate KEY --cve CVE-2024-12345 --json
patchtrace pilot review PROJECT --candidate KEY --cve CVE-2024-12345 --action note --text "Review rationale"
patchtrace export PROJECT --out report.json --report-version 2 --json
```

Replace `PROJECT`, the CVE and `KEY` with the project path and identifiers from
the returned leads. These commands use retained project evidence and the local
KEV catalogue. They do not fetch advisory sources or run a comparison engine.

CSAF remains authoritative for an overlapping CVE, including negative,
conflicting and withdrawn statements. Repeated vendor text does not add
independent support. Context from a retained card, CVRF or CSAF, has unknown
binary applicability and does not identify a function as a confirmed fix. A
retained CSAF card belongs to the KB search; it is not a CSAF advisory of the
project. The recorded source hashes and field pointers describe the retained
import; raw advisory bytes, upstream freshness and authenticity are not
reverified by this workflow.

### A CVE without a card

A KB search can name a CVE and still have no card for it. If no other advisory
context of the project covers that CVE, it gets no leads. The output then names
it with the reason, and `--cve` for it ends with exit code 4 and the reason.
That is unknown, not a negative result.

| Reason | What it means |
| --- | --- |
| every current fix row found in the documents checked is disputed | Another statement contradicts each fix, for example "not affected" for the same product. |
| a vendor fix row for the selected KB is disputed | The contradiction is about the KB you searched. Another KB can still fix the CVE. |
| no undisputed current fix row was found in the documents checked | The search found no fix with a KB number that it could use. A project from an earlier version also says this when the fix is disputed. |
| no advisory card could be tied to an exact place in a source document | There is a fix row, but no text that can be cited. |
| no document in the requested scope was checked | None of the documents of the search was loaded. Import them, then repeat the search and `kb import-pair`. |
| the retained documents disagree about a vendor fix row | One document states a fix and another says "not affected". |
| the retained CSAF cards disagree | Two KB searches hold different CSAF cards for the CVE. |
| the retained context records no advisory card | The project records nothing more about it. |

"For the selected product" limits a reason to that product. "Not every
requested document was checked" means that a document of the search was not
loaded or could not be read, and it may hold a fix. "Complete document coverage
is not recorded" means that the project does not show whether all of them were.

One line stands for each reason. It names at most three CVEs and counts the
others. `pilot leads --cve CVE-...` gives the reason for any one of them.

If the retained documents disagree about a vendor fix of a CVE that does have
leads, `pilot why` and the exported report say so under the limitations of that
CVE. When the gate of these leads is "applies", the same sentence also stands
above the list and beside the gate in the analysis report. It does not change
the gate, the classes or the order.

### When leads become stale

Stored leads become stale when their checked project revision, pair, run,
advisory context, KEV snapshot or rule identity changes, or the unified result
they used. `why` keeps the historical explanation visible; `review` records the
stale state when appending a decision. The desktop rechecks current evidence
before opening lead locations. Report/2 omits stale leads and names the changed
input as an unknown. Prepare leads again after reviewing changed inputs. A newer
withdrawn, malformed or ambiguous context does not silently restore an older
card.

Sources: `src/patchtrace/pilot/cli.py`, `src/patchtrace/cli_commands/pilot.py`, top-level `patchtrace --help`.
