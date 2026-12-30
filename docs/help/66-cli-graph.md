# `patchtrace graph`

A call-graph explorer over the call lists stored in a project. It is read-only. Static call lists can be incomplete, so a missing edge does not prove that a function cannot be reached.

```
patchtrace graph neighbours ...   # callers and callees around one function
patchtrace graph delta ...        # callee changes of modified pairs
patchtrace graph leads ...        # ordinal graph signals per changed function
patchtrace graph paths ...        # observed call paths over the stored call lists
patchtrace graph export ...       # write one match neighbourhood as DOT or JSON
patchtrace graph series ...       # how a function neighbourhood changes across a series
```

Read the direction of each edge: a caller calls the function, and a callee is called by it. Do not infer call counts, execution order or runtime coverage from a static list.

Call lists hold names, not addresses. When several functions can have one name and the lists do not say which one is called, the output marks the name with `(ambiguous name)`, and `graph delta` reports the call as `cannot-determine`. `graph delta` compares each name once, also when several functions of that name are called, so it never marks a pair as `renumber-only` or `hub-only` when the stored data show that one of its callee names can mean several functions. Without the raw Ghidriff matches the stored data cannot show that; then every callee name counts as such a name, except imports and default `FUN_` names.

`graph paths` lists the shortest observed paths first: at most 5 (`--max-paths` sets a smaller number), and none of more than 12 calls. When more paths of at most 12 calls exist, the first line says `more exist`; longer paths beside a listed one are not mentioned. When the shortest observed path has more than 12 calls, the answer gives its length, lists no path and is partial (exit 3). The calls of functions with an ambiguous name are not followed, and the answer says for how many functions with stored lists that holds. `Not found` is not proof that no path exists.

Desktop equivalent: the [Calls panel](24-call-graph-panel.md).

Sources: `src/patchtrace/callgraph/cli.py`, `src/patchtrace/cli_commands/graph.py`, top-level `patchtrace --help`.
