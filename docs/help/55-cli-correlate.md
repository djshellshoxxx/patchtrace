# `patchtrace correlate`

Reranks a project's changed functions with CVE context. The base ranking from [`rank`](53-cli-rank.md) is not changed. Each candidate is ordered against the CVE you name.

```
patchtrace correlate <project> --cve CVE-YYYY-NNNN [--snapshot FILE] [--fetch] [--providers LIST] [--consent-providers LIST] [--api-key-env NAME] [--save-snapshot FILE [--overwrite]] [--run RUN] [--profile NAME|FILE] [--dry-run] [--json]
```

- **Offline (default with `--snapshot`).** `--snapshot FILE` reads a CVE snapshot JSON that you saved earlier. No request is made.
- **Online (`--fetch`).** Retrieves the CVE from the providers. It needs `--consent-providers` with the same list as `--providers`. The default providers are `nvd,msrc`. Without a matching consent list the command does not contact a provider.
- **NVD key.** `--api-key-env` names an environment variable that holds an NVD API key. The key is read from that variable for the request.
- `--save-snapshot FILE` writes the normalized snapshots so that a later run can use `--snapshot`. The file holds only the CVEs that you named with `--cve`. It must be a new file: an existing file with other content is refused and stays as it is, also when it is the file that `--snapshot` read. With `--fetch` this is checked before a provider is asked. `--overwrite` replaces an existing file as a whole; the snapshots of other CVEs in it are then lost. An older PatchTrace release may refuse a file saved by a newer one.

## When the result is partial

The status is `complete` only when every CVE you named has data. It is `partial`, with a warning that names the CVE, when:

- a CVE has no snapshot. The other CVEs are still used, and `missing_cves` in the JSON result lists the ones without data.
- a provider did not answer, or answered without a usable record. What the other requests returned is kept and saved.
- NVD marks the CVE as rejected. The CVE then adds no points, and no function moves because of it.
- the NVD status is not known: the snapshot was saved by an older release, or it holds no NVD data because NVD did not answer or you asked only MSRC. It is then unknown whether the CVE was rejected. Fetch it again from NVD to record the status.
- the snapshot is older than the age limit.

With several snapshots of one CVE, the newest answer of each provider is used. If only some of them show that NVD rejected the CVE, a warning says so. The rejection is used unless an NVD answer that is certainly newer records another status. Fetch the CVE again from NVD to settle it.

CVE context ranks candidates for reading. It does not establish that a function implements the CVE's fix. See [advisory context](51-glossary.md) and [KB and CVE](29-kb-and-cve-investigation-panel.md).

Sources: `src/patchtrace/cli.py` (`correlate` parser, `cmd_correlate`, `_normalize_available`), top-level `patchtrace --help`.
