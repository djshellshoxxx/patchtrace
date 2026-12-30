# Bounded source review of strict static findings

Reviewed 2026-12-06. Source base: `/workspace/scratch/11a1d214c789/patchtrace-pr312`. All source paths below are relative to that directory. This memo reviews 24 of the 79 recorded findings: S310 (6), S314 (2), S603 (1), S108 (1), and S105 (14). **The original 79-finding static gate remains blocked.** Source context below is neither a new scanner result nor a security qualification, waiver, exclusion, or exploitability determination.

No source was changed, target program launched, network request made, or filesystem replacement/race probe performed for this review. Existing tests were inspected or identified; none were rerun in this pass while the combined QA candidate was frozen.

## Evidence boundary

- Artifact: `audit_evidence/artifact-15697217050.zip`, SHA-256 `db2cf83f05ca1431eb11d21c516cc55b7267089c58cfffb30b0bbd9b48ad2326`; archive integrity check passed, and static stdout/stderr digests matched their process receipt.
- Recorded GitHub run: `47054660741`, attempt 1, `ubuntu-latest`, `static` profile, `.github/workflows/dependency-security.yml`; scan started 2026-12-03 07:45:44 UTC.
- Artifact source: `1b3e5f03af8bd93563be49f7e865ad18a2be676c`, tree `2d9ea8b98b2730468e65e3471adfdcdab0dc7203`. Reviewed worktree HEAD: `3c85b5f657ec07ad18e195cee0398ca1b03e49ca`, with the same committed tree. The reviewed finding-bearing source files have no working changes; concurrent repairs concern other paths.
- Actual command used isolated Ruff, `--select S --ignore-noqa --no-cache --no-respect-gitignore`, over `src`. It exited 1, with neither timeout nor output truncation. Static stdout SHA-256: `72e8486c0dbfac622aca471a81b245827fdcce1c60bbcf0530db8c5c49b539d9`.
- Complete recorded census: S608 36; S105 14; S110 11; S101 8; S310 6; S314 2; S603 1; S108 1. The other 55 findings are outside this memo.

## S310: six URL construction/opening sites

These findings identify powerful URL APIs. The source provides explicit scheme, destination, consent, or configuration checks around their intended call paths. This observation does not establish universal protection against SSRF, DNS/TLS faults, or every caller misuse.

| Exact finding | Observed admission and redirect boundary | Remaining review contract |
|---|---|---|
| `src/patchtrace/acquisition/transport.py:151` | Default opener rejects non-HTTPS before constructing the request, disables environment proxies and automatic redirects. Higher-level requests validate exact consent membership, HTTPS/443, allowed host and no user information. Download permits one validated HTTPS Azure Blob redirect and rejects a second. | Preserve direct-opener scheme rejection, destination checks, consent membership, one-hop redirect bound and cancellation/size/deadline tests. |
| `src/patchtrace/enrichment/intelligence.py:168` | Default opener requires HTTPS. Request plans are re-derived and checked against consent; each attempted hop validates HTTPS/443 and MSRC/NVD hosts. Automatic redirects/proxies are disabled. A cross-host approved redirect strips the NVD API key. | Preserve plan-integrity and per-hop checks, credential stripping, redirect limit and response bounds. |
| `src/patchtrace/intelligence/csaf/transport.py:113` | Default opener requires HTTPS. Transport validates each attempt against the consent host, allowed path prefixes, HTTPS/443, and rejects query, fragment, user information and unsafe path forms. Automatic redirects/proxies are disabled. | Preserve encoded-path/control/traversal rejection and per-hop admission across every caller. |
| `src/patchtrace/kbcorrelation/sources/inventory_http.py:259` | Opener validates URL kind and GET before dispatch. The custom HTTPS connection requires certificate and hostname verification, rejects proxy tunnels, validates the entire resolved address set as public, then connects to an approved numeric address while retaining TLS hostname verification. Hosts and download/support paths are constrained. | Preserve mixed public/private answer rejection, resolution-to-connect binding, destination/path admission and cancellation/deadline behavior. |
| `src/patchtrace/kev/transport.py:101` | Default opener requires HTTPS; consent is a nonempty subset of fixed feed URLs. Requests require exact membership; redirects must remain on the approved host and are checked and bounded. Automatic redirects/proxies are disabled. | Preserve exact feed consent, per-hop same-host checks and response/deadline bounds. |
| `src/patchtrace/providers.py:126` | Finding is the request constructor. Frozen provider configuration and the public completion method validate endpoints. OpenAI endpoints require HTTPS; Ollama admits only HTTP/HTTPS loopback addresses or localhost. Credentials, query, fragment and whitespace are rejected. Automatic redirects/proxies are disabled; bearer authentication is restricted to OpenAI configuration. | Preserve endpoint revalidation and intentional loopback HTTP support. A user-configured remote HTTPS endpoint still requires the configuration trust contract; HTTPS alone is not destination approval. |

Relevant existing regression files include `tests/test_transport_opener_schemes.py`, `test_acquisition_transport.py`, `test_acquisition_hardening.py`, `test_enrichment_intelligence.py`, `test_kbc_inventory_sources.py`, `test_kev_transport.py`, `test_providers_endpoint.py`, `test_providers_transport.py`, and `test_network_consent_secrets.py` under `tests/`.

## S314: parser boundary merits preserved runtime coverage

Both findings are in `src/patchtrace/pe_overview/manifest.py`: line 156 constructs `ET.XMLParser`, and line 161 calls `ET.fromstring`. Input must be complete and within the manifest byte cap (default 2 MiB). Strict UTF-8/UTF-16 decoding precedes conservative decoded-text rejection of `<!doctype` and `<!entity`; UTF-32 is refused. A custom tree builder rejects doctypes, with an additional doctype handler for the Python parser fallback. Parse errors become warnings, and the root namespace is checked. Outer resource limits constrain manifest count and total bytes.

The API name alone does not demonstrate a DTD/entity bypass. This remains a priority boundary because parser implementation and encoding behavior matter. Keep the existing adversarial encoding/DTD, fallback-parser, inert external-reference, resource-cap and valid-control regressions in `tests/test_pe_manifest.py` and `tests/test_pe_manifest_dtd_boundary.py`. Cancellation/time checks surround individual parsing; this one-shot parse is not itself an interruptible hard wall-clock bound. No new bypass was attempted or established here.

## S603: executable and argument admission still needs caller review

`src/patchtrace/jobs.py:346` launches an argument list with `shell=False`, an absolute executable requirement, NUL checks, explicit working directory/environment, closed stdin, bounded logging/deadline controls, and a new POSIX session. Environment names/values are checked. Windows batch-launch metacharacters are rejected; native Windows launch has its own path. The POSIX implementation requires its supported `waitid` semantics and terminates the process group before reaping.

These controls constrain shell interpretation and child lifecycle. **An absolute executable path and `shell=False` do not establish executable trust or safe tool-specific arguments.** Prioritize a complete caller/admission inventory: direct callers include `backend.py`, `secondary/binexport_run.py`, `buildinfo.py`, and `rules/runner.py` under `src/patchtrace/`; aliases and injected runners also need coverage. Existing child-launch inventory, subprocess, jobs and native Windows launch tests provide starting points. This pass did not execute tools or qualify native behavior.

## S108 and S105: literal context

`src/patchtrace/pilot/store.py:147` contains `f"{keys.RELATIVE_ROOT}/tmp-{secrets.token_hex(8)}"`; `RELATIVE_ROOT` is `intelligence/pilot`. This creates a randomized project-relative staging directory, not a fixed OS-global `/tmp` filename. Project containment goes through the safe-path helper, and `mkdir` uses its default refusal of an existing directory before the write/cleanup block. The detector's substring does not describe the full staging lifecycle. This review makes no parent-substitution or filesystem-race claim. Existing coverage includes `tests/test_pilot_stage_ownership.py` and `tests/test_pilot_store_durability.py`.

| S105 exact locations | Literal role in the inspected source |
|---|---|
| `src/patchtrace/enrichment/signals.py:172,173,242,244,573,574,575` | Parser token comparisons with parentheses/bracket punctuation; seven sites. |
| `src/patchtrace/gui/qt/chips.py:46,85,93` | UI style token `plain`; three sites. |
| `src/patchtrace/gui/qt/theme.py:51` | UI palette token `plain`; one site. |
| `src/patchtrace/rules/contracts.py:152,220` | Hex-byte grammar regex and wildcard token `??`; two sites. |
| `src/patchtrace/unified/ladder/types.py:104` | Ladder pass identifier `P00`; one site. |

These 14 inspected values have grammar, display or pass-identity roles; this inspection did not establish credential content. Renaming symbols merely to evade detection would not be remediation. Any future naming improvement needs a normal clarity rationale and unchanged behavior; no gate exclusion or waiver is proposed.

## Prioritized next work

1. Preserve and review the XML parser and URL admission/redirect contracts against the exact next candidate; run relevant boundary regressions as part of that candidate's authorized validation, including supported runtime/native coverage where required.
2. Complete subprocess executable/argument admission review at callers and retain child ownership, timeout and cancellation guarantees.
3. Review the remaining 55 findings separately, especially the 36 SQL-construction signals; this memo has not assessed them.
4. Reconcile literal-level signals through substantive, reviewable engineering decisions without weakening the strict scanner or counting this contextual memo as a passing gate.

The unresolved receipt parent-substitution/moved-staging blocker is separate and remains unresolved. It was not retried by this review.
