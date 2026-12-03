# Troubleshooting and FAQ

| Symptom | What to check |
|---|---|
| The executable does not start | Extract the full ZIP and preserve `_internal`; use the Windows x64 package. |
| An input is rejected | Confirm both files are PE AMD64. Renaming a file does not change its format or architecture. |
| Project creation refuses a destination | Choose a new or empty directory. Use **Open** for an existing project. |
| A project is locked | Close it in the other PatchTrace instance. Do not remove a live lock to bypass validation. |
| Dependency diagnosis cannot find Ghidriff | Select the dedicated backend `python.exe` and install Ghidriff in that environment. |
| Ghidra or Java fails | Select the unpacked Ghidra directory, check `java -version` and `JAVA_HOME`, then inspect the job log. A path check alone does not prove compatibility. |
| Comparison fails or times out | Read the retained diagnostic. Check runtime versions and timeout; prior committed results are preserved after a failed attempt. |
| Import is rejected | Use raw Ghidriff JSON for the exact pair and orientation, produced by the inspected compatible contract. |
| No functions are shown | Clear search and category/review filters. An identical comparison can legitimately have no changed functions. |
| Assembly is unavailable | The comparison may not include instruction text. Use decompiled code or metadata; a hash cannot supply assembly. |
| Interpretation is unavailable | Open a project, select match records, and wait for the worker to finish. |
| Provider requests fail | Check endpoint, model, API key, HTTPS/loopback rules, and supported response format. |
| A finding is stale | Its context predates a project change. Review retained historical context or generate a fresh interpretation. |
| A report omits notes or code | Check the export options and selected finding scope, then regenerate the preview. |

For a reproducible issue, include the PatchTrace version, Windows version, configured backend versions, operation, and a sanitized error log. Review project data and source code before attaching files to a public issue.

## Does a score mean the binary is vulnerable?

No. Scores prioritize analyst research. A code difference, matching score, or model finding is not proof of vulnerability, exploitability, or a CVE match.

## Does PatchTrace send binaries to a server?

PatchTrace stores projects locally and does not automatically upload binary inputs. If you choose remote AI interpretation, the displayed code context and prompt are sent to the chosen provider. Other consent-gated network features disclose their requested hosts and URLs before use.

## Is the offline backend ZIP available?

The ZIP installer supports local installation, but an official complete and validated runtime bundle has not yet been produced.
