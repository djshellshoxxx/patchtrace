# Independent review — H7 native acceptance implementation

**Disposition: approve this bounded acceptance implementation for publication and hosted qualification. No blocking correctness or test-weakening finding. Native and package acceptance remain unverified until the exact composed candidate completes its required hosted jobs.**

| Identity | Reviewed value |
| --- | --- |
| Acceptance commit | `de2be1b50edcb183ee839987defabae69fb1a4a1` |
| Acceptance tree | `39f61d21837b17799fc364b1b745e910e07ec8c3` |
| Sole parent | `665b4c80f20b1993ed3fc9d29747dbd6fd543bfa` |
| Composed root commit checked | `7bd6d013ddb3e28d6e4b78b6cb8a055e04bae4a9` |
| Composed root tree | `dd777c7a8b581bf2a35a93f33d60c036d015349d` |

Scope: `.github/workflows/live-backend.yml`, `tools/live_child_env_check.py`, `tests/test_live_child_env_check.py`, `tests/test_live_child_env_workflow.py`, and the new `docs/modules.md` row. All five files are byte-identical in the composed root. A committed-tree comparison also found no difference between acceptance and root under `src`, `tests`, `tools`, `.github`, and `docs/modules.md`. The acceptance checkout remained clean. Root-owned documentation/evidence additions were in progress and are outside this approval.

## Standards

**No blocking finding.** The helper is indexed, limited to CI acceptance, and uses the existing backend environment wrapper and process supervisor. The helper's entry point constructs `BackendConfig` without an explicit restriction argument, so a regressed default cannot silently pass.

The independent launch-name list drops ambient credential and injection variables before seeding fixed authored sentinels. Positive and restricted children execute only inline Python. Receipts contain presence/equality booleans, platform and process identifiers; failure handling does not retain raw child output or arbitrary exception messages. The output is created exclusively before any child starts. No project schema, product runtime logic, target execution, live-unified workflow, or unrelated integration is changed.

## Specification and workflow integration

**No blocking implementation finding.** The five existing Windows variants, matrix fields and original steps are preserved in order; only the diagnostic upload path gains the new receipt. Three Windows steps add the sentinel check, fixture hashing and fixture publication after the successful raw-cache check. Existing seeded-store and reproduction behavior remains intact.

The Linux matrix requires the Windows matrix and covers clean analysis and raw-cache reuse. It downloads the source-SHA-named fixture artifact without cross-run or cross-repository overrides and verifies the two DLL hashes before analysis. The Windows compiler produces the existing authored `read_item` fixtures; neither platform executes those DLLs. Both platforms retain the same pinned Ghidra archive, Java and Ghidriff configuration. Linux verifies the archive digest before removing the extracted tree or extracting anew.

The sentinel gate exercises the real default `_environment` builder and real Python children. It proves both that the positive child received the authored values and that the restricted child omitted them while retaining required launch settings. Native Ghidriff compatibility is established by the separate clean/cache jobs, not by the sentinel helper or YAML tests. There is no new job or step bypass via `continue-on-error`.

## Independent checks actually performed

Nine bounded control groups passed, recorded in `independent-controls.json`:

1. Exact five-file change scope, isolated backend import binding and composed-root byte identity.
2. Structural preservation of all original Windows matrix fields and steps.
3. Required Linux matrix dependency and source-named fixture download without override fields.
4. `bash -n` on the exact new Linux archive-installation scalar.
5. The actual isolated CLI with an entirely authored parent environment: passed receipt, inherited authored JDK settings observed, and no ambient or sentinel values serialized.
6. A repeated CLI invocation refused to overwrite its existing receipt.
7. An induced `NVD_API_KEY` leak failed based on actual child observation while its positive control remained successful.
8. A structurally complete observation containing integer values instead of booleans was refused.
9. The exact Linux checksum command accepted an ASCII/CRLF manifest in the Windows producer's format, then rejected changed inert fixture bytes.

The dynamic controls launched **four actual authored probe children**. They did not execute Ghidra, Java, analyzed binaries or Windows code. The review used `/workspace/scratch/56b664df01ac/patchtrace-env-acceptance-venv/bin/python -I`, verified to import this checkout's backend and jobs modules. No broad suite was duplicated.

The author separately reported **82 passed / 10 existing PowerShell-unavailable skips** for the focused six-module selection, plus full Ruff and whitespace success. These are author-reported results, not independently rerun counts. They do not establish Windows or native Ghidriff compatibility.

## Remaining gates

Publish the composed candidate and bind the resulting workflow run and artifact identities to its actual source. All five Windows outcomes, both Linux outcomes, native raw-cache receipts, and the authored sentinel receipts must pass. Full hosted QA and exact-source package qualification remain separate requirements. A missing, skipped, failed or cancelled native job is not a successful gate. This review does not authorize a release or substitute static workflow inspection for hosted execution.

Reproduction: run `independent_controls.py` with the verified interpreter in a fresh review-output directory (the CLI receipt is intentionally create-only). `cli-pass.json` and `injected-leak-failed.json` retain the actual positive and induced-failure observations.

**Standards: 0 blocking findings. Specification implementation: 0 blocking findings. Source approved; hosted qualification pending.**
