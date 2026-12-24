# Runbook: Tier W local run (owner machine only)

Tier W scores PatchTrace engines on real Windows binaries. Decision O1 (SPEC-33) keeps everything Microsoft-derived
local: binaries, PDBs, symbol maps, labels, review queues, engine outputs and reports never enter git, CI artifacts or
any upload. This runbook wraps the SPEC-33 s11 subcommands into one command.

## What runs today
Only the offline stages are wired: `catalogue --from-file`, `pairs`, `fetch-plan`, `symbols` (stdlib `msf` producer),
`status` and `guard`. The network stages (`catalogue` without `--from-file`, `resolve`, `fetch`) and `labels`, `audit`,
`review`, `audit-report`, `run` and `evaluate` exit 3 (BLOCKED) with a reason, so the full command below stops at the
first of them. Until they land, use the offline route. All files stay under the corpus root:

1. Save `<name>.json.gz` for at least six families (SPEC-33 s3.1) from Winbindex to a directory outside the
   repository and note the data date Winbindex shows.
2. Import them (one `--from-file` per file; two are shown), build the pairs and list what to download, with
   `PYTHONPATH=src` and `PATCHTRACE_CALIB_ROOT` set as below:
```
python -m tools.calibration.tier_w catalogue --corpus-id tier-w-2026q4 --data-date 2026-10-01 \
  --from-file ntoskrnl.exe.json.gz --from-file ntdll.dll.json.gz
python -m tools.calibration.tier_w pairs --corpus-id tier-w-2026q4
python -m tools.calibration.tier_w fetch-plan --corpus-id tier-w-2026q4
```
   `pairs` lists every imported family that yields no pair as `without_pairs`; `run_local` shows only their number,
   `without_pairs_count`.
3. Store each file from `downloads` at its `path` under the root, then run `fetch-plan` again: a PDB is listed only once
   its binary is stored. A stored PDB that is damaged or belongs to another build is listed again: replace the file.
4. `python -m tools.calibration.tier_w.run_local --corpus-id tier-w-2026q4` without `--consent-hosts` (the network
   stages are then skipped) runs `pairs` and `symbols` and stops at `labels` with exit 3. That is the expected result.
   It always runs `pairs` with the default options and replaces the stored pairs. If you built them with options
   (`--lines`, `--max-adjacent`, `--allow-incomplete`, ...), use `run_local --only symbols,status` instead.
   A stopped run does not reach its guard stage, so finish with
   `python -m tools.calibration.tier_w guard --corpus-id tier-w-2026q4`. An `--only symbols,status` run that is not
   stopped ends with that same guard, so there it is enough that the summary shows the `guard` stage as `ok`. A
   mistyped id exits 1, because then there is no manifest to compare the repository with.

## Prerequisites
- A short directory outside the repository, no dot-prefixed component, for example `D:\ptcal` (Windows) or `/srv/ptcal`.
  Ghidra rejects dotted project paths and Windows paths over about 180 characters.
- Python with the repository installed (`pip install -e .`) and, for the Ghidra run stage, a Python with `pyghidra`/`ghidriff`
  plus a Ghidra installation and Java (see the Windows backend notes in `docs/windows.md`).
- Network access to `winbindex.m417z.com` and `msdl.microsoft.com` for the catalogue, resolve and fetch stages only.
- The SPEC-33 s11 CLI (`python -m tools.calibration.tier_w`). `run_local` exits 3 (BLOCKED) at the first stage that is
  not wired, and names it.

## One command
PowerShell:
```
$env:PATCHTRACE_CALIB_ROOT = 'D:\ptcal'
$env:PYTHONPATH = 'src'
python -m tools.calibration.tier_w.run_local --corpus-id tier-w-2026q4 `
  --consent-hosts winbindex.m417z.com,msdl.microsoft.com `
  --python C:\venvs\ghidra\Scripts\python.exe --ghidra-dir C:\tools\ghidra --timeout 3600
```
bash:
```
PATCHTRACE_CALIB_ROOT=/srv/ptcal PYTHONPATH=src python -m tools.calibration.tier_w.run_local --corpus-id tier-w-2026q4 \
  --consent-hosts winbindex.m417z.com,msdl.microsoft.com --python ~/venvs/ghidra/bin/python --ghidra-dir ~/ghidra
```
Stages run in order: `catalogue`, `resolve`, `pairs`, `fetch`, `symbols`, `labels`, `run`, `evaluate`, `status`, then
the repository guard (`python -m tools.calibration.tier_w guard`), which also compares the repository with the hashes
of this corpus's binaries. Options:
- `--dry-run` validates the environment and lists the stages without running anything.
- `--only run,evaluate` resumes from specific stages (runs resume per pair; completed runs are reused).
- Without `--consent-hosts` the network stages are skipped and say so; any host other than the two above is refused.
- To stop a long `symbols` or `run`, create `<root>/tier-w/CANCEL`.

## What it refuses
CI environments (`CI`, `GITHUB_ACTIONS`, ...), an unset `PATCHTRACE_CALIB_ROOT`, a root inside the git work tree, a dotted
or over-long root, an unknown stage or corpus id, and unknown consent hosts. Child processes get an allow-listed
environment (no tokens or API keys) plus the root.

## What it prints
Aggregate numbers only: per-stage status and exit code, counts, precision/recall and their intervals per condition.
It drops anything that could identify Microsoft data (file names, pair ids, hashes, paths, KB numbers, lineages, tags,
symbol or function names, free-text reasons). Full stage output is written to
`<root>/tier-w/run-local/<corpus-id>/<stage>.log` and a summary to `<root>/tier-w/reports/<corpus-id>.run-local.json`.
Both stay on this machine. Read the reports there; do not paste them into issues, PRs or chat.

## Exit codes
0 ok, 1 partial failure, guard findings or no manifest for the guard to compare with, 2 configuration, consent or input
error, 3 BLOCKED (tool, network or CLI missing), 5 cancelled. Report a non-zero exit with the aggregate output only. A
BLOCKED or failed stage is never evidence of a passing result.

## After the run
1. Confirm the last line says nothing was uploaded and the `guard` stage is `ok`.
2. `git status` must show no new files. If it does, delete them and report the aggregate output only.
3. Record only aggregate numbers (for example, the precision/recall line) in `docs/qa.md`. Do not commit the report files.

## What only the owner's machine can verify
Winbindex and msdl access and rate behaviour, real Microsoft PE/PDB parsing, Ghidra time per family, the symbol-label
error rate, circularity of the export stratum, and the `pyghidra` driver on Windows (SPEC-33 s13).
