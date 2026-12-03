"""Read-only PR385 source preservation audit; no application or test execution.

Compares a working checkout against pinned main and original PR sources. Only
the requested JSON evidence file is written. Git commands read existing objects.
"""

from __future__ import annotations

import argparse
import ast
import collections
import copy
import datetime
import difflib
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

import yaml

PIN = "mergifyio/gha-mergify-ci@2b8ec4bcd7ef231030755a0283008321e878fa4b"
FORK = "(!github.event.pull_request || github.event.pull_request.head.repo.full_name == github.repository)"
CONVERTERS = {
    "python tools/ci/mergify_junit.py --output build/mergify/checks.xml",
    "python tools/ci/mergify_junit.py --output build/mergify/windows-acceptance.xml",
}


class StrictLoader(yaml.SafeLoader):
    """Reject duplicate keys instead of silently choosing a later value."""


def strict_mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in result:
            raise ValueError(f"duplicate YAML key: {key}")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, strict_mapping)


def parse(source):
    return yaml.load(source, Loader=StrictLoader)


def sha256(content):
    return hashlib.sha256(content).hexdigest()


def blob_sha1(content):
    return hashlib.sha1(f"blob {len(content)}\0".encode() + content).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--base", default="fa7d0420538348a512c2c0a00714027250d00f58")
    parser.add_argument("--prior-pr", default="8f76c525d6ab165ca946ff34d9249552c803d276")
    parser.add_argument("--common", default="4be765667ba54c3cb9ed9874c6bc5df061ad8742")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    repo = args.repo.resolve()

    def git(*parts):
        return subprocess.check_output(["git", "-C", str(repo), *parts])

    def source(ref, path):
        return git("show", f"{ref}:{path}").decode()

    def working(path):
        return (repo / path).read_bytes().decode()

    archive = git("archive", "--format=tar", args.base, ".github/workflows")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as bundle:
        before = {
            member.name: bundle.extractfile(member).read().decode()
            for member in bundle.getmembers()
            if member.isfile() and member.name.endswith((".yml", ".yaml"))
        }
    after = {
        str(path.relative_to(repo)): path.read_bytes().decode()
        for path in (repo / ".github/workflows").rglob("*")
        if path.is_file() and path.suffix in {".yml", ".yaml"}
    }
    errors = []
    counts = collections.Counter()
    stable_ids = []
    junit_envs = []
    advisory_uploads = []
    workflow_fingerprints = []

    def check(ok, where, issue):
        if not ok:
            errors.append({"where": where, "issue": issue})

    check(set(before) == set(after), "workflow inventory", "files added or removed")
    for path, raw in before.items():
        if path not in after:
            continue
        original = parse(raw)
        candidate = parse(after[path])
        counts["workflow_files"] += 1
        counts["changed_workflow_files"] += raw != after[path]
        workflow_fingerprints.append({
            "path": path,
            "base_sha256": sha256(raw.encode()),
            "candidate_sha256": sha256(after[path].encode()),
            "base_git_blob_sha1": blob_sha1(raw.encode()),
            "candidate_git_blob_sha1": blob_sha1(after[path].encode()),
        })
        check(
            {key: value for key, value in original.items() if key != "jobs"}
            == {key: value for key, value in candidate.items() if key != "jobs"},
            path, "workflow metadata changed",
        )
        check(set(original["jobs"]) == set(candidate["jobs"]), path, "job identifiers changed")
        for job_id, old_job in original["jobs"].items():
            location = f"{path}:{job_id}"
            new_job = candidate["jobs"][job_id]
            counts["original_jobs"] += 1
            check(
                {key: value for key, value in old_job.items() if key not in {"steps", "permissions"}}
                == {key: value for key, value in new_job.items() if key not in {"steps", "permissions"}},
                location, "original job metadata changed",
            )
            old_steps = old_job.get("steps", [])
            retained = []
            additions = []
            for step in new_job.get("steps", []):
                upload = step.get("uses", "").startswith("mergifyio/")
                convert = step.get("run", "").startswith("python tools/ci/mergify_junit.py ")
                if not (upload or convert):
                    retained.append(copy.deepcopy(step))
                    continue
                additions.append(step)
                counts["added_reporting_steps"] += 1
                guard = step.get("if", "")
                check("(success() || failure())" in guard and FORK in guard, location,
                      "reporting execution or fork guard missing")
                if upload:
                    counts["upload_steps"] += 1
                    check(step["uses"] == PIN, location, "unexpected Mergify action pin")
                    check(set(step.get("with", {})) == {"report_path", "test_step_outcome", "job_name"},
                          location, "unexpected uploader inputs")
                    check("hashFiles(" in guard, location, "report-file guard missing")
                    if "continue-on-error" in step:
                        advisory_uploads.append({"workflow": path, "job": job_id,
                                                 "value": step["continue-on-error"]})
                        check(step["continue-on-error"] == "${{ matrix.advisory }}"
                              and any(old.get("continue-on-error") == step["continue-on-error"]
                                      for old in old_steps),
                              location, "uploader advisory policy lacks original equivalent")
                else:
                    counts["converter_steps"] += 1
                    check(step["run"] in CONVERTERS, location, "unexpected converter command")
            if additions:
                counts["reporting_jobs"] += 1
                expected_permissions = dict(old_job.get("permissions", original.get("permissions", {})))
                expected_permissions.update({"contents": "read", "id-token": "write"})
                check(new_job.get("permissions") == expected_permissions, location,
                      "effective original permissions or scoped OIDC changed")
            else:
                check(new_job.get("permissions") == old_job.get("permissions"), location,
                      "non-reporting job permissions changed")
            check(len(retained) == len(old_steps), location, "original step count changed")
            counts["original_steps"] += len(old_steps)
            for ordinal, (old, new) in enumerate(zip(old_steps, retained), 1):
                step_location = f"{location}:step{ordinal}"
                if "id" not in old and "id" in new:
                    check(isinstance(new["id"], str)
                          and bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", new["id"])),
                          step_location, "invalid stable ID")
                    stable_ids.append({"where": step_location, "id": new.pop("id")})
                if "PYTEST_ADDOPTS" not in old.get("env", {}) and "PYTEST_ADDOPTS" in new.get("env", {}):
                    value = new["env"].pop("PYTEST_ADDOPTS")
                    check(bool(re.fullmatch(r"--junitxml=build/mergify/[A-Za-z0-9_-]+\.xml", value)),
                          step_location, "additional pytest options")
                    check("pytest" in old.get("run", "")
                          or (path == ".github/workflows/qa-windows.yml" and job_id == "qt-gate"
                              and old.get("run", "").startswith("python tools/qt_gate.py ")),
                          step_location, "JUnit env outside known pytest invocation")
                    junit_envs.append({"where": step_location, "value": value})
                    if not new["env"] and "env" not in old:
                        new.pop("env")
                check(old == new, step_location, "original step mapping changed")
            identifiers = [step["id"] for step in new_job.get("steps", []) if "id" in step]
            check(len(identifiers) == len(set(identifiers)), location, "duplicate step IDs")
        check("MERGIFY_TOKEN" not in after[path], path, "MERGIFY_TOKEN present")

    corpus_path = ".github/workflows/corpus-tier-r.yml"
    old_windows = parse(before[corpus_path])["jobs"]["windows-advisory"]
    new_windows = parse(after[corpus_path])["jobs"]["windows-advisory"]
    windows = {}
    for name in ["Restore pinned complete LLVM archive", "Install pinned complete LLVM tools",
                 "Install pinned Windows rizin", "Record the actual Windows toolchain"]:
        windows[name] = (
            next(step for step in old_windows["steps"] if step.get("name") == name)
            == next(step for step in new_windows["steps"] if step.get("name") == name)
        )
    old_artifacts = [step for step in old_windows["steps"]
                     if step.get("uses", "").startswith("actions/upload-artifact@")]
    new_artifacts = [step for step in new_windows["steps"]
                     if step.get("uses", "").startswith("actions/upload-artifact@")]
    windows["artifact_mapping_identical"] = old_artifacts == new_artifacts
    windows["toolchain_artifact_retained"] = (len(new_artifacts) == 1
                                              and "windows-toolchain.json" in new_artifacts[0]["with"]["path"])
    windows["environment_identical"] = old_windows["env"] == new_windows["env"]
    check(all(windows.values()), "windows-advisory", "current-main provisioning preservation failed")
    counts["corpus_run_scalars"] = sum("run" in step for job in parse(after[corpus_path])["jobs"].values()
                                       for step in job.get("steps", []))
    counts["added_stable_ids"] = len(stable_ids)
    counts["added_junit_envs"] = len(junit_envs)

    overlap_checks = {}
    overlap_fingerprints = []
    for path in ["docs/modules.md", "docs/qa.md", "tasks/todo.md", "tests/test_tier_r_shard.py",
                 "tests/test_codex5_command_audit_20261121.py"]:
        base_text, prior_text, common_text, candidate_text = (
            source(args.base, path), source(args.prior_pr, path), source(args.common, path), working(path)
        )
        overlap_fingerprints.append({"path": path, "base_sha256": sha256(base_text.encode()),
                                     "prior_pr_sha256": sha256(prior_text.encode()),
                                     "common_sha256": sha256(common_text.encode()),
                                     "candidate_sha256": sha256(candidate_text.encode())})
        if path == "tests/test_tier_r_shard.py":
            line = f"    '{PIN}',\n"
            checks = {"exact_pin_added_once": candidate_text.count(line) == 1,
                      "otherwise_byte_identical_to_current_main": candidate_text.replace(line, "", 1) == base_text}
        elif path == "docs/modules.md":
            prior_additions = [line for op, _, _, start, stop in difflib.SequenceMatcher(
                a=common_text.splitlines(keepends=True), b=prior_text.splitlines(keepends=True),
                autojunk=False).get_opcodes() if op == "insert"
                for line in prior_text.splitlines(keepends=True)[start:stop]]
            added = "".join(prior_additions)
            checks = {"prior_addition_is_single_module_row": len(prior_additions) == 1
                      and "tools/ci/mergify_junit.py" in added,
                      "module_row_retained_once": candidate_text.count(added) == 1,
                      "otherwise_byte_identical_to_current_main": candidate_text.replace(added, "", 1) == base_text,
                      "main_creation_checkpoint_row_retained": "| creation checkpoints | input_readers.py |" in candidate_text}
        elif path in {"docs/qa.md", "tasks/todo.md"}:
            is_prefix_only = prior_text.endswith(common_text)
            prior_block = prior_text[:-len(common_text)] if is_prefix_only else ""
            stripped = candidate_text.replace(prior_block, "", 1) if prior_block else candidate_text
            opcodes = difflib.SequenceMatcher(a=base_text.splitlines(keepends=True),
                                              b=stripped.splitlines(keepends=True), autojunk=False).get_opcodes()
            checks = {"prior_change_was_prefix_only": is_prefix_only,
                      "historical_mergify_block_retained_once": bool(prior_block) and candidate_text.count(prior_block) == 1,
                      "all_main_text_retained_in_order": all(op in {"equal", "insert"} for op, *_ in opcodes)}
            checks["additional_record_inserted_lines"] = sum(stop - start for op, _, _, start, stop in opcodes
                                                             if op == "insert")
        else:
            expected = prior_text.replace('"corpus-tier-r.yml": (22, 6, 6)', '"corpus-tier-r.yml": (25, 6, 6)', 1)
            comment = "    # Tier R also retains main's three Windows provisioning/toolchain commands.\n"
            checks = {"only_prior_source_change_is_reviewed_census_and_comment": candidate_text.replace(comment, "", 1) == expected,
                      "explanatory_comment_retained_once": candidate_text.count(comment) == 1}
            tree = ast.parse(candidate_text)
            function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                            and node.name == "test_actual_workflow_scan_matches_reviewed_source_census")
            assignment = next(node for node in function.body if isinstance(node, ast.Assign)
                              and any(isinstance(target, ast.Name) and target.id == "expected" for target in node.targets))
            census = ast.literal_eval(assignment.value)
            checks["frozen_corpus_census"] = list(census["corpus-tier-r.yml"])
            checks["all_21_frozen_run_counts_match_parsed_workflows"] = all(
                census[Path(file_path).name][0] == sum("run" in step for job in parse(text)["jobs"].values()
                                                     for step in job.get("steps", []))
                for file_path, text in after.items()
            )
        overlap_checks[path] = checks
        check(all(value for value in checks.values() if isinstance(value, bool)), path, "overlap preservation failed")

    invariants = {
        "codex_workflow_byte_identical_to_main": before[".github/workflows/codex-cloud.yml"] == after[".github/workflows/codex-cloud.yml"],
        "qt_pytest_wrapper_byte_identical_to_main": source(args.base, "tools/qt_gate.py") == working("tools/qt_gate.py"),
        "report_converter_byte_identical_to_prior_pr": source(args.prior_pr, "tools/ci/mergify_junit.py") == working("tools/ci/mergify_junit.py"),
        "reporting_contract_byte_identical_to_prior_pr": source(args.prior_pr, "docs/specs/mergify-check-reporting.md") == working("docs/specs/mergify-check-reporting.md"),
    }
    check(all(invariants.values()), "scope invariants", "unapproved contract or helper changes")
    workflow_bytes = b"".join(path.encode() + b"\0" + after[path].encode() + b"\0" for path in sorted(after))
    result = {
        "audit": "PR385 independent source preservation; no tests executed",
        "observed_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "repository": str(repo), "baseline_main": args.base, "prior_pr": args.prior_pr,
        "common_ancestor": args.common,
        "working_tree_parent_head": git("rev-parse", "HEAD").decode().strip(),
        "workflow_source_sha256": sha256(workflow_bytes),
        "fingerprint_encoding": "sha256 of sorted workflow path UTF-8, NUL, complete raw UTF-8 source, NUL",
        "audit_script_sha256": sha256(Path(__file__).read_bytes()),
        "python_version": sys.version, "pyyaml_version": yaml.__version__,
        "counts": dict(counts), "windows_preservation": windows,
        "invariants": invariants, "overlap_preservation": overlap_checks,
        "advisory_uploads": advisory_uploads, "added_stable_ids": stable_ids,
        "added_junit_envs": junit_envs, "workflow_fingerprints": workflow_fingerprints,
        "overlap_fingerprints": overlap_fingerprints, "errors": errors,
        "status": "PASS" if not errors else "FAIL",
        "limits": ["This is a source audit, not test execution or live compatibility evidence.",
                   "The Codex per-invocation reporting hold remains unresolved.",
                   "Current-source hosted CI and actual upload receipts remain separate gates."]}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"status": result["status"], "output": str(args.output),
                      "workflow_source_sha256": result["workflow_source_sha256"],
                      "counts": result["counts"], "overlap_preservation": overlap_checks,
                      "invariants": invariants, "errors": errors}, indent=2))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
