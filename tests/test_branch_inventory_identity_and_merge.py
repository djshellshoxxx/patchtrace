"""Exact-tip policy and merge-only evidence using synthetic Git histories."""
from __future__ import annotations

import csv
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "branch_inventory.py"
REPOSITORY = "djshellshoxxx/patchtrace"
COLUMNS = ["branch", "tip_sha", "pr", "last_commit", "category", "delete_safe", "note"]


class Graph:
    def __init__(self, repo):
        self.repo = repo
        self.git("init", "-q", "--initial-branch=main")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Synthetic fixture")
        self.git("config", "core.autocrlf", "false")
        self.base = self.commit("base", b"base\n")
        self.old = self.commit("old", b"old\n")
        self.git("checkout", "-q", "--detach", self.base)
        self.tip = self.commit("new", b"new\n")

    def git(self, *args, input=None):
        return subprocess.run(
            ["git", "-C", str(self.repo), *args], input=input, text=True,
            check=True, capture_output=True, timeout=15,
        ).stdout.strip()

    def commit(self, name, value):
        (self.repo / "content.txt").write_bytes(value)
        self.git("add", "content.txt")
        self.git("commit", "-qm", name)
        return self.git("rev-parse", "HEAD")

    def pull(self, number, head, branch="topic", state="closed"):
        return {"number": number, "state": state, "head": {
            "ref": branch, "sha": head, "repo": {"full_name": REPOSITORY},
        }, "base": {"sha": self.base}}

    def cli(self, pulls, *, branch="topic", tip=None, candidate=None, bad=None):
        snapshot = self.repo / "refs.tsv"
        snapshot.write_text(f"branch\ttip_sha\n{branch}\t{tip or self.tip}\n", encoding="utf-8")
        metadata = self.repo / "pulls.json"
        metadata.write_text(bad if bad is not None else json.dumps(pulls), encoding="utf-8")
        output = self.repo / "out.tsv"
        output.write_bytes(b"prior evidence\n")
        result = subprocess.run([
            sys.executable, "-I", str(TOOL), "--repo", str(self.repo), "--main", self.base,
            "--candidate", candidate or self.base, "--pulls-json", str(metadata),
            "--refs-tsv", str(snapshot), "--output", str(output),
        ], capture_output=True, text=True, timeout=30)
        if bad is not None:
            assert result.returncode == 2, result.stderr
            assert output.read_bytes() == b"prior evidence\n"
            return None
        assert result.returncode == 0, result.stderr
        with output.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            assert reader.fieldnames == COLUMNS
            row, = reader
        assert row["delete_safe"] == "no"
        return row, json.loads(row["note"])

    def merge_object(self, tree, *parents, message):
        return self.git("commit-tree", tree, *[item for parent in parents for item in ("-p", parent)],
                        input=message + "\n")

    def tree_with(self, files):
        self.git("checkout", "-q", "--detach", self.base)
        for name, data in files.items():
            (self.repo / name).write_bytes(data)
        self.git("add", "-A")
        tree = self.git("write-tree")
        self.git("reset", "--hard", "-q", self.base)
        return tree


@pytest.fixture
def graph(tmp_path):
    return Graph(tmp_path)


@pytest.mark.parametrize("number,state", [(61, "closed"), (144, "open"), (179, "closed")])
def test_stale_pr_policy_does_not_follow_reused_name(graph, number, state):
    row, detail = graph.cli([graph.pull(number, graph.old, state=state)])
    assert row["pr"] == str(number)
    assert not detail["pull_requests"][0]["head_matches_tip"]
    assert row["category"] == "unresolved"


@pytest.mark.parametrize("number,expected", [
    (61, "experimental-deferred"), (144, "partial-recovery-required"),
    (179, "research-tools-review-required"),
])
def test_exact_head_policy_preserved(graph, number, expected):
    row, detail = graph.cli([graph.pull(number, graph.tip)])
    assert detail["pull_requests"][0]["head_matches_tip"]
    assert row["category"] == expected


def test_stale_ancestor_policy_does_not_follow_new_tip(graph):
    row, detail = graph.cli([graph.pull(144, graph.base, state="open")])
    assert row["category"] == "unresolved"
    assert detail["pull_requests"][0]["head"] == graph.base


def test_mixed_pr_history_preserves_exact_head_policy(graph):
    row, detail = graph.cli([graph.pull(144, graph.old), graph.pull(61, graph.tip)])
    assert row["pr"] == "61,144"
    assert row["category"] == "experimental-deferred"
    assert [entry["head_matches_tip"] for entry in detail["pull_requests"]] == [True, False]


def test_explicit_branch_policy_preserved(graph):
    row, _ = graph.cli([], branch="automation/topic")
    assert row["category"] == "experimental-deferred"


@pytest.mark.parametrize("matching", [False, True])
def test_retained_stack_requires_exact_head_policy(graph, matching):
    pulls = [graph.pull(139, graph.tip if matching else graph.old),
             graph.pull(168, graph.tip, "survivor", "open")]
    row, detail = graph.cli(pulls)
    if matching:
        assert row["category"] == "contained-in-retained-unmerged-branch"
        assert detail["retained_unmerged_stack"]["pr"] == 168
    else:
        assert row["category"] == "unresolved"
        assert "retained_unmerged_stack" not in detail


def test_ancestor_precedence_preserved(graph):
    row, detail = graph.cli([graph.pull(61, graph.base)], tip=graph.base)
    assert row["category"] == "already-integrated"
    assert "candidate_tip_tree_equal" not in detail


def test_bad_json_preserves_output(graph):
    graph.cli([], bad='[{"number":1,"number":2}]')


@pytest.mark.parametrize("equal_trees", [False, True])
def test_independent_merge_resolutions_preserve_semantic_review(graph, equal_trees):
    old_tree = graph.git("rev-parse", graph.old + "^{tree}")
    new_tree = graph.git("rev-parse", graph.tip + "^{tree}")
    candidate = graph.merge_object(old_tree, graph.old, graph.tip, message="candidate resolution")
    donor = graph.merge_object(old_tree if equal_trees else new_tree, graph.tip, graph.old,
                               message="donor resolution")
    row, detail = graph.cli([], tip=donor, candidate=candidate)
    assert row["category"] == "patch-equivalent-review-required"
    assert detail["candidate_unmatched_nonmerge"] == []
    assert set(detail["candidate_merge_bases"]) == {graph.old, graph.tip}
    assert detail["candidate_unique_merge_commits"] == [donor]
    assert detail["candidate_tip_tree_equal"] is equal_trees
    assert detail["candidate_tip_diff_files"] == ([] if equal_trees else ["content.txt"])


def test_merge_path_evidence_ignores_rename_config(graph):
    candidate_tree = graph.tree_with({"old.txt": b"same bytes\n"})
    donor_tree = graph.tree_with({"new.txt": b"same bytes\n"})
    candidate = graph.merge_object(candidate_tree, graph.old, graph.tip, message="candidate resolution")
    donor = graph.merge_object(donor_tree, graph.tip, graph.old, message="donor resolution")
    for setting in ("true", "false"):
        graph.git("config", "diff.renames", setting)
        row, detail = graph.cli([], tip=donor, candidate=candidate)
        assert row["category"] == "patch-equivalent-review-required"
        assert detail["candidate_tip_diff_files"] == ["new.txt", "old.txt"]
        assert "new.txt" in detail["candidate_net_diff_files"]
        assert row["delete_safe"] == "no"


@pytest.mark.skipif(os.name == "nt", reason="POSIX control/newline filenames required")
def test_merge_path_evidence_preserves_control_characters(graph):
    candidate_tree = graph.tree_with({"old.txt": b"rename content\n", "left": b"move content\n"})
    donor_tree = graph.tree_with({"new.txt": b"rename content\n", "left\rname": b"move content\n",
                                  "line\nname": b"newline\n", "snow-雪.txt": b"unicode\n"})
    candidate = graph.merge_object(candidate_tree, graph.old, graph.tip, message="candidate resolution")
    donor = graph.merge_object(donor_tree, graph.tip, graph.old, message="donor resolution")
    expected_tip = sorted(["old.txt", "left", "new.txt", "left\rname", "line\nname", "snow-雪.txt"])
    expected_net = sorted(["new.txt", "left\rname", "line\nname", "snow-雪.txt"])
    net_by_setting = []
    for setting in ("true", "false"):
        graph.git("config", "diff.renames", setting)
        row, detail = graph.cli([], tip=donor, candidate=candidate)
        assert row["category"] == "patch-equivalent-review-required"
        assert detail["candidate_tip_diff_files"] == expected_tip
        assert set(expected_net).issubset(detail["candidate_net_diff_files"])
        net_by_setting.append(detail["candidate_net_diff_files"])
        assert row["delete_safe"] == "no"
    assert net_by_setting[0] == net_by_setting[1]


@pytest.mark.skipif(os.name == "nt", reason="POSIX raw filename bytes required")
def test_non_utf8_git_path_is_lossless_in_json_note(graph):
    invalid = os.fsdecode(b"invalid-\xff.txt")
    donor_tree = graph.tree_with({invalid: b"raw bytes\n"})
    candidate_tree = graph.tree_with({})
    candidate = graph.merge_object(candidate_tree, graph.old, graph.tip, message="candidate resolution")
    donor = graph.merge_object(donor_tree, graph.tip, graph.old, message="donor resolution")
    row, detail = graph.cli([], tip=donor, candidate=candidate)
    assert detail["candidate_tip_diff_files"] == [invalid]
    assert invalid in detail["candidate_net_diff_files"]
    assert os.fsencode(detail["candidate_tip_diff_files"][0]) == b"invalid-\xff.txt"
    assert "\\udcff" in row["note"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX carriage-return filename required")
def test_unmatched_patch_path_keeps_carriage_return(graph):
    graph.git("checkout", "-q", "--detach", graph.tip)
    (graph.repo / "patch\rname").write_bytes(b"change\n")
    graph.git("add", "-A")
    graph.git("commit", "-qm", "patch with carriage return")
    tip = graph.git("rev-parse", "HEAD")
    row, detail = graph.cli([], tip=tip)
    assert row["category"] == "unresolved"
    assert "patch\rname" in detail["unmatched_patch_files"]
    assert "patch\nname" not in detail["unmatched_patch_files"]
    assert "patch\rname" in detail["candidate_net_diff_files"]
