"""RQ-00 receipt contract: valid/invalid fixtures, hostile content, immutability, rerun comparison."""
from __future__ import annotations

import copy
import errno
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.research_qualification import receipt as R  # noqa: E402

H = "a" * 64


def good(**kw):
    base = dict(
        experiment_id="rq00-smoke", scenario_id="synthetic-1", tool_name="unit", status="PASS", exit_code=0,
        stop_reason="completed", patchtrace_sha="b" * 40, executable_sha256=H, older_sha256=H, newer_sha256="c" * 64,
        validations_run=["process_exit_zero"], result_hashes={"out": H}, counters={"functions": 3},
        observed={"started_utc": "2026-11-07T01:00:00.000000Z", "ended_utc": "2026-11-07T01:00:02.500000Z",
                  "duration_s": 2.5},
        artifacts=[{"path": "out/x.json", "sha256": H, "bytes": 10}],
    )
    base.update(kw)
    return R.build_receipt(**base)


def test_valid_receipt_has_no_problems():
    assert R.validate_receipt(good()) == []


def put(document, path, value):
    for key in path[:-1]:
        document = document[key]
    document[path[-1]] = value


@pytest.mark.parametrize("path,values,needle", [
    (("schema_version",), (True, 1.0, 0, "1", None), "schema_version"),
    (("result", "exit_code"), (False, 0.0, "0", [], {}), "result.exit_code"),
    (("patchtrace",), (None, [], "repository", 42), "patchtrace"),
    (("patchtrace", "repo"), (None, False), "patchtrace.repo"),
    (("patchtrace", "ref"), ([], 1), "patchtrace.ref"),
    (("patchtrace", "sha"), (True,), "patchtrace.sha"),
    (("experiment_id",), ("rq00-smoke\n",), "experiment_id"),
    (("scenario_id",), ("synthetic-1\n",), "scenario_id"),
    (("tool", "executable_sha256"), (H + "\n",), "64-char hex"),
    (("inputs", "options_sha256"), (H + "\n",), "64-char hex"),
    (("inputs", "older_sha256"), (H + "\n",), "64-char hex"),
    (("result", "result_hashes", "out"), (H + "\n",), "64-char hex"),
    (("artifacts", 0, "sha256"), (H + "\n",), "64-char hex"),
])
def test_scalars_need_their_exact_type_and_whole_value(tmp_path, path, values, needle):
    for n, value in enumerate(values):
        document = good()
        put(document, path, value)
        assert any(needle in problem for problem in R.validate_receipt(document)), value
        with pytest.raises(R.ReceiptError):
            R.write_receipt(document, tmp_path / "unpublished")
        assert not (tmp_path / "unpublished").exists()
        supplied = tmp_path / f"supplied-{n}.json"
        supplied.write_text(json.dumps(document), encoding="utf-8")
        with pytest.raises(R.ReceiptError):
            R.load_receipt(supplied)


@pytest.mark.parametrize("status,code", [("FAIL", True), ("BLOCKED", 1.0), ("CANCELLED", "130")])
def test_exit_code_type_is_checked_for_every_status(status, code):
    document = good(status=status, exit_code=code, blocked_reasons=["missing tool"] if status == "BLOCKED" else [])
    assert any("result.exit_code" in problem for problem in R.validate_receipt(document))


@pytest.mark.parametrize("status,code", [
    ("PASS", 0), ("FAIL", -9), ("FAIL", None), ("FAIL", 0xFFFFFFFF), ("BLOCKED", None), ("CANCELLED", 130),
])
def test_real_process_exit_values_and_unknown_source_stay_valid(tmp_path, status, code):
    document = good(status=status, exit_code=code, patchtrace_sha=None, patchtrace_ref=None,
                    blocked_reasons=["missing tool"] if status == "BLOCKED" else [])
    assert R.validate_receipt(document) == []
    assert R.load_receipt(R.write_receipt(document, tmp_path)) == document


@pytest.mark.parametrize("timestamp", [
    "0000-01-01T00:00:00Z", "1900-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-04-31T00:00:00Z",
    "2026-12-02T24:00:00Z", "2026-12-02T12:60:00Z", "2026-12-02T12:00:60Z", "2026-12-02T12:00:00Z\n",
    "2026-12-02T12:00:00.\u0661Z",
])
@pytest.mark.parametrize("field", ["started_utc", "ended_utc"])
def test_observed_timestamps_need_real_utc_calendar_values(timestamp, field):
    assert any(f"observed.{field}:" in problem
               for problem in R.validate_receipt(good(observed={field: timestamp})))


@pytest.mark.parametrize("started,ended,reversed_interval", [
    ("0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z", False),
    ("2024-02-29T23:59:59.999999999Z", "2024-03-01T00:00:00Z", False),
    ("2026-12-02T12:00:00.000000Z", "2026-12-02T12:00:00Z", False),
    ("2026-12-02T12:00:00Z", "2026-12-02T12:00:00.000000001Z", False),
    ("2026-12-02T12:00:00.1Z", "2026-12-02T12:00:00.1000Z", False),
    ("2026-12-02T12:00:00.09Z", "2026-12-02T12:00:00.1Z", False),
    ("2026-12-02T12:00:00.000000001Z", "2026-12-02T12:00:00Z", True),
    ("2026-12-02T12:00:00.0000000002Z", "2026-12-02T12:00:00.0000000001Z", True),
])
def test_timestamp_order_uses_every_fractional_digit(started, ended, reversed_interval):
    problems = R.validate_receipt(good(observed={"started_utc": started, "ended_utc": ended}))
    assert problems == (["observed.ended_utc precedes started_utc"] if reversed_interval else [])


@pytest.mark.parametrize("section", ["observed", "runtime", "tool", "fixture", "inputs", "patchtrace"])
@pytest.mark.parametrize("number", [float("nan"), float("inf"), float("-inf")], ids=["nan", "inf", "negative-inf"])
def test_nonfinite_numbers_are_refused_before_any_output(tmp_path, section, number):
    document = good()
    document[section]["metrics"] = {"samples": [{"value": number}]}
    assert any(f"{section}.metrics.samples[0].value" in problem and "finite" in problem
               for problem in R.validate_receipt(document))
    with pytest.raises(R.ReceiptError, match="finite"):
        R.write_receipt(document, tmp_path / "unpublished")
    assert not (tmp_path / "unpublished").exists()


@pytest.mark.parametrize("hidden,needle", [
    (float("nan"), "finite"), ("ghp_" + "A" * 36, "secret-like"), ("/home/analyst/x.bin", "home path"),
], ids=["nan", "secret", "path"])
def test_a_tuple_hides_nothing_from_the_value_checks(tmp_path, hidden, needle):
    """JSON writes a tuple as a list, so a Python producer's tuple needs the same checks."""
    document = good(observed={"metrics": ("fine", [{"pair": (1.5, hidden)}])})
    assert any("observed.metrics[1][0].pair[1]" in problem and needle in problem
               for problem in R.validate_receipt(document))
    with pytest.raises(R.ReceiptError, match=needle):
        R.write_receipt(document, tmp_path / "unpublished")
    assert not (tmp_path / "unpublished").exists()


@pytest.mark.parametrize("value", ["1e999", "-1e999", '{"twice": 1e999, "twice": 1.25}'])
def test_load_refuses_numbers_that_overflow_even_when_a_repeated_key_hides_them(tmp_path, value):
    supplied = tmp_path / "overflow.json"
    supplied.write_text(json.dumps(good(observed={"metrics": "MARKER"})).replace('"MARKER"', value), encoding="utf-8")
    with pytest.raises(R.ReceiptError, match="finite"):
        R.load_receipt(supplied)


def test_finite_floats_and_large_integers_round_trip(tmp_path):
    values = [0.0, -0.0, 1e-320, 1.7976931348623157e308, 10 ** 1000]
    document = good(observed={"duration_s": 1.5, "metrics": values}, counters={"total": 10 ** 1000})
    assert R.load_receipt(R.write_receipt(document, tmp_path)) == document


@pytest.mark.parametrize("mutate,needle", [
    (lambda r: r["result"].update(status="SUCCESS"), "status"),
    (lambda r: r["result"].update(exit_code=1), "PASS requires result.exit_code"),
    (lambda r: r["result"].update(validations_run=[]), "validations_run"),
    (lambda r: r["result"].update(status="BLOCKED", blocked_reasons=[], exit_code=None), "BLOCKED requires"),
    (lambda r: r["result"].update(status="FAIL", stop_reason=""), "stop_reason"),
    (lambda r: r.update(extra=1), "unknown top-level"),
    (lambda r: r["tool"].update(executable_sha256="XYZ"), "64-char hex"),
    (lambda r: r["tool"].update(executable_sha256=None), "result.unverified"),
    (lambda r: r["artifacts"][0].update(path="../escape"), "relative POSIX"),
    (lambda r: r["artifacts"][0].update(path="/abs/x"), "relative POSIX"),
    (lambda r: r["artifacts"][0].update(path="a\\b"), "relative POSIX"),
    (lambda r: r["observed"].update(ended_utc="2026-11-07T00:59:00.000000Z"), "precedes"),
    (lambda r: r["observed"].update(started_utc="yesterday"), "ISO-8601"),
    (lambda r: r["observed"].update(duration_s=-1), "non-negative"),
    (lambda r: r["result"]["counters"].update(bad=True), "integers"),
    (lambda r: r.update(review={"reviewer": "x"}), "review"),
    (lambda r: r.update(experiment_id="../bad"), "experiment_id"),
])
def test_invalid_receipts_are_rejected(mutate, needle):
    r = good()
    mutate(r)
    assert any(needle in p for p in R.validate_receipt(r)), R.validate_receipt(r)


def test_null_hash_is_accepted_only_when_declared_unverified():
    r = good(executable_sha256=None, unverified=["tool.executable_sha256"])
    assert R.validate_receipt(r) == []


@pytest.mark.parametrize("text", [
    "/home/sheldon/work/x.bin", "/Users/sheldon/x", "C:\\Users\\sheldon\\x.pdb", "/root/.ssh/id",
    "ghp_" + "A" * 36, "github_pat_" + "B" * 40, "-----BEGIN RSA PRIVATE KEY-----", "AKIA" + "Z" * 16,
])
def test_paths_and_secrets_never_appear(text):
    r = good(stop_reason=text)
    assert any("absolute or home path" in p or "secret-like" in p for p in R.validate_receipt(r))


def test_urls_are_not_mistaken_for_paths():
    r = good(upstream_url="https://github.com/google/bindiff/tree/main/home/x")
    assert R.validate_receipt(r) == []


def test_write_is_atomic_and_immutable(tmp_path):
    r = good()
    p = R.write_receipt(r, tmp_path)
    assert json.loads(p.read_text())["experiment_id"] == "rq00-smoke"
    assert not [f for f in tmp_path.iterdir() if f.name.startswith(".receipt-")]
    with pytest.raises(R.ReceiptError, match="overwrite"):
        R.write_receipt(r, tmp_path)
    assert R.load_receipt(p) == r


def refuse_cleanup(monkeypatch, failure):
    unlink = os.unlink

    def remove(path, *args, **kwargs):
        if Path(path).name.startswith(".receipt-"):
            raise failure
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", remove)


@pytest.mark.parametrize("failure", [OSError(errno.EIO, "disk"), FileExistsError(errno.EEXIST, "appeared")])
def test_cleanup_failure_does_not_replace_the_publication_error(tmp_path, monkeypatch, failure):
    def fail_link(source, target):
        raise failure

    monkeypatch.setattr(os, "link", fail_link)
    refuse_cleanup(monkeypatch, PermissionError(errno.EACCES, "in use"))
    expected = R.ReceiptError if isinstance(failure, FileExistsError) else OSError
    with pytest.raises(expected) as caught:
        R.write_receipt(good(), tmp_path)
    assert failure in (caught.value, caught.value.__cause__)
    assert "temporary file" in "".join(caught.value.__notes__)


def test_cleanup_failure_after_publication_is_reported_and_keeps_the_receipt(tmp_path, monkeypatch):
    refuse_cleanup(monkeypatch, PermissionError(errno.EACCES, "in use"))
    with pytest.raises(PermissionError):
        R.write_receipt(good(), tmp_path)
    assert R.load_receipt(tmp_path / R.receipt_filename(good())) == good()


def test_invalid_receipt_is_never_written(tmp_path):
    r = good()
    r["result"]["status"] = "NOPE"
    with pytest.raises(R.ReceiptError):
        R.write_receipt(r, tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_load_rejects_nan_and_garbage(tmp_path):
    p = tmp_path / "x.json"
    p.write_text('{"a": NaN}')
    with pytest.raises(R.ReceiptError):
        R.load_receipt(p)
    p.write_text("[]")
    with pytest.raises(R.ReceiptError):
        R.load_receipt(p)


def test_rerun_comparison_ignores_observed_but_catches_deterministic_drift():
    a, b = good(), good()
    b["observed"]["duration_s"] = 99.0
    b["runtime"]["python"] = "0.0.0"
    assert R.compare_receipts(a, b) == []
    assert R.deterministic_digest(a) == R.deterministic_digest(b)
    c = copy.deepcopy(a)
    c["result"]["result_hashes"]["out"] = "d" * 64
    c["result"]["counters"]["functions"] = 4
    assert R.compare_receipts(a, c) == ["result.counters.functions", "result.result_hashes.out"]


def test_env_fingerprint_never_stores_values_and_is_stable():
    env = {"A": "secret-value", "B": "2"}
    fp = R.env_fingerprint(["A", "B"], env)
    assert "secret-value" not in fp and fp == R.env_fingerprint(["B", "A"], env)
    assert fp != R.env_fingerprint(["A", "B"], {"A": "other", "B": "2"})


def test_sha256_file_matches_known_vector(tmp_path):
    p = tmp_path / "abc"
    p.write_bytes(b"abc")
    assert R.sha256_file(p) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
