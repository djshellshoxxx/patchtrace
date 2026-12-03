"""RQ-00 receipt contract: valid/invalid fixtures, hostile content, immutability, rerun comparison."""
from __future__ import annotations

import copy
import errno
import json
import os
import sys
from pathlib import Path
from traceback import extract_tb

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


@pytest.mark.parametrize("version", [True, False, 1.0, 0, "1", None])
def test_schema_version_requires_an_integer(version):
    document = good()
    document["schema_version"] = version
    assert any("schema_version" in problem for problem in R.validate_receipt(document))


@pytest.mark.parametrize("field", ["experiment_id", "scenario_id"])
def test_slug_requires_the_entire_canonical_value(field):
    document = good()
    document[field] += "\n"
    assert any(f"{field}:" in problem for problem in R.validate_receipt(document))


@pytest.mark.parametrize("path", [
    ("tool", "executable_sha256"), ("inputs", "options_sha256"),
    ("inputs", "older_sha256"), ("inputs", "newer_sha256"),
    ("result", "result_hashes", "out"), ("artifacts", 0, "sha256"),
])
def test_hash_requires_the_entire_canonical_value(path):
    document = good()
    target = document
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] += "\n"
    assert any("64-char hex" in problem for problem in R.validate_receipt(document))


def test_canonical_slug_and_hash_boundaries_remain_accepted():
    document = good(experiment_id="A" + "x._-" * 15 + "x_9", scenario_id="9", executable_sha256="0123456789abcdef" * 4)
    assert len(document["experiment_id"]) == 64
    assert R.validate_receipt(document) == []


@pytest.mark.parametrize("status", ["PASS", "FAIL", "BLOCKED", "CANCELLED"])
@pytest.mark.parametrize("code", [False, True, 0.0, -9.0, "0", [], {}])
def test_exit_code_requires_an_integer_or_null(status, code):
    document = good(status=status, exit_code=code, blocked_reasons=["missing tool"] if status == "BLOCKED" else [])
    assert any("result.exit_code" in problem for problem in R.validate_receipt(document))


@pytest.mark.parametrize("status,code", [
    ("PASS", 0), ("FAIL", -9), ("FAIL", None), ("FAIL", 0xFFFFFFFF),
    ("BLOCKED", None), ("CANCELLED", 130),
])
def test_real_process_exit_values_remain_valid(status, code):
    document = good(status=status, exit_code=code, blocked_reasons=["missing tool"] if status == "BLOCKED" else [])
    assert R.validate_receipt(document) == []


@pytest.mark.parametrize("source", [None, [], "repository", False, 42])
def test_patchtrace_source_must_be_an_object(source):
    document = good()
    document["patchtrace"] = source
    assert any("patchtrace" in problem for problem in R.validate_receipt(document))


@pytest.mark.parametrize("field,value", [("repo", None), ("repo", False), ("ref", []), ("sha", True)])
def test_declared_source_fields_have_their_documented_types(field, value):
    document = good()
    document["patchtrace"][field] = value
    assert any(f"patchtrace.{field}" in problem for problem in R.validate_receipt(document))


def test_unknown_source_identity_remains_writable_and_readable(tmp_path):
    document = good(patchtrace_sha=None, patchtrace_ref=None)
    assert R.validate_receipt(document) == []
    path = R.write_receipt(document, tmp_path)
    assert R.load_receipt(path) == document
    assert len(R.receipt_key(document)) == 16


@pytest.mark.parametrize("timestamp", [
    "0000-01-01T00:00:00Z", "1900-02-29T00:00:00Z", "2026-02-29T00:00:00Z",
    "2026-00-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-04-31T00:00:00Z",
    "2026-12-02T24:00:00Z", "2026-12-02T12:60:00Z", "2026-12-02T12:00:60Z",
    "2026-12-02T12:00:00Z\n", "2026-12-02T12:00:00.\u0661Z",
])
@pytest.mark.parametrize("field", ["started_utc", "ended_utc"])
def test_observed_timestamps_require_real_utc_calendar_values(timestamp, field):
    document = good(observed={field: timestamp})
    assert any(f"observed.{field}:" in problem for problem in R.validate_receipt(document))


@pytest.mark.parametrize("timestamp", [
    "0001-01-01T00:00:00Z", "2000-02-29T23:59:59.123456789123456789Z",
    "2024-02-29T12:00:00.0000000000Z", "9999-12-31T23:59:59Z",
])
def test_valid_calendar_boundaries_remain_accepted(timestamp):
    assert R.validate_receipt(good(observed={"started_utc": timestamp, "ended_utc": timestamp})) == []


@pytest.mark.parametrize("started,ended,reversed_interval", [
    ("2026-12-02T12:00:00Z", "2026-12-02T12:00:00.000000Z", False),
    ("2026-12-02T12:00:00.000000Z", "2026-12-02T12:00:00Z", False),
    ("2026-12-02T12:00:00.1Z", "2026-12-02T12:00:00.100000000000000Z", False),
    ("2026-12-02T12:00:00Z", "2026-12-02T12:00:00.000000001Z", False),
    ("2026-12-02T12:00:00.000000001Z", "2026-12-02T12:00:00Z", True),
    ("2026-12-02T12:00:00.0000002Z", "2026-12-02T12:00:00.0000001Z", True),
    ("2026-12-02T12:00:00.0000000000000002Z", "2026-12-02T12:00:00.0000000000000001Z", True),
    ("2026-12-02T12:00:00.09Z", "2026-12-02T12:00:00.1Z", False),
    ("2026-12-02T12:00:00.999999999999Z", "2026-12-02T12:00:01Z", False),
    ("2026-12-02T12:00:01Z", "2026-12-02T12:00:00.999999999999Z", True),
    ("2024-02-29T23:59:59.999999999Z", "2024-03-01T00:00:00Z", False),
])
def test_timestamp_order_preserves_all_fractional_digits(started, ended, reversed_interval):
    problems = R.validate_receipt(good(observed={"started_utc": started, "ended_utc": ended}))
    assert problems == (["observed.ended_utc precedes started_utc"] if reversed_interval else [])


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(schema_version=True),
    lambda r: r["result"].update(exit_code=False),
    lambda r: r.update(patchtrace=None),
    lambda r: r.update(observed={"started_utc": "2026-19-32T25:61:90Z"}),
    lambda r: r.update(experiment_id="receipt-boundary\n"),
    lambda r: r["tool"].update(executable_sha256=H + "\n"),
])
def test_invalid_receipt_contract_is_refused_at_load_and_write_boundaries(tmp_path, mutate):
    document = good()
    mutate(document)
    output = tmp_path / "unpublished"
    with pytest.raises(R.ReceiptError):
        R.write_receipt(document, output)
    assert not output.exists()
    supplied = tmp_path / "supplied.json"
    supplied.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(R.ReceiptError):
        R.load_receipt(supplied)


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


def refuse_unlink(monkeypatch, failure):
    unlink = os.unlink

    def remove(path, *args, **kwargs):
        if Path(path).name.startswith(".receipt-"):
            raise failure
        return unlink(path, *args, **kwargs)

    monkeypatch.setattr(os, "unlink", remove)


@pytest.mark.parametrize("fail_cleanup", [False, True])
def test_publication_error_preserves_original_exception_and_traceback(tmp_path, monkeypatch, fail_cleanup):
    primary = OSError(errno.EIO, "injected publication failure")

    def fail_link(source, target):
        raise primary

    monkeypatch.setattr(os, "link", fail_link)
    if fail_cleanup:
        refuse_unlink(monkeypatch, PermissionError(errno.EACCES, "injected unlink refusal"))
    with pytest.raises(OSError) as caught:
        R.write_receipt(good(), tmp_path)

    assert caught.value is primary
    names = [frame.name for frame in extract_tb(caught.value.__traceback__)]
    assert names[-1] == "fail_link" and names.count("write_receipt") == 1
    assert bool(list(tmp_path.glob(".receipt-*.tmp"))) is fail_cleanup
    if fail_cleanup:
        assert caught.value.__notes__ == ["Receipt staging cleanup also failed; a temporary file may remain."]
    else:
        assert list(tmp_path.iterdir()) == []


def test_cleanup_failure_preserves_collision_error_and_receipt(tmp_path, monkeypatch):
    document = good()
    target = tmp_path / R.receipt_filename(document)
    original_link = os.link

    def concurrent_publication(source, destination):
        assert destination == target
        target.write_bytes(b"concurrent receipt bytes")
        original_link(source, destination)

    monkeypatch.setattr(os, "link", concurrent_publication)
    refuse_unlink(monkeypatch, PermissionError(errno.EACCES, "injected unlink refusal"))
    with pytest.raises(R.ReceiptError) as caught:
        R.write_receipt(document, tmp_path)

    assert str(caught.value) == f"refusing to overwrite existing receipt {target.name}"
    assert isinstance(caught.value.__cause__, FileExistsError)
    assert caught.value.__notes__ == ["Receipt staging cleanup also failed; a temporary file may remain."]
    assert target.read_bytes() == b"concurrent receipt bytes"


def test_unlink_error_after_successful_link_remains_visible(tmp_path, monkeypatch):
    document = good()
    cleanup = PermissionError(errno.EACCES, "injected unlink refusal")
    refuse_unlink(monkeypatch, cleanup)

    try:
        raise ValueError("unrelated exception already handled by the caller")
    except ValueError:
        with pytest.raises(PermissionError) as caught:
            R.write_receipt(document, tmp_path)

    assert caught.value is cleanup
    assert R.load_receipt(tmp_path / R.receipt_filename(document)) == document


def test_control_flow_exception_during_cleanup_propagates(tmp_path, monkeypatch):
    interruption = KeyboardInterrupt()

    def fail_link(source, target):
        raise OSError(errno.EIO, "injected publication failure")

    monkeypatch.setattr(os, "link", fail_link)
    refuse_unlink(monkeypatch, interruption)
    with pytest.raises(KeyboardInterrupt) as caught:
        R.write_receipt(good(), tmp_path)
    assert caught.value is interruption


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


@pytest.mark.parametrize("number", [float("nan"), float("inf"), float("-inf")], ids=["nan", "inf", "negative-inf"])
def test_duration_rejects_every_nonfinite_float_before_creating_output(tmp_path, number):
    document = good(observed={"duration_s": number})
    assert any("observed.duration_s" in problem and "finite" in problem
               for problem in R.validate_receipt(document))
    output = tmp_path / "not-created"
    with pytest.raises(R.ReceiptError, match="finite"):
        R.write_receipt(document, output)
    assert not output.exists()


@pytest.mark.parametrize("section", ["observed", "runtime", "tool", "fixture", "inputs", "patchtrace", "review"])
@pytest.mark.parametrize("number", [float("nan"), float("inf"), float("-inf")], ids=["nan", "inf", "negative-inf"])
def test_nonfinite_nested_receipt_values_are_refused(tmp_path, section, number):
    document = good()
    if section == "review":
        document[section] = {"reviewer": "unit", "decision": "accept", "accepted_commit": "b" * 40}
    document[section]["metrics"] = {"samples": [{"value": number}]}
    assert any(f"{section}.metrics.samples[0].value" in problem and "finite" in problem
               for problem in R.validate_receipt(document))
    output = tmp_path / "not-created"
    with pytest.raises(R.ReceiptError, match="finite"):
        R.write_receipt(document, output)
    assert not output.exists()


@pytest.mark.parametrize("literal", ["1e999", "-1e999", "1.2345e999"])
def test_load_rejects_overflowed_json_number_values(tmp_path, literal):
    document = good(observed={"metrics": {"samples": ["OVERFLOW_MARKER"]}})
    raw = json.dumps(document).replace('"OVERFLOW_MARKER"', literal)
    supplied = tmp_path / "overflow.json"
    supplied.write_text(raw, encoding="utf-8")
    with pytest.raises(R.ReceiptError, match="finite"):
        R.load_receipt(supplied)


@pytest.mark.parametrize("literal", ["1e999", "-1e999"])
@pytest.mark.parametrize("nested", [False, True])
def test_load_rejects_overflow_before_duplicate_member_discards_it(tmp_path, literal, nested):
    document = good(observed={"metrics": "OBJECT_MARKER"})
    first = '{"discarded":' + literal + '}' if nested else literal
    replacement = '{"value":' + first + ',"value":1.25}'
    raw = json.dumps(document).replace('"OBJECT_MARKER"', replacement)
    supplied = tmp_path / "duplicate-overflow.json"
    supplied.write_text(raw, encoding="utf-8")
    with pytest.raises(R.ReceiptError, match="finite"):
        R.load_receipt(supplied)


@pytest.mark.parametrize("first,second,expected", [
    ("1.5e2", "1.25e1", 12.5),
    ("-1e2", "1e-300", 1e-300),
    ("1e-999", "-0.0", -0.0),
])
def test_finite_duplicate_members_and_exponents_keep_existing_decoding(tmp_path, first, second, expected):
    document = good(observed={"metrics": "OBJECT_MARKER"})
    raw = json.dumps(document).replace('"OBJECT_MARKER"', '{"value":' + first + ',"value":' + second + '}')
    supplied = tmp_path / "finite-duplicate.json"
    supplied.write_text(raw, encoding="utf-8")
    loaded = R.load_receipt(supplied)
    assert loaded["observed"]["metrics"]["value"] == expected
    assert R.validate_receipt(loaded) == []


def test_finite_floats_and_large_integers_preserve_receipt_roundtrip(tmp_path):
    values = [0.0, -0.0, 1e-320, 1.7976931348623157e308, -1.7976931348623157e308, 10 ** 1000, -(10 ** 1000)]
    document = good(observed={"duration_s": 1.5, "metrics": {"samples": values}}, counters={"total": 10 ** 1000})
    assert R.validate_receipt(document) == []
    published = R.write_receipt(document, tmp_path)
    loaded = R.load_receipt(published)
    assert loaded == document
    assert isinstance(loaded["result"]["counters"]["total"], int)
    assert "-0.0" in published.read_text()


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
