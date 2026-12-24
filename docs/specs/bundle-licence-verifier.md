# Extracted-bundle licence verifier (SPEC-BUNDLE-LICENCE-VERIFY-01, proposed; cite by path)

Status: implementation contract, 2026-12-24. Implements the standalone verifier of game plan step G11 (`docs/plans/backend-bundle-finish-gameplan.md`; policy context in `docs/specs/program-e/BUNDLE-licence-notices-and-source-offer-spec.md`). Code: `tools/check_bundle_licences.py`. Tests: `tests/test_bundle_licences.py`.

**It checks presence and integrity only. It is not a legal review** and says nothing about whether the licence texts are the right ones or whether any obligation is met. A passing report is not legal clearance.

## 1. Use

```
python tools/check_bundle_licences.py <bundle root>
```

`<bundle root>` is a directory holding exactly `manifest.json` and `payload/`: the builder's `backend/` directory, an extracted importer ZIP, or an installed runtime. The tool is offline, read-only, executes nothing from the bundle and needs only the standard library (manifest validation is shared with `patchtrace.offline_bundle`, itself standard library only).

The manifest is self-hashed: a bundle whose manifest and files were changed together still passes. Compare the archive SHA-256 with a trusted value first.

## 2. Trust and bounds

* `manifest.json`: at most `MAX_MANIFEST` bytes, strict JSON (UTF-8, no duplicate keys, no non-finite numbers), then `validate_manifest` for `windows` or `linux`.
* `payload/LICENSES/THIRD-PARTY.json` (schema `patchtrace-third-party/1`): at most 2 MiB, same strict JSON, exact field sets.
* NOTICE.txt at most 2 MiB, SOURCE-OFFER.txt at most 64 KiB, each licence file at most 8 MiB, each dist `RECORD` at most 4 MiB.
* A file is opened only when its path is in the manifest inventory. Every path component is checked with `lstat`; symbolic links, Windows reparse points and special files are refused and never followed.
* The directory walk is blocked above 2 x `MAX_MEMBERS` entries, counting files, directories and anything else together. At most 200 findings are listed; `finding_count` is the true total.

## 3. Checks

Finding codes are stable.

| Code | Condition |
|---|---|
| `inventory-invalid` | THIRD-PARTY.json is missing, unreadable, oversized, not strict JSON, has unexpected or missing fields, a duplicate component id, `modified` other than false, a `source.sha256` that is not 64 lowercase hex digits, or a `source.url` that is not an `https://` URL |
| `notice-missing-component` | NOTICE.txt has no `<name> <version>` for a declared component |
| `not-in-manifest` | a licence, source or notice path used by the inventory is absent from the manifest |
| `unsafe-path` | such a path is absolute, contains `..` or a backslash, or a licence path is outside `LICENSES/` |
| `file-missing` | a manifest file is not on disk |
| `not-regular-file` | a symbolic link, reparse point or special file is in the tree |
| `empty-file` | a licence, notice, offer or source file has no bytes |
| `too-large` | a file is over its read bound |
| `hash-mismatch` | size or SHA-256 of a licence, notice, offer, source or inventory file differs from the manifest, or an in-bundle `source.sha256` does |
| `offer-mismatch` | SOURCE-OFFER.txt lacks the manifest digest of an in-bundle source, or the URL (as a whole whitespace-delimited word) or digest of an offered source |
| `version-mismatch` | a component version differs from `manifest.versions`, or the Ghidriff source name from `ghidriff_revision` |
| `component-absent` | `python`, `ghidra`, `jdk` or `ghidriff` is not declared, or a declared Python distribution has no `dist-info` |
| `undeclared-component` | see below |
| `undeclared-file` | a file on disk, or an entry beside `manifest.json` and `payload/`, is not in the manifest |

A component is **undeclared** when any of these holds:

* a payload top-level entry other than `python`, `ghidra`, `jdk`, `LICENSES`, `SOURCES`, `config`;
* a file in `config/` other than `runtime-policy.json`, or in `SOURCES/` other than `SOURCE-OFFER.txt` and the declared in-bundle sources;
* a `LICENSES/<dir>/` whose name is not a declared component id, or a file directly in `LICENSES/` other than `NOTICE.txt`, `THIRD-PARTY.json`, `GPL-3.0.txt`;
* a `*.dist-info` or `*.egg-info` in the bundled interpreter's `site-packages` that matches no declared component name and version (`site-packages` paths are matched without regard to case for a `windows` bundle);
* a `site-packages` entry that no declared distribution claims (by name, `top_level.txt` or `RECORD`); `__pycache__` and `README.txt` are ignored.

Only the licence-related files are hashed. Other payload files are checked for presence and type; full-tree hashing stays with the runtime's own bundle verification.

Not covered: comparison with `tools/backend_pin.json` (SPDX, owner approval, stripped `GPL/**`, which are builder gates), components vendored inside another component, and the legal content of any text.

## 4. Output and exit codes

One JSON object on stdout:

```
{"schema": "patchtrace-bundle-licence-check/1", "status": "ok|findings|blocked", "disclaimer": "...",
 "root": "...", "runtime_id": "...", "platform": "...", "components": [{"id", "version", "spdx", "license_files"}],
 "finding_count": 0, "findings": [{"code", "path", "detail"}], "error": null}
```

Exit 0: no findings. Exit 1: findings. Exit 2: usage error, or blocked (the root or manifest cannot be trusted enough to check against: not a real directory, `manifest.json` or `payload/` missing or linked, invalid manifest, too many entries, read error).

## 5. Acceptance

Automated: a bundle produced by the builder's own pipeline (synthetic components) passes on both platform layouts; each finding code has a hostile case. Running it on real Windows and Linux release artifacts, and wiring it into the bundle workflow, remain open.
