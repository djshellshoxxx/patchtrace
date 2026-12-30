# PatchTrace report

Synthetic bounds\-check walkthrough

Report contract report/2; project revision 1.

- Generated: 2026\-10\-14T00\:00\:00\+00\:00
- Content digest: 7f2548608e96e3ed2075b6762c973e73bf825133b662a081d64dd75b56666460

Scores are ordinal triage indices, not probabilities of a vulnerability.

## Orientation and provenance

| Item | Value |
|---|---|
| Older SHA\-256 | dc71b8420acc68418eaebfb8a4848cd2f63626125868e9977f017010c8d30215 |
| Newer SHA\-256 | 4af23bcb773054ad469c57363d50e2b53a6590bfba2286f16a06b4fb1440a168 |
| Tool | PatchTrace 0\.1\.0 |
| Release tag | unknown |
| Signed build | unknown |
| Derived from | persisted\-project\-snapshot |
| Network used | false |
| Display level | ordinal |
| Redaction profile | local |
| Code included | false |
| Notes included | true |
| Local paths | removed, except in advisory text; without quotes the end of a path is estimated, so words of a sentence can be lost and words of a name can remain; relative paths without a leading dot stay |
| Web addresses | text |
| Redaction markers | none |
| Text handling | report\/2 text normalization applied |

## Not run or unknown

- Series context not included\: this export has no series input\.
- Unified result reference not included\: no stored unified result\.
- Change ranking not included\: no current ranking was supplied to this export\.

## Artifacts

| Side | Name | SHA-256 | Size |
|---|---|---|---|
| older | older\_sample\.dll | dc71b8420acc68418eaebfb8a4848cd2f63626125868e9977f017010c8d30215 | 1024 |
| newer | newer\_sample\.dll | 4af23bcb773054ad469c57363d50e2b53a6590bfba2286f16a06b4fb1440a168 | 1024 |

## Engine evidence

Engines are listed separately and never merged. A missing engine is unknown, not a negative vote.

| Engine | Version |
|---|---|
| bindiff | 8 |
| rz\-diff | 0\.9 |

| Match | Verdict | Tier | Supporting | Contradicting | Unknown (not run or absent) | Channels | Explanation |
|---|---|---|---|---|---|---|---|
| 00000000\-0000\-4000\-8000\-000000000002 | corroborated | high | bindiff | \- | rz\-diff | ghidriff\: present; bindiff\: present; rz\-diff\: unknown | Match endpoints agree, but engines can share disassembly artifacts and failure modes\. Evidence index is an uncalibrated triage aid\. |
| 00000000\-0000\-4000\-8000\-000000000017 | contested | low | \- | bindiff | rz\-diff | ghidriff\: present; bindiff\: present; rz\-diff\: unknown | At least one engine proposes conflicting endpoints\. Review identities manually before interpreting a patch\. |

- Scores are ordinal, uncalibrated indices of function MATCH corroboration only; never vulnerability probability, patch validity, exploitability, or independent proof\.
- Function matching and semantic security findings require separate validation\.
- Engine agreement may reflect shared disassembly or compiler artifacts; do not average upstream scores\.

## Matches

### &lt;U\+202E&gt;gnidnuf&lt;script&gt;alert\(1\)&lt;\/script&gt;?\# Injected

- Match: 00000000\-0000\-4000\-8000\-000000000002
- Category: modified
- Quality: upstream similarity 0\.58 \(uncalibrated\)
- Review: unreviewed
- Match types: Symbols, StructuralGraph
- Reason: \-

### report\_invalid\_index

- Match: 00000000\-0000\-4000\-8000\-000000000014
- Category: added
- Quality: unknown
- Review: unreviewed
- Match types: \-
- Reason: \-

### debug\_dump

- Match: 00000000\-0000\-4000\-8000\-000000000015
- Category: removed
- Quality: unknown
- Review: unreviewed
- Match types: \-
- Reason: \-

### get\_version

- Match: 00000000\-0000\-4000\-8000\-000000000017
- Category: modified
- Quality: upstream similarity 0\.94 \(uncalibrated\)
- Review: unreviewed
- Match types: Symbols
- Reason: \-

## Findings

### Synthetic example\: guard added before indexed buffer access

Return an error for a null buffer or index outside the supplied length

- Review: unreviewed
- Stale: false

## Build facts

| Side | Fact | Value | Source | Claim level |
|---|---|---|---|---|
| older | company\_name | Vendor &lt;b&gt;Corp&lt;\/b&gt; | pe\-version | observed\-in\-file |
| newer | file\_version | 10\.0\.1\.2 | pe\-version | observed\-in\-file |

## Symbols

- Mode: off
- Servers contacted: none
- Launcher version: unknown

## Advisories

### CVE CVE\-2024\-12345

- Vendor: Vendor
- Address (inert text): https\:\/\/evil\.example\/adv\.html
- Fetched: \-
- Claim level: vendor\-claim
- KEV catalog (external context): unknown

``````
[click](https://evil.example/x) and https://evil.example/y
```
# not a heading
`````
<img src=x onerror=alert(1)>
``````

## Leads

### lead\-1

- Kind: cluster
- Independent channels: ghidriff, bindiff

Two channels agree\.

## Appendix: report JSON

``````
{
  "advisories": [
    {
      "claim_level": "vendor-claim",
      "fetched_at": "",
      "id": "CVE-2024-12345",
      "kev_listed": null,
      "kind": "cve",
      "snapshot_digest": null,
      "text": "[click](https://evil.example/x) and https://evil.example/y\n```\n# not a heading\n`````\n<img src=x onerror=alert(1)>",
      "truncated": false,
      "url_text": "https://evil.example/adv.html",
      "vendor": "Vendor"
    }
  ],
  "analysis_runs": [
    {
      "backend": "synthetic-sample",
      "backend_version": "1",
      "created": "2026-10-14T00:00:00+00:00",
      "error": null,
      "id": "00000000-0000-4000-8000-000000000007",
      "raw_sha256": "25483166fb8d80011d03ffc8fcce7bf82de77fe3f7e0dd9c158c8dce43d1f3de",
      "schema_version": 1,
      "settings": {},
      "status": "completed"
    }
  ],
  "annotations": [
    {
      "created": "2026-10-14T00:00:00+00:00",
      "id": "00000000-0000-4000-8000-000000000001",
      "kind": "note",
      "schema_version": 1,
      "stale": false,
      "target_id": "00000000-0000-4000-8000-000000000002",
      "text": "Synthetic sample only. PE fixtures, decompilation and finding are authored examples; no backend or model was run, and no vulnerability is established."
    }
  ],
  "artifacts": [
    {
      "architecture": "x86-64",
      "format": "PE",
      "id": "00000000-0000-4000-8000-000000000003",
      "name": "older_sample.dll",
      "sha256": "dc71b8420acc68418eaebfb8a4848cd2f63626125868e9977f017010c8d30215",
      "side": "older",
      "size": 1024
    },
    {
      "architecture": "x86-64",
      "format": "PE",
      "id": "00000000-0000-4000-8000-000000000004",
      "name": "newer_sample.dll",
      "sha256": "4af23bcb773054ad469c57363d50e2b53a6590bfba2286f16a06b4fb1440a168",
      "side": "newer",
      "size": 1024
    }
  ],
  "build_facts": [
    {
      "claim_level": "observed-in-file",
      "fact": "company_name",
      "side": "older",
      "source": "pe-version",
      "truncated": false,
      "value": "Vendor <b>Corp</b>"
    },
    {
      "claim_level": "observed-in-file",
      "fact": "file_version",
      "side": "newer",
      "source": "pe-version",
      "truncated": false,
      "value": "10.0.1.2"
    }
  ],
  "calibration": {
    "artifact_digest": null,
    "display_level": "ordinal",
    "gates": null,
    "model_id": null,
    "note": "Scores are ordinal triage indices, not probabilities of a vulnerability.",
    "profile": null
  },
  "change_ranking": null,
  "content_digest": "7f2548608e96e3ed2075b6762c973e73bf825133b662a081d64dd75b56666460",
  "created": "2026-10-14T00:00:00+00:00",
  "engine_evidence": {
    "engines": [
      {
        "name": "bindiff",
        "version": "8"
      },
      {
        "name": "rz-diff",
        "version": "0.9"
      }
    ],
    "limitations": [
      "Scores are ordinal, uncalibrated indices of function MATCH corroboration only; never vulnerability probability, patch validity, exploitability, or independent proof.",
      "Function matching and semantic security findings require separate validation.",
      "Engine agreement may reflect shared disassembly or compiler artifacts; do not average upstream scores."
    ],
    "rows": [
      {
        "alternative_ranks": [],
        "channels": [
          {
            "engine": "ghidriff",
            "note": "base pairing",
            "state": "present"
          },
          {
            "engine": "bindiff",
            "note": "agrees with the Ghidriff endpoints",
            "state": "present"
          },
          {
            "engine": "rz-diff",
            "note": "rz-diff: absent",
            "state": "absent"
          }
        ],
        "contradicting_engines": [],
        "explanation": "Match endpoints agree, but engines can share disassembly artifacts and failure modes. Evidence index is an uncalibrated triage aid.",
        "limitations": [
          "rz-diff: absent"
        ],
        "match_id": "00000000-0000-4000-8000-000000000002",
        "missing_engines": [
          "rz-diff"
        ],
        "ordinal_index": null,
        "supporting_engines": [
          "bindiff"
        ],
        "tier": "high",
        "verdict": "corroborated"
      },
      {
        "alternative_ranks": [],
        "channels": [
          {
            "engine": "ghidriff",
            "note": "base pairing",
            "state": "present"
          },
          {
            "engine": "bindiff",
            "note": "proposes conflicting endpoints",
            "state": "present"
          },
          {
            "engine": "rz-diff",
            "note": "rz-diff: absent",
            "state": "absent"
          }
        ],
        "contradicting_engines": [
          "bindiff"
        ],
        "explanation": "At least one engine proposes conflicting endpoints. Review identities manually before interpreting a patch.",
        "limitations": [
          "bindiff: disagreement",
          "rz-diff: absent"
        ],
        "match_id": "00000000-0000-4000-8000-000000000017",
        "missing_engines": [
          "rz-diff"
        ],
        "ordinal_index": null,
        "supporting_engines": [],
        "tier": "low",
        "verdict": "contested"
      }
    ],
    "stale": false
  },
  "generated_at": "2026-10-14T00:00:00+00:00",
  "interpretations": [
    {
      "context": {
        "digest": "4c8bf36c37e79bc5edadfe222e7a71b25ad495efdc0a19753812e4ada99b9317",
        "evidence": [
          {
            "artifact_id": "00000000-0000-4000-8000-000000000004",
            "end_line": 3,
            "function_id": "00000000-0000-4000-8000-000000000009",
            "id": "ev-6e416eb90b1b0be50ef1ef4c2d298497fd7ba022e7db265fc1d4b2f3744bdd07",
            "run_id": "00000000-0000-4000-8000-000000000007",
            "schema_version": 1,
            "side": "newer",
            "start_line": 1
          },
          {
            "artifact_id": "00000000-0000-4000-8000-000000000004",
            "end_line": 6,
            "function_id": "00000000-0000-4000-8000-000000000006",
            "id": "ev-9590ec745b0b894dd2e10e35159bf287543da7d787ea6580f1a4f5317f874507",
            "run_id": "00000000-0000-4000-8000-000000000007",
            "schema_version": 1,
            "side": "newer",
            "start_line": 1
          },
          {
            "artifact_id": "00000000-0000-4000-8000-000000000003",
            "end_line": 3,
            "function_id": "00000000-0000-4000-8000-000000000008",
            "id": "ev-e10b28b84d92f4e58523b9a19f50b2b95dd842080c946ba32da9fc098d4cf63a",
            "run_id": "00000000-0000-4000-8000-000000000007",
            "schema_version": 1,
            "side": "older",
            "start_line": 1
          }
        ],
        "id": "ctx-4c8bf36c37e79bc5edadfe222e7a71b25ad495efdc0a19753812e4ada99b9317",
        "match_ids": [
          "00000000-0000-4000-8000-000000000002"
        ],
        "omitted": [
          "3 omitted or unavailable context entries"
        ],
        "project_id": "00000000-0000-4000-8000-000000000005",
        "revision": 1,
        "schema_version": 1,
        "stale": false,
        "token_estimate": 778
      },
      "created": "2026-10-14T00:00:00+00:00",
      "duration_seconds": 0.0,
      "endpoint": null,
      "error": null,
      "findings": [
        {
          "alternatives": [
            {
              "confidence": "unknown",
              "contradicting": [
                "ev-e10b28b84d92f4e58523b9a19f50b2b95dd842080c946ba32da9fc098d4cf63a"
              ],
              "explanation": "Caller validation may already have prevented invalid access.",
              "id": "00000000-0000-4000-8000-000000000010",
              "preconditions": [],
              "schema_version": 1,
              "supporting": [],
              "unknowns": [
                "No caller implementation was provided."
              ],
              "verification": []
            }
          ],
          "analyst_conclusion": "",
          "category": "ordinary-bug",
          "context_id": "ctx-4c8bf36c37e79bc5edadfe222e7a71b25ad495efdc0a19753812e4ada99b9317",
          "cwe": null,
          "cwe_rationale": null,
          "fix_purpose": "Return an error for a null buffer or index outside the supplied length",
          "hypothesis": {
            "confidence": "medium",
            "contradicting": [],
            "explanation": "The sample now checks the pointer and index before dereferencing the buffer.",
            "id": "00000000-0000-4000-8000-000000000011",
            "preconditions": [
              "The supplied length accurately describes the readable buffer."
            ],
            "schema_version": 1,
            "supporting": [
              "ev-e10b28b84d92f4e58523b9a19f50b2b95dd842080c946ba32da9fc098d4cf63a",
              "ev-9590ec745b0b894dd2e10e35159bf287543da7d787ea6580f1a4f5317f874507"
            ],
            "unknowns": [
              "Caller validation and actual shipped machine code are outside this synthetic example."
            ],
            "verification": [
              "Review callers and test null, empty, boundary and out-of-range inputs."
            ]
          },
          "id": "00000000-0000-4000-8000-000000000012",
          "match_ids": [
            "00000000-0000-4000-8000-000000000002"
          ],
          "review": "unreviewed",
          "schema_version": 1,
          "stale": false,
          "summary": "Synthetic example: guard added before indexed buffer access"
        }
      ],
      "id": "00000000-0000-4000-8000-000000000013",
      "model": "no model invoked",
      "prompt_version": "patchtrace-1",
      "provider": "curated synthetic sample",
      "schema_version": 1,
      "status": "completed"
    }
  ],
  "leads": [
    {
      "channels": [
        "ghidriff",
        "bindiff"
      ],
      "evidence_ids": [],
      "kind": "cluster",
      "lead_id": "lead-1",
      "statement": "Two channels agree."
    }
  ],
  "limitations": [
    "Static evidence and hypotheses require analyst verification.",
    "Qualitative confidence is not a vulnerability probability.",
    "Unavailable context and stale findings remain explicitly identified.",
    "Raw provider responses and original source paths are excluded."
  ],
  "matches": [
    {
      "category": "modified",
      "id": "00000000-0000-4000-8000-000000000002",
      "manual": false,
      "match_types": [
        "Symbols",
        "StructuralGraph"
      ],
      "newer": [
        {
          "address": "180001080",
          "address_space": "virtual",
          "artifact_id": "00000000-0000-4000-8000-000000000004",
          "callees": [
            "report_invalid_index"
          ],
          "callers": [],
          "id": "00000000-0000-4000-8000-000000000006",
          "name": "<U+202E>gnidnuf<script>alert(1)</script>?# Injected",
          "run_id": "00000000-0000-4000-8000-000000000007",
          "schema_version": 1
        }
      ],
      "older": [
        {
          "address": "180001000",
          "address_space": "virtual",
          "artifact_id": "00000000-0000-4000-8000-000000000003",
          "callees": [],
          "callers": [],
          "id": "00000000-0000-4000-8000-000000000008",
          "name": "<U+202E>gnidnuf<script>alert(1)</script>?# Injected",
          "run_id": "00000000-0000-4000-8000-000000000007",
          "schema_version": 1
        }
      ],
      "quality": "upstream similarity 0.58 (uncalibrated)",
      "reason": "",
      "review": "unreviewed",
      "run_id": "00000000-0000-4000-8000-000000000007",
      "schema_version": 1
    },
    {
      "category": "added",
      "id": "00000000-0000-4000-8000-000000000014",
      "manual": false,
      "match_types": [],
      "newer": [
        {
          "address": "180001200",
          "address_space": "virtual",
          "artifact_id": "00000000-0000-4000-8000-000000000004",
          "callees": [],
          "callers": [
            "read_item"
          ],
          "id": "00000000-0000-4000-8000-000000000009",
          "name": "report_invalid_index",
          "run_id": "00000000-0000-4000-8000-000000000007",
          "schema_version": 1
        }
      ],
      "older": [],
      "quality": "unknown",
      "reason": "",
      "review": "unreviewed",
      "run_id": "00000000-0000-4000-8000-000000000007",
      "schema_version": 1
    },
    {
      "category": "removed",
      "id": "00000000-0000-4000-8000-000000000015",
      "manual": false,
      "match_types": [],
      "newer": [],
      "older": [
        {
          "address": "180001400",
          "address_space": "virtual",
          "artifact_id": "00000000-0000-4000-8000-000000000003",
          "callees": [],
          "callers": [],
          "id": "00000000-0000-4000-8000-000000000016",
          "name": "debug_dump",
          "run_id": "00000000-0000-4000-8000-000000000007",
          "schema_version": 1
        }
      ],
      "quality": "unknown",
      "reason": "",
      "review": "unreviewed",
      "run_id": "00000000-0000-4000-8000-000000000007",
      "schema_version": 1
    },
    {
      "category": "modified",
      "id": "00000000-0000-4000-8000-000000000017",
      "manual": false,
      "match_types": [
        "Symbols"
      ],
      "newer": [
        {
          "address": "180001700",
          "address_space": "virtual",
          "artifact_id": "00000000-0000-4000-8000-000000000004",
          "callees": [],
          "callers": [],
          "id": "00000000-0000-4000-8000-000000000018",
          "name": "get_version",
          "run_id": "00000000-0000-4000-8000-000000000007",
          "schema_version": 1
        }
      ],
      "older": [
        {
          "address": "180001600",
          "address_space": "virtual",
          "artifact_id": "00000000-0000-4000-8000-000000000003",
          "callees": [],
          "callers": [],
          "id": "00000000-0000-4000-8000-000000000019",
          "name": "get_version",
          "run_id": "00000000-0000-4000-8000-000000000007",
          "schema_version": 1
        }
      ],
      "quality": "upstream similarity 0.94 (uncalibrated)",
      "reason": "",
      "review": "unreviewed",
      "run_id": "00000000-0000-4000-8000-000000000007",
      "schema_version": 1
    }
  ],
  "name": "Synthetic bounds-check walkthrough",
  "normalization": "report/2 text normalization applied",
  "orientation": {
    "newer_sha256": "4af23bcb773054ad469c57363d50e2b53a6590bfba2286f16a06b4fb1440a168",
    "older_sha256": "dc71b8420acc68418eaebfb8a4848cd2f63626125868e9977f017010c8d30215"
  },
  "project_id": "00000000-0000-4000-8000-000000000005",
  "provenance": {
    "derived_from": "persisted-project-snapshot",
    "network_used": false,
    "revision": 1
  },
  "redaction": {
    "code": false,
    "notes": true,
    "paths": true,
    "profile": "local",
    "rules_applied": {},
    "urls": "text"
  },
  "report_version": 2,
  "revision": 1,
  "sample": true,
  "schema_version": 1,
  "sections_present": [
    "advisories",
    "build_facts",
    "engine_evidence",
    "leads",
    "symbols"
  ],
  "selection": {
    "finding_ids": [
      "00000000-0000-4000-8000-000000000012"
    ],
    "include_code": false,
    "include_notes": true
  },
  "stale_sections": [],
  "symbols": {
    "consent": null,
    "launcher_version": null,
    "mode": "off",
    "servers": [],
    "staged": []
  },
  "tool": {
    "name": "PatchTrace",
    "release_tag": null,
    "signed": "unknown",
    "version": "0.1.0"
  },
  "truncated": [],
  "unknowns": [
    "Series context not included: this export has no series input.",
    "Unified result reference not included: no stored unified result.",
    "Change ranking not included: no current ranking was supplied to this export."
  ]
}
``````
