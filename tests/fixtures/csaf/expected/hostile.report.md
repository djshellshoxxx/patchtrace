# Advisory report for `CVE-2099-10001`

Contract `intelligence/1`. This report restates advisory claims and PatchTrace rule hypotheses with their sources. It does not show that this CVE is present in, or fixed by, any function or binary. Advisory text is escaped, flattened to one line and shortened here; the JSON export holds the complete text.

## Sources

| Tracking ID | Revision | Category | Doc status | State | Origin | Authenticity | Retrieved | SHA-256 | Publisher | URI |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) | `1` | `csaf_security_advisory` | `final` | current | `local-import` | `unverified-local-file` | `2099-03-01T00:00:00Z` | `68ee03066dc77932e4b43642ebf4b1e79174cae56d3afb47de9fb19173bac042` | Hostile Vendor &lt;i&gt;Evil&lt;/i&gt; \u202egnirts\u202c \(not Microsoft\) | - |

## Applicability

### Older artifact

- SHA-256: `dc71b8420acc68418eaebfb8a4848cd2f63626125868e9977f017010c8d30215`
- Identity facts: `verified-bytes`; file version not available; product version not available; PDB not available
- Analyst-asserted product IDs: none
- Product mapping: `candidate`
- Resolution: `affected` (`advisory-claim`); remediation recommended: no
- Why:
  - mapping verified\: PT\-800 in PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) r1 \(advisory\-file\-hash\)
  - mapping candidate\: PT\-801 in PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) r1 \(relationship\-from\-verified\-component\)
  - status\: PT\-801 known\_affected in PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) r1 at /vulnerabilities/0/product\_status/known\_affected/3
- Identity notes:
  - no resource directory
  - no CodeView PDB identity

Product mappings

| Document | Product ID | Product | Tier | Basis | Detail |
| --- | --- | --- | --- | --- | --- |
| PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) | `PT-800` | Long xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx … 694 more characters | `verified` | `advisory-file-hash` | artifact SHA\-256 equals a file hash in the advisory product identification helper |
| PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) | `PT-801` | Rel &lt;i&gt;801&lt;/i&gt; \| pipe tab \*\*bold\*\* \[x\]\(javascript\:alert\(1\)\) | `candidate` | `relationship-from-verified-component` | default\_component\_of of Example OS 22H2 for x64\-based Systems &lt;10\.0\.22621\.4037; the platform itself is not verified |

Status evidence

| Document | Revision | Product ID | Product | Status | Pointer | State |
| --- | --- | --- | --- | --- | --- | --- |
| PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) | `1` | `PT-801` | Rel &lt;i&gt;801&lt;/i&gt; \| pipe tab \*\*bold\*\* \[x\]\(javascript\:alert\(1\)\) | `known_affected` | `/vulnerabilities/0/product_status/known_affected/3` | current |

### Newer artifact

- SHA-256: `4af23bcb773054ad469c57363d50e2b53a6590bfba2286f16a06b4fb1440a168`
- Identity facts: `verified-bytes`; file version not available; product version not available; PDB not available
- Analyst-asserted product IDs: none
- Product mapping: `candidate`
- Resolution: `fixed` (`advisory-claim`); remediation recommended: no
- Why:
  - mapping verified\: PT\-900 in PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) r1 \(advisory\-file\-hash\)
  - mapping candidate\: PT\-901 in PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) r1 \(relationship\-from\-verified\-component\)
  - status\: PT\-901 fixed in PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) r1 at /vulnerabilities/0/product\_status/fixed/3
- Identity notes:
  - no resource directory
  - no CodeView PDB identity

Product mappings

| Document | Product ID | Product | Tier | Basis | Detail |
| --- | --- | --- | --- | --- | --- |
| PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) | `PT-900` | Example netstack\.sys \| &lt;b&gt;bold&lt;/b&gt; second line \u202e javascript\:alert\(1\) | `verified` | `advisory-file-hash` | artifact SHA\-256 equals a file hash in the advisory product identification helper |
| PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) | `PT-901` | Rel 901 \u202eRTL\u202c C0\u0001\u0002 end | `candidate` | `relationship-from-verified-component` | default\_component\_of of Example OS 22H2 for x64\-based Systems 10\.0\.22621\.4037; the platform itself is not verified |

Status evidence

| Document | Revision | Product ID | Product | Status | Pointer | State |
| --- | --- | --- | --- | --- | --- | --- |
| PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) | `1` | `PT-901` | Rel 901 \u202eRTL\u202c C0\u0001\u0002 end | `fixed` | `/vulnerabilities/0/product_status/fixed/3` | current |

### Contradictions

None found.

## Advisory facts

### Fact from PT\-HOSTILE\-10001 &lt;b&gt;x&lt;/b&gt; \| \!\[img\]\(javascript\:alert\(1\)\) revision `1` (current)

- Pointer: `/vulnerabilities/0`
- Title: Hostile &lt;img src\=x onerror\=alert\(1\)&gt; \*\*bold\*\* \[click\]\(javascript\:alert\(1\)\) \u202eevil\u202c \| netstack Remote Code Execution Vulnerability
- CWE stated by the vendor: `CWE-191` Integer &lt;b&gt;Underflow&lt;/b&gt; \| \(Wrap or Wraparound\) at `/vulnerabilities/0/cwe`
- Product status claims: 8 in total (`fixed`: 4, `known_affected`: 4); those tied to the artifacts are listed under Applicability

Notes

| Category | Title | Text | Pointer |
| --- | --- | --- | --- |
| `description` | Description &lt;h1&gt;title&lt;/h1&gt; \| with pipe | HOSTILE\: An integer underflow in the IPv6 fragment reassembly path can lead to a heap\-based buffer overflow\. &lt;script&gt;alert\(1\)&lt;/script&gt; &lt;img src\=x onerror\=alert\(1\)&gt; \*\*bold\*\* \_under\_ \`code\` \~\~strike\~\~ \[click\]\(javascript\:alert\(1\)\) \!\[pixel\]\(https\://evil\.example/p\.png\) &lt;https\://evil\.example/auto&gt; https\://evil\.example/path?a\=1&amp;b\=2 www\.evil\.example evil\@evil\.example javascript\:alert\(document\.cookie\) \| col \| col \| \# fake heading \- fake bullet 1\. fake item &gt; fake quote \-\-\- \`\`\` fence \`\`\` \u202eevil\u202c \u2066isolate\u2069 zero\u200bwidth\u200djoiner\ufeffbom soft\u00adhyphen tag\U000e0041\U000e0042 private\ue000use esc\u001b\[31mred\u001b\[0m nul\u0000byte bell\u0007 csi\u009b31m c1\u0080\u009f del\u007f nel next line sep para sep tab here cr here Ünïcödé — 漏洞 &amp;amp; &amp;lt;b&amp;gt; &quot;quoted&quot; &#x27;single&#x27; \$100 \@mention \#123 C\:\\Windows\\System32 filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler filler fille … 3319 more characters | `/vulnerabilities/0/notes/0` |
| `faq` | How could an attacker exploit this vulnerability? | An unauthenticated attacker could send packets\. &lt;b&gt;Bold FAQ&lt;/b&gt; \| cell continued line\. See https\://evil\.example/faq and javascript\:void\(0\)\. | `/vulnerabilities/0/notes/1` |
| `general` | Assigning CNA | PatchTrace synthetic fixture | `/vulnerabilities/0/notes/2` |

Remediations

| Category | Details | URL | Products | Date | Pointer |
| --- | --- | --- | --- | --- | --- |
| `vendor_fix` | Install &lt;a href\=&quot;javascript\:alert\(1\)&quot;&gt;update&lt;/a&gt; \| now \*\*today\*\* | javascript\:alert\(document\.cookie\) | 1 product(s), 1 group(s) | `2099-01-10T08:00:00.000Z` | `/vulnerabilities/0/remediations/0` |
| `vendor_fix` | Install update \u202e\u001b\]0;pwned\u0007 \| second | https\://example\.invalid/patchtrace\-synthetic/updates/PT5041160?a\=1&amp;b\=&lt;2&gt; | 1 product(s), 0 group(s) | `2099-01-10T08:00:00.000Z` | `/vulnerabilities/0/remediations/1` |

Threats

| Category | Details | Products | Pointer |
| --- | --- | --- | --- |
| `impact` | Remote Code Execution\u001b\]0;pwned\u0007&lt;script&gt;x&lt;/script&gt; | 3 product(s), 0 group(s) | `/vulnerabilities/0/threats/0` |
| `exploit_status` | Publicly Disclosed\:No;Exploited\:No;Latest Software Release\:Exploitation More Likely \| zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz | 0 product(s), 0 group(s) | `/vulnerabilities/0/threats/1` |

Scores (severity context only)

| CVSS | Base score | Severity | Vector | Products | Pointer |
| --- | --- | --- | --- | --- | --- |
| `3.1` | `9.8` | CRITICAL | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 3 product(s) | `/vulnerabilities/0/scores/0/cvss_v3` |

Other identifiers

| System | Text | Pointer |
| --- | --- | --- |
| Internal &lt;b&gt;tracker&lt;/b&gt; | EVIL\|1 \[x\]\(javascript\:alert\(1\)\) | `/vulnerabilities/0/ids/0` |

## CWE profile

- Status: `explicit`
- Lexicon: `cwe-lexicon/1` (digest `a56c967518c2`)

Classifications

| CWE | Family | Basis | Confidence | Assessment | Pointers |
| --- | --- | --- | --- | --- | --- |
| `CWE-191` | integer | `explicit-csaf-cwe` | `explicit` | `advisory-claim` | `/vulnerabilities/0/cwe`, `/vulnerabilities/0/notes/0` |
| `CWE-122` | memory\-write | `curated-vocabulary` | `phrase-match` | `rule-hypothesis` | `/vulnerabilities/0/notes/0` |

Effect and primitive phrases (no CWE derived)

| Phrase | Scope | Strength | Pointer | Excerpt |
| --- | --- | --- | --- | --- |
| remote code execution | `effect` | `weak` | `/vulnerabilities/0/threats/0/details` | remote code execution\u001b\]0;pwned\u0007 x |
| remote code execution | `effect` | `weak` | `/vulnerabilities/0/title` | hostile \*\*bold\*\* \[click\]\(javascript\:alert\(1\)\) \u202eevil\u202c \| netstack remote code execution vulnerability |

Disagreements (kept, not resolved)

- explicit CWE\-191 \(integer\) and curated\-vocabulary CWE\-122 \(memory\-write\) differ; both are kept and neither is resolved

## Patch hypotheses

- Rules: `patch-rules/1` (digest `cf3c05fa31e8`); search guidance only, never evidence that a function is vulnerable or fixed

### `CWE-191` (integer) via `R-INTEGER` revision 1

- Basis: `explicit-csaf-cwe`; assessment `rule-hypothesis`
- Expected operations:
  - overflow\-checked arithmetic replaces plain addition, subtraction or multiplication
  - range check before the arithmetic
  - operand type widened
  - subtraction guarded against underflow
- Sources:
  - counts, lengths and offsets from input
- Sinks:
  - allocation size
  - loop bound
  - copy length
  - array index
- Guards:
  - overflow\-checked arithmetic helpers
  - comparison of operands before subtraction
- API names worth searching:
  - RtlULongAdd
  - RtlULongSub
  - RtlULongMult
  - RtlSizeTAdd
  - RtlSizeTMult
  - ULongAdd
  - SizeTMult
  - UIntAdd
- Counterexamples:
  - type change for an unrelated API signature
  - existing check moved or duplicated by refactoring, inlining or compiler reordering
- Observations that would support it:
  - new arithmetic check whose result guards a size, bound or index
- Caveat: Patches need not follow common motifs\: absence of these operations neither refutes the advisory nor the product mapping, and their presence does not establish the weakness in a function\.

### `CWE-122` (memory\-write) via `R-MEMORY-WRITE` revision 1

- Basis: `curated-vocabulary`; assessment `rule-hypothesis`
- Expected operations:
  - new comparison of an index, length or count against the destination capacity before a copy, index or store
  - copy length clamped or recomputed from the destination size
  - allocation size recomputed with checked arithmetic
  - early error return added before the write
- Sources:
  - length, count or offset fields parsed from input
  - sizes supplied by user mode or the network
- Sinks:
  - memory copy into a fixed or computed buffer
  - indexed array store
  - pointer\-arithmetic write
- Guards:
  - bounds check\: index &lt; capacity, offset \+ length &lt;\= size
  - checked arithmetic before the size is used
  - error status returned for oversize input
- API names worth searching:
  - memcpy
  - memmove
  - memcpy\_s
  - RtlCopyMemory
  - RtlMoveMemory
  - RtlSizeTAdd
  - RtlULongMult
  - ExAllocatePool2
  - ExAllocatePoolWithTag
- Counterexamples:
  - check added only for telemetry or logging
  - existing check moved or duplicated by refactoring, inlining or compiler reordering
- Observations that would support it:
  - new or tightened comparison dominating a write in the changed function
  - value flow from the compared quantity to the write size or index
- Observations that would contradict it:
  - the changed function performs no memory writes
  - only constants, strings or logging changed
- Caveat: Patches need not follow common motifs\: absence of these operations neither refutes the advisory nor the product mapping, and their presence does not establish the weakness in a function\.

## Search anchors

| Kind | Value | Source | Quality | Pointer | Label |
| --- | --- | --- | --- | --- | --- |
| `api` | ExAllocatePool2 | `hypothesis-rule` | `rule` | - | API often involved in memory\-write fixes \(R\-MEMORY\-WRITE\) |
| `api` | ExAllocatePoolWithTag | `hypothesis-rule` | `rule` | - | API often involved in memory\-write fixes \(R\-MEMORY\-WRITE\) |
| `api` | RtlCopyMemory | `hypothesis-rule` | `rule` | - | API often involved in memory\-write fixes \(R\-MEMORY\-WRITE\) |
| `api` | RtlMoveMemory | `hypothesis-rule` | `rule` | - | API often involved in memory\-write fixes \(R\-MEMORY\-WRITE\) |
| `api` | RtlSizeTAdd | `hypothesis-rule` | `rule` | - | API often involved in integer fixes \(R\-INTEGER\) |
| `api` | RtlSizeTMult | `hypothesis-rule` | `rule` | - | API often involved in integer fixes \(R\-INTEGER\) |
| `api` | RtlULongAdd | `hypothesis-rule` | `rule` | - | API often involved in integer fixes \(R\-INTEGER\) |
| `api` | RtlULongMult | `hypothesis-rule` | `rule` | - | API often involved in integer fixes \(R\-INTEGER\) |
| `api` | RtlULongSub | `hypothesis-rule` | `rule` | - | API often involved in integer fixes \(R\-INTEGER\) |
| `api` | SizeTMult | `hypothesis-rule` | `rule` | - | API often involved in integer fixes \(R\-INTEGER\) |
| `api` | UIntAdd | `hypothesis-rule` | `rule` | - | API often involved in integer fixes \(R\-INTEGER\) |
| `api` | ULongAdd | `hypothesis-rule` | `rule` | - | API often involved in integer fixes \(R\-INTEGER\) |
| `api` | memcpy | `hypothesis-rule` | `rule` | - | API often involved in memory\-write fixes \(R\-MEMORY\-WRITE\) |
| `api` | memcpy\_s | `hypothesis-rule` | `rule` | - | API often involved in memory\-write fixes \(R\-MEMORY\-WRITE\) |
| `api` | memmove | `hypothesis-rule` | `rule` | - | API often involved in memory\-write fixes \(R\-MEMORY\-WRITE\) |
| `component` | Hostile \*\*bold\*\* \[click\]\(javascript\:alert\(1\)\) \u202eevil\u202c \| netstack | `csaf-title` | `derived` | `/vulnerabilities/0/title` | component part of a &quot;&lt;component&gt; &lt;impact&gt; Vulnerability&quot; title |
| `feature` | IPv6 | `csaf-note` | `derived` | `/vulnerabilities/0/notes/0` | feature or protocol named in the advisory |
| `string` | quoted | `csaf-note` | `derived` | `/vulnerabilities/0/notes/0` | quoted text in the advisory; it may or may not occur in the binary |

## Unknowns

- advisory authenticity is unverified\: a local file was imported and signatures are not checked
- newer artifact\: the product mapping is a candidate, not verified
- older artifact\: the product mapping is a candidate, not verified

## Limitations

- This report restates vendor claims and PatchTrace rule hypotheses with their sources; it does not show that this CVE is present in, or fixed by, any function or binary\.
- Applicability restates vendor claims for products tied to each artifact; it is not a binary verification\.
- File versions are matched to product\_version names by exact equality only; product\_version\_range entries are not evaluated because a Windows file version is not an operating\-system build\.
- CSAF document signatures are not checked; fetched documents are tied to an allowlisted HTTPS host only\.
- Hypotheses describe common fix shapes for a weakness class; they are search guidance only\.
- Advisory CWE values and vocabulary matches are claims or interpretations, not binary observations\.
- Anchors are search hints labelled with source and quality; they are never linked to diff results or functions\.
- Module and feature names come from advisory text and may describe the product, not this file\.
- CSAF validation did not run tests 6\.1\.8, 6\.1\.9, 6\.1\.10, 6\.1\.11, 6\.1\.12, 6\.1\.13, 6\.2\.2\-6\.2\.19, 6\.3; a document that violates one of them is still accepted\.
