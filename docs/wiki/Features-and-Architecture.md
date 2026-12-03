# Features and architecture

## What PatchTrace provides

- Validates, hashes, and stores explicit older/newer copies of Windows x64 PE AMD64 inputs.
- Runs supervised Ghidriff comparisons or imports validated Ghidriff JSON.
- Presents function matches, paired code and raw representations, changed-hunk navigation, file metadata, and analyst review.
- Supports manual match corrections, findings and evidence review, notes, project backups, and Markdown/HTML/JSON report previews.
- Ranks change signals as an ordinal research-priority score; it is not a vulnerability verdict.
- Offers optional AI interpretation with exact context preview, citation checks, and request-only credentials.

## Boundaries and data handling

The initial input contract is PE AMD64. ARM64, x86, ELF, Mach-O, and other formats are outside the supported beta contract. Target binaries are not launched, loaded as drivers, or installed. Native analysis runtimes are external programs, and process supervision is not an operating-system sandbox.

Projects are local. A project owns copied inputs, SQLite snapshots/history, raw comparison data, and provenance. Project data is not encrypted by PatchTrace. Remote interpretation sends the displayed context and prompt to the selected service; no request is sent until the analyst chooses **Send context**. API credentials are held for that request and are not saved to settings or project records.

## Architecture

The Qt interface delegates to separate ingestion, service, persistence, backend, evidence, interpretation, and report layers. Strict versioned records bind artifacts, runs, functions, contexts, and evidence. Ghidriff remains the comparison engine; PatchTrace adds the desktop workflow and project/evidence contracts around it.

For module ownership and test seams, see the [module index](https://github.com/djshellshoxxx/patchtrace/blob/main/docs/modules.md) and [architecture specification](https://github.com/djshellshoxxx/patchtrace/blob/main/docs/specs/architecture.md).

## Screenshots

![Deterministic ranking view using a synthetic sample](https://raw.githubusercontent.com/djshellshoxxx/patchtrace/main/site/assets/screens/ranked.png)

![Raw bytes view using the same synthetic sample](https://raw.githubusercontent.com/djshellshoxxx/patchtrace/main/site/assets/screens/hex.png)
