# `patchtrace package-source`

Inspect one explicitly selected local CAB or CAB-form MSU file on **Windows
AMD64 with 64-bit Python**. The command reads the source and reports its basename,
size and SHA-256, and with `--json` also its Windows file identity. It creates no
project or output files, contacts no provider and runs no package payload.

```console
patchtrace package-source "C:\Packages\update.cab"
patchtrace package-source "C:\Packages\update.msu" --json
patchtrace package-source --help
```

`FILE` may be an absolute local path or a path relative to the working directory.
Select an ordinary file on a local drive. Network shares, device paths, alternate
streams, drive-relative paths such as `C:update.cab`, traversal components and
reparse points are refused. Linux, macOS and unsupported Windows architectures
report `PT-ACQ-UNSUPPORTED` before opening the source.

The drive must be NTFS or ReFS, because the command needs a stable identity for
the file while it reads it. USB sticks are often FAT32 or exFAT, and mounted ISO
images are UDF or CDFS: copy the package to an NTFS drive first. A file name that
is a device name such as `NUL.cab`, starts with a space, ends with a space or dot,
or contains control or invisible characters is refused too; rename the file first.

## What a successful inspection establishes

The command reads the entire captured file within its size and time limits. It
requires at least 36 bytes and the `MSCF` cabinet prefix, hashes the complete
source, and rechecks the held file identity and selected name before returning.
The source is opened read-only and held against conflicting write or delete
access until those checks finish. A changing, inaccessible or refused source
does not produce a successful result.

Text output contains the basename, byte count, SHA-256 and `Signature: unknown`.
With `--json`, standard output contains one `enrichment-cli/1` envelope for
command `package-source`, with status `complete` and a result containing:

- `display_name`, `size` and `sha256`;
- `file_identity`: `volume_serial`, the full 128-bit `file_id`, `size` and
  `last_write_ticks`;
- an empty `source_claims` list and `signature_state: "signature-unknown"`.

The result records the basename rather than the selected full path. A digest
identifies the observed bytes; it does not authenticate their publisher.

## Source inspection and package import

This command does not validate the complete cabinet structure, enumerate or
decompress members, reconstruct delta payloads, create a comparison project,
or install an update. The filename extension and a successful prefix/hash check
do not prove that the file is a usable package. Signature trust, product/build
claims and eligibility for import remain unverified.

Complete package extraction and project import are separate, unfinished
capabilities. Their native decoder, staging, packaging and runtime acceptance
requirements still apply; source inspection does not satisfy those gates.
There is no matching desktop import control for this command.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Source inspection completed; signature state remains unknown. |
| 2 | Invalid arguments, a missing or refused file (`PT-ACQ-INPUT`) or unsupported platform (`PT-ACQ-UNSUPPORTED`). |
| 3 | Inspection could not complete: the file cannot be read or is in use, or a verification (`PT-ACQ-VERIFY`) or budget (`PT-ACQ-LIMIT`) check failed. |
| 5 | Cancelled (`PT-ACQ-CANCEL`). |

If the file is in use, close applications writing the selected file and choose an
ordinary local file before retrying. Preserve a verification failure instead of
treating it as a partial successful hash. For the complete boundary and remaining
acceptance requirements, see [the local package contract](../specs/local-package-intake.md).
