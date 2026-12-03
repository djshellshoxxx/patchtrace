# Installation and setup

## Desktop application

1. Download the Windows x64 per-user setup executable or portable ZIP from [Releases](https://github.com/djshellshoxxx/patchtrace/releases).
2. Download and verify the matching `.sha256` file before running the package.
3. For the installer, run Setup and launch PatchTrace from Start. For the portable build, extract the full ZIP to a user-writable folder and keep `PatchTrace.exe`, `_internal`, documentation, and licenses together.
4. Choose **Sample** for the synthetic walkthrough or **New** to create a project.

The supported desktop target is Windows 11 x64. The application includes Python and Qt for opening projects, trying the sample, reviewing imported comparisons, and exporting reports. The Windows standalone package must be built and qualified on Windows.

## Comparison backend

**Run comparison** uses separately installed Ghidra, Java, and Ghidriff. They are not included in the desktop package and are not installed automatically. The inspected integration baseline is Ghidra 12.0.4, Temurin Java 25, and Ghidriff revision `4f5d895fcbb1eacd65efd81145922c15bb7e741d`.

See the repository [backend installation guide](https://github.com/djshellshoxxx/patchtrace/blob/main/README.md#install-the-comparison-backend) for Windows commands and path setup. A complete, validated offline backend ZIP has not yet been published.

## Verify downloads

In PowerShell, compare the package hash with its published sidecar:

```powershell
$package = 'PatchTrace-Windows-x64-Setup.exe'
Get-FileHash -LiteralPath $package -Algorithm SHA256
Get-Content -LiteralPath "$package.sha256"
```

The Windows packages are unsigned. Keep project directories separate from the application folder so replacing the application does not replace analyst data.
