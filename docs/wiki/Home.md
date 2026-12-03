# PatchTrace

**Compare binaries. Trace fixes. Investigate flaws.** PatchTrace is a Windows desktop workspace for comparing Windows x64 PE binaries and investigating what a patch changed.

Start with older and newer `.exe`, `.dll`, or `.sys` files, explicitly choose their order, then run Ghidriff or import its JSON. Review function matches and paired code, follow evidence, record analyst notes, and export a report. The optional interpretation workflow previews its exact context before sending it to a selected provider.

![PatchTrace synthetic sample workspace](https://raw.githubusercontent.com/djshellshoxxx/patchtrace/main/site/assets/screens/workspace.png)

The screenshot uses an authored synthetic sample. It is not a real binary analysis or live AI output.

## Start here

- [Installation and setup](Installation-and-Setup)
- [Features and architecture](Features-and-Architecture)
- [Usage guide](Usage-Guide)
- [Troubleshooting and FAQ](Troubleshooting-and-FAQ)

## Project links

- [Windows releases](https://github.com/djshellshoxxx/patchtrace/releases)
- [Source repository](https://github.com/djshellshoxxx/patchtrace)
- [CDL-themed showcase](https://djshellshoxxx.github.io/patchtrace/) — GitHub Pages must first be enabled with the GitHub Actions source.
- [Circuit Drift Labs](https://djshellshoxxx.github.io/circuitdriftlabs/)

PatchTrace is an analyst aid, not a vulnerability verdict. A function change, matching score, or model assessment does not establish that a vulnerability exists.
