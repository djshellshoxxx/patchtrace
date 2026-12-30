# Backend and desktop settings

Use `Setup` to edit backend paths and desktop preferences. Select `Save setup` to apply saved changes. Closing with Cancel discards unsaved setup edits.

The documented numeric settings are:

| Setting | Documented range | Meaning |
| --- | --- | --- |
| Comparison timeout | Automatic, or 10–86,400 seconds | Maximum permitted comparison duration |
| Code font size | 8–28 points | Text size in the code panes |
| Interpretation context budget | 512–200,000 characters | Bound used when selecting interpretation context |

The README records defaults of 3,600 seconds, 11 points, and 24,000 characters. **Automatic** uses the limit that comes with a bundled analysis runtime, or 3,600 seconds without one. Once you save a number, that number applies until you choose **Automatic** again. A character budget is different from a provider’s token limit.

`Synchronize code scrolling` stores the preferred paired-pane scrolling behavior.

`Allow Ghidriff symbol-server lookups` is disabled by default. Enabling it permits the backend’s symbol retrieval feature to contact servers. This setting governs that feature; it does not isolate external processes from the network.

`Restrict backend environment to an allowlist` is on by default. Ghidriff, Ghidra and Java then receive only a fixed list of environment variables, so tokens and other variables are left out. Proxy and certificate variables are passed only when symbol-server lookups are allowed. If you saved the setting as off, it stays off. For an external installation, starting PatchTrace with `PATCHTRACE_CHILD_ENV=inherit` turns the allowlist off even when the setting is on. A bundled backend always uses the allowlist.

`Environment passthrough` holds extra variable names to keep while the allowlist is on, separated by commas. Use it when a corporate proxy or JDK setup needs another variable. Names that start with PYTHON, LD_ or DYLD_, names that end in _OPTIONS, BASH_ENV and ENV are rejected.

> UNVERIFIED: the allowlist limits variables, not network access. A native Windows qualification of the allowlist is not recorded here.

Provider kind, endpoint, model, and request credential are entered in the interpretation preview. Credentials are not saved.

The theme is chosen under `View → Theme`, not in Setup. Setup has no worker-count setting. How many secondary engines run at the same time (1 or 2) is set with `Parallel engines` in the `Engines` tab of the [Engine evidence panel](21-engine-evidence-panel.md).

Sources: `README.md;` `docs/specs/ui.md;` `src/patchtrace/tooltips.py;` `src/patchtrace/backend.py.`
