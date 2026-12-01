# Pages build isolation and dependency hashes

## Scope and existing failure

The Pages build uses Python 3.12 on the workflow's Linux x86-64 runner. It
installs site tooling and pytest only; installing the desktop application or
its dependencies is outside this job's contract. The existing invocation loads
the shared application `tests/conftest.py`, whose automatic KEV fixture imports
application modules. A clean site-only environment therefore fails before a
site test runs because `pydantic` is absent.

This contract applies to the Pages dependency installation and isolated site tests.
Mergify reporting additionally grants `id-token: write` to the build job alongside
`contents: read`; deployment permissions remain separate. Action references,
push/path triggers, artifact upload, deployment environment, and the `[no deploy]`
condition retain their existing behavior.
The application's ordinary test invocation and shared fixtures stay unchanged.

## Dependency installation

`tools/site/requirements.txt` remains the portable build-only declaration for
Pillow 12.3.0 and Segno 1.6.6. A separate
`tools/site/requirements-ci.lock` contains the complete Pages test/build closure
for Linux x86-64 and CPython 3.12: those same build tools, pytest 9.2.0, and its
required dependencies. Each distribution is pinned with `==` and has a SHA-256
digest of an explicitly reviewed wheel. The workflow installs that lock with
both `--require-hashes` and `--only-binary=:all:`; no extra unpinned package is
appended to the command. Dependency resolution remains enabled so an omitted
transitive dependency is refused rather than silently ignored.

Hashes must come from freshly retrieved version-specific PyPI metadata and be
verified against downloaded wheel bytes. Preserve the filenames, source URLs,
metadata, sizes, hashes, and wheel `METADATA` requirements in the engineering
evidence. Changes to pinned versions or accepted wheels require review and a
fresh clean-environment installation. This lock qualifies only the named Linux
CI lane; other operating systems and the repository's other pip-install lanes
remain separate work. CODEX-5 remains open until those other lanes are resolved.

## Site test isolation

The Pages job continues to collect every `tests/test_site_*.py` file and runs
their existing assertions. Its pytest command uses `--noconftest` so the
application's automatic fixtures do not import desktop dependencies, and
`--disable-plugin-autoload` so unrelated installed plugins do not become an
implicit part of the declared site environment. Pytest's built-in fixtures
remain available. Do not add skip markers, suppress failures, or remove site
tests to achieve a passing job.

The existing screenshot-regeneration test requires the application GUI and
may report its existing PySide6-unavailable skip in a site-only environment.
This is separate from the site build and must remain visible in results;
site-only execution does not establish native GUI or screen-reader acceptance.

## Mergify result reporting

The unchanged site-test command receives only
`PYTEST_ADDOPTS=--junitxml=build/mergify/pages-build.xml` on its own step.
Pytest's built-in JUnit reporter works with plugin autoloading disabled and
adds no test-client dependency. The native Mergify pytest plugin can apply
remote quarantine, team-skips and retry policy; a report uploaded after pytest
finishes preserves the owner's requirement that test selection and outcomes
remain unchanged.

The subsequent SHA-pinned `mergifyio/gha-mergify-ci` v33 action installs its
Mergify CLI 2026.11.26 and uploads this report under `pages/build`. It runs after
success or failure only when the report exists and the run is not a fork pull
request, and receives the original test-step outcome. No `continue-on-error`,
token input or `MERGIFY_TOKEN` is added. The action exchanges the job's GitHub
ID token; uploads require a matching Mergify trust policy and Test Engine
enabled for this repository. Original dependency locks, installation command,
runtime, test command, deployment gate and deploy-job permissions remain
unchanged.

## Verification

- A clean environment installs only the locked distributions and passes
  `pip check`, the full site-test selection, and the real site build.
- A damaged SHA-256 and an omitted required transitive dependency must each
  make a fresh hashed pip installation fail. Controls use local wheels and
  never execute an analyzed target.
- Source checks require pinned, unique, hashed entries for the full declared
  closure, preserve the build-only version declarations, and verify the
  workflow's install/test commands without changing deployment behavior.
- Retain the original application-fixture failure, exact source identities,
  commands, logs, and explicit skips. Local tests do not prove a hosted Pages
  deployment; no dispatch or deployment is part of this change.

References: [pip hash-checking requirements](https://pip.pypa.io/en/stable/topics/secure-installs/),
[pytest command-line options](https://docs.pytest.org/en/stable/reference/reference.html#command-line-flags),
[Pages deployment control](pages-deployment-control.md).
