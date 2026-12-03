# Usage guide

## Explore the sample

1. Click **Sample** and choose a parent folder. PatchTrace creates a separate sample project.
2. Select the modified function and inspect older and newer code. Use **Next diff** to move between changed regions.
3. Review the synthetic finding and select its evidence to navigate to the cited code.
4. Add an analyst conclusion or note, choose the review state, and save.
5. Open **Export**, inspect the exact preview, and write Markdown, HTML, or JSON.
6. Close and reopen the project with **Open**.

The sample is synthetic and curated; it does not represent a live model run or analysis of a real binary.

## Create a project

Choose **New**, enter a project name, select the older and newer PE files explicitly, and choose an absent or empty destination directory. Confirm orientation before creating the project. PatchTrace validates and hashes the inputs and keeps project-owned copies without modifying the originals.

## Compare or import

Configure Ghidra, Java, and Ghidriff in **Setup**, run dependency diagnosis, and save the setup before choosing **Run comparison**. Alternatively, select **Import JSON** for a raw Ghidriff result generated from the exact same pair and orientation. A rendered report or unrelated JSON is not an importable comparison.

## Review and export

Use the function filters and paired views to inspect results. Match review and finding review are separate decisions. A report preview states which notes, code, and findings will be included; inspect it before writing the file. Reports redact absolute source paths and exclude API keys and raw provider responses.

For optional interpretation, choose **Interpret selection**, review the exact context, system prompt, and omitted information, then choose a provider and **Send context**. Sending to a remote provider transmits the displayed context and prompt to that service. A valid schema and citation prove traceability, not factual correctness.
