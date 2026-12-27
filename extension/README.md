# VCR-RAG browser extension

Reviews the dependency files of the GitHub repository open in the browser. For every
affected package it shows the dependency path that selects it, the affected range, a remedy
with the checks it passed, and an explanation with sources.

## Install (Brave or Chrome 116+)

1. Start the service: `docker compose up -d --build` in the repository root.
2. Open `brave://extensions` (or `chrome://extensions`) and switch on **Developer mode**.
3. Choose **Load unpacked** and select this `extension` folder.
4. Open a public GitHub repository, click the extension icon, then **Review this revision**.

The service is looked for on ports 8000 and 8099 of this computer. Set another port under
**Settings** in the panel.

## What it does

* **Revision selection.** The branch, tag or commit on the page is resolved to a commit id.
* **Files.** `package-lock.json`, `package.json` (when it has no lockfile) and
  `requirements*.txt`; at most 10 files, 8 MB each. Unused lockfile fields are removed before sending.
* **Watch for changes.** Watched repositories are reviewed every 3 hours while the browser is
  running, with a notification for new or reopened findings.
* **Workarounds.** A recorded workaround marks a finding as mitigated, never as closed. It has
  to be confirmed again when the installed version or the advisory changes.

## Limits

* Public repositories only; GitHub allows 60 anonymous API requests per hour.
* `requirements.txt` does not record who requires a package, so its entries are all shown as
  direct.
* The planner looks one parent up. When a fix needs changes to several packages, the finding
  stays unresolved.
* A passed check means that release metadata and stored advisories agree. It does not mean the
  upgrade is compatible with the project's code: run the project's tests.

## Where data goes

The extension reads from GitHub and sends dependency files only to the service on this
computer. That service contacts the npm and PyPI registries when `REGISTRY_LOOKUP=true`
(package names), and the configured language model when **Explain with sources** is used
(the finding, its path and advisory text).

Unit tests: `npm test` (Node 20 or newer, no packages to install).
