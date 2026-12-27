# VCR Guard

A native Mac app that stays in the menu bar, finds every npm and Python project on the
computer, and tells you which ones contain a compromised or vulnerable library and what to
use instead.

## Build and install

Needs macOS 14 or newer on Apple silicon, the Xcode command line tools and [uv](https://docs.astral.sh/uv/).

```bash
./build.sh
ditto "dist/VCR Guard.app" ~/Applications/"VCR Guard.app"
open ~/Applications/"VCR Guard.app"
```

The first run downloads the OSV advisory exports for npm and PyPI (about 265 MB, once). Later
updates fetch only the advisories that changed.

macOS asks whether the app may read Desktop, Documents and Downloads. Choose Allow, or projects
in those folders are skipped. The build is signed ad hoc, so macOS asks again after a rebuild.

## What it reports

| Status | Meaning |
|---|---|
| Compromised | A release with malicious code is installed or locked |
| Vulnerable | A known security hole affects the version in use |
| Cannot tell | No exact versions are recorded, so only known malicious names could be compared |
| No known problems | No known advisory matches |

For each affected library it shows the dependency path, the closest safe release and the
command for the package manager in use. When no safe release exists it names a maintained
replacement if one is known, and it points out names that imitate a popular library.

The whole home folder is searched except `Library`, `Pictures`, `Music` and `Movies`; add other
folders in Settings. It reads package-lock, npm-shrinkwrap, yarn, pnpm, bun, uv, Poetry and Pipenv lockfiles,
`requirements*.txt`, `node_modules` and Python environments. It never runs project code and
never changes a project.

## Watching

While the app is open it scans every 6 hours, refreshes advisories once a day, and sends a
notification when a newly compromised library appears. Turn on "Open at login" in Settings to
keep it running after a restart.

## Privacy

Scans happen on the device. The only network traffic is the advisory download from OSV. The
optional setting "Look up newer releases on npm and PyPI" is off by default because it sends
the names of affected libraries to those sites.

## Limits

* npm and PyPI only. Files of other ecosystems are listed as not checked.
* It finds what has been published as an advisory. A brand new attack is invisible until then.
* The replacement list in `engine/vcr_scan/replacements.py` is kept by hand and is short.
* Mac only. The Python engine is portable, but the window and menu bar are SwiftUI.

## Tests

```bash
cd engine && python -m pytest tests
```
