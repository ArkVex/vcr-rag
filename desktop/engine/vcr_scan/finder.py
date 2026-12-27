"""Find every project below the given folders without entering dependency or cache trees."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from app.dependencies.inventory import Inventory

from vcr_scan import lockfiles

SKIP = {
    ".git", ".hg", ".svn", ".Trash", ".cache", "_cacache", "__pycache__", ".pnpm-store",
    "Library", "Photos Library.photoslibrary", "Caches", "DerivedData",
}  # fmt: skip
# Photo and music libraries hold no code, and opening them makes macOS ask for access to them.
MEDIA = {"Pictures", "Music", "Movies"}
LOOKING = "Looking for projects. If macOS asks for folder access, choose Allow"
GLOBAL_FOLDERS = ("/opt/homebrew/lib", "/usr/local/lib")


@dataclass
class Source:
    path: Path
    format: str
    read: Callable[[], Inventory]


@dataclass
class Project:
    path: Path
    tool: bool  # inside a hidden folder: belongs to an installed program, not to the user
    sources: list[Source] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)


def _requirements(name: str) -> bool:
    return name.endswith(".txt") and "requirements" in name.lower()


def _hidden(path: Path, home: Path) -> bool:
    """Inside a dot folder of the home folder, or outside the home folder's own projects."""
    if not path.is_relative_to(home):
        return str(path).startswith(GLOBAL_FOLDERS)
    return any(part.startswith(".") for part in path.relative_to(home).parts)


def _python_owner(site_packages: Path) -> Path:
    prefix = (
        site_packages.parents[2]
        if site_packages.parent.parent.name == "lib"
        else (site_packages.parents[1])
    )
    environment = (prefix / "pyvenv.cfg").is_file()
    return prefix.parent if environment and "env" in prefix.name.lower() else prefix


def find_projects(
    roots: list[Path], home: Path, report: Callable[[str, int, int], None]
) -> tuple[list[Project], list[str]]:
    projects: dict[Path, Project] = {}
    unreadable: list[str] = []
    seen_folders = 0

    def project(path: Path) -> Project:
        if path not in projects:
            projects[path] = Project(path, _hidden(path, home))
        return projects[path]

    def failed(error: OSError) -> None:
        if isinstance(error, PermissionError) and error.filename:
            unreadable.append(str(error.filename))

    for root in roots:
        for folder, folders, files in os.walk(root, onerror=failed):
            here = Path(folder)
            if here == home:
                # Opening Desktop, Documents or Downloads can wait on a macOS question.
                report(LOOKING, 0, 0)
                folders[:] = [f for f in folders if f not in MEDIA]
            seen_folders += 1
            if seen_folders % 5000 == 0:
                report(LOOKING, len(projects), 0)
            names = set(files)
            if here.name == "site-packages":
                folders.clear()
                if any(e.name.endswith((".dist-info", ".egg-info")) for e in os.scandir(here)):
                    project(_python_owner(here)).sources.append(
                        Source(here, "site-packages", lambda p=here: lockfiles.installed_python(p))
                    )
                continue
            for name in sorted(names & lockfiles.LOCKFILES.keys()):
                reader = lockfiles.LOCKFILES[name]
                project(here).sources.append(
                    Source(here / name, name, lambda p=here / name, r=reader: r(p))
                )
            for name in sorted(filter(_requirements, names)):
                project(here).sources.append(
                    Source(here / name, name, lambda p=here / name: lockfiles.requirements(p))
                )
            if "node_modules" in folders:
                project(here).sources.append(
                    Source(
                        here / "node_modules",
                        "node_modules",
                        lambda p=here: lockfiles.installed_npm(p),
                    )
                )
            elif (
                "package.json" in names
                and not names & lockfiles.NPM_LOCKFILES
                # Installed tools ship package.json files that also name libraries only their
                # authors used. Without a lockfile or node_modules nothing says they are here.
                and not _hidden(here, home)
            ):
                project(here).sources.append(
                    Source(
                        here / "package.json",
                        "package.json",
                        lambda p=here / "package.json": lockfiles.declared_npm(p),
                    )
                )
            if other := sorted(names & lockfiles.UNSUPPORTED):
                project(here).unsupported.extend(other)
            folders[:] = [
                f for f in folders
                if f not in SKIP and f != "node_modules" and not (here / f).is_symlink()
            ]  # fmt: skip
    return sorted(projects.values(), key=lambda p: (p.tool, str(p.path).lower())), unreadable
