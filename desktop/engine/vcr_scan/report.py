"""Match each project's packages with the local advisories and say what to do."""

from __future__ import annotations

import re
import shlex
import time
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.dependencies.inventory import Instance, Inventory
from app.dependencies.parsers import ManifestError
from app.review.registry import Registry
from app.review.remedy import RemedyPlanner

from vcr_scan.advisories import AdvisoryDB, Match
from vcr_scan.finder import Project, find_projects
from vcr_scan.replacements import replacement

SEVERITY = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4, None: 5}
STATUS = {"compromised": 0, "vulnerable": 1, "unknown": 2, "clean": 3}
MAX_PATHS = 5
MAX_FIXES = 3

# How each tool changes a direct dependency, and how it refreshes an indirect one.
_COMMANDS = {
    "package-lock.json": ("npm install {n}@{v}", "npm update {n}"),
    "npm-shrinkwrap.json": ("npm install {n}@{v}", "npm update {n}"),
    "node_modules": ("npm install {n}@{v}", "npm update {n}"),
    "yarn.lock": ("yarn add {n}@{v}", "yarn upgrade {n}"),
    "pnpm-lock.yaml": ("pnpm add {n}@{v}", "pnpm update {n}"),
    "bun.lock": ("bun add {n}@{v}", "bun update {n}"),
    "uv.lock": ('uv add "{n}>={v}"', "uv lock --upgrade-package {n}"),
    "poetry.lock": ("poetry add {n}@{v}", "poetry update {n}"),
    "Pipfile.lock": ("pipenv install {n}=={v}", "pipenv update {n}"),
    "site-packages": ('pip install "{n}=={v}"', 'pip install --upgrade "{n}=={v}"'),
}
_REMOVE = {
    "yarn.lock": "yarn remove {n}",
    "pnpm-lock.yaml": "pnpm remove {n}",
    "bun.lock": "bun remove {n}",
    "uv.lock": "uv remove {n}",
    "poetry.lock": "poetry remove {n}",
    "Pipfile.lock": "pipenv uninstall {n}",
}


class LocalPlanner(RemedyPlanner):
    """The backend's planner, reading advisories from the local file."""

    def __init__(self, db: AdvisoryDB, inventory: Inventory, registry: Registry | None) -> None:
        super().__init__(None, inventory, registry)  # type: ignore[arg-type]
        self._db = db
        self.place = inventory.format
        self.pip = "pip {verb} {rest}"

    def _load_ranges(self, ecosystem: str, normalized_name: str) -> Any:
        return self._db.ranges(ecosystem, normalized_name)


def _command(format_: str, *, direct: bool, name: str, version: str) -> str | None:
    if format_.endswith(".txt"):  # the line to put in the requirements file
        return f"{name}=={version}"
    pair = _COMMANDS.get(format_)
    return pair[0 if direct else 1].format(n=name, v=version) if pair else None


def _fix(title: str, detail: str, command: str | None = None) -> dict[str, Any]:
    return {"title": title, "detail": detail, "command": command}


def _parent(instance: Instance) -> str | None:
    """The project's own dependency at the start of the path."""
    return str(instance.path[0]["name"]) if len(instance.path) > 1 else None


def _malicious_fix(
    instance: Instance, inventory: Inventory, planner: LocalPlanner, *, whole: bool
) -> dict[str, Any]:
    name, parent = instance.name, _parent(instance)
    if not whole:
        safe = planner.safe_versions(instance.ecosystem, name, instance.version)
        if safe:
            return _fix(
                f"Move {name} to {safe[0]}",
                f"Release {instance.version} was published with malicious code. "
                f"{safe[0]} is the next release outside every known affected range.",
                _command(inventory.format, direct=instance.direct, name=name, version=safe[0]),
            )
        return _fix(
            f"Move {name} away from {instance.version}",
            f"Release {instance.version} was published with malicious code. The advisory names "
            "no later clean release: pick one from its page, or go back to an earlier release.",
        )
    if parent and not instance.direct:
        return _fix(
            f"Remove {name}",
            f"The whole package is malicious. {parent} brings it in, so update or remove "
            f"{parent} and check that {name} is gone.",
        )
    kind = "pip uninstall {n}" if instance.ecosystem == "PyPI" else "npm uninstall {n}"
    return _fix(
        f"Remove {name}",
        "The whole package is malicious: no release of it is safe.",
        _REMOVE.get(inventory.format, kind).format(n=name),
    )


def _vulnerable_fix(
    instance: Instance, inventory: Inventory, planner: LocalPlanner
) -> dict[str, Any]:
    name, eco, fmt = instance.name, instance.ecosystem, inventory.format
    safe = planner.safe_versions(eco, name, instance.version)
    if not safe:
        parent = _parent(instance)
        return _fix(
            f"No safe release of {name} is known",
            "Replace the library"
            + (f", or update {parent}, which brings it in" if parent else "")
            + ", or follow the workaround in the advisory.",
        )
    closest = planner._closest(eco, str(instance.version), safe)
    parents = [r for r in instance.required_by if r.location]
    if not instance.direct and any(r.requested is None for r in parents):
        return _fix(
            f"Refresh {name} to {closest} or newer",
            f"{parents[0].name} requests it. {fmt} does not record which versions "
            f"{parents[0].name} accepts, so scan again after the update.",
            _command(fmt, direct=False, name=name, version=closest),
        )
    remedy = planner.propose(instance)
    if remedy.kind == "update_direct" and remedy.to_version:
        return _fix(
            f"Update {name} to {remedy.to_version}",
            (
                f"Installed in the Python environment {planner.place}."
                if fmt == "site-packages"
                else "Your project asks for this library directly."
            )
            + (" This is a new major version: check its release notes."
               if _major(remedy.to_version) != _major(instance.version) else ""),
            _command(fmt, direct=True, name=name, version=remedy.to_version),
        )  # fmt: skip
    if remedy.kind == "regenerate_lockfile" and remedy.to_version:
        return _fix(
            f"Refresh {name} to {remedy.to_version}",
            "The version ranges in use already allow a safe release; only the installed copy "
            "is old.",
            _command(fmt, direct=False, name=name, version=remedy.to_version),
        )
    if remedy.kind == "update_parent" and remedy.package and remedy.to_version:
        direct = any(i.name == remedy.package and i.direct for i in inventory.instances)
        return _fix(
            f"Update {remedy.package} to {remedy.to_version}",
            f"{remedy.package} {remedy.from_version} holds the unsafe {name} in place; "
            f"{remedy.to_version} does not.",
            _command(fmt, direct=direct, name=remedy.package, version=remedy.to_version),
        )
    holder = parents[0] if parents else None
    if eco == "npm" and holder:
        key = "resolutions" if fmt == "yarn.lock" else "overrides"
        entry = f'"{key}": {{ "{name}": "{closest}" }}'
        if fmt == "pnpm-lock.yaml":
            entry = f'"pnpm": {{ {entry} }}'
        return _fix(
            f"Update {holder.name}, or force {name} {closest}",
            f"{holder.name} {holder.version} only accepts {name} {holder.requested}. Look for a "
            "newer release of it first. Otherwise add this to package.json, reinstall and run "
            "your tests, because it overrides what the library asked for.",
            entry,
        )
    return _fix(f"Move {name} to {closest}", "This release is outside every known affected range.")


def _major(version: str | None) -> str:
    return (version or "").split(".", 1)[0]


def _issue(
    found: list[tuple[Instance, Inventory, LocalPlanner]],
    places: set[str],
    matches: list[Match],
) -> dict[str, Any]:
    first = found[0][0]
    malicious = any(m.malicious for m in matches)
    whole = any(m.whole_package for m in matches)
    fixes: list[dict[str, Any]] = []
    paths: list[list[str]] = []
    for instance, inventory, planner in sorted(
        found, key=lambda f: (not f[0].direct, len(f[0].path))
    ):
        path = [f"{s['name']} {s['version'] or ''}".strip() for s in instance.path]
        if path not in paths:
            paths.append(path)
        if len(fixes) < MAX_FIXES:
            fix = (
                _malicious_fix(instance, inventory, planner, whole=whole)
                if malicious
                else _vulnerable_fix(instance, inventory, planner)
            )
            in_environment = fix["command"] and fix["command"].startswith("pip ")
            if in_environment:
                _, verb, rest = fix["command"].split(" ", 2)
                fix["command"] = planner.pip.format(verb=verb, rest=rest)
            # Two environments need the same change twice, once in each.
            if all(
                (in_environment or fix["title"] != f["title"])
                and (not fix["command"] or fix["command"] != f["command"])
                for f in fixes
            ):
                fixes.append(fix)
    no_release = whole or not found[0][2].safe_versions(first.ecosystem, first.name, first.version)
    other = replacement(first.ecosystem, first.name, malicious=malicious) if no_release else None
    return {
        "name": first.name,
        "ecosystem": first.ecosystem,
        "version": first.version,
        "level": "compromised" if malicious else "vulnerable",
        "severity": min((m.severity for m in matches), key=lambda s: SEVERITY.get(s, 5)),
        "dev": all(i.dev for i, _, _ in found),
        "found_in": sorted(places),
        "paths": paths[:MAX_PATHS],
        "path_count": len(paths),
        "fixes": fixes,
        "replacement": asdict(other) if other else None,
        "advisories": [
            {
                "id": m.id,
                "label": m.cve_ids[0] if m.cve_ids else m.id,
                "summary": m.summary,
                "severity": m.severity,
                "malicious": m.malicious,
                "url": m.url,
            }
            for m in sorted(matches, key=lambda m: (not m.malicious, SEVERITY.get(m.severity, 5)))
        ],
    }


def scan_project(project: Project, db: AdvisoryDB, registry: Registry | None) -> dict[str, Any]:
    sources: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str, str | None], list[tuple[Instance, Inventory, LocalPlanner]]] = {}
    places: dict[tuple[str, str, str | None], set[str]] = {}
    matches: dict[tuple[str, str, str | None], list[Match]] = {}
    packages: set[tuple[str, str, str | None]] = set()
    manager = _npm_manager(project.path)
    for source in project.sources:
        try:
            inventory = source.read()
            if inventory.format in {"node_modules", "package.json"}:
                inventory.format = manager
        except (ManifestError, OSError, ValueError, RecursionError, AttributeError, TypeError) as e:
            sources.append(
                {"path": str(source.path), "format": source.format, "packages": 0,
                 "error": str(e)[:200] or type(e).__name__}
            )  # fmt: skip
            continue
        planner = LocalPlanner(db, inventory, registry)
        if source.format == "site-packages":
            planner.place, planner.pip = _environment(source.path, project.path)
        for instance in inventory.instances:
            key = (instance.ecosystem, instance.normalized_name, instance.version)
            packages.add(key)
            if key not in matches:
                matches[key] = db.match(*key)
            if matches[key]:
                grouped.setdefault(key, []).append((instance, inventory, planner))
                places.setdefault(key, set()).add(
                    planner.place if source.format == "site-packages" else source.format
                )
        sources.append(
            {"path": str(source.path),
             "format": planner.place if source.format == "site-packages" else source.format,
             "packages": len(inventory.instances), "error": None}
        )  # fmt: skip
    if registry is not None:
        for found in grouped.values():
            found[0][2].prefetch([i for i, _, _ in found])
    issues = [_issue(found, places[key], matches[key]) for key, found in grouped.items()]
    issues.sort(
        key=lambda i: (i["level"] != "compromised", i["dev"], SEVERITY.get(i["severity"], 5),
                       i["name"])
    )  # fmt: skip
    unpinned = sorted({name for _, name, version in packages if version is None})
    if issues:
        status = issues[0]["level"]
    elif len(unpinned) < len(packages) or (not packages and not _incomplete(sources)):
        status = "clean"
    else:
        status = "unknown"
    return {
        "path": str(project.path),
        "name": project.path.name or str(project.path),
        "tool": project.tool,
        "status": status,
        "package_count": len(packages),
        "unpinned": unpinned,
        "unsupported": project.unsupported,
        "sources": sources,
        "issues": issues,
    }


def _environment(site_packages: Path, project: Path) -> tuple[str, str]:
    """Name a Python environment, and the pip command that changes that one and no other."""
    root = site_packages.parents[2]  # <root>/lib/python3.x/site-packages
    try:
        settings = (root / "pyvenv.cfg").read_text(errors="replace")
    except OSError:
        return str(site_packages), "pip {verb} {rest}"
    inside = root != project and root.is_relative_to(project)
    place = str(root.relative_to(project)) if inside else str(root)
    if re.search(r"^uv\s*=", settings, re.MULTILINE):
        # Environments made by uv do not contain pip.
        return place, f"uv pip {{verb}} --python {shlex.quote(place)} {{rest}}"
    return place, f"{shlex.quote(place + '/bin/python')} -m pip {{verb}} {{rest}}"


def _npm_manager(folder: Path) -> str:
    """The lockfile that governs a folder; in a monorepo it sits in a parent folder."""
    for candidate in [folder, *folder.parents][:5]:
        for name in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"):
            if (candidate / name).is_file():
                return name
    return "package-lock.json"


def _incomplete(sources: list[dict[str, Any]]) -> bool:
    return not sources or any(s["error"] for s in sources)


def scan(
    roots: list[Path],
    db: AdvisoryDB,
    report: Callable[[str, int, int], None],
    *,
    home: Path | None = None,
    registry: Registry | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    projects, unreadable = find_projects(roots, home or Path.home(), report)
    results = []
    for index, project in enumerate(projects):
        if index % 10 == 0:
            report("Checking libraries", index, len(projects))
        results.append(scan_project(project, db, registry))
    results.sort(key=lambda p: (STATUS[p["status"]], p["tool"], p["path"].lower()))
    count = {s: sum(1 for p in results if p["status"] == s) for s in STATUS}
    return {
        "scanned_at": datetime.now(UTC).isoformat(),
        "seconds": round(time.monotonic() - started, 1),
        "roots": [str(r) for r in roots],
        "advisories": db.info(),
        "totals": {
            **count,
            "projects": len(results),
            "packages": sum(p["package_count"] for p in results),
        },
        "unreadable": unreadable[:200],
        "projects": results,
    }
