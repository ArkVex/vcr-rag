"""Turn lockfiles and installed packages into the backend's ``Inventory``.

Everything is read as data: no package manager, script or project code is run.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from app.dependencies import inventory as base
from app.dependencies.inventory import Instance, Inventory, Requirer, build_inventory
from app.dependencies.parsers import ManifestError
from app.ingestion.normalize import normalize_package_name

base.MAX_DEPENDENCIES = 200_000  # the web limit protects a server; these are local files
MAX_FILE = 64 * 1024 * 1024
_REGISTRY_VERSION = re.compile(r"^v?\d[\w.+!-]*$")


@dataclass
class Node:
    name: str
    version: str
    needs: dict[str, str | None] = field(default_factory=dict)  # child node id -> requested
    dev: bool = False


def read_text(path: Path) -> str:
    if path.stat().st_size > MAX_FILE:
        raise ManifestError("file is larger than 64 MB")
    return path.read_text(encoding="utf-8-sig", errors="replace")


def _json_object(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(read_text(path))
    except (OSError, ValueError, ManifestError):
        return {}
    return data if isinstance(data, dict) else {}


def _declared(package_json: dict[str, Any]) -> dict[str, str]:
    found: dict[str, str] = {}
    for section in ("devDependencies", "optionalDependencies", "dependencies"):
        deps = package_json.get(section)
        if isinstance(deps, dict):
            found.update({str(k): v for k, v in deps.items() if isinstance(v, str)})
    return found


def graph_inventory(
    path: Path, format_: str, ecosystem: str, nodes: dict[str, Node], roots: dict[str, str | None]
) -> Inventory:
    """Follow the graph from the project, so each package gets its shortest path."""
    result = Inventory(str(path), format_, ecosystem)
    known: dict[str, Instance] = {}
    for key, node in nodes.items():
        if not _REGISTRY_VERSION.match(node.version):
            result.not_checked.append(
                {"entry": f"{node.name}@{node.version}"[:200], "reason": "non-registry source"}
            )
            continue
        known[key] = Instance(
            name=node.name,
            normalized_name=normalize_package_name(ecosystem, node.name),
            ecosystem=ecosystem,
            version=node.version,
            specifier=None,
            location=key,
            direct=False,
            dev=node.dev,
        )
    needed = {child for node in nodes.values() for child in node.needs}
    # Not every format names the project's own dependencies; those nobody requires must be.
    start = {**{k: None for k in known if k not in needed}, **roots}
    queue: deque[str] = deque()

    def visit(key: str, requested: str | None, parent: Instance | None) -> None:
        child = known.get(key)
        if child is None:
            return
        child.required_by.append(
            Requirer(
                parent.name if parent else "project",
                parent.version if parent else None,
                parent.location if parent else "",
                requested,
            )
        )
        child.direct = child.direct or parent is None
        if not child.path:
            step = {"name": child.name, "version": child.version, "requested": requested}
            child.path = [*(parent.path if parent else []), step]
            queue.append(key)

    for key, requested in start.items():
        visit(key, requested, None)
    while queue:
        key = queue.popleft()
        for child, requested in nodes[key].needs.items():
            visit(child, requested, known[key])
    for instance in known.values():  # a cycle that nothing outside it requests
        if not instance.path:
            instance.path = [
                {"name": instance.name, "version": instance.version, "requested": None}
            ]
    result.instances = list(known.values())
    return result


# ----------------------------------------------------------------------------- npm family


def _spec_name(spec: str) -> tuple[str, str]:
    """``@scope/name@range`` -> (name, range)."""
    cut = spec.find("@", 1)
    return (spec, "") if cut < 0 else (spec[:cut], spec[cut + 1 :])


def _alias(name: str, requested: str) -> str:
    """The real package behind ``alias@npm:real@range``."""
    if requested.startswith("npm:"):
        real, version = _spec_name(requested[4:])
        if version or real.startswith("@") or not _looks_like_range(real):
            return real
    return name


def _looks_like_range(text: str) -> bool:
    return bool(re.match(r"^[\^~<>=*\dvx]", text))


def yarn_lock(path: Path) -> Inventory:
    """Yarn 1 and the YAML-like format of later versions."""
    nodes: dict[str, Node] = {}
    by_spec: dict[str, str] = {}
    wants: dict[str, dict[str, str]] = {}
    specs: list[str] = []
    version = section = ""
    needs: dict[str, str] = {}

    def finish() -> None:
        if specs and version and specs[0] != "__metadata" and "@workspace:" not in specs[0]:
            name, requested = _spec_name(specs[0])
            name = _alias(name, requested)
            key = f"{name}@{version}"
            nodes.setdefault(key, Node(name, version))
            wants[key] = dict(needs)
            for spec in specs:
                by_spec[spec] = key

    for raw in read_text(path).splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip())
        text = raw.strip()
        if indent == 0:
            finish()
            specs = [s.strip().strip('"') for s in text.rstrip(":").strip('"').split(",")]
            version, section, needs = "", "", {}
        elif indent == 2:
            section = text[:-1] if text.endswith(":") else ""
            match = re.match(r'^version:?\s+"?([^"]+)"?$', text)
            if match:
                version = match.group(1)
        elif indent == 4 and section in {"dependencies", "optionalDependencies"}:
            match = re.match(r'^"?([^"\s:]+(?:/[^"\s:]+)?)"?:?\s+"?([^"]*)"?$', text)
            if match:
                needs[match.group(1)] = match.group(2)
    finish()

    def find(name: str, requested: str) -> str | None:
        return by_spec.get(f"{name}@{requested}") or by_spec.get(f"{name}@npm:{requested}")

    for key, wanted in wants.items():
        for name, requested in wanted.items():
            if child := find(name, requested):
                nodes[key].needs[child] = requested
    declared = _declared(_json_object(path.with_name("package.json")))
    roots = {k: v for n, v in declared.items() if (k := find(n, v))}
    return graph_inventory(path, "yarn.lock", "npm", nodes, roots)


def pnpm_lock(path: Path) -> Inventory:
    try:
        loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
        data = yaml.load(read_text(path), Loader=loader)  # noqa: S506 - a safe loader
    except yaml.YAMLError as exc:
        raise ManifestError("pnpm-lock.yaml is not valid YAML") from exc
    if not isinstance(data, dict):
        raise ManifestError("pnpm-lock.yaml must be a mapping")

    def split(key: str) -> tuple[str, str]:
        # name@1.2.3(peer@1.0.0), /name@1.2.3(...) or, in version 5, /name/1.2.3_peer@1.0.0
        match = re.match(r"^/?((?:@[^/]+/)?[^/@]+)[@/]([^(_]+)", key)
        return (match[1], match[2]) if match else (key, "")

    entries = data.get("snapshots") or data.get("packages") or {}
    nodes: dict[str, Node] = {}
    for key, info in entries.items():
        name, version = split(str(key))
        nodes[str(key)] = Node(name, version, dev=bool((info or {}).get("dev")))

    def find(name: str, value: Any) -> str | None:
        text = str(value)
        options = (f"{name}@{text}", f"/{name}@{text}", f"/{name}/{text}", text, f"/{text}")
        return next((o for o in options if o in nodes), None)

    for key, info in entries.items():
        for section in ("optionalDependencies", "dependencies"):
            for name, value in ((info or {}).get(section) or {}).items():
                if child := find(str(name), value):
                    nodes[str(key)].needs[child] = None
    roots: dict[str, str | None] = {}
    for importer in (data.get("importers") or {".": data}).values():
        for section in ("devDependencies", "optionalDependencies", "dependencies"):
            for name, value in ((importer or {}).get(section) or {}).items():
                old = (importer.get("specifiers") or {}).get(name)
                requested = value.get("specifier") if isinstance(value, dict) else old
                version = value.get("version") if isinstance(value, dict) else value
                if child := find(str(name), version):
                    roots[child] = requested if isinstance(requested, str) else None
    return graph_inventory(path, "pnpm-lock.yaml", "npm", nodes, roots)


def bun_lock(path: Path) -> Inventory:
    try:
        data = json.loads(re.sub(r",(\s*[}\]])", r"\1", read_text(path)))
        packages = {k: v for k, v in data["packages"].items() if isinstance(v, list) and v}
    except (ValueError, KeyError, AttributeError, TypeError) as exc:
        raise ManifestError("bun.lock could not be read") from exc
    nodes = {key: Node(*_spec_name(str(entry[0]))) for key, entry in packages.items()}

    def find(owner: str, name: str) -> str | None:
        parts = owner.split("/") if owner else []
        while parts:  # nearest copy first, then outwards
            if (key := "/".join([*parts, name])) in nodes:
                return key
            parts.pop()
        return name if name in nodes else None

    for key, entry in packages.items():
        info = next((e for e in entry if isinstance(e, dict)), {})
        for section in ("optionalDependencies", "dependencies"):
            for name, requested in (info.get(section) or {}).items():
                if child := find(key, name):
                    nodes[key].needs[child] = requested
    roots: dict[str, str | None] = {}
    for workspace in (data.get("workspaces") or {}).values():
        for name, requested in _declared(workspace).items():
            if child := find("", name):
                roots[child] = requested
    return graph_inventory(path, "bun.lock", "npm", nodes, roots)


def npm_lock(path: Path) -> Inventory:
    sibling = path.with_name("package.json")
    package_json = read_text(sibling) if sibling.is_file() else None
    try:
        return base._lockfile_inventory(str(path), read_text(path), package_json)
    except ManifestError:
        if package_json is None:
            raise
        return base._lockfile_inventory(str(path), read_text(path), None)


def installed_npm(project: Path) -> Inventory:
    """What is really in ``node_modules``, which can differ from the lockfile."""
    modules = project / "node_modules"
    packages: dict[str, Any] = {}
    hidden = _json_object(modules / ".package-lock.json").get("packages")
    if isinstance(hidden, dict):
        packages.update(hidden)
    else:
        stack = [(modules, "node_modules")]
        while stack:
            directory, prefix = stack.pop()
            try:
                children = sorted(directory.iterdir())
            except OSError:
                continue
            for child in children:
                if child.name.startswith(".") or not child.is_dir():
                    continue
                if child.name.startswith("@") and "/" not in prefix.rsplit("node_modules", 1)[1]:
                    stack.append((child, f"{prefix}/{child.name}"))
                    continue
                info = _json_object(child / "package.json")
                location = f"{prefix}/{child.name}"
                if isinstance(info.get("version"), str):
                    packages[location] = {
                        k: info[k]
                        for k in ("name", "version", "dependencies", "optionalDependencies")
                        if k in info
                    }
                if not child.is_symlink() and (child / "node_modules").is_dir():
                    stack.append((child / "node_modules", f"{location}/node_modules"))
    root = _json_object(project / "package.json")
    packages[""] = {
        k: root[k]
        for k in ("dependencies", "devDependencies", "optionalDependencies")
        if isinstance(root.get(k), dict)
    }
    result = base._lockfile_inventory(str(modules), json.dumps({"packages": packages}), None)
    result.format = "node_modules"
    return result


def declared_npm(path: Path) -> Inventory:
    """Only names are known: useful to spot packages that are malicious as a whole."""
    return build_inventory(str(path), read_text(path))


# -------------------------------------------------------------------------------- Python


def _toml(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(read_text(path))
    except tomllib.TOMLDecodeError as exc:
        raise ManifestError(f"{path.name} is not valid TOML") from exc


def python_lock(path: Path) -> Inventory:
    """uv.lock and poetry.lock."""
    nodes: dict[str, Node] = {}
    by_name: dict[str, list[str]] = {}
    wants: dict[str, dict[str, str | None]] = {}
    roots: dict[str, str | None] = {}
    for package in _toml(path).get("package", []):
        name = normalize_package_name("PyPI", str(package.get("name", "")))
        version = str(package.get("version", ""))
        source = package.get("source") or {}
        deps = package.get("dependencies") or {}
        wanted: dict[str, str | None] = {}
        if isinstance(deps, list):  # uv
            groups = [deps, *(package.get("dev-dependencies") or {}).values()]
            wanted = {str(d["name"]): None for g in groups for d in g if "name" in d}
        else:  # poetry
            for dep, spec in deps.items():
                requested = spec if isinstance(spec, str) else None
                wanted[dep] = requested if requested and requested[0] in "<>=!~" else None
        if {"editable", "virtual", "directory"} & set(source):
            roots.update(wanted)
            continue
        key = f"{name}=={version}"
        nodes[key] = Node(name, version)
        by_name.setdefault(name, []).append(key)
        wants[key] = wanted

    def find(name: str) -> list[str]:
        return by_name.get(normalize_package_name("PyPI", name), [])

    for key, wanted in wants.items():
        nodes[key].needs = {child: spec for n, spec in wanted.items() for child in find(n)}
    direct = {child: spec for n, spec in roots.items() for child in find(n)}
    return graph_inventory(path, path.name, "PyPI", nodes, direct)


def pipfile_lock(path: Path) -> Inventory:
    data = _json_object(path)
    nodes = {
        f"{name}{info['version']}": Node(name, info["version"].lstrip("="), dev=group == "develop")
        for group in ("develop", "default")
        for name, info in (data.get(group) or {}).items()
        if isinstance(info, dict) and isinstance(info.get("version"), str)
    }
    return graph_inventory(path, "Pipfile.lock", "PyPI", nodes, {})


def requirements(path: Path) -> Inventory:
    return build_inventory(str(path), read_text(path))


def installed_python(site_packages: Path) -> Inventory:
    nodes = {}
    for entry in site_packages.iterdir():
        match = re.match(r"^(?P<n>.+?)-(?P<v>\d[^-]*)\.(?:dist|egg)-info$", entry.name)
        if match:
            name = normalize_package_name("PyPI", match["n"])
            nodes[f"{name}=={match['v']}"] = Node(name, match["v"])
    return graph_inventory(site_packages, "site-packages", "PyPI", nodes, {})


LOCKFILES: dict[str, Callable[[Path], Inventory]] = {
    "package-lock.json": npm_lock,
    "npm-shrinkwrap.json": npm_lock,
    "yarn.lock": yarn_lock,
    "pnpm-lock.yaml": pnpm_lock,
    "bun.lock": bun_lock,
    "uv.lock": python_lock,
    "poetry.lock": python_lock,
    "Pipfile.lock": pipfile_lock,
}
NPM_LOCKFILES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
}
UNSUPPORTED = {
    "bun.lockb",
    "go.sum",
    "Cargo.lock",
    "pubspec.lock",
    "Podfile.lock",
    "Gemfile.lock",
    "composer.lock",
}
