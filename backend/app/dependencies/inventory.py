"""Dependency inventory: every installed package instance with the path that selects it.

The manifest parsers report *which* packages a file resolves. A review also needs *why* a
copy is there: two copies of one library under different parents are separate instances,
and the remedy depends on the parent that requests each of them. Files are read as data;
nothing is installed or executed.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any

from app.dependencies.parsers import (
    MAX_DEPENDENCIES,
    Dependency,
    Manifest,
    ManifestError,
    _load_json,
    _npm_name_from_path,
    decode,
    parse_manifest,
)
from app.ingestion.normalize import normalize_package_name


@dataclass
class Requirer:
    """One package (or the project itself) that requests an instance."""

    name: str
    version: str | None
    location: str  # "" for the project
    requested: str | None


@dataclass
class Instance:
    name: str
    normalized_name: str
    ecosystem: str
    version: str | None
    specifier: str | None
    location: str
    direct: bool
    dev: bool
    # Shortest chain from the project: [{name, version, requested}, ..., this package].
    path: list[dict[str, str | None]] = field(default_factory=list)
    required_by: list[Requirer] = field(default_factory=list)

    @property
    def path_key(self) -> str:
        return " > ".join(str(step["name"]) for step in self.path) or self.location


@dataclass
class Inventory:
    file_path: str
    format: str
    ecosystem: str
    instances: list[Instance] = field(default_factory=list)
    not_checked: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_manifest(self) -> Manifest:
        return Manifest(
            format=self.format,  # type: ignore[arg-type]
            ecosystem=self.ecosystem,
            dependencies=[
                Dependency(
                    name=i.name,
                    normalized_name=i.normalized_name,
                    ecosystem=i.ecosystem,
                    version=i.version,
                    specifier=i.specifier,
                    pinned=i.version is not None,
                    location=i.location,
                    dev=i.dev,
                )
                for i in self.instances
            ],
            not_checked=list(self.not_checked),
            warnings=list(self.warnings),
        )

    def by_location(self) -> dict[str, Instance]:
        return {i.location: i for i in self.instances}

    def follow(self, names: list[str]) -> Instance | None:
        """The instance a chain of package names resolves to, or None if the chain is gone."""
        current: Instance | None = None
        for name in names:
            parent = current.location if current else ""
            current = next(
                (
                    i
                    for i in self.instances
                    if i.name == name and any(r.location == parent for r in i.required_by)
                ),
                None,
            )
            if current is None:
                return None
        return current

    def to_json(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_json(cls, data: dict[str, Any]) -> Inventory:
        instances = [
            Instance(**{**raw, "required_by": [Requirer(**r) for r in raw["required_by"]]})
            for raw in data["instances"]
        ]
        return cls(**{**data, "instances": instances})


def _v1_packages(data: dict[str, Any], package_json: dict[str, Any] | None) -> dict[str, Any]:
    """Rewrite a v1 lockfile as the v2/v3 ``packages`` map."""
    packages: dict[str, Any] = {}
    required: set[str] = set()
    stack: list[tuple[str, dict[str, Any]]] = [("", data["dependencies"])]
    while stack:
        prefix, deps = stack.pop()
        for name, info in deps.items():
            if not isinstance(info, dict):
                continue
            location = f"{prefix}node_modules/{name}"
            requires = info.get("requires")
            requires = requires if isinstance(requires, dict) else {}
            required |= set(requires)
            packages[location] = {
                "version": info.get("version"),
                "dev": info.get("dev"),
                "dependencies": requires,
            }
            if len(packages) > MAX_DEPENDENCIES:
                raise ManifestError(f"more than {MAX_DEPENDENCIES} dependencies")
            if isinstance(info.get("dependencies"), dict):
                stack.append((location + "/", info["dependencies"]))
    if package_json:
        root = {
            key: package_json[key]
            for key in ("dependencies", "devDependencies", "optionalDependencies")
            if isinstance(package_json.get(key), dict)
        }
    else:  # v1 does not say which entries are direct: those nobody requires must be
        root = {"dependencies": {n: None for n in data["dependencies"] if n not in required}}
    return {"": root, **packages}


def _declared(info: dict[str, Any], *, project: bool) -> dict[str, str | None]:
    sections = ["dependencies", "optionalDependencies", "peerDependencies"]
    if project:
        sections = ["devDependencies", *sections]
    found: dict[str, str | None] = {}
    for section in sections:
        deps = info.get(section)
        if isinstance(deps, dict):
            for name, spec in deps.items():
                found[str(name)] = spec if isinstance(spec, str) else None
    return found


def _resolve(packages: dict[str, Any], start: str, name: str) -> str | None:
    """Node's lookup: nearest ``node_modules`` from ``start`` up to the project root."""
    base = start
    while True:
        candidate = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
        info = packages.get(candidate)
        if isinstance(info, dict):
            target = info.get("resolved")
            if info.get("link") and isinstance(target, str) and target in packages:
                return target
            return candidate
        if not base:
            return None
        cut = base.rfind("/node_modules/")
        if cut >= 0:
            base = base[:cut]
        elif base.startswith("node_modules/") or "/" not in base:
            base = ""
        else:
            base = base.rsplit("/", 1)[0]


def _lockfile_inventory(file_path: str, text: str, package_json: str | None) -> Inventory:
    data = _load_json(text)
    if not isinstance(data, dict):
        raise ManifestError("package-lock.json must be a JSON object")
    declared = _load_json(package_json) if package_json else None
    packages = data.get("packages")
    if not isinstance(packages, dict):
        if not isinstance(data.get("dependencies"), dict):
            raise ManifestError("no 'packages' or 'dependencies' section found")
        packages = _v1_packages(data, declared if isinstance(declared, dict) else None)
    if len(packages) > MAX_DEPENDENCIES:
        raise ManifestError(f"more than {MAX_DEPENDENCIES} dependencies")

    inventory = Inventory(file_path, "package-lock.json", "npm")
    known: dict[str, Instance] = {}
    for location, info in packages.items():
        if not location or not isinstance(info, dict) or "node_modules/" not in location:
            continue
        if info.get("link"):
            continue
        name = info.get("name") or _npm_name_from_path(location)
        version = info.get("version")
        if not isinstance(name, str) or not isinstance(version, str):
            inventory.not_checked.append({"entry": location[:200], "reason": "no resolved version"})
            continue
        if version.startswith(("file:", "link:", "git", "http")):
            inventory.not_checked.append(
                {"entry": f"{name}@{version}"[:200], "reason": "non-registry source"}
            )
            continue
        known[location] = Instance(
            name=name,
            normalized_name=normalize_package_name("npm", name),
            ecosystem="npm",
            version=version,
            specifier=None,
            location=location,
            direct=False,
            dev=bool(info.get("dev")),
        )

    # Breadth-first from the project (and workspaces), so the first path found is shortest.
    roots = [k for k, v in packages.items() if isinstance(v, dict) and "node_modules/" not in k]
    queue: deque[str] = deque(sorted(roots, key=lambda k: (k != "", k)))
    visited = set(queue)
    while queue:
        location = queue.popleft()
        parent = known.get(location)
        project = parent is None
        for name, requested in _declared(packages[location], project=project).items():
            target = _resolve(packages, location, name)
            child = known.get(target) if target else None
            if target is None or child is None:
                continue
            child.required_by.append(
                Requirer(
                    name=parent.name if parent else (location or "project"),
                    version=parent.version if parent else None,
                    location="" if project else location,
                    requested=requested,
                )
            )
            child.direct = child.direct or project
            if target not in visited:
                visited.add(target)
                step = {"name": child.name, "version": child.version, "requested": requested}
                child.path = [*(parent.path if parent else []), step]
                queue.append(target)
    orphans = [i for i in known.values() if not i.path]
    for instance in orphans:
        instance.path = [{"name": instance.name, "version": instance.version, "requested": None}]
    if orphans:
        inventory.warnings.append(
            f"{len(orphans)} package(s) are in the lockfile but no parent requests them; "
            "their path is incomplete."
        )
    inventory.instances = sorted(known.values(), key=lambda i: (i.normalized_name, i.location))
    return inventory


def build_inventory(file_path: str, content: str, package_json: str | None = None) -> Inventory:
    raw = content.encode()
    filename = file_path.replace("\\", "/").rsplit("/", 1)[-1]
    if filename.lower() == "package-lock.json":
        return _lockfile_inventory(file_path, decode(raw), package_json)
    manifest = parse_manifest(filename, raw)
    return Inventory(
        file_path=file_path,
        format=manifest.format,
        ecosystem=manifest.ecosystem,
        instances=[
            Instance(
                name=d.name,
                normalized_name=d.normalized_name,
                ecosystem=d.ecosystem,
                version=d.version,
                specifier=d.specifier,
                location=d.location,
                direct=True,
                dev=d.dev,
                path=[{"name": d.name, "version": d.version, "requested": d.specifier}],
                required_by=[Requirer("project", None, "", d.specifier)],
            )
            for d in manifest.dependencies
        ],
        not_checked=manifest.not_checked,
        warnings=manifest.warnings,
    )
