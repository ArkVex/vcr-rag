"""Propose a remedy for one affected instance and validate it without a model.

Every action, whether computed here or suggested by the language model, goes through
``validate_upgrade``: the release must be published, must lie outside every affected range
stored for the package, and must satisfy the constraint that selects the instance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from packaging.specifiers import InvalidSpecifier, SpecifierSet

from app.dependencies.inventory import Instance, Inventory, Requirer
from app.dependencies.npm_range import satisfies
from app.dependencies.versions import osv_affected, parse_version
from app.ingestion.normalize import normalize_package_name
from app.review.registry import Registry

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

ActionKind = Literal[
    "update_direct", "regenerate_lockfile", "update_parent", "pin_version", "unresolved"
]
CheckStatus = Literal["pass", "fail", "unknown"]


@dataclass
class Check:
    name: str
    status: CheckStatus
    detail: str


@dataclass
class Remedy:
    kind: ActionKind
    package: str | None  # the declaration to change
    from_version: str | None
    to_version: str | None
    selects: str | None  # version of the affected package after the change
    summary: str
    command: str | None = None
    validated: bool = False
    checks: list[Check] = field(default_factory=list)


def _allows(ecosystem: str, requested: str | None, version: str) -> bool | None:
    if requested is None:
        return None
    if ecosystem == "npm":
        return satisfies(version, requested)
    try:
        return SpecifierSet(requested).contains(version, prereleases=True)
    except InvalidSpecifier:
        return None


class RemedyPlanner:
    def __init__(self, session: Session, inventory: Inventory, registry: Registry | None) -> None:
        self._session = session
        self._inventory = inventory
        self._registry = registry
        self._ranges: dict[tuple[str, str], list[tuple[list[dict[str, Any]], list[str]]]] = {}

    # ---------------------------------------------------------------- evidence

    def _advisory_ranges(
        self, ecosystem: str, name: str
    ) -> list[tuple[list[dict[str, Any]], list[str]]]:
        key = (ecosystem, normalize_package_name(ecosystem, name))
        if key not in self._ranges:
            self._ranges[key] = self._load_ranges(*key)
        return self._ranges[key]

    def _load_ranges(
        self, ecosystem: str, normalized_name: str
    ) -> list[tuple[list[dict[str, Any]], list[str]]]:
        """Read from PostgreSQL. The desktop scanner overrides this with its local file, so
        the database libraries are imported here and not when the module loads."""
        from sqlalchemy import select

        from app.db.models import AdvisoryPackage

        return [
            (p.ranges, p.versions)
            for p in self._session.scalars(
                select(AdvisoryPackage).where(
                    AdvisoryPackage.ecosystem == ecosystem,
                    AdvisoryPackage.normalized_name == normalized_name,
                )
            )
        ]

    def affected(self, ecosystem: str, name: str, version: str) -> bool | None:
        """Whether any stored advisory covers this release."""
        verdicts = [
            osv_affected(ecosystem, version, ranges, versions)
            for ranges, versions in self._advisory_ranges(ecosystem, name)
        ]
        if any(v is True for v in verdicts):
            return True
        return None if any(v is None for v in verdicts) else False

    def _published(self, ecosystem: str, name: str) -> dict[str, dict[str, str]] | None:
        if self._registry is None:
            return None
        releases = self._registry.releases(ecosystem, name)
        return releases.versions if releases else None

    def _deprecated(self, ecosystem: str, name: str, version: str) -> bool:
        releases = self._registry.releases(ecosystem, name) if self._registry else None
        return releases is not None and version in releases.deprecated

    def prefetch(self, instances: list[Instance]) -> None:
        """Load release metadata of these packages and of the packages requesting them."""
        if self._registry is not None:
            self._registry.prefetch(
                (i.ecosystem, name)
                for i in instances
                for name in (i.name, *(r.name for r in i.required_by if r.location))
            )

    def safe_versions(self, ecosystem: str, name: str, above: str | None) -> list[str]:
        """Releases newer than ``above`` outside every affected range, oldest first.

        Deprecated releases are offered only when no other release qualifies: some whole
        packages are deprecated, and their last fixed release is still the safer one.
        """
        published = self._published(ecosystem, name)
        candidates = set(
            published
            if published is not None
            else (
                event["fixed"]
                for ranges, _ in self._advisory_ranges(ecosystem, name)
                for rng in ranges
                for event in rng.get("events", [])
                if "fixed" in event
            )
        )
        floor = parse_version(ecosystem, above)
        parsed = []
        for text in candidates:
            version = parse_version(ecosystem, text)
            if version is None or (floor is not None and version <= floor):
                continue
            if getattr(version, "prerelease", None) or getattr(version, "is_prerelease", False):
                continue
            parsed.append((version, text))
        safe = [
            text
            for _, text in sorted(parsed, key=lambda p: p[0])
            if self.affected(ecosystem, name, text) is False
        ]
        return [v for v in safe if not self._deprecated(ecosystem, name, v)] or safe

    # -------------------------------------------------------------- validation

    def validate_upgrade(self, instance: Instance, version: str) -> list[Check]:
        """Checks on the release that the affected path would select."""
        eco, name = instance.ecosystem, instance.name
        published = self._published(eco, name)
        checks = [
            Check("published", "unknown", "registry lookup is off or failed")
            if published is None
            else Check(
                "published",
                "pass" if version in published else "fail",
                f"{name} {version} is {'' if version in published else 'not '}"
                "available in the registry"
                + (" (deprecated)" if self._deprecated(eco, name, version) else ""),
            )
        ]
        verdict = self.affected(eco, name, version)
        checks.append(
            Check(
                "outside_affected_ranges",
                {True: "fail", False: "pass", None: "unknown"}[verdict],  # type: ignore[arg-type]
                {
                    True: f"{version} is inside an affected range of a stored advisory",
                    False: f"{version} is outside every affected range stored for {name}",
                    None: f"{version} could not be compared with every stored range",
                }[verdict],
            )
        )
        return checks

    def constraint(self, instance: Instance, requirer: Requirer, version: str) -> Check:
        allowed = _allows(instance.ecosystem, requirer.requested, version)
        who = requirer.name + (f" {requirer.version}" if requirer.version else "")
        return Check(
            "path_constraint",
            {True: "pass", False: "fail", None: "unknown"}[allowed],  # type: ignore[arg-type]
            f"{who} requests {instance.name} {requirer.requested or '(range unknown)'}, which "
            + {True: "allows", False: "does not allow", None: "could not be compared with"}[allowed]
            + f" {version}",
        )

    @staticmethod
    def passed(checks: list[Check]) -> bool:
        return bool(checks) and all(c.status == "pass" for c in checks)

    # ---------------------------------------------------------------- proposal

    def propose(self, instance: Instance) -> Remedy:
        name, eco = instance.name, instance.ecosystem
        safe = self.safe_versions(eco, name, instance.version)
        if not safe:
            return self._unresolved(
                instance, f"No release of {name} outside the affected ranges is known."
            )
        if instance.version is None:
            target = safe[0]
            checks = self.validate_upgrade(instance, target)
            return Remedy(
                "pin_version",
                name,
                None,
                target,
                target,
                f"The installed version of {name} is unknown. Commit a lockfile or pin a "
                f"release outside the affected ranges, for example {target}.",
                validated=self.passed(checks),
                checks=checks,
            )

        # 1. A release that every requirer already accepts: only the lockfile is stale.
        transitive = [r for r in instance.required_by if r.location]
        for target in reversed(safe):  # the package manager installs the newest allowed one
            constraints = [self.constraint(instance, r, target) for r in instance.required_by]
            if constraints and all(c.status == "pass" for c in constraints):
                checks = self.validate_upgrade(instance, target) + constraints
                return Remedy(
                    "regenerate_lockfile",
                    name,
                    instance.version,
                    target,
                    target,
                    f"The declared ranges already allow {name} {target}. Refresh the lockfile "
                    "and review this path again.",
                    f"npm update {name}" if eco == "npm" else f"pip install {name}=={target}",
                    self.passed(checks),
                    checks,
                )
        # 2. Direct dependency: the project's own declaration is what has to change.
        accepted = [
            v for v in safe if all(_allows(eco, r.requested, v) is not False for r in transitive)
        ]
        if instance.direct and accepted:
            target = self._closest(eco, instance.version, accepted)
            checks = self.validate_upgrade(instance, target) + [
                self.constraint(instance, r, target) for r in transitive
            ]
            return Remedy(
                "update_direct",
                name,
                instance.version,
                target,
                target,
                f"Change the project's declaration of {name} to {target}.",
                f"npm install {name}@{target}" if eco == "npm" else f"{name}=={target}",
                self.passed(checks),
                checks,
            )
        # 3. A parent holds the affected release in place.
        return self._parent_update(instance, safe)

    @staticmethod
    def _closest(ecosystem: str, current: str, safe: list[str]) -> str:
        """Prefer the current major line; otherwise the oldest safe release."""
        major = parse_version(ecosystem, current)
        for text in safe:
            candidate = parse_version(ecosystem, text)
            if major is not None and candidate.major == major.major:
                return text
        return safe[0]

    def _parent_update(self, instance: Instance, safe: list[str]) -> Remedy:
        blocking = [
            r
            for r in instance.required_by
            if not any(_allows(instance.ecosystem, r.requested, v) for v in safe)
        ]
        if len(blocking) != 1 or not blocking[0].location:
            who = ", ".join(f"{r.name} ({r.requested or 'unknown range'})" for r in blocking)
            return self._unresolved(
                instance,
                f"No single release satisfies every package that requests {instance.name}"
                + (f"; blocked by {who}." if who else "."),
            )
        requirer = blocking[0]
        parent = self._inventory.by_location().get(requirer.location)
        published = self._published(instance.ecosystem, requirer.name)
        held = (
            f"{requirer.name} {requirer.version} requests {instance.name} "
            f"{requirer.requested}, which excludes every known fixed release."
        )
        if parent is None or published is None:
            return self._unresolved(
                instance,
                held + " Release metadata is needed to find a newer parent "
                "(set REGISTRY_LOOKUP=true).",
            )
        others = [r for r in instance.required_by if r is not requirer]
        for candidate in self.safe_versions(parent.ecosystem, parent.name, parent.version):
            requested = published.get(candidate, {}).get(instance.name)
            if requested is None and candidate in published:
                # Other packages may still request it; they must accept a safe release.
                shared = [
                    v
                    for v in safe
                    if all(_allows(instance.ecosystem, r.requested, v) for r in others)
                ]
                if others and not shared:
                    continue
                chosen, check = (
                    shared[-1] if others else None,
                    Check(
                        "parent_metadata",
                        "pass",
                        f"{parent.name} {candidate} no longer depends on {instance.name}",
                    ),
                )
            else:
                # npm installs the newest release the parent's range allows.
                allowed = [v for v in safe if _allows(instance.ecosystem, requested, v)]
                newest = self._newest_allowed(instance, requested)
                if not allowed or newest not in allowed:
                    continue
                chosen, check = (
                    newest,
                    Check(
                        "parent_metadata",
                        "pass",
                        f"{parent.name} {candidate} requests {instance.name} {requested}, "
                        f"which selects {newest}",
                    ),
                )
            checks = self.validate_upgrade(instance, chosen) if chosen else []
            checks += [
                check,
                *(self.constraint(instance, r, chosen) for r in others if chosen),
                *(self.constraint(parent, r, candidate) for r in parent.required_by if r.location),
            ]
            if any(c.status == "fail" for c in checks):
                continue
            return Remedy(
                "update_parent",
                parent.name,
                parent.version,
                candidate,
                chosen,
                held + f" Update {parent.name} to {candidate}, regenerate the lockfile and "
                "review this path again.",
                f"npm install {parent.name}@{candidate}"
                if parent.direct
                else f"npm update {parent.name}",
                self.passed(checks),
                checks,
            )
        return self._unresolved(
            instance, held + f" No published {parent.name} release that removes it was found."
        )

    def _newest_allowed(self, instance: Instance, requested: str | None) -> str | None:
        published = self._published(instance.ecosystem, instance.name) or {}
        allowed = [
            (parse_version(instance.ecosystem, v), v)
            for v in published
            if _allows(instance.ecosystem, requested, v)
        ]
        return max(allowed, key=lambda p: p[0])[1] if allowed else None

    @staticmethod
    def _unresolved(instance: Instance, why: str) -> Remedy:
        return Remedy(
            "unresolved",
            None,
            instance.version,
            None,
            None,
            why + " The finding stays open; look for a vendor workaround in the advisory.",
        )
