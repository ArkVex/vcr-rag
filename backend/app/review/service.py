"""Review a repository revision and follow each finding across later revisions.

A finding is identified by repository, file, advisory and dependency path, so two copies of
one library give two findings. It records the repository revision and the advisory revision
it was assessed against; when either changes the same path is assessed again and
``last_change`` says which input moved. A finding closes only when its own path is assessed
as unaffected or no longer exists. A fixed copy elsewhere in the project never closes it.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from typing import Any

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import Advisory, AdvisoryPackage, ReviewFinding, ReviewSnapshot
from app.dependencies.inventory import Instance, Inventory
from app.dependencies.matcher import Finding, analyze
from app.dependencies.versions import osv_affected
from app.review.registry import Registry
from app.review.remedy import RemedyPlanner

logger = logging.getLogger(__name__)


@dataclass
class FileReview:
    file_path: str
    format: str
    ecosystem: str
    sha256: str
    instance_count: int
    unpinned_count: int
    not_checked: list[dict[str, str]]
    warnings: list[str]


@dataclass
class Review:
    repository: str
    revision: str
    files: list[FileReview] = field(default_factory=list)
    findings: list[ReviewFinding] = field(default_factory=list)
    changes: dict[str, int] = field(default_factory=dict)


def _advisory_key(finding: Finding) -> str:
    return finding.advisory_id or finding.cve_ids[0]


def _advisory_revisions(session: Session, ids: Iterable[str]) -> dict[str, str | None]:
    return {
        i: m.isoformat() if m else None
        for i, m in session.execute(
            select(Advisory.id, Advisory.modified_at).where(Advisory.id.in_(set(ids)))
        )
    }


def affected_intervals(session: Session, advisory_id: str | None, instance: Instance) -> list[str]:
    """The advisory's intervals for this package, in half-open notation."""
    if advisory_id is None:
        return []
    intervals: list[str] = []
    for package in session.scalars(
        select(AdvisoryPackage).where(
            AdvisoryPackage.advisory_id == advisory_id,
            AdvisoryPackage.ecosystem == instance.ecosystem,
            AdvisoryPackage.normalized_name == instance.normalized_name,
        )
    ):
        for rng in package.ranges:
            start: str | None = None
            for event in rng.get("events", []):
                if "introduced" in event:
                    start = str(event["introduced"])
                elif "fixed" in event:
                    intervals.append(f"[{start or '0'}, {event['fixed']})")
                    start = None
                elif "last_affected" in event:
                    intervals.append(f"[{start or '0'}, {event['last_affected']}]")
                    start = None
            if start is not None:
                intervals.append(f"[{start}, no fix)")
    return list(dict.fromkeys(intervals))


class Reviewer:
    def __init__(
        self,
        session: Session,
        *,
        registry: Registry | None = None,
        osv_client: httpx.Client | None = None,
    ) -> None:
        self._session = session
        self._registry = registry
        self._osv_client = osv_client

    def review(
        self,
        repository: str,
        revision: str,
        inventories: list[tuple[Inventory, str]],
        *,
        all_files: list[str] | None = None,
    ) -> Review:
        """Assess the given files; ``all_files`` closes findings of files that are gone."""
        result = Review(repository=repository, revision=revision)
        for inventory, content in inventories:
            digest = hashlib.sha256(content.encode()).hexdigest()
            self._store_snapshot(repository, revision, inventory, digest)
            self._assess(result, inventory, digest)
        if all_files is not None:
            self._close_removed_files(result, set(all_files))
        self._session.commit()
        self._load_findings(result, [i.file_path for i, _ in inventories])
        return result

    def reassess(self, repository: str) -> Review | None:
        """Re-run the latest snapshot of every file against the current advisories."""
        latest: dict[str, ReviewSnapshot] = {}
        for snapshot in self._session.scalars(
            select(ReviewSnapshot)
            .where(ReviewSnapshot.repository == repository)
            .order_by(ReviewSnapshot.reviewed_at, ReviewSnapshot.id)
        ):
            latest[snapshot.file_path] = snapshot
        if not latest:
            return None
        newest = max(latest.values(), key=lambda s: (s.reviewed_at, s.id))
        result = Review(repository=repository, revision=newest.revision)
        for snapshot in latest.values():
            result.revision = snapshot.revision
            self._assess(result, Inventory.from_json(snapshot.inventory), snapshot.sha256)
        result.revision = newest.revision
        self._session.commit()
        self._load_findings(result, list(latest))
        return result

    # ---------------------------------------------------------------- internals

    def _store_snapshot(
        self, repository: str, revision: str, inventory: Inventory, digest: str
    ) -> None:
        snapshot = self._session.scalar(
            select(ReviewSnapshot).where(
                ReviewSnapshot.repository == repository,
                ReviewSnapshot.file_path == inventory.file_path,
                ReviewSnapshot.revision == revision,
            )
        )
        if snapshot is None:
            snapshot = ReviewSnapshot(
                repository=repository, file_path=inventory.file_path, revision=revision
            )
            self._session.add(snapshot)
        snapshot.sha256 = digest
        snapshot.inventory = inventory.to_json()
        snapshot.reviewed_at = func.clock_timestamp()

    def _assess(self, result: Review, inventory: Inventory, digest: str) -> None:
        session = self._session
        report = analyze(session, inventory.to_manifest(), self._osv_client)
        planner = RemedyPlanner(session, inventory, self._registry)
        by_location = inventory.by_location()
        revisions = _advisory_revisions(
            session, (f.advisory_id for f in report.findings if f.advisory_id)
        )
        stored = {
            (f.advisory_key, f.path_key): f
            for f in session.scalars(
                select(ReviewFinding).where(
                    ReviewFinding.repository == result.repository,
                    ReviewFinding.file_path == inventory.file_path,
                )
            )
        }
        planner.prefetch([by_location[f.location] for f in report.findings])
        remedies: dict[str, Any] = {}
        current: set[tuple[str, str]] = set()
        for finding in report.findings:
            instance = by_location[finding.location]
            key = (_advisory_key(finding), instance.path_key[:1000])
            if key in current:
                continue
            current.add(key)
            if instance.location not in remedies:
                remedies[instance.location] = asdict(planner.propose(instance))
            advisory_revision = revisions.get(finding.advisory_id or "")
            detail = {
                **asdict(finding),
                "direct": instance.direct,
                "dev": instance.dev,
                "path": instance.path,
                "required_by": [asdict(r) for r in instance.required_by],
                "intervals": affected_intervals(session, finding.advisory_id, instance),
                "remedy": remedies[instance.location],
            }
            decision = "affected" if finding.confidence == "confirmed" else "undetermined"
            row = stored.get(key)
            if row is None:
                row = ReviewFinding(
                    repository=result.repository,
                    file_path=inventory.file_path,
                    advisory_key=key[0],
                    path_key=key[1],
                    state="open",
                    last_change=f"First seen at revision {result.revision[:12]}.",
                )
                session.add(row)
                self._count(result, "new")
            else:
                self._note_change(result, row, decision, instance, advisory_revision)
            row.package, row.version = instance.name, instance.version
            row.decision = decision
            row.repository_revision = result.revision
            row.advisory_revision = advisory_revision
            row.detail = detail
        for key, row in stored.items():
            if key not in current and row.state != "closed":
                self._close(result, row, inventory)
        result.files.append(
            FileReview(
                file_path=inventory.file_path,
                format=inventory.format,
                ecosystem=inventory.ecosystem,
                sha256=digest,
                instance_count=len(inventory.instances),
                unpinned_count=sum(1 for i in inventory.instances if i.version is None),
                not_checked=report.not_checked,
                warnings=report.warnings,
            )
        )

    @staticmethod
    def _count(result: Review, change: str) -> None:
        result.changes[change] = result.changes.get(change, 0) + 1

    def _note_change(
        self,
        result: Review,
        row: ReviewFinding,
        decision: str,
        instance: Instance,
        advisory_revision: str | None,
    ) -> None:
        moved = []
        if row.version != instance.version:
            moved.append(f"installed version {row.version} became {instance.version}")
        if row.advisory_revision != advisory_revision:
            moved.append("the advisory was revised")
        if row.decision != decision:
            moved.append(f"the decision changed from {row.decision} to {decision}")
        if row.state == "closed":
            row.state = "open"
            row.workaround = None
            row.last_change = "Reopened: " + ("; ".join(moved) or "the path is affected again")
            row.last_change += "."
            self._count(result, "reopened")
        elif moved:
            row.last_change = "Reassessed: " + "; ".join(moved) + "."
            if row.state == "mitigated":
                # The recorded workaround was judged against the older evidence.
                row.state = "open"
                row.last_change += " The recorded workaround needs to be confirmed again."
            self._count(result, "reassessed")

    def _close(self, result: Review, row: ReviewFinding, inventory: Inventory) -> None:
        instance = inventory.follow([str(step["name"]) for step in row.detail["path"]])
        if instance is None:
            why = "the dependency path no longer exists"
        elif instance.path_key != row.path_key and self._still_affected(row, instance):
            why = f"the same copy is now tracked through {instance.path_key}"
        elif instance.version != row.version:
            why = f"the path now selects {instance.version}, outside the affected ranges"
        else:
            why = "the advisory was corrected or withdrawn and no longer covers this version"
        row.state = "closed"
        row.repository_revision = result.revision
        row.version = instance.version if instance else None
        row.last_change = f"Closed: {why}."
        self._count(result, "closed")

    def _still_affected(self, row: ReviewFinding, instance: Instance) -> bool:
        if instance.version is None:
            return True
        return any(
            osv_affected(instance.ecosystem, instance.version, p.ranges, p.versions) is not False
            for p in self._session.scalars(
                select(AdvisoryPackage).where(
                    AdvisoryPackage.advisory_id == row.advisory_key,
                    AdvisoryPackage.normalized_name == instance.normalized_name,
                )
            )
        )

    def _close_removed_files(self, result: Review, present: set[str]) -> None:
        for row in self._session.scalars(
            select(ReviewFinding).where(
                ReviewFinding.repository == result.repository,
                ReviewFinding.file_path.not_in(present),
                ReviewFinding.state != "closed",
            )
        ):
            row.state = "closed"
            row.repository_revision = result.revision
            row.last_change = "Closed: the dependency file is no longer in the repository."
            self._count(result, "closed")

    def _load_findings(self, result: Review, files: list[str]) -> None:
        rows = self._session.scalars(
            select(ReviewFinding).where(
                ReviewFinding.repository == result.repository, ReviewFinding.file_path.in_(files)
            )
        )
        result.findings = sort_findings(rows)
        logger.info(
            "Repository review",
            extra={
                "files": len(result.files),
                "findings": len(result.findings),
                "changes": result.changes,
            },
        )


_STATE = {"open": 0, "mitigated": 1, "closed": 2}
_SEVERITY = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}


def sort_findings(rows: Iterable[ReviewFinding]) -> list[ReviewFinding]:
    return sorted(
        rows,
        key=lambda f: (
            _STATE[f.state],
            f.decision != "affected",
            not f.detail["in_kev"],
            _SEVERITY.get(f.detail["severity"] or "", 5),
            f.package,
            f.path_key,
        ),
    )
