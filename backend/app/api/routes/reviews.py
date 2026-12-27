"""Repository reviews for the browser extension.

Files are parsed in memory; only the resulting package inventory is stored, never the file.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy import select

from app.api.deps import DbSession
from app.core.exceptions import AppError
from app.core.rate_limit import rate_limit
from app.db.models import ReviewFinding, ReviewSnapshot
from app.dependencies.inventory import Inventory, build_inventory
from app.dependencies.parsers import ManifestError
from app.review.explain import explain, explanation_dict
from app.review.registry import Registry
from app.review.remedy import RemedyPlanner
from app.review.service import Review, Reviewer, sort_findings
from app.schemas.reviews import (
    ExplanationOut,
    ReassessRequest,
    Repository,
    ReviewFileOut,
    ReviewFindingOut,
    ReviewOut,
    ReviewRequest,
    WorkaroundRequest,
)

router = APIRouter(
    prefix="/reviews", tags=["reviews"], dependencies=[Depends(rate_limit("reviews"))]
)


@contextmanager
def _registry(request: Request) -> Iterator[Registry | None]:
    if not request.app.state.settings.registry_lookup:
        yield None
        return
    with request.app.state.registry_client_factory() as client:
        yield Registry(client)


@contextmanager
def _osv(request: Request) -> Iterator[Any]:
    if not request.app.state.settings.osv_online_lookup:
        yield None
        return
    with request.app.state.osv_client_factory() as client:
        yield client


def _finding(row: ReviewFinding) -> ReviewFindingOut:
    return ReviewFindingOut.model_validate(row, from_attributes=True)


def _review(review: Review) -> ReviewOut:
    return ReviewOut(
        repository=review.repository,
        revision=review.revision,
        files=[ReviewFileOut.model_validate(f, from_attributes=True) for f in review.files],
        findings=[_finding(f) for f in review.findings],
        changes=review.changes,
    )


def _get(db: DbSession, finding_id: int) -> ReviewFinding:
    row = db.get(ReviewFinding, finding_id)
    if row is None:
        raise AppError("No such finding.", status_code=404, code="not_found")
    return row


@router.post("", response_model=ReviewOut)
def review_revision(body: ReviewRequest, request: Request, db: DbSession) -> ReviewOut:
    """Assess dependency files of one repository revision, path by path."""
    inventories = []
    for file in body.files:
        try:
            inventory = build_inventory(file.path, file.content, file.package_json)
        except ManifestError as exc:
            raise AppError(
                f"{file.path}: {exc}",
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                code="invalid_manifest",
            ) from None
        inventories.append((inventory, file.content))
    with _registry(request) as registry, _osv(request) as osv:
        return _review(
            Reviewer(db, registry=registry, osv_client=osv).review(
                body.repository, body.revision.lower(), inventories, all_files=body.all_files
            )
        )


@router.post("/reassess", response_model=ReviewOut)
def reassess(body: ReassessRequest, request: Request, db: DbSession) -> ReviewOut:
    """Assess the last reviewed revision again, after advisories have been updated."""
    with _registry(request) as registry, _osv(request) as osv:
        review = Reviewer(db, registry=registry, osv_client=osv).reassess(body.repository)
    if review is None:
        raise AppError(
            "This repository has not been reviewed yet.", status_code=404, code="not_found"
        )
    return _review(review)


@router.get("/findings", response_model=list[ReviewFindingOut])
def list_findings(db: DbSession, repository: Annotated[Repository, Query()]) -> Any:
    rows = db.scalars(select(ReviewFinding).where(ReviewFinding.repository == repository))
    return [_finding(row) for row in sort_findings(rows)]


@router.post("/findings/{finding_id}/explain", response_model=ExplanationOut)
def explain_finding(finding_id: int, request: Request, db: DbSession) -> Any:
    """Explain one finding from cited evidence and validate the action the model suggests."""
    row = _get(db, finding_id)
    snapshot = db.scalar(
        select(ReviewSnapshot).where(
            ReviewSnapshot.repository == row.repository,
            ReviewSnapshot.file_path == row.file_path,
            ReviewSnapshot.revision == row.repository_revision,
        )
    )
    if row.state == "closed" or snapshot is None:
        raise AppError("Only current findings can be explained.", status_code=409, code="closed")
    inventory = Inventory.from_json(snapshot.inventory)
    state = request.app.state
    with _registry(request) as registry:
        return explanation_dict(
            explain(
                db,
                row,
                inventory,
                RemedyPlanner(db, inventory, registry),
                settings=state.settings,
                embedder=state.embedder,
                llm=state.llm,
            )
        )


@router.post("/findings/{finding_id}/workaround", response_model=ReviewFindingOut)
def record_workaround(finding_id: int, body: WorkaroundRequest, db: DbSession) -> Any:
    """Record a mitigation. The affected version stays installed, so this never closes."""
    row = _get(db, finding_id)
    if row.state == "closed":
        raise AppError("The finding is already closed.", status_code=409, code="closed")
    row.workaround = {
        **body.model_dump(),
        "repository_revision": row.repository_revision,
        "recorded_at": datetime.now(UTC).isoformat(),
    }
    row.state = "mitigated"
    row.last_change = "A workaround was recorded; the affected version is still installed."
    db.commit()
    db.refresh(row)
    return _finding(row)


@router.delete("/findings/{finding_id}/workaround", response_model=ReviewFindingOut)
def remove_workaround(finding_id: int, db: DbSession) -> Any:
    row = _get(db, finding_id)
    if row.state != "mitigated":
        raise AppError("No workaround is recorded.", status_code=409, code="no_workaround")
    row.workaround, row.state = None, "open"
    row.last_change = "The workaround was removed; the finding is open again."
    db.commit()
    db.refresh(row)
    return _finding(row)
