"""Repository review schemas (used by the browser extension)."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, StringConstraints

Repository = Annotated[
    str,
    StringConstraints(pattern=r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$"),
]
Revision = Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{7,64}$")]
FilePath = Annotated[str, StringConstraints(min_length=1, max_length=500)]


class ReviewFile(BaseModel):
    path: FilePath
    content: str = Field(max_length=512 * 1024)
    package_json: str | None = Field(
        default=None,
        max_length=512 * 1024,
        description="Sibling package.json; only needed for v1 lockfiles",
    )


class ReviewRequest(BaseModel):
    repository: Repository
    revision: Revision = Field(description="Commit the files were read from")
    files: list[ReviewFile] = Field(min_length=1, max_length=20)
    all_files: list[FilePath] | None = Field(
        default=None,
        max_length=1000,
        description="Every dependency file at this revision; findings of missing files close",
    )


class ReassessRequest(BaseModel):
    repository: Repository


class WorkaroundRequest(BaseModel):
    note: str = Field(min_length=5, max_length=1000)
    condition: str = Field(min_length=5, max_length=500, description="What must hold")
    source_url: str = Field(pattern=r"^https://", max_length=500)


class ReviewFindingOut(BaseModel):
    id: int
    repository: str
    file_path: str
    advisory_key: str
    path_key: str
    package: str
    version: str | None
    state: Literal["open", "mitigated", "closed"]
    decision: Literal["affected", "undetermined"]
    repository_revision: str
    advisory_revision: str | None
    last_change: str
    detail: dict[str, Any]
    workaround: dict[str, Any] | None
    updated_at: datetime


class ReviewFileOut(BaseModel):
    file_path: str
    format: str
    ecosystem: str
    sha256: str
    instance_count: int
    unpinned_count: int
    not_checked: list[dict[str, str]]
    warnings: list[str]


class ReviewOut(BaseModel):
    repository: str
    revision: str
    files: list[ReviewFileOut]
    findings: list[ReviewFindingOut]
    changes: dict[str, int]


class CheckOut(BaseModel):
    name: str
    status: Literal["pass", "fail", "unknown"]
    detail: str


class ReviewCitationOut(BaseModel):
    id: str
    title: str
    source_name: str
    source_url: str | None


class ExplanationOut(BaseModel):
    mode: Literal["generated", "evidence_only"]
    text: str
    action: Literal["upgrade", "workaround", "none"]
    package: str | None
    version: str | None
    workaround: str | None
    conditions: list[str]
    action_validated: bool
    checks: list[CheckOut]
    citations: list[ReviewCitationOut]
    grounded: bool
    warnings: list[str]
    model: dict[str, str] | None
    prompt_version: str
