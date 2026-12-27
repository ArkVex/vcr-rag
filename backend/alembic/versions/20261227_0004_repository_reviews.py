"""Add repository snapshots and path-level findings for the browser extension.

Revision ID: 0004_repository_reviews
Revises: 0003_osv_advisories
Create Date: 2026-12-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_repository_reviews"
down_revision: str | None = "0003_osv_advisories"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _now(name: str) -> sa.Column:
    return sa.Column(
        name, sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False
    )


def upgrade() -> None:
    op.create_table(
        "review_snapshots",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("repository", sa.String(length=200), nullable=False),
        sa.Column("file_path", sa.String(length=500), nullable=False),
        sa.Column("revision", sa.String(length=64), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("inventory", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        _now("reviewed_at"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_review_snapshots")),
        sa.UniqueConstraint(
            "repository", "file_path", "revision", name=op.f("uq_review_snapshots_repository")
        ),
    )
    op.create_table(
        "review_findings",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("repository", sa.String(length=200), nullable=False),
        sa.Column("file_path", sa.String(length=500), nullable=False),
        sa.Column("advisory_key", sa.String(length=100), nullable=False),
        sa.Column("path_key", sa.String(length=1000), nullable=False),
        sa.Column("package", sa.String(length=300), nullable=False),
        sa.Column("version", sa.String(length=200), nullable=True),
        sa.Column("state", sa.String(length=16), nullable=False),
        sa.Column("decision", sa.String(length=16), nullable=False),
        sa.Column("repository_revision", sa.String(length=64), nullable=False),
        sa.Column("advisory_revision", sa.String(length=64), nullable=True),
        sa.Column("last_change", sa.Text(), nullable=False),
        sa.Column("detail", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("workaround", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        _now("created_at"),
        _now("updated_at"),
        sa.CheckConstraint(
            "state IN ('open', 'mitigated', 'closed')", name=op.f("ck_review_findings_state")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_review_findings")),
        sa.UniqueConstraint(
            "repository",
            "file_path",
            "advisory_key",
            "path_key",
            name=op.f("uq_review_findings_repository"),
        ),
    )


def downgrade() -> None:
    op.drop_table("review_findings")
    op.drop_table("review_snapshots")
