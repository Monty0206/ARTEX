"""baseline schema (end of Phase 2, pre-Phase-5)

Revision ID: 0001_baseline
Revises:
Create Date: 2026-11-21

Represents an existing ARTEX database created before Phase 5. Enum-typed columns
are modelled as VARCHAR (their on-disk form on SQLite); see docs/MIGRATIONS.md
for the PostgreSQL note.
"""
from alembic import op
import sqlalchemy as sa

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assessments",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="draft"),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "authorizations",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id")),
        sa.Column("approved_by", sa.String(200)),
        sa.Column("approved_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("scope_hash", sa.String(64)),
        sa.Column("intensity", sa.String(32), server_default="safe"),
        sa.Column("notes", sa.Text(), server_default=""),
    )
    op.create_table(
        "targets",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id")),
        sa.Column("kind", sa.String(32)),
        sa.Column("value", sa.String(300)),
    )
    op.create_table(
        "assets",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id")),
        sa.Column("job_id", sa.String(32), nullable=True),
        sa.Column("scope_ref", sa.String(300), server_default=""),
        sa.Column("kind", sa.String(64)),
        sa.Column("value", sa.String(500)),
        sa.Column("attributes", sa.JSON()),
        sa.Column("confidence", sa.String(32), server_default="discovered"),
    )
    op.create_table(
        "findings",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id")),
        sa.Column("asset_id", sa.String(32), sa.ForeignKey("assets.id"), nullable=True),
        sa.Column("job_id", sa.String(32), nullable=True),
        sa.Column("scope_ref", sa.String(300), server_default=""),
        sa.Column("engine", sa.String(64)),
        sa.Column("title", sa.String(300)),
        sa.Column("description", sa.Text(), server_default=""),
        sa.Column("severity", sa.String(32), server_default="info"),
        sa.Column("confidence", sa.String(32), server_default="unknown"),
        sa.Column("remediation", sa.Text(), server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "evidence",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("finding_id", sa.String(32), sa.ForeignKey("findings.id")),
        sa.Column("kind", sa.String(64)),
        sa.Column("summary", sa.Text(), server_default=""),
        sa.Column("data", sa.JSON()),
        sa.Column("sha256", sa.String(64), server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "model_calls",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id"), nullable=True),
        sa.Column("role", sa.String(32)),
        sa.Column("model", sa.String(120)),
        sa.Column("prompt_tokens", sa.Integer(), server_default="0"),
        sa.Column("completion_tokens", sa.Integer(), server_default="0"),
        sa.Column("latency_ms", sa.Integer(), server_default="0"),
        sa.Column("cost_usd", sa.Float(), server_default="0"),
        sa.Column("ok", sa.Integer(), server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "audit_events",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id"), nullable=True),
        sa.Column("actor", sa.String(120), server_default="system"),
        sa.Column("action", sa.String(120)),
        sa.Column("decision", sa.String(32)),
        sa.Column("detail", sa.JSON()),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "discovery_jobs",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id")),
        sa.Column("engine", sa.String(64), server_default="public_surface"),
        sa.Column("status", sa.String(32), server_default="running"),
        sa.Column("params", sa.JSON()),
        sa.Column("stats", sa.JSON()),
        sa.Column("note", sa.Text(), server_default=""),
        sa.Column("started_at", sa.DateTime(timezone=True)),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    for t in ("discovery_jobs", "audit_events", "model_calls", "evidence",
              "findings", "assets", "targets", "authorizations", "assessments"):
        op.drop_table(t)
