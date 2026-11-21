"""Phase 5: controlled-validation tables, columns, and operator auth

Revision ID: 0002_phase5
Revises: 0001_baseline
Create Date: 2026-11-21

Additive upgrade — creates new tables and adds nullable/defaulted columns, so an
existing database is upgraded without data loss. Uses batch mode for SQLite.
"""
from alembic import op
import sqlalchemy as sa

revision = "0002_phase5"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- authorizations: controlled-write grant + operator + confirmation ---
    with op.batch_alter_table("authorizations") as b:
        b.add_column(sa.Column("operator_id", sa.String(200), server_default=""))
        b.add_column(sa.Column("allow_controlled_writes", sa.Integer(), server_default="0"))
        b.add_column(sa.Column("granted_by", sa.String(200), server_default=""))
        b.add_column(sa.Column("granted_at", sa.DateTime(timezone=True), nullable=True))
        b.add_column(sa.Column("write_quota", sa.Integer(), server_default="0"))
        b.add_column(sa.Column("writes_used", sa.Integer(), server_default="0"))
        b.add_column(sa.Column("test_accounts", sa.JSON(), nullable=True))
        b.add_column(sa.Column("test_resource_scope_hash", sa.String(64), server_default=""))
        b.add_column(sa.Column("cw_confirmation", sa.JSON(), nullable=True))

    # --- evidence: redaction + provenance ---
    with op.batch_alter_table("evidence") as b:
        b.add_column(sa.Column("redacted", sa.Integer(), server_default="0"))
        b.add_column(sa.Column("original_sha256", sa.String(64), server_default=""))
        b.add_column(sa.Column("provenance", sa.JSON(), nullable=True))

    # --- test environments ---
    op.create_table(
        "test_environments",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id")),
        sa.Column("name", sa.String(200), server_default=""),
        sa.Column("classification", sa.String(32), server_default="unclassified"),
        sa.Column("isolated", sa.Integer(), server_default="0"),
        sa.Column("approved", sa.Integer(), server_default="0"),
        sa.Column("approved_by", sa.String(200), server_default=""),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("approval_details", sa.JSON()),
        sa.Column("scope_targets", sa.JSON()),
        sa.Column("status", sa.String(32), server_default="active"),
        sa.Column("note", sa.Text(), server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )

    # --- test resources ---
    op.create_table(
        "test_resources",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id")),
        sa.Column("environment_id", sa.String(32), sa.ForeignKey("test_environments.id")),
        sa.Column("kind", sa.String(32), server_default="record"),
        sa.Column("identifier", sa.String(500)),
        sa.Column("scope_target", sa.String(300)),
        sa.Column("origin", sa.String(32), server_default="artex_created"),
        sa.Column("disposable", sa.Integer(), server_default="1"),
        sa.Column("status", sa.String(32), server_default="active"),
        sa.Column("attested_by", sa.String(200), server_default=""),
        sa.Column("note", sa.Text(), server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )

    # --- write ledger ---
    op.create_table(
        "write_ledger",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("assessment_id", sa.String(32), sa.ForeignKey("assessments.id")),
        sa.Column("authorization_id", sa.String(32), sa.ForeignKey("authorizations.id"), nullable=True),
        sa.Column("environment_id", sa.String(32), sa.ForeignKey("test_environments.id"), nullable=True),
        sa.Column("environment_classification", sa.String(32), server_default=""),
        sa.Column("test_resource_id", sa.String(32), sa.ForeignKey("test_resources.id"), nullable=True),
        sa.Column("authorization_grant", sa.Integer(), server_default="0"),
        sa.Column("operator_id", sa.String(200), server_default=""),
        sa.Column("granted_by", sa.String(200), server_default=""),
        sa.Column("env_approved_by", sa.String(200), server_default=""),
        sa.Column("confirmed_by", sa.String(200), server_default=""),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("engine", sa.String(64), server_default=""),
        sa.Column("actor", sa.String(120), server_default=""),
        sa.Column("operation", sa.String(32), server_default=""),
        sa.Column("decision", sa.String(16), server_default=""),
        sa.Column("reason", sa.Text(), server_default=""),
        sa.Column("reversible", sa.Integer(), server_default="0"),
        sa.Column("rollback_status", sa.String(16), server_default="not_needed"),
        sa.Column("before_ref", sa.JSON()),
        sa.Column("after_ref", sa.JSON()),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )

    # --- operator accounts + sessions ---
    op.create_table(
        "operator_accounts",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("username", sa.String(200), unique=True),
        sa.Column("password_hash", sa.String(256)),
        sa.Column("password_salt", sa.String(64)),
        sa.Column("is_operator", sa.Integer(), server_default="0"),
        sa.Column("active", sa.Integer(), server_default="1"),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    op.create_table(
        "operator_sessions",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("token_hash", sa.String(64), unique=True),
        sa.Column("operator_id", sa.String(32), sa.ForeignKey("operator_accounts.id")),
        sa.Column("created_at", sa.DateTime(timezone=True)),
        sa.Column("expires_at", sa.DateTime(timezone=True)),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked", sa.Integer(), server_default="0"),
    )


def downgrade() -> None:
    op.drop_table("operator_sessions")
    op.drop_table("operator_accounts")
    op.drop_table("write_ledger")
    op.drop_table("test_resources")
    op.drop_table("test_environments")
    with op.batch_alter_table("evidence") as b:
        for c in ("provenance", "original_sha256", "redacted"):
            b.drop_column(c)
    with op.batch_alter_table("authorizations") as b:
        for c in ("cw_confirmation", "test_resource_scope_hash", "test_accounts",
                  "writes_used", "write_quota", "granted_at", "granted_by",
                  "allow_controlled_writes", "operator_id"):
            b.drop_column(c)
