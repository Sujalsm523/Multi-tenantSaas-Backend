"""steward: per-tenant settings and a queue of proposed changes awaiting human approval

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-01
"""

import sqlalchemy as sa

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

APP_ROLE = "saas_app"
STATUSES = "('pending','approved','rejected','executed','failed','stale')"


def upgrade() -> None:
    now = sa.text("now()")

    op.create_table(
        "steward_settings",
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("service_user_id", sa.Uuid(), nullable=True),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("last_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status", sa.String(16), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.ForeignKeyConstraint(
            ["service_user_id", "tenant_id"], ["users.id", "users.tenant_id"], name="fk_steward_user_same_tenant"
        ),
    )

    op.create_table(
        "steward_proposals",
        sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()")),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", sa.Uuid(), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("tool", sa.String(32), nullable=False),
        sa.Column("args", sa.JSON(), nullable=False),
        sa.Column("idempotency_key", sa.String(64), nullable=False),
        sa.Column("base_updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by", sa.Uuid(), nullable=True),
        sa.ForeignKeyConstraint(
            ["decided_by", "tenant_id"], ["users.id", "users.tenant_id"], name="fk_proposal_decider_same_tenant"
        ),
        sa.UniqueConstraint("tenant_id", "idempotency_key", name="uq_proposal_idempotency"),
        sa.CheckConstraint(f"status IN {STATUSES}", name="ck_proposal_status"),
    )
    op.create_index("ix_proposals_tenant_status", "steward_proposals", ["tenant_id", "status", "created_at"])

    for table in ("steward_settings", "steward_proposals"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation ON {table}
            USING (tenant_id = app_current_tenant())
            WITH CHECK (tenant_id = app_current_tenant())
            """
        )

    # The worker has no tenant yet when it asks "who has the steward switched on?". This policy lets it
    # read ONLY the opted-in rows, and only inside a transaction that set `app.steward_worker`. It mirrors
    # the existing `app.lookup_slug` pattern. Hardening for production: give the worker its own DB role.
    op.execute(
        """
        CREATE POLICY steward_registry ON steward_settings FOR SELECT
        USING (enabled AND current_setting('app.steward_worker', true) = 'on')
        """
    )

    op.execute(f"GRANT SELECT, INSERT, UPDATE ON steward_settings TO {APP_ROLE}")
    op.execute(
        f"GRANT SELECT, INSERT, UPDATE ON steward_proposals TO {APP_ROLE}"
    )  # never DELETE: a record of every proposal


def downgrade() -> None:
    op.execute(f"REVOKE ALL ON steward_settings, steward_proposals FROM {APP_ROLE}")
    op.drop_table("steward_proposals")
    op.drop_table("steward_settings")
