"""initial schema: tenants, users, projects, audit_logs + row-level security

Revision ID: 0001
Revises:
Create Date: 2026-11-23
"""

import os
import re

import sqlalchemy as sa

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

APP_ROLE = "saas_app"
TENANT_SCOPED = ("users", "projects")


def _ensure_app_role() -> None:
    """Create (or re-password) the low-privilege role the API connects as.

    It is NOSUPERUSER and NOBYPASSRLS: that is what makes row-level security binding.
    """
    password = os.environ.get("APP_DB_PASSWORD", "")
    if not re.fullmatch(r"[A-Za-z0-9._~-]{8,128}", password):
        raise RuntimeError("APP_DB_PASSWORD must be 8-128 chars from [A-Za-z0-9._~-]")
    conn = op.get_bind()
    exists = conn.execute(sa.text("SELECT 1 FROM pg_roles WHERE rolname = :r"), {"r": APP_ROLE}).scalar()
    verb = "ALTER" if exists else "CREATE"
    # The password charset is validated above, so interpolation is safe.
    op.execute(f"{verb} ROLE {APP_ROLE} LOGIN PASSWORD '{password}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS")


def upgrade() -> None:
    def uuid_pk() -> sa.Column:
        return sa.Column("id", sa.Uuid(), primary_key=True, server_default=sa.text("gen_random_uuid()"))

    now = sa.text("now()")

    op.create_table(
        "tenants",
        uuid_pk(),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("slug", sa.String(63), nullable=False, unique=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
    )

    op.create_table(
        "users",
        uuid_pk(),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("email", sa.String(320), nullable=False),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("token_version", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.UniqueConstraint("tenant_id", "email", name="uq_users_tenant_email"),
        sa.UniqueConstraint("id", "tenant_id", name="uq_users_id_tenant"),
        sa.CheckConstraint("role IN ('viewer','member','admin','owner')", name="ck_users_role"),
    )

    op.create_table(
        "projects",
        uuid_pk(),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.ForeignKeyConstraint(
            ["created_by", "tenant_id"], ["users.id", "users.tenant_id"], name="fk_projects_creator_same_tenant"
        ),
    )
    op.create_index("ix_projects_tenant_created", "projects", ["tenant_id", "created_at"])

    op.create_table(
        "audit_logs",
        uuid_pk(),
        sa.Column("tenant_id", sa.Uuid(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=True),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("resource_type", sa.String(32), nullable=True),
        sa.Column("resource_id", sa.String(64), nullable=True),
        sa.Column("ip", sa.String(45), nullable=True),
        sa.Column("detail", sa.JSON(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=now),
        sa.ForeignKeyConstraint(
            ["user_id", "tenant_id"], ["users.id", "users.tenant_id"], name="fk_audit_user_same_tenant"
        ),
    )
    op.create_index("ix_audit_tenant_created", "audit_logs", ["tenant_id", "created_at"])

    # ---- row-level security ------------------------------------------------------------
    # NULL when the setting is unset or empty -> `tenant_id = NULL` is never true -> zero rows.
    op.execute(
        """
        CREATE FUNCTION app_current_tenant() RETURNS uuid
        LANGUAGE sql STABLE
        AS $$ SELECT NULLIF(current_setting('app.current_tenant', true), '')::uuid $$
        """
    )

    # FORCE makes the policies apply to the table owner too, not just to other roles.
    for table in ("tenants", "users", "projects", "audit_logs"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")

    # A tenant row is visible if it is YOUR tenant, or if you are resolving exactly the slug
    # you typed on the login form (one row at a time, so tenants can't be listed).
    op.execute(
        """
        CREATE POLICY tenant_isolation ON tenants
        USING (id = app_current_tenant()
               OR slug = NULLIF(current_setting('app.lookup_slug', true), ''))
        WITH CHECK (id = app_current_tenant())
        """
    )
    for table in TENANT_SCOPED:
        op.execute(
            f"""
            CREATE POLICY tenant_isolation ON {table}
            USING (tenant_id = app_current_tenant())
            WITH CHECK (tenant_id = app_current_tenant())
            """
        )
    op.execute("CREATE POLICY tenant_read ON audit_logs FOR SELECT USING (tenant_id = app_current_tenant())")
    op.execute("CREATE POLICY tenant_insert ON audit_logs FOR INSERT WITH CHECK (tenant_id = app_current_tenant())")

    # ---- least-privilege grants for the API role ---------------------------------------
    _ensure_app_role()
    op.execute(f"GRANT USAGE ON SCHEMA public TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON tenants, users TO {APP_ROLE}")  # users are deactivated, never deleted
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON projects TO {APP_ROLE}")
    op.execute(f"GRANT SELECT, INSERT ON audit_logs TO {APP_ROLE}")  # append-only


def downgrade() -> None:
    op.execute(f"REVOKE ALL ON tenants, users, projects, audit_logs FROM {APP_ROLE}")
    op.drop_table("audit_logs")
    op.drop_table("projects")
    op.drop_table("users")
    op.drop_table("tenants")
    op.execute("DROP FUNCTION app_current_tenant()")
    # The role itself is cluster-wide and may be shared, so it is intentionally left in place.
