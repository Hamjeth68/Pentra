"""domain_enrichment — add engagement types, finding lifecycle, attack path, blast radius, fix->verify fields.

Revision ID: 0001_domain_enrichment
Revises:
Create Date: 2026-09-26
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "0001_domain_enrichment"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _table_exists(conn, table: str) -> bool:
    row = conn.execute(
        sa.text("SELECT 1 FROM information_schema.tables "
                "WHERE table_schema='public' AND table_name=:t"),
        {"t": table},
    ).fetchone()
    return row is not None


def _enum_type_exists(conn, typname: str) -> bool:
    row = conn.execute(
        sa.text("SELECT 1 FROM pg_type WHERE typname=:n AND typtype='e'"),
        {"n": typname},
    ).fetchone()
    return row is not None


def _enum_value_exists(conn, typname: str, value: str) -> bool:
    row = conn.execute(
        sa.text("SELECT 1 FROM pg_enum e JOIN pg_type t ON t.oid=e.enumtypid "
                "WHERE t.typname=:n AND e.enumlabel=:v"),
        {"n": typname, "v": value},
    ).fetchone()
    return row is not None


def _column_exists(conn, table: str, column: str) -> bool:
    row = conn.execute(
        sa.text("SELECT 1 FROM information_schema.columns "
                "WHERE table_name=:t AND column_name=:c"),
        {"t": table, "c": column},
    ).fetchone()
    return row is not None


def _column_type(conn, table: str, column: str):
    row = conn.execute(
        sa.text("SELECT data_type, udt_name FROM information_schema.columns "
                "WHERE table_name=:t AND column_name=:c"),
        {"t": table, "c": column},
    ).fetchone()
    return row  # (data_type, udt_name) or None


def upgrade() -> None:
    conn = op.get_bind()

    # 1. Create new named enum types
    if not _enum_type_exists(conn, "engagement_type_enum"):
        conn.execute(sa.text(
            "CREATE TYPE engagement_type_enum AS ENUM "
            "('standard','continuous','ad_password_audit',"
            "'phishing_impact','network_seg','insider_threat')"
        ))

    if not _enum_type_exists(conn, "finding_status_enum"):
        conn.execute(sa.text(
            "CREATE TYPE finding_status_enum AS ENUM "
            "('open','triaged','accepted','fixed','verified','regressed')"
        ))

    if not _enum_type_exists(conn, "asset_type_enum"):
        conn.execute(sa.text(
            "CREATE TYPE asset_type_enum AS ENUM "
            "('web_app','api','network','ad_environment',"
            "'endpoint','cloud_account','repo')"
        ))

    # 2. Add 'verifying' to 'runstatus' only if that type already exists
    # SQLAlchemy auto-names Enum(RunStatus) without name= as 'runstatus'.
    # On a fresh DB init_db hasn't run yet so we skip this; create_all will
    # include 'verifying' because the Python enum already has it.
    if _enum_type_exists(conn, "runstatus"):
        if not _enum_value_exists(conn, "runstatus", "verifying"):
            conn.execute(sa.text(
                "ALTER TYPE runstatus ADD VALUE IF NOT EXISTS 'verifying'"
            ))

    # 3. Schema changes (only if tables exist from a prior create_all call)

    if _table_exists(conn, "runs"):
        if not _column_exists(conn, "runs", "engagement_type"):
            conn.execute(sa.text(
                "ALTER TABLE runs ADD COLUMN engagement_type engagement_type_enum "
                "NOT NULL DEFAULT 'standard'"
            ))
        if not _column_exists(conn, "runs", "verify_of_run_id"):
            conn.execute(sa.text(
                "ALTER TABLE runs ADD COLUMN verify_of_run_id VARCHAR(32) "
                "REFERENCES runs(id)"
            ))

    if _table_exists(conn, "findings"):
        if _column_exists(conn, "findings", "status"):
            ct = _column_type(conn, "findings", "status")
            # ct = (data_type, udt_name)
            already_correct = (ct and ct[1] == "finding_status_enum")
            if not already_correct:
                conn.execute(sa.text(
                    "ALTER TABLE findings ALTER COLUMN status TYPE finding_status_enum "
                    "USING status::finding_status_enum"
                ))
        else:
            conn.execute(sa.text(
                "ALTER TABLE findings ADD COLUMN status finding_status_enum "
                "NOT NULL DEFAULT 'open'"
            ))

        for col_name, col_def in [
            ("cvss_score",             "FLOAT"),
            ("attack_path_json",       "JSON"),
            ("blast_radius_json",      "JSON"),
            ("fix_action",             "JSON"),
            ("fix_verified_at",        "TIMESTAMPTZ"),
            ("fix_verified_by_run_id", "VARCHAR(32) REFERENCES runs(id)"),
        ]:
            if not _column_exists(conn, "findings", col_name):
                conn.execute(sa.text(
                    f"ALTER TABLE findings ADD COLUMN {col_name} {col_def}"
                ))

    if _table_exists(conn, "targets"):
        if not _column_exists(conn, "targets", "asset_type"):
            conn.execute(sa.text(
                "ALTER TABLE targets ADD COLUMN asset_type asset_type_enum"
            ))


def downgrade() -> None:
    conn = op.get_bind()

    if _table_exists(conn, "targets") and _column_exists(conn, "targets", "asset_type"):
        conn.execute(sa.text("ALTER TABLE targets DROP COLUMN asset_type"))

    if _table_exists(conn, "findings"):
        for col in ("fix_verified_by_run_id", "fix_verified_at", "fix_action",
                    "blast_radius_json", "attack_path_json", "cvss_score"):
            if _column_exists(conn, "findings", col):
                conn.execute(sa.text(f"ALTER TABLE findings DROP COLUMN {col}"))
        if _column_exists(conn, "findings", "status"):
            conn.execute(sa.text(
                "ALTER TABLE findings ALTER COLUMN status TYPE VARCHAR(32) "
                "USING status::VARCHAR"
            ))

    if _table_exists(conn, "runs"):
        for col in ("verify_of_run_id", "engagement_type"):
            if _column_exists(conn, "runs", col):
                conn.execute(sa.text(f"ALTER TABLE runs DROP COLUMN {col}"))

    conn.execute(sa.text("DROP TYPE IF EXISTS asset_type_enum"))
    conn.execute(sa.text("DROP TYPE IF EXISTS finding_status_enum"))
    conn.execute(sa.text("DROP TYPE IF EXISTS engagement_type_enum"))
    # runstatus/'verifying' left in place — safe to have unused enum values
