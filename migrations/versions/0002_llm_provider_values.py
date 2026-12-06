"""llm_provider_values — add 'google' and 'groq' to llm_provider_enum.

These values were added to the LlmProvider Python enum after some databases
had already created llm_provider_enum via create_all(). create_all() never
ALTERs an existing enum type, so those databases reject inserts/updates with
provider='groq' (or 'google'):

    invalid input value for enum llm_provider_enum: "groq"

This migration adds the values idempotently. On a fresh DB where create_all
has already produced the enum with all current values, these are no-ops.

Revision ID: 0002_llm_provider_values
Revises: 0001_domain_enrichment
Create Date: 2026-10-04
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "0002_llm_provider_values"
down_revision: Union[str, None] = "0001_domain_enrichment"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _enum_type_exists(conn, typname: str) -> bool:
    row = conn.execute(
        sa.text("SELECT 1 FROM pg_type WHERE typname=:n AND typtype='e'"),
        {"n": typname},
    ).fetchone()
    return row is not None


def upgrade() -> None:
    conn = op.get_bind()

    # If the enum type doesn't exist yet, create_all will build it with all
    # current Python values — nothing to do here.
    if not _enum_type_exists(conn, "llm_provider_enum"):
        return

    # ADD VALUE IF NOT EXISTS is idempotent and safe inside Alembic's
    # transaction on PG12+ as long as the new value isn't used in the same tx.
    for value in ("google", "groq"):
        conn.execute(sa.text(
            f"ALTER TYPE llm_provider_enum ADD VALUE IF NOT EXISTS '{value}'"
        ))


def downgrade() -> None:
    # Postgres cannot drop a value from an enum type. Leaving the added values
    # in place is safe — unused enum values have no effect.
    pass
