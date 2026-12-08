"""llm_provider_ollama — add 'ollama' to llm_provider_enum.

Same pattern as 0002: create_all() never ALTERs an existing enum type.

Revision ID: 0004_llm_provider_ollama
Revises: 0003_memberships
Create Date: 2026-12-07
"""

from __future__ import annotations
from typing import Sequence, Union
import sqlalchemy as sa
from alembic import op

revision: str = "0004_llm_provider_ollama"
down_revision: Union[str, None] = "0003_memberships"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    conn = op.get_bind()
    exists = conn.execute(
        sa.text("SELECT 1 FROM pg_type WHERE typname='llm_provider_enum' AND typtype='e'")
    ).fetchone()
    if exists:
        conn.execute(sa.text("ALTER TYPE llm_provider_enum ADD VALUE IF NOT EXISTS 'ollama'"))


def downgrade() -> None:
    # Postgres cannot drop an enum value; an unused value is harmless.
    pass
