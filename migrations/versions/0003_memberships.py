"""memberships — map dashboard identities (Clerk user ids) to org roles.

Revision ID: 0003_memberships
Revises: 0002_llm_provider_values
Create Date: 2026-11-20
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_memberships"
down_revision: Union[str, None] = "0002_llm_provider_values"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# Reuse the enum type users.role already created ("role"); never recreate it.
_role_enum = postgresql.ENUM("owner", "admin", "member", "viewer", name="role", create_type=False)


def upgrade() -> None:
    conn = op.get_bind()
    # Dev databases may already have the table from create_all().
    if sa.inspect(conn).has_table("memberships"):
        return
    _role_enum.create(conn, checkfirst=True)
    op.create_table(
        "memberships",
        sa.Column("id", sa.String(32), primary_key=True),
        sa.Column("org_id", sa.String(32), sa.ForeignKey("orgs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column("role", _role_enum, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("org_id", "subject", name="uq_membership_org_subject"),
    )
    op.create_index("ix_memberships_org_id", "memberships", ["org_id"])
    op.create_index("ix_memberships_subject", "memberships", ["subject"])


def downgrade() -> None:
    op.drop_index("ix_memberships_subject", table_name="memberships")
    op.drop_index("ix_memberships_org_id", table_name="memberships")
    op.drop_table("memberships")
