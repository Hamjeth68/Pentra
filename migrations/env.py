"""Alembic environment — wires SQLAlchemy metadata and DB URL.

DATABASE_URL is read from the environment (set in .env). Alembic never reads it
from alembic.ini so no credentials are stored in the repo.
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

# ── Import the control-plane metadata so autogenerate can diff it ─────────────
# 'prepend_sys_path = .' in alembic.ini puts the repo root on sys.path.
from control_plane.models import Base

# ── Alembic Config object (wraps alembic.ini) ─────────────────────────────────
config = context.config

# Inject DATABASE_URL from the environment — overrides the blank value in .ini.
db_url = os.environ.get("DATABASE_URL")
if not db_url:
    raise RuntimeError(
        "DATABASE_URL env var is not set. "
        "Run: set -a && source .env && set +a  (or export DATABASE_URL=...)"
    )
config.set_main_option("sqlalchemy.url", db_url)

# Logging config from alembic.ini.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# Metadata for autogenerate support.
target_metadata = Base.metadata


# ── Offline mode (generate SQL without a live DB connection) ──────────────────
def run_migrations_offline() -> None:
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


# ── Online mode (connect and run migrations) ──────────────────────────────────
def run_migrations_online() -> None:
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,       # detect column type changes
            compare_server_default=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
