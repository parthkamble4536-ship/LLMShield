"""Integration test for Alembic migrations upgrade and downgrade cycle."""

from alembic.config import Config
from alembic import command
from backend.app.core.config import settings


def test_alembic_upgrade_downgrade_cycle():
    """Verify Alembic migrations upgrade to head, downgrade to base, and re-upgrade cleanly."""
    alembic_cfg = Config("alembic.ini")
    alembic_cfg.set_main_option("sqlalchemy.url", settings.DATABASE_SYNC_URL)

    # 1. Downgrade to base (clean slate)
    command.downgrade(alembic_cfg, "base")

    # 2. Upgrade to head
    command.upgrade(alembic_cfg, "head")

    # 3. Downgrade back to base (tests downgrade symmetry)
    command.downgrade(alembic_cfg, "base")

    # 4. Upgrade back to head (tests idempotency)
    command.upgrade(alembic_cfg, "head")
