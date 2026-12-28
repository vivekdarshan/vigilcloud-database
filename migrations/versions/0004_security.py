"""security schema"""

from migration_utils import run_sql

revision = "0004_security"
down_revision = "0003_cloud"
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0004_security.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")
