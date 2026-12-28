"""cloud schema"""

from migration_utils import run_sql

revision = "0003_cloud"
down_revision = "0002_identity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0003_cloud.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")
