"""intelligence schema"""

from migration_utils import run_sql

revision = "0007_intelligence"
down_revision = "0006_operations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0007_intelligence.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")
