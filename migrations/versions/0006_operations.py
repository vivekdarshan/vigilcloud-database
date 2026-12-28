"""operations schema"""

from migration_utils import run_sql

revision = "0006_operations"
down_revision = "0005_compliance"
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0006_operations.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")
