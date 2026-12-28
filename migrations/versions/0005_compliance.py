"""compliance schema"""

from migration_utils import run_sql

revision = "0005_compliance"
down_revision = "0004_security"
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0005_compliance.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")
