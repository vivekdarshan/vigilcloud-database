"""remediation schema"""

from migration_utils import run_sql

revision = "0008_remediation"
down_revision = "0007_intelligence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    run_sql("0008_remediation.sql")


def downgrade() -> None:
    raise NotImplementedError("Restore from a backup or write a forward fix.")
