"""Profile-then-scan jobs.

Like the earlier migrations, only creates what is absent.

Revision ID: 0004
Revises: 0003
"""
from alembic import op
import sqlalchemy as sa

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade():
    if "profile_scan_jobs" in set(sa.inspect(op.get_bind()).get_table_names()):
        return
    op.create_table(
        "profile_scan_jobs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("source", sa.String(8), nullable=False),
        sa.Column("pcap_id", sa.String(36)),
        sa.Column("profile", sa.String(8), nullable=False),
        sa.Column("request", sa.JSON),
        sa.Column("targets", sa.JSON),
        sa.Column("result", sa.JSON),
        sa.Column("warnings", sa.JSON),
        sa.Column("error", sa.Text),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("updated_at", sa.DateTime, nullable=False),
    )
    op.create_index("ix_profile_scan_jobs_user_id", "profile_scan_jobs", ["user_id"])


def downgrade():
    op.drop_table("profile_scan_jobs")
