"""Jamming alerts from SNT's xApp (POST /v1/ingest/alerts).

Like the earlier migrations, only creates what is absent. The TimescaleDB
hypertable is made at start-up (db_setup._ensure_timescale), as for
flow_statistics.

Revision ID: 0006
Revises: 0005
"""
from alembic import op
import sqlalchemy as sa

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade():
    if "jamming_alerts" in set(sa.inspect(op.get_bind()).get_table_names()):
        return
    op.create_table(
        "jamming_alerts",
        sa.Column("ts", sa.DateTime, nullable=False),
        sa.Column("session_id", sa.String(128), nullable=False),
        sa.Column("event", sa.String(64), nullable=False),
        sa.Column("jamming_class", sa.String(64), nullable=False),
        sa.Column("confidence", sa.Float, nullable=False),
        sa.Column("jammed_slot_ratio", sa.Float, nullable=False),
        sa.Column("received_at", sa.DateTime, nullable=False),
        sa.PrimaryKeyConstraint("ts", "session_id", "event", name="jamming_alerts_pkey"),
    )
    op.create_index("ix_jamming_alerts_received_at", "jamming_alerts", ["received_at"])


def downgrade():
    op.drop_table("jamming_alerts")
