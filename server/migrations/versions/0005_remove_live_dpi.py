"""Remove the sensor's live DPI: its two tables and its role snapshots.

DPI now runs only in the backend, on the captures it profiles. The tables
from 0002 (dpi_evidence_windows, dpi_identities) go, and role_snapshots rows
with source 'dpi' are deleted: nothing reads them any more. The
role_snapshots.source column stays (every row is 'pcap').

Like the earlier migrations, it only acts on what is there.

Revision ID: 0005
Revises: 0004
"""
from alembic import op
import sqlalchemy as sa

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade():
    inspector = sa.inspect(op.get_bind())
    tables = set(inspector.get_table_names())
    for table in ("dpi_identities", "dpi_evidence_windows"):
        if table in tables:
            op.drop_table(table)
    if "role_snapshots" in tables and "source" in {
        c["name"] for c in inspector.get_columns("role_snapshots")
    }:
        op.execute("DELETE FROM role_snapshots WHERE source = 'dpi'")


def downgrade():
    # The deleted snapshot rows cannot come back; the tables are recreated empty.
    op.create_table(
        "dpi_evidence_windows",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("window_id", sa.String(64), unique=True, nullable=False),
        sa.Column("window_start", sa.DateTime, nullable=False),
        sa.Column("window_end", sa.DateTime, nullable=False),
        sa.Column("received_at", sa.DateTime, nullable=False),
        sa.Column("payload", sa.JSON, nullable=False),
    )
    op.create_index("ix_dpi_evidence_windows_window_end", "dpi_evidence_windows", ["window_end"])
    op.create_table(
        "dpi_identities",
        sa.Column("ip", sa.String(45), primary_key=True),
        sa.Column("kind", sa.String(20), primary_key=True),
        sa.Column("value", sa.String(160), primary_key=True),
        sa.Column("first_seen", sa.DateTime, nullable=False),
        sa.Column("last_seen", sa.DateTime, nullable=False),
    )
    op.create_index("ix_dpi_identities_last_seen", "dpi_identities", ["last_seen"])
