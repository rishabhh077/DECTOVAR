"""recordings: a replay run belongs to the sensor that imported it (contract v1.8)

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-29 20:10:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("runs", sa.Column("sensor_id", sa.UUID(), nullable=True))
    op.create_foreign_key("fk_runs_sensor_id_sensors", "runs", "sensors", ["sensor_id"], ["id"], ondelete="SET NULL")
    op.create_index("ix_runs_sensor_id", "runs", ["sensor_id"])


def downgrade() -> None:
    op.drop_index("ix_runs_sensor_id", table_name="runs")
    op.drop_constraint("fk_runs_sensor_id_sensors", "runs", type_="foreignkey")
    op.drop_column("runs", "sensor_id")
