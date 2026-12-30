"""ai analysis scope and optional finding link

Revision ID: 0002_ai_analysis_scope
Revises: 0001_initial_schema
Create Date: 2026-12-27
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0002_ai_analysis_scope"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.alter_column("ai_analyses", "finding_id", existing_type=sa.Uuid(), nullable=True)
    op.add_column(
        "ai_analyses",
        sa.Column("scope", sa.String(length=20), nullable=False, server_default="finding"),
    )
    op.add_column("ai_analyses", sa.Column("question", sa.Text(), nullable=True))
    op.alter_column("ai_analyses", "scope", server_default=None)


def downgrade() -> None:
    op.execute("DELETE FROM ai_analyses WHERE finding_id IS NULL")
    op.drop_column("ai_analyses", "question")
    op.drop_column("ai_analyses", "scope")
    op.alter_column("ai_analyses", "finding_id", existing_type=sa.Uuid(), nullable=False)
