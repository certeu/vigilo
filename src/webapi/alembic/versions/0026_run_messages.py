"""White-box run chat: analyst messages, replies and directions."""
import sqlalchemy as sa
from alembic import op

revision = "0026_run_messages"
down_revision = "0025_greybox_correlation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "run_messages" in set(sa.inspect(op.get_bind()).get_table_names()):
        return
    op.create_table(
        "run_messages",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("run_id", sa.Uuid(), sa.ForeignKey("runs.id"), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.Column("created_by", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL"),
                  nullable=True),
        sa.Column("created_by_name", sa.String(320), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
        sa.Column("reply", sa.Text(), nullable=True),
        sa.Column("replied_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reply_model", sa.String(200), nullable=True),
        sa.Column("error", sa.String(500), nullable=True),
        sa.Column("direction", sa.JSON(), nullable=True),
        sa.Column("direction_state", sa.String(16), nullable=True),
        sa.Column("direction_note", sa.String(300), nullable=True),
    )
    op.create_index("ix_run_messages_run_created", "run_messages", ["run_id", "created_at"])


def downgrade() -> None:
    insp = sa.inspect(op.get_bind())
    if not insp.has_table("run_messages"):
        return
    if any(ix["name"] == "ix_run_messages_run_created" for ix in insp.get_indexes("run_messages")):
        op.drop_index("ix_run_messages_run_created", table_name="run_messages")
    op.drop_table("run_messages")
