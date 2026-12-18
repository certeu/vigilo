"""White-box run chat: images attached to analyst messages."""
import sqlalchemy as sa
from alembic import op

revision = "0027_run_message_attachments"
down_revision = "0026_run_messages"
branch_labels = None
depends_on = None

TABLE = "run_message_attachments"
INDEX = "ix_run_message_attachments_run_id"


def upgrade() -> None:
    insp = sa.inspect(op.get_bind())
    if not insp.has_table(TABLE):
        op.create_table(
            TABLE,
            sa.Column("id", sa.Uuid(), primary_key=True),
            sa.Column("run_id", sa.Uuid(), sa.ForeignKey("runs.id"), nullable=False),
            sa.Column("message_id", sa.Uuid(), sa.ForeignKey("run_messages.id"), nullable=True),
            sa.Column("created_by", sa.Uuid(),
                      sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
            sa.Column("filename", sa.String(120), nullable=False, server_default=""),
            sa.Column("content_type", sa.String(40), nullable=False),
            sa.Column("size", sa.Integer(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
        insp = sa.inspect(op.get_bind())
    if not any(ix["name"] == INDEX for ix in insp.get_indexes(TABLE)):
        op.create_index(INDEX, TABLE, ["run_id"])


def downgrade() -> None:
    insp = sa.inspect(op.get_bind())
    if not insp.has_table(TABLE):
        return
    if any(ix["name"] == INDEX for ix in insp.get_indexes(TABLE)):
        op.drop_index(INDEX, table_name=TABLE)
    op.drop_table(TABLE)
