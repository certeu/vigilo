"""runs keep their own copy of the job's scan settings

``runs.stage_preset``, ``runs.target_url`` and ``runs.target_credential_id`` hold the
job's values when the run was created, so editing a job changes neither what a queued
run scans nor how an earlier run is shown. Existing runs are filled from their job.
Its stages and target URL could not be edited before, so they are the ones the runs
used. The cookie could be changed, so an earlier run may get one it did not use; only
runs that have not started yet read it, and those used the job's current cookie anyway.
"""
import sqlalchemy as sa
from alembic import op

revision = "0028_run_job_settings"
down_revision = "0027_run_message_attachments"
branch_labels = None
depends_on = None

_COLS = ("stage_preset", "target_url", "target_credential_id")
_FK = "fk_runs_target_credential"


def _runs():
    insp = sa.inspect(op.get_bind())
    return ({c["name"] for c in insp.get_columns("runs")},
            {fk.get("name") for fk in insp.get_foreign_keys("runs")})


def upgrade() -> None:
    # The columns can already exist: a database created from the models at baseline.
    cols, _fks = _runs()
    missing = [c for c in _COLS if c not in cols]
    if missing:
        with op.batch_alter_table("runs") as batch:
            if "stage_preset" in missing:
                batch.add_column(sa.Column("stage_preset", sa.String(16), nullable=True))
            if "target_url" in missing:
                batch.add_column(sa.Column("target_url", sa.String(500), nullable=True))
            if "target_credential_id" in missing:
                batch.add_column(sa.Column("target_credential_id", sa.Uuid(), nullable=True))
                batch.create_foreign_key(_FK, "credentials", ["target_credential_id"], ["id"])
    # A database created from newer models has no jobs.stage_preset (0029), and its
    # runs no runs.stage_preset to fill: nothing to copy then.
    cols, _fks = _runs()
    job_cols = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("jobs")}
    if "stage_preset" not in cols or "stage_preset" not in job_cols:
        return
    # Runs from before get the job's current values (see above). Only runs without their
    # own copy yet.
    sub = "(SELECT jobs.{0} FROM jobs WHERE jobs.id = runs.job_id)"
    op.execute(
        "UPDATE runs SET " + ", ".join(f"{c} = {sub.format(c)}" for c in _COLS)
        + " WHERE stage_preset IS NULL"
    )


def downgrade() -> None:
    cols, fks = _runs()
    present = [c for c in _COLS if c in cols]
    if not present:
        return
    with op.batch_alter_table("runs") as batch:
        if _FK in fks:
            batch.drop_constraint(_FK, type_="foreignkey")
        for col in present:
            batch.drop_column(col)
