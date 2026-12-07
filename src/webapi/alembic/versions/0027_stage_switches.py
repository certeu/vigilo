"""jobs and runs store the optional stages one by one

``jobs.stage_preset`` and ``runs.stage_preset`` become three switches each:
``run_sca``, ``run_integrity`` and ``run_remediation``. Existing rows get the switches
of their preset; on runs, NULL switches still mean "no copy of the job's settings".
The API keeps reporting a ``stage_preset``, derived from the switches. A downgrade
maps each selection back to the smallest preset that covers it.
"""
import sqlalchemy as sa
from alembic import op

revision = "0027_stage_switches"
down_revision = "0026_run_job_settings"
branch_labels = None
depends_on = None

_FLAGS = ("run_sca", "run_integrity", "run_remediation")
# preset -> (run_sca, run_integrity, run_remediation), as in src.types.stages
_PRESETS = {"vuln": (0, 0, 0), "vuln_patch": (0, 0, 1), "full": (1, 1, 1)}


def _cols(table: str) -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns(table)}


def _true(v: int) -> str:
    return "true" if v else "false"


def _to_switches(table: str, nullable: bool) -> None:
    cols = _cols(table)
    missing = [f for f in _FLAGS if f not in cols]
    if missing:
        with op.batch_alter_table(table) as batch:
            for f in missing:
                batch.add_column(sa.Column(
                    f, sa.Boolean(), nullable=nullable,
                    server_default=None if nullable else sa.text("false")))
    if "stage_preset" not in cols:
        return
    for preset, flags in _PRESETS.items():
        op.execute(sa.text(
            f"UPDATE {table} SET "
            + ", ".join(f"{f} = {_true(v)}" for f, v in zip(_FLAGS, flags))
            + " WHERE stage_preset = :p").bindparams(p=preset))
    with op.batch_alter_table(table) as batch:
        batch.drop_column("stage_preset")
        if not nullable:  # the default only served the backfill; the models have none
            for f in missing:
                batch.alter_column(f, existing_type=sa.Boolean(), server_default=None)


def upgrade() -> None:
    _to_switches("jobs", nullable=False)
    _to_switches("runs", nullable=True)


def _to_preset(table: str, nullable: bool) -> None:
    cols = _cols(table)
    if "stage_preset" not in cols:
        with op.batch_alter_table(table) as batch:
            batch.add_column(sa.Column(
                "stage_preset", sa.String(16), nullable=nullable,
                server_default=None if nullable else sa.text("'full'")))
    if not set(_FLAGS) <= cols:
        return
    # The smallest preset that runs every stage the switches select.
    op.execute(f"""UPDATE {table} SET stage_preset = CASE
        WHEN run_sca OR run_integrity THEN 'full'
        WHEN run_remediation THEN 'vuln_patch'
        ELSE 'vuln' END WHERE run_sca IS NOT NULL""")
    with op.batch_alter_table(table) as batch:
        for f in _FLAGS:
            batch.drop_column(f)
        if not nullable and "stage_preset" not in cols:
            batch.alter_column("stage_preset", existing_type=sa.String(16), server_default=None)


def downgrade() -> None:
    _to_preset("jobs", nullable=False)
    _to_preset("runs", nullable=True)
