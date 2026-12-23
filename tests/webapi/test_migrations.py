from __future__ import annotations

import sqlalchemy as sa


def _migration_head(cfg):
    from alembic.script import ScriptDirectory

    heads = ScriptDirectory.from_config(cfg).get_heads()
    assert len(heads) == 1, f"expected a linear migration history, found {heads}"
    return heads[0]


def _url(tmp_path):
    return f"sqlite:///{tmp_path}/mig.db"


class TestMigrations:
    def test_upgrade_creates_schema_and_stamps_head(self, tmp_path):
        from scripts.run_migrations import build_config
        from alembic import command

        cfg = build_config(_url(tmp_path))
        command.upgrade(cfg, "head")

        eng = sa.create_engine(_url(tmp_path))
        insp = sa.inspect(eng)
        tables = set(insp.get_table_names())
        # core tables + alembic bookkeeping
        assert {"users", "repositories", "jobs", "runs", "alembic_version"} <= tables
        # 0002 added the archived column
        cols = {c["name"] for c in insp.get_columns("repositories")}
        assert "archived" in cols
        with eng.connect() as c:
            ver = c.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
        assert ver == _migration_head(cfg)

    def test_upgrade_is_idempotent(self, tmp_path):
        from scripts.run_migrations import build_config
        from alembic import command
        cfg = build_config(_url(tmp_path))
        command.upgrade(cfg, "head")
        command.upgrade(cfg, "head")  # second run must be a no-op, not an error

    def test_downgrade_reverts_version(self, tmp_path):
        from scripts.run_migrations import build_config
        from alembic import command
        cfg = build_config(_url(tmp_path))
        command.upgrade(cfg, "head")
        command.downgrade(cfg, "0001_baseline")  # additive reconcile: no-op reverse
        eng = sa.create_engine(_url(tmp_path))
        with eng.connect() as c:
            ver = c.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
        assert ver == "0001_baseline"

    def test_baseline_then_incremental_on_existing_data(self, tmp_path):
        """The scenario that matters: an existing populated DB takes 0002."""
        from scripts.run_migrations import build_config
        from alembic import command
        import uuid
        url = _url(tmp_path)
        cfg = build_config(url)
        command.upgrade(cfg, "0001_baseline")  # existing DB at baseline
        eng = sa.create_engine(url)
        # simulate an older DB missing the archived column + holding data
        with eng.begin() as c:
            c.execute(sa.text("ALTER TABLE repositories DROP COLUMN archived"))
            uid = str(uuid.uuid4())
            c.execute(sa.text(
                "INSERT INTO users (id,email,hashed_password,is_active,is_superuser,"
                "is_verified,role,created_at) VALUES (:i,'k@x.eu','h',1,0,1,'user',"
                "'2026-01-01')"), {"i": uid})
            c.execute(sa.text(
                "INSERT INTO repositories (id,created_by,name,source_type,"
                "pipeline_config,scan_config,is_private,upload_ready,push_patches,"
                "created_at) VALUES (:r,:u,'KEEP','upload','{}','{}',0,0,0,'2026-01-01')"),
                {"r": str(uuid.uuid4()), "u": uid})
        # upgrade the populated DB
        command.upgrade(cfg, "head")
        with sa.create_engine(url).connect() as c:
            cols = {x["name"] for x in sa.inspect(c.engine).get_columns("repositories")}
            name = c.execute(sa.text("SELECT name FROM repositories")).scalar()
            archived = c.execute(sa.text("SELECT archived FROM repositories")).scalar()
        assert "archived" in cols          # column added
        assert name == "KEEP"              # existing data preserved
        assert archived in (0, False)      # defaulted


class TestRunSecretsMigration:
    def test_0008_creates_table_and_job_column_and_is_reversible(self, tmp_path):
        from scripts.run_migrations import build_config
        from alembic import command

        url = _url(tmp_path)
        cfg = build_config(url)
        command.upgrade(cfg, "head")
        insp = sa.inspect(sa.create_engine(url))
        assert "run_secrets" in insp.get_table_names()
        assert {"run_id", "key_hash", "secret_enc", "expires_at", "redeem_count"} <= {
            c["name"] for c in insp.get_columns("run_secrets")}
        assert "target_credential_id" in {c["name"] for c in insp.get_columns("jobs")}

        command.downgrade(cfg, "0007_job_notify_email")
        insp = sa.inspect(sa.create_engine(url))
        assert "run_secrets" not in insp.get_table_names()
        assert "target_credential_id" not in {c["name"] for c in insp.get_columns("jobs")}
        command.upgrade(cfg, "head")   # and forward again
        assert "run_secrets" in sa.inspect(sa.create_engine(url)).get_table_names()

    def test_0008_adds_the_column_to_a_populated_0007_database(self, tmp_path):
        from scripts.run_migrations import build_config
        from alembic import command

        url = _url(tmp_path)
        cfg = build_config(url)
        command.upgrade(cfg, "0007_job_notify_email")
        eng = sa.create_engine(url)
        with eng.begin() as c:   # simulate a DB created before 0008 (0003 already ran on old models)
            c.execute(sa.text("DROP TABLE IF EXISTS run_secrets"))
            try:
                c.execute(sa.text("ALTER TABLE jobs DROP COLUMN target_credential_id"))
            except Exception:
                pass
        command.upgrade(cfg, "head")
        insp = sa.inspect(sa.create_engine(url))
        assert "run_secrets" in insp.get_table_names()
        assert "target_credential_id" in {c["name"] for c in insp.get_columns("jobs")}


class TestGreyboxWebMigration:
    """0009_greybox_web: all grey-box tables, reversible, matching the ORM models."""

    def _greybox_tables(self, url):
        return {t for t in sa.inspect(sa.create_engine(url)).get_table_names()
                if t.startswith("greybox_")
                and t != "greybox_egress_proxies"}   # 0016, outside GREYBOX_TABLES

    def test_0009_upgrade_downgrade_upgrade(self, tmp_path):
        from scripts.run_migrations import build_config
        from alembic import command
        from src.greybox_web.models import GREYBOX_TABLES

        url = _url(tmp_path)
        cfg = build_config(url)
        command.upgrade(cfg, "head")
        assert self._greybox_tables(url) == set(GREYBOX_TABLES)

        command.downgrade(cfg, "0008_run_secrets_job_cookie")
        assert self._greybox_tables(url) == set()
        insp = sa.inspect(sa.create_engine(url))
        # white-box tables untouched by the downgrade
        assert {"users", "repositories", "jobs", "runs", "run_secrets",
                "credentials"} <= set(insp.get_table_names())

        command.upgrade(cfg, "head")   # created by 0009 itself this time (not 0003)
        assert self._greybox_tables(url) == set(GREYBOX_TABLES)
        with sa.create_engine(url).connect() as c:
            ver = c.execute(sa.text("SELECT version_num FROM alembic_version")).scalar()
        assert ver == _migration_head(cfg)

    def test_0009_schema_matches_models(self, tmp_path):
        """The hand-written migration and the ORM models must not drift."""
        from scripts.run_migrations import build_config
        from alembic import command
        from src.webapi.db import Base
        import src.webapi.models  # noqa: F401
        from src.greybox_web.models import GREYBOX_TABLES

        url = _url(tmp_path)
        cfg = build_config(url)
        command.upgrade(cfg, "0008_run_secrets_job_cookie")
        eng = sa.create_engine(url)
        with eng.begin() as c:   # make sure 0009 (not 0003) creates the tables
            for t in reversed(GREYBOX_TABLES):
                c.execute(sa.text(f"DROP TABLE IF EXISTS {t}"))
        command.upgrade(cfg, "head")
        insp = sa.inspect(sa.create_engine(url))
        for name in GREYBOX_TABLES:
            model = Base.metadata.tables[name]
            cols = {c["name"]: c for c in insp.get_columns(name)}
            assert set(cols) == {c.name for c in model.columns}, name
            for col in model.columns:
                assert bool(cols[col.name]["nullable"]) == bool(col.nullable), (name, col.name)
            uniques = {tuple(u["column_names"]) for u in insp.get_unique_constraints(name)}
            want_uniques = {tuple(c.name for c in u.columns) for u in model.constraints
                            if isinstance(u, sa.UniqueConstraint)}
            assert uniques == want_uniques, name
            idx = {tuple(i["column_names"]) for i in insp.get_indexes(name)}
            want_idx = {tuple(c.name for c in i.columns) for i in model.indexes}
            assert idx == want_idx, name
            fks = {(tuple(f["constrained_columns"]), f["referred_table"])
                   for f in insp.get_foreign_keys(name)}
            want_fks = {((fk.parent.name,), fk.column.table.name)
                        for fk in model.foreign_keys}
            assert fks == want_fks, name


class TestRunJobSettingsMigration:
    """0028 (runs keep the job's settings) and 0029 (stage switches) on a database
    with the older schema: jobs.stage_preset, runs without their own copy."""

    def _old_database(self, url):
        from scripts.run_migrations import build_config
        from alembic import command
        cfg = build_config(url)
        # A fresh database is created from the current models; going down to 0027
        # through 0029 and 0028 leaves the schema as it was before them.
        command.upgrade(cfg, "head")
        command.downgrade(cfg, "0027_run_message_attachments")
        return cfg

    def _insert(self, url, presets):
        import uuid
        uid, rid, cid = (uuid.uuid4().hex for _ in range(3))
        with sa.create_engine(url).begin() as c:
            c.execute(sa.text(
                "INSERT INTO users (id,email,hashed_password,is_active,is_superuser,"
                "is_verified,role,created_at) VALUES (:i,'k@x.eu','h',1,0,1,'user',"
                "'2026-01-01')"), {"i": uid})
            c.execute(sa.text(
                "INSERT INTO repositories (id,created_by,name,source_type,"
                "pipeline_config,scan_config,is_private,upload_ready,push_patches,"
                "archived,created_at) VALUES (:r,:u,'R','upload','{}','{}',0,0,0,0,'2026-01-01')"),
                {"r": rid, "u": uid})
            for n, preset in enumerate(presets):
                jid = uuid.uuid4().hex
                c.execute(sa.text(
                    "INSERT INTO jobs (id,created_by,repository_id,name,stage_preset,engine,"
                    "notify_email,pipeline_overrides,target_url,target_credential_id,created_at,"
                    "updated_at) VALUES (:j,:u,:r,:n,:p,'x',0,'{}','https://app.example',:c,"
                    "'2026-01-01','2026-01-01')"),
                    {"j": jid, "u": uid, "r": rid, "n": preset, "p": preset, "c": cid})
                c.execute(sa.text(
                    "INSERT INTO runs (id,job_id,trigger_type,status,session_id,data_dir,notified,"
                    "notify_attempts,created_at) VALUES (:i,:j,'manual','succeeded','s','/d',0,0,"
                    "'2026-01-01')"), {"i": uuid.uuid4().hex, "j": jid})
        return cid

    def test_existing_jobs_and_runs_get_the_switches_of_their_preset(self, tmp_path):
        from alembic import command

        url = _url(tmp_path)
        cfg = self._old_database(url)
        cid = self._insert(url, ["vuln", "vuln_patch", "full"])
        command.upgrade(cfg, "head")
        with sa.create_engine(url).connect() as c:
            jobs = {r[0]: tuple(map(bool, r[1:])) for r in c.execute(sa.text(
                "SELECT name, run_sca, run_integrity, run_remediation FROM jobs"))}
            runs = {r[0]: (tuple(map(bool, r[1:4])), r[4], r[5]) for r in c.execute(sa.text(
                "SELECT jobs.name, runs.run_sca, runs.run_integrity, runs.run_remediation, "
                "runs.target_url, runs.target_credential_id FROM runs JOIN jobs "
                "ON jobs.id = runs.job_id"))}
        expected = {"vuln": (False, False, False), "vuln_patch": (False, False, True),
                    "full": (True, True, True)}
        assert jobs == expected
        assert runs == {k: (v, "https://app.example", cid) for k, v in expected.items()}
        cols = {x["name"]: x for x in sa.inspect(sa.create_engine(url)).get_columns("jobs")}
        assert "stage_preset" not in cols
        # As in a database created from the models: no server default left behind.
        assert all(cols[f]["default"] is None for f in ("run_sca", "run_integrity", "run_remediation"))

    def test_switches_added_earlier_with_a_default_lose_it(self, tmp_path):
        """Migration 0003 adds missing model columns with a server default."""
        from alembic import command

        url = _url(tmp_path)
        cfg = self._old_database(url)
        self._insert(url, ["vuln", "full"])
        with sa.create_engine(url).begin() as c:
            for f in ("run_sca", "run_integrity", "run_remediation"):
                c.execute(sa.text(f"ALTER TABLE jobs ADD COLUMN {f} BOOLEAN DEFAULT false NOT NULL"))
        command.upgrade(cfg, "head")
        eng = sa.create_engine(url)
        cols = {x["name"]: x for x in sa.inspect(eng).get_columns("jobs")}
        assert all(cols[f]["default"] is None for f in ("run_sca", "run_integrity", "run_remediation"))
        with eng.connect() as c:
            got = {r[0]: bool(r[1]) for r in c.execute(sa.text("SELECT name, run_sca FROM jobs"))}
        assert got == {"vuln": False, "full": True}

    def test_downgrade_maps_the_switches_back_to_a_preset(self, tmp_path):
        from alembic import command

        url = _url(tmp_path)
        cfg = self._old_database(url)
        self._insert(url, ["vuln", "vuln_patch", "full"])
        command.upgrade(cfg, "head")
        with sa.create_engine(url).begin() as c:   # a custom selection: integrity only
            c.execute(sa.text("UPDATE jobs SET run_integrity = true WHERE name = 'vuln'"))
        command.downgrade(cfg, "0027_run_message_attachments")
        with sa.create_engine(url).connect() as c:
            got = dict(c.execute(sa.text("SELECT name, stage_preset FROM jobs")).all())
        assert got == {"vuln": "full", "vuln_patch": "vuln_patch", "full": "full"}
        cols = {x["name"] for x in sa.inspect(sa.create_engine(url)).get_columns("runs")}
        assert not {"run_sca", "target_url", "target_credential_id", "stage_preset"} & cols
        command.upgrade(cfg, "head")
