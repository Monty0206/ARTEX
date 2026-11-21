"""Alembic migration tests: clean install, existing-DB upgrade (data preserved),
and rollback. Runs the real migrations against throwaway SQLite databases."""
from __future__ import annotations

import os
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text

BACKEND = Path(__file__).resolve().parents[1]
MIGRATIONS = BACKEND / "migrations"

PHASE5_TABLES = {"test_environments", "test_resources", "write_ledger",
                 "operator_accounts", "operator_sessions"}


def _cfg(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.set_main_option("sqlalchemy.url", url)
    os.environ["ARTEX_DATABASE_URL"] = url
    return cfg


def test_clean_install_creates_full_schema(tmp_path):
    prev = os.environ.get("ARTEX_DATABASE_URL")
    url = f"sqlite:///{tmp_path/'clean.db'}"
    try:
        command.upgrade(_cfg(url), "head")
        tables = set(inspect(create_engine(url)).get_table_names())
        # All ORM-declared tables present.
        from artex.db import Base
        assert set(Base.metadata.tables) <= tables
        assert PHASE5_TABLES <= tables
    finally:
        if prev:
            os.environ["ARTEX_DATABASE_URL"] = prev


def test_existing_db_upgrade_preserves_data(tmp_path):
    prev = os.environ.get("ARTEX_DATABASE_URL")
    url = f"sqlite:///{tmp_path/'existing.db'}"
    try:
        cfg = _cfg(url)
        # Start at the pre-Phase-5 baseline and insert legacy data.
        command.upgrade(cfg, "0001_baseline")
        eng = create_engine(url)
        with eng.begin() as c:
            c.execute(text("INSERT INTO assessments (id,name,status) "
                           "VALUES ('a1','legacy','authorized')"))
            c.execute(text("INSERT INTO authorizations (id,assessment_id,approved_by,scope_hash,intensity) "
                           "VALUES ('au1','a1','owner','h','safe')"))
        # Upgrade to head.
        command.upgrade(cfg, "head")
        with eng.connect() as c:
            row = c.execute(text("SELECT name,status FROM assessments WHERE id='a1'")).fetchone()
            acw = c.execute(text("SELECT allow_controlled_writes, operator_id "
                                 "FROM authorizations WHERE id='au1'")).fetchone()
        assert row == ("legacy", "authorized")           # data preserved
        assert acw[0] in (0, None) and acw[1] in ("", None)  # new cols defaulted
        assert PHASE5_TABLES <= set(inspect(eng).get_table_names())
    finally:
        if prev:
            os.environ["ARTEX_DATABASE_URL"] = prev


def test_downgrade_rolls_back_phase5(tmp_path):
    prev = os.environ.get("ARTEX_DATABASE_URL")
    url = f"sqlite:///{tmp_path/'roll.db'}"
    try:
        cfg = _cfg(url)
        command.upgrade(cfg, "head")
        command.downgrade(cfg, "0001_baseline")
        tables = set(inspect(create_engine(url)).get_table_names())
        assert not (PHASE5_TABLES & tables)              # phase5 tables gone
        assert "assessments" in tables                   # baseline intact
        command.upgrade(cfg, "head")                     # and we can re-upgrade
        assert PHASE5_TABLES <= set(inspect(create_engine(url)).get_table_names())
    finally:
        if prev:
            os.environ["ARTEX_DATABASE_URL"] = prev
