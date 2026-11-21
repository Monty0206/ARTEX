# Database Migrations (Alembic)

ARTEX uses Alembic for schema management. Dev/test may auto-create tables
(`create_all`), but **production schema is managed exclusively by migrations**
(the app skips `create_all` when `ARTEX_ENV=prod`).

## Layout
- `backend/alembic.ini` — config (URL resolved at runtime from `ARTEX_DATABASE_URL`)
- `backend/migrations/env.py` — targets `artex.db.Base.metadata`
- `backend/migrations/versions/0001_baseline.py` — pre-Phase-5 schema (an existing DB)
- `backend/migrations/versions/0002_phase5.py` — Phase 5 tables/columns + operator auth

## Commands
```bash
cd backend
export ARTEX_DATABASE_URL=postgresql+psycopg://user:pass@host/artex   # or sqlite:///./artex.db
alembic upgrade head          # clean install OR upgrade an existing DB
alembic current               # show current revision
alembic downgrade 0001_baseline   # roll back Phase 5
alembic history               # list revisions
```

## Upgrade behaviour
- **Clean install:** `alembic upgrade head` on an empty database creates the full
  schema (baseline → Phase 5).
- **Existing database:** `alembic upgrade head` is **additive** — it creates the
  new tables and adds nullable/defaulted columns. No existing row is dropped or
  modified; new columns take their defaults on pre-existing rows.
- Verified by `backend/tests/test_migrations.py` (clean install, existing-DB
  upgrade with data preserved, and downgrade/rollback).

## Backup & rollback procedure
1. **Back up first.** Postgres: `pg_dump "$ARTEX_DATABASE_URL" > artex_backup_$(date +%F).sql`.
   SQLite: copy the `.db` file.
2. Apply: `alembic upgrade head`.
3. **Rollback (schema):** `alembic downgrade 0001_baseline` removes the Phase 5
   tables and columns. Note this **drops** the Phase 5 tables and their data
   (test environments, resources, write ledger, operator accounts/sessions) —
   acceptable for a rollback immediately after a bad upgrade, but take the backup
   first.
4. **Rollback (full restore):** restore the pre-upgrade dump/file if data in the
   dropped tables must be recovered.

## PostgreSQL note
Enum-typed ORM columns (status/kind/severity/confidence) are created as `VARCHAR`
in these migrations (their SQLite on-disk form). On PostgreSQL this is functional
(the ORM stores/reads the same string values). If you prefer native PG enum
types, add a follow-up migration; the application logic is unaffected either way.
