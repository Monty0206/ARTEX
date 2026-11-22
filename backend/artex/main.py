"""ARTEX FastAPI application entrypoint."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import __version__
from .api import ai as ai_api
from .api import assessments as assessments_api
from .api import accesscontrol as accesscontrol_api
from .api import blackbox as blackbox_api
from .api import discovery as discovery_api
from .api import operator as operator_api
from .config import get_settings
from .db import SessionLocal, init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    # Dev/test convenience: auto-create tables. In production the schema is
    # managed by Alembic migrations (see docs/MIGRATIONS.md), so skip create_all.
    if s.env != "prod":
        init_db()
    # Bootstrap-seed the designated operator if configured and absent.
    if s.operator_username and s.operator_password:
        from .auth.service import ensure_operator

        with SessionLocal() as session:
            ensure_operator(session, s.operator_username, s.operator_password)
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="ARTEX — AI Security Research Intelligence",
        version=__version__,
        description="Authorized application-security assessment platform (ASRI multi-model core).",
        lifespan=lifespan,
    )

    @app.get("/health", tags=["meta"])
    def health() -> dict:
        return {"status": "ok", "service": "artex", "version": __version__}

    app.include_router(assessments_api.router)
    app.include_router(ai_api.router)
    app.include_router(discovery_api.router)
    app.include_router(operator_api.router)
    app.include_router(accesscontrol_api.router)
    app.include_router(blackbox_api.router)
    return app


app = create_app()
