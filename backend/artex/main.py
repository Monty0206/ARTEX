"""ARTEX FastAPI application entrypoint."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import __version__
from .api import ai as ai_api
from .api import assessments as assessments_api
from .api import discovery as discovery_api
from .db import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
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
    return app


app = create_app()
