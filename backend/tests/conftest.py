"""Test fixtures — isolate DB to a temp SQLite file, force offline AI mode."""
from __future__ import annotations

import os
import tempfile

# Must be set before artex modules import (config/db read at import time).
_tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp.close()
os.environ["ARTEX_DATABASE_URL"] = f"sqlite:///{_tmp.name}"
os.environ["ARTEX_AI_MODE"] = "offline"
os.environ["ARTEX_ENV"] = "test"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from artex.db import SessionLocal, init_db  # noqa: E402
from artex.main import app  # noqa: E402


@pytest.fixture(scope="session", autouse=True)
def _db():
    init_db()
    yield


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def db_session():
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()
