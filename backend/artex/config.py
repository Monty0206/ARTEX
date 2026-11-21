"""Configuration — all settings read from environment variables.

No secrets are hardcoded. See backend/.env.example.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ARTEX_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: Literal["dev", "test", "prod"] = "dev"
    database_url: str = "sqlite:///./artex.db"
    redis_url: str = "redis://localhost:6379/0"

    # AI layer
    ai_mode: Literal["offline", "auto"] = "offline"
    anthropic_api_key: str | None = None
    anthropic_model: str = "claude-fable-5-2"
    modal_research_url: str | None = None
    modal_coder_url: str | None = None
    modal_reviewer_url: str | None = None

    # Optional path to a JSON model registry file (add/replace/disable models
    # after deployment without touching code). See docs/ADD_A_MODEL.md.
    models_config: str | None = None

    # Budget guard (USD)
    budget_monthly_usd: float = 100.0
    budget_per_assessment_usd: float = 20.0

    # Operator authentication (single designated operator; see docs/SECURITY.md).
    # Bootstrap seeding: if both are set and no operator exists, one is created.
    operator_username: str | None = None
    operator_password: str | None = None            # bootstrap only; rotate after first login
    session_ttl_minutes: int = 720                  # server-side session lifetime


@lru_cache
def get_settings() -> Settings:
    return Settings()
