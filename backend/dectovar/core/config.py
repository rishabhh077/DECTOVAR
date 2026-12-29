"""Runtime configuration, read from the environment (and `.env` in development)."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_DIR = BACKEND_DIR.parent

DEFAULT_SECRET = "dev-insecure-secret-change-me-0000000000"  # noqa: S105 - the sentinel that startup refuses outside development


class Settings(BaseSettings):
    # Empty values (KEY= in .env) count as unset, so `cp .env.example .env` gives the defaults.
    model_config = SettingsConfigDict(
        env_file=(REPO_DIR / ".env", BACKEND_DIR / ".env"), extra="ignore", env_ignore_empty=True
    )

    env: Literal["development", "test", "production"] = "development"
    database_url: str = "postgresql+asyncpg://127.0.0.1:5432/dectovar"
    # Optional PostgreSQL schema (search_path); lets a test suite share a database without touching public.
    database_schema: str | None = Field(default=None, pattern=r"^[a-z_][a-z0-9_]{0,62}$")
    secret_key: str = DEFAULT_SECRET
    demo_mode: bool = False

    access_ttl_s: int = 15 * 60
    refresh_ttl_s: int = 7 * 24 * 3600
    ws_ticket_ttl_s: int = 30

    # Comma separated. RFC 1918, ULA and loopback are always internal.
    internal_cidrs: Annotated[list[str], NoDecode] = Field(default_factory=list)
    # Origins allowed to open the WebSocket.
    allowed_origins: Annotated[list[str], NoDecode] = Field(
        default_factory=lambda: ["http://127.0.0.1:3000", "http://localhost:3000"]
    )
    # Clients allowed to call the API cross-origin directly (the web app normally proxies).
    cors_origins: Annotated[list[str], NoDecode] = Field(default_factory=list)

    host: str = "127.0.0.1"
    port: int = 8000

    rule_evaluation_path: Path = REPO_DIR / "qa" / "eval" / "results" / "rules.json"
    detection_limits_path: Path = REPO_DIR / "qa" / "limits" / "results" / "limits.json"
    model_evaluation_path: Path = BACKEND_DIR / "data" / "models" / "evaluation.json"
    model_dir: Path = BACKEND_DIR / "data" / "models"
    data_dir: Path = BACKEND_DIR / "data"
    bench_results_path: Path = BACKEND_DIR / "data" / "bench" / "throughput.json"

    abuseipdb_api_key: str | None = None
    intel_http_timeout_s: float = 20.0
    intel_auto_sync: bool = False

    # failed sign-ins per window; /auth/login and /auth/token share these counters
    login_pair_limit: int = 5  # per (account, IP)
    login_ip_limit: int = 20  # per IP
    login_account_limit: int = 50  # per account
    login_window_s: int = 15 * 60

    max_body_bytes: int = 2 * 1024 * 1024
    ws_queue_size: int = 256
    # X-Forwarded-For is honoured only when the peer is one of these
    trusted_proxies: Annotated[list[str], NoDecode] = Field(default_factory=lambda: ["127.0.0.1/32", "::1/128"])

    @field_validator("internal_cidrs", "allowed_origins", "cors_origins", "trusted_proxies", mode="before")
    @classmethod
    def _split(cls, v: object) -> object:
        if isinstance(v, str):
            return [p.strip() for p in v.split(",") if p.strip()]
        return v

    @field_validator("internal_cidrs", "trusted_proxies")
    @classmethod
    def _cidrs(cls, v: list[str]) -> list[str]:
        for c in v:
            ipaddress.ip_network(c, strict=False)
        return v

    @field_validator("abuseipdb_api_key", "secret_key", mode="before")
    @classmethod
    def _strip(cls, v: object) -> object:
        return v.strip() if isinstance(v, str) else v

    @property
    def is_dev(self) -> bool:
        return self.env == "development"

    @property
    def cookie_secure(self) -> bool:
        return self.env != "development"

    def check_startup(self) -> None:
        """Refuse to run with the default or a weak secret anywhere but development."""
        if self.env != "development":
            if self.secret_key == DEFAULT_SECRET:
                raise RuntimeError("SECRET_KEY is the default value; set a random secret outside development")
            if len(self.secret_key) < 32:
                raise RuntimeError("SECRET_KEY must be at least 32 characters outside development")


@lru_cache
def get_settings() -> Settings:
    return Settings()
