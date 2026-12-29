"""Settings: empty values, startup secret check (D1)."""

from __future__ import annotations

import pytest

from dectovar.core.config import DEFAULT_SECRET, Settings


def test_d1_empty_values_mean_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SECRET_KEY", "")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "")
    monkeypatch.setenv("INTERNAL_CIDRS", "")
    monkeypatch.setenv("ENV", "development")
    s = Settings(_env_file=None)
    assert s.secret_key == DEFAULT_SECRET
    assert s.abuseipdb_api_key is None
    assert s.internal_cidrs == []


def test_d1_example_env_file_starts_in_development(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    from dectovar.core.config import REPO_DIR

    for k in (
        "SECRET_KEY",
        "ABUSEIPDB_API_KEY",
        "ENV",
        "DATABASE_URL",
        "DATABASE_SCHEMA",
        "DEMO_MODE",
        "INTERNAL_CIDRS",
        "CORS_ORIGINS",
    ):
        monkeypatch.delenv(k, raising=False)
    s = Settings(_env_file=REPO_DIR / ".env.example")
    assert s.env == "development" and s.secret_key == DEFAULT_SECRET and s.abuseipdb_api_key is None
    s.check_startup()


def test_default_secret_refused_outside_development(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SECRET_KEY", raising=False)
    s = Settings(_env_file=None, env="production")
    with pytest.raises(RuntimeError):
        s.check_startup()
    with pytest.raises(RuntimeError):
        Settings(_env_file=None, env="production", secret_key="short").check_startup()
    Settings(_env_file=None, env="production", secret_key="z" * 40).check_startup()
