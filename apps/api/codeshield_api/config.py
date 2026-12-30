"""Application settings loaded from environment variables / ``.env``."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env",),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # ---- Runtime ---------------------------------------------------------
    app_env: str = Field(
        default="development",
        validation_alias=AliasChoices("APP_ENV", "CODESHIELD_APP_ENV"),
    )
    app_name: str = "CodeShield"
    log_level: str = "INFO"
    api_base_url: str = "http://localhost:8000"
    frontend_url: str = "http://localhost:3000"
    cors_origins: str = "http://localhost:3000"

    # ---- Data stores -----------------------------------------------------
    database_url: str = "postgresql+psycopg://codeshield:codeshield_dev_password@127.0.0.1:5432/codeshield"
    redis_url: str = "redis://127.0.0.1:6379/0"
    celery_broker_url: str | None = None
    celery_result_backend: str | None = None
    data_dir: Path = Path(".local/data")
    max_upload_bytes: int = 50 * 1024 * 1024

    # ---- Auth / crypto ---------------------------------------------------
    jwt_secret: str = Field(min_length=32)
    jwt_algorithm: str = "HS256"
    access_token_ttl_seconds: int = 900
    refresh_token_ttl_days: int = 7
    encryption_key: str = Field(min_length=32)
    cookie_secure: bool = False
    expose_password_reset_token: bool = False
    rate_limit_enabled: bool = True

    # ---- Scanners --------------------------------------------------------
    syft_path: str | None = None
    osv_scanner_path: str | None = None
    gitleaks_path: str | None = None
    gitleaks_config_path: str | None = None
    osv_api_base: str = "https://api.osv.dev"
    epss_api_url: str = "https://api.first.org/data/v1/epss"
    scanner_timeout_seconds: float = 240.0
    gitleaks_timeout_seconds: float = 180.0
    epss_enabled: bool = True
    allow_native_fallback: bool = True

    # ---- AI analyst (optional; deterministic engine works without it) ----
    llm_provider: str = "none"
    llm_api_key: str | None = None
    llm_model: str | None = None
    llm_base_url: str | None = None
    llm_timeout_seconds: float = 45.0
    llm_max_output_tokens: int = 1400

    # ---- GitHub integration (optional) -----------------------------------
    github_app_id: str | None = None
    github_app_private_key: str | None = None
    github_webhook_secret: str | None = None
    github_api_base_url: str = "https://api.github.com"
    github_token_encryption_key: str | None = None

    @field_validator("app_env")
    @classmethod
    def _validate_env(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"development", "test", "production"}:
            raise ValueError("app_env must be development, test, or production")
        return normalized

    @field_validator("data_dir")
    @classmethod
    def _validate_data_dir(cls, value: Path) -> Path:
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = (Path.cwd() / path).resolve()
        return path

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip().rstrip("/") for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def broker_url(self) -> str:
        return self.celery_broker_url or self.redis_url

    @property
    def upload_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def report_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def work_dir(self) -> Path:
        """Scratch root for isolated scan/remediation workspaces (deleted after use)."""
        return self.data_dir / "work"

    @property
    def llm_configured(self) -> bool:
        provider = (self.llm_provider or "none").strip().lower()
        if provider in {"", "none", "disabled", "deterministic"}:
            return False
        if provider == "ollama":
            return bool(self.llm_model and self.llm_base_url)
        if provider in {"gemini", "openai", "openai_compatible", "anthropic"}:
            return bool(self.llm_api_key and self.llm_model)
        return False

    @property
    def github_app_configured(self) -> bool:
        return bool(self.github_app_id and self.github_app_private_key and self.github_webhook_secret)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]  # values come from env / .env


def reset_settings_cache() -> None:
    get_settings.cache_clear()
