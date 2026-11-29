"""Environment-based configuration.

Settings are validated once at startup. Invalid configuration stops the process with an
error that names the offending variables but never echoes their values, because
pydantic's default error text includes the raw input (which may be a secret).
"""

from __future__ import annotations

import re
from enum import StrEnum
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

_PLACEHOLDER_MARKERS = ("change-me", "changeme", "replace-me", "example", "secret-key")


class AppEnv(StrEnum):
    DEVELOPMENT = "development"
    TEST = "test"
    PRODUCTION = "production"


class ConfigError(RuntimeError):
    """Raised when configuration is invalid. Message never contains input values."""


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="CLOUDSCOPE_",
        env_file=None,
        extra="ignore",
        frozen=True,
    )

    app_env: AppEnv = AppEnv.DEVELOPMENT
    database_url: SecretStr
    secret_key: SecretStr = Field(min_length=32)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    session_cookie_secure: bool = True
    db_connect_timeout_seconds: int = Field(default=3, ge=1, le=30)

    # Sessions (cookie sessions + HMAC CSRF, ADR-002)
    session_idle_minutes: int = Field(default=30, ge=5, le=24 * 60)
    session_absolute_hours: int = Field(default=8, ge=1, le=72)
    # Browser origins allowed to make state-changing requests (checked against Origin header).
    allowed_origins: Annotated[list[str], NoDecode] = [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ]
    login_attempts_per_minute: int = Field(default=5, ge=1, le=100)

    # Analysis runs (ADR-001): an in-process worker thread; tests drive it directly instead.
    run_worker: bool = True
    runs_per_hour_per_workspace: int = Field(default=10, ge=1, le=1000)

    @field_validator("allowed_origins", mode="before")
    @classmethod
    def _split_origins(cls, value: object) -> object:
        if isinstance(value, str):
            return [v.strip() for v in value.split(",") if v.strip()]
        return value

    @field_validator("allowed_origins")
    @classmethod
    def _valid_origins(cls, value: list[str]) -> list[str]:
        for origin in value:
            if origin == "*" or not origin.startswith(("http://", "https://")):
                raise ValueError("each origin must be an explicit http(s)://host[:port]")
            if origin.endswith("/") or origin.count("/") > 2:
                raise ValueError("origins must not include a path or trailing slash")
        return value

    # AWS mode (ADR-005) is off unless the operator enables it AND names the only account IDs
    # whose roles CloudScope may assume. Neither can be changed from the UI or API.
    aws_mode_enabled: bool = False
    allowed_aws_account_ids: str = ""
    # CloudScope's own (source) account, shown as the principal in the trust-policy snippet.
    aws_source_account_id: str = Field(default="", pattern=r"^(\d{12})?$")

    @field_validator("allowed_aws_account_ids")
    @classmethod
    def _account_id_list(cls, value: str) -> str:
        ids = [part.strip() for part in value.split(",") if part.strip()]
        if any(not re.fullmatch(r"\d{12}", i) for i in ids):
            raise ValueError("must be a comma-separated list of 12-digit AWS account IDs")
        return ",".join(sorted(set(ids)))

    @property
    def aws_account_allowlist(self) -> frozenset[str]:
        return frozenset(filter(None, self.allowed_aws_account_ids.split(",")))

    @field_validator("database_url")
    @classmethod
    def _postgres_only(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().startswith("postgresql+psycopg://"):
            raise ValueError("must use the postgresql+psycopg:// scheme")
        return value

    @field_validator("secret_key")
    @classmethod
    def _not_placeholder(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().lower()
        if any(marker in raw for marker in _PLACEHOLDER_MARKERS):
            raise ValueError("looks like a placeholder; generate a random value")
        if len(set(raw)) < 10:
            raise ValueError("has too little variety to be a random secret")
        return value

    @model_validator(mode="after")
    def _production_rules(self) -> Settings:
        if self.app_env is AppEnv.PRODUCTION:
            if not self.session_cookie_secure:
                raise ValueError("session_cookie_secure must be true in production")
            if self.log_level == "DEBUG":
                raise ValueError("log_level DEBUG is not allowed in production")
            if any(not o.startswith("https://") for o in self.allowed_origins):
                raise ValueError("allowed_origins must all be https:// in production")
        if self.aws_mode_enabled and not self.aws_account_allowlist:
            raise ValueError("aws_mode_enabled needs allowed_aws_account_ids")
        return self


def load_settings() -> Settings:
    try:
        return Settings()  # values come from the environment
    except ValidationError as exc:
        problems = []
        for err in exc.errors(include_input=False, include_url=False):
            field = ".".join(str(p) for p in err["loc"]) or "settings"
            env_name = f"CLOUDSCOPE_{field.upper()}" if err["loc"] else field
            problems.append(f"{env_name}: {err['msg']}")
        raise ConfigError("Invalid configuration: " + "; ".join(problems)) from None


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return load_settings()
