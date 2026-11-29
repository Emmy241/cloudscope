"""Environment-based configuration.

Settings are validated once at startup. Invalid configuration stops the process with an
error that names the offending variables but never echoes their values, because
pydantic's default error text includes the raw input (which may be a secret).
"""

from __future__ import annotations

import re
from enum import StrEnum
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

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

    # AWS mode (ADR-005) is off unless the operator enables it AND names the only account IDs
    # whose roles CloudScope may assume. Neither can be changed from the UI or API.
    aws_mode_enabled: bool = False
    allowed_aws_account_ids: str = ""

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
