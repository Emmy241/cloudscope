from __future__ import annotations

import pytest

from app.config import AppEnv, ConfigError, load_settings
from tests.conftest import TEST_DB_URL, TEST_SECRET


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for key in list(__import__("os").environ):
        if key.startswith("CLOUDSCOPE_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("CLOUDSCOPE_DATABASE_URL", TEST_DB_URL)
    monkeypatch.setenv("CLOUDSCOPE_SECRET_KEY", TEST_SECRET)
    return monkeypatch


def test_valid_settings_load(env: pytest.MonkeyPatch) -> None:
    settings = load_settings()
    assert settings.app_env is AppEnv.DEVELOPMENT
    assert settings.secret_key.get_secret_value() == TEST_SECRET


def test_missing_database_url_fails_fast(env: pytest.MonkeyPatch) -> None:
    env.delenv("CLOUDSCOPE_DATABASE_URL")
    with pytest.raises(ConfigError, match="CLOUDSCOPE_DATABASE_URL"):
        load_settings()


@pytest.mark.parametrize(
    "url",
    ["sqlite:///x.db", "postgresql://u:p@h/db", "mysql://u:p@h/db", "not a url"],
)
def test_non_postgres_url_rejected(env: pytest.MonkeyPatch, url: str) -> None:
    env.setenv("CLOUDSCOPE_DATABASE_URL", url)
    with pytest.raises(ConfigError, match="CLOUDSCOPE_DATABASE_URL"):
        load_settings()


@pytest.mark.parametrize(
    "secret",
    [
        "short",
        "change-me-change-me-change-me-change-me",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "replace-me-with-a-real-value-0123456789",
    ],
)
def test_weak_secret_rejected(env: pytest.MonkeyPatch, secret: str) -> None:
    env.setenv("CLOUDSCOPE_SECRET_KEY", secret)
    with pytest.raises(ConfigError, match="CLOUDSCOPE_SECRET_KEY"):
        load_settings()


def test_config_error_never_echoes_secret_values(env: pytest.MonkeyPatch) -> None:
    leaky_secret = "change-me-but-this-is-the-real-secret-XYZ123"
    leaky_url = "mysql://owner:sup3rS3cretPw@db.internal/prod"
    env.setenv("CLOUDSCOPE_SECRET_KEY", leaky_secret)
    env.setenv("CLOUDSCOPE_DATABASE_URL", leaky_url)
    with pytest.raises(ConfigError) as excinfo:
        load_settings()
    message = str(excinfo.value)
    assert leaky_secret not in message
    assert "sup3rS3cretPw" not in message
    assert excinfo.value.__cause__ is None  # chained ValidationError would carry inputs


def test_production_requires_secure_cookies(env: pytest.MonkeyPatch) -> None:
    env.setenv("CLOUDSCOPE_APP_ENV", "production")
    env.setenv("CLOUDSCOPE_SESSION_COOKIE_SECURE", "false")
    with pytest.raises(ConfigError, match="session_cookie_secure"):
        load_settings()


def test_production_forbids_debug_logging(env: pytest.MonkeyPatch) -> None:
    env.setenv("CLOUDSCOPE_APP_ENV", "production")
    env.setenv("CLOUDSCOPE_LOG_LEVEL", "DEBUG")
    with pytest.raises(ConfigError, match="DEBUG"):
        load_settings()


def test_unknown_app_env_rejected(env: pytest.MonkeyPatch) -> None:
    env.setenv("CLOUDSCOPE_APP_ENV", "staging")
    with pytest.raises(ConfigError, match="CLOUDSCOPE_APP_ENV"):
        load_settings()


def test_aws_mode_is_off_by_default(env: pytest.MonkeyPatch) -> None:
    settings = load_settings()
    assert settings.aws_mode_enabled is False
    assert settings.aws_account_allowlist == frozenset()


def test_account_allowlist_is_normalised(env: pytest.MonkeyPatch) -> None:
    env.setenv("CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS", " 444455556666,111122223333,111122223333 ")
    settings = load_settings()
    assert settings.aws_account_allowlist == {"111122223333", "444455556666"}


@pytest.mark.parametrize(
    "value", ["12345", "1111222233334", "arn:aws:iam::111122223333:root", "*", "11112222333a"]
)
def test_account_allowlist_rejects_anything_but_account_ids(
    env: pytest.MonkeyPatch, value: str
) -> None:
    env.setenv("CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS", value)
    with pytest.raises(ConfigError, match="CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS"):
        load_settings()


def test_aws_mode_needs_an_allowlist(env: pytest.MonkeyPatch) -> None:
    env.setenv("CLOUDSCOPE_AWS_MODE_ENABLED", "true")
    with pytest.raises(ConfigError, match="allowed_aws_account_ids"):
        load_settings()
    env.setenv("CLOUDSCOPE_ALLOWED_AWS_ACCOUNT_IDS", "111122223333")
    assert load_settings().aws_mode_enabled is True


def test_settings_repr_hides_secrets(env: pytest.MonkeyPatch) -> None:
    text = repr(load_settings())
    assert TEST_SECRET not in text
    assert "pw@" not in text
