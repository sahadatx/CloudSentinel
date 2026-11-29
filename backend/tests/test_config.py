"""Configuration validation and secret redaction tests."""

import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings


def test_settings_load_prefixed_environment_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLOUDSENTINEL_APP_NAME", "CloudSentinel Test")
    monkeypatch.setenv("CLOUDSENTINEL_API_PORT", "8123")
    monkeypatch.setenv("CLOUDSENTINEL_REDIS_URL", "rediss://redis.example.test:6380/4")

    settings = Settings()

    assert settings.app_name == "CloudSentinel Test"
    assert settings.api_port == 8123
    assert settings.redis_url == SecretStr("rediss://redis.example.test:6380/4")


def test_settings_reject_invalid_api_port() -> None:
    with pytest.raises(ValidationError):
        Settings(api_port=70000)


def test_settings_reject_non_redis_url() -> None:
    with pytest.raises(ValidationError):
        Settings(redis_url=SecretStr("https://redis.example.test"))


def test_sqlite_database_is_restricted_to_tests() -> None:
    assert Settings(app_env="test", database_url="sqlite+pysqlite://").database_url is not None
    with pytest.raises(ValidationError):
        Settings(app_env="development", database_url="sqlite+pysqlite://")


def test_secret_urls_are_masked_in_settings_representation() -> None:
    settings = Settings(redis_url=SecretStr("redis://user:password@localhost:6379/0"))

    assert "user:password@" not in repr(settings)
    assert "**********" in repr(settings)


def test_smtp_credentials_must_be_configured_as_a_pair() -> None:
    with pytest.raises(ValidationError):
        Settings(smtp_username="mailer")


def test_blank_optional_smtp_environment_values_are_unset() -> None:
    settings = Settings(
        smtp_host="",
        smtp_username="",
        smtp_password=SecretStr(""),
        smtp_from_email="",
    )
    assert settings.smtp_host is None
    assert settings.smtp_username is None
    assert settings.smtp_password is None
    assert settings.smtp_from_email is None


def test_smtp_delivery_requires_starttls_outside_development() -> None:
    local_settings = Settings(
        smtp_host="smtp.example.com",
        smtp_from_email="security@example.com",
        smtp_starttls=False,
    )
    assert local_settings.smtp_starttls is False

    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            database_url=SecretStr("postgresql+psycopg://user:pass@db.example.com/app"),
            jwt_signing_key=SecretStr("a" * 32),
            frontend_base_url="https://console.example.com",
            smtp_host="smtp.example.com",
            smtp_from_email="security@example.com",
            smtp_starttls=False,
        )


def test_aws_mock_validation_is_restricted_to_development_and_test() -> None:
    assert Settings(app_env="development", aws_validation_mode="mock").aws_validation_mode == "mock"
    assert Settings(app_env="test", aws_validation_mode="mock").aws_validation_mode == "mock"
    with pytest.raises(ValidationError):
        Settings(app_env="staging", aws_validation_mode="mock")
    with pytest.raises(ValidationError):
        Settings(app_env="production", aws_validation_mode="mock")
