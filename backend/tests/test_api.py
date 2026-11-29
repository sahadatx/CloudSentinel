"""Tests for application bootstrap, health, readiness, and safe API errors."""

import asyncio
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from fastapi import APIRouter, FastAPI, HTTPException
from fastapi import Response as FastAPIResponse
from httpx import ASGITransport, AsyncClient, Response
from pydantic import BaseModel
from redis.exceptions import ConnectionError as RedisConnectionError

from app.auth.recovery import create_recovery_request
from app.auth.router import _set_session_cookies
from app.auth.security import verify_password
from app.core.config import Settings
from app.core.database import Base
from app.core.models import User
from app.main import create_app


class FakeRedis:
    """In-memory stand-in for the Redis protocol used by app lifecycle checks."""

    def __init__(self, ping_result: bool | str | Exception = "PONG") -> None:
        self.ping_result = ping_result
        self.closed = False
        self.eval_result: object = [1, 1]

    async def ping(self) -> bool | str:
        if isinstance(self.ping_result, Exception):
            raise self.ping_result
        return self.ping_result

    async def aclose(self) -> None:
        self.closed = True

    async def eval(self, script: str, numkeys: int, *keys_and_args: str | int) -> object:
        del script, numkeys, keys_and_args
        if isinstance(self.eval_result, Exception):
            raise self.eval_result
        return self.eval_result


class ApiTestClient:
    """Synchronous helper that exercises the application through its ASGI lifespan."""

    def __init__(self, application: FastAPI) -> None:
        self.application = application

    def request(self, method: str, path: str, **kwargs: Any) -> Response:
        async def send_request() -> Response:
            async with self.application.router.lifespan_context(self.application):
                transport = ASGITransport(app=self.application, raise_app_exceptions=False)
                async with AsyncClient(transport=transport, base_url="http://testserver") as client:
                    return await client.request(method, path, **kwargs)

        return asyncio.run(send_request())

    def get(self, path: str) -> Response:
        return self.request("GET", path)

    def post(self, path: str, **kwargs: Any) -> Response:
        return self.request("POST", path, **kwargs)


@pytest.fixture
def settings() -> Settings:
    return Settings(
        app_env="test",
        log_level="CRITICAL",
        api_docs_enabled=False,
        database_url="sqlite+pysqlite://",
    )


@pytest.fixture
def redis_client() -> FakeRedis:
    return FakeRedis()


@pytest.fixture
def client(settings: Settings, redis_client: FakeRedis) -> Iterator[ApiTestClient]:
    application = create_app(settings, redis_client_factory=lambda _: redis_client)
    yield ApiTestClient(application)
    assert redis_client.closed


def test_application_starts_and_registers_routes(client: ApiTestClient) -> None:
    response = client.get("/openapi.json")
    assert response.status_code == 404
    assert client.get("/health").status_code == 200
    assert client.get("/ready").status_code == 200


def test_health_reports_process_liveness(client: ApiTestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["cache-control"] == "no-store"


def test_readiness_checks_redis(settings: Settings) -> None:
    redis_client = FakeRedis()
    application = create_app(settings, redis_client_factory=lambda _: redis_client)
    response = ApiTestClient(application).get("/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}
    assert redis_client.closed


def test_readiness_returns_safe_unavailable_response(settings: Settings) -> None:
    redis_client = FakeRedis(RedisConnectionError("sensitive connection details"))
    application = create_app(settings, redis_client_factory=lambda _: redis_client)
    response = ApiTestClient(application).get("/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "not_ready"}
    assert "sensitive" not in response.text


def test_login_rate_limit_returns_retry_after(tmp_path: Path) -> None:
    settings = Settings(
        app_env="test",
        log_level="CRITICAL",
        database_url=f"sqlite+pysqlite:///{tmp_path / 'login-rate-limit.db'}",
    )
    redis = FakeRedis()
    redis.eval_result = [101, 11]
    application = create_app(settings, redis_client_factory=lambda _: redis)
    response = ApiTestClient(application).post(
        "/auth/login",
        json={
            "email": "user@example.com",
            "organization_slug": "example-org",
            "password": "not-used-after-rate-limit",
        },
    )

    assert response.status_code == 429
    assert response.headers["retry-after"] == str(settings.login_rate_limit_window_seconds)
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["error"]["message"] == "Too Many Requests"


def test_login_rate_limit_fails_closed_when_redis_is_unavailable(tmp_path: Path) -> None:
    settings = Settings(
        app_env="test",
        log_level="CRITICAL",
        database_url=f"sqlite+pysqlite:///{tmp_path / 'login-limiter-outage.db'}",
    )
    redis = FakeRedis()
    redis.eval_result = RedisConnectionError("sensitive Redis endpoint")
    application = create_app(settings, redis_client_factory=lambda _: redis)
    response = ApiTestClient(application).post(
        "/auth/login",
        json={
            "email": "user@example.com",
            "organization_slug": "example-org",
            "password": "not-used-after-rate-limit",
        },
    )

    assert response.status_code == 503
    assert response.json()["error"]["message"] == "Service Unavailable"
    assert "sensitive" not in response.text


def test_login_cookie_persistence_respects_remember_session(settings: Settings) -> None:
    persistent = FastAPIResponse()
    _set_session_cookies(persistent, settings, "refresh-value", "csrf-value", True, 604800)
    persistent_cookies = persistent.headers.getlist("set-cookie")
    assert any(
        "cloudsentinel_refresh=refresh-value" in cookie and "Max-Age=604800" in cookie
        for cookie in persistent_cookies
    )
    assert any(
        "cloudsentinel_csrf=csrf-value" in cookie and "Path=/;" in cookie
        for cookie in persistent_cookies
    )

    browser_session = FastAPIResponse()
    _set_session_cookies(browser_session, settings, "refresh-value", "csrf-value", False, 604800)
    session_cookies = browser_session.headers.getlist("set-cookie")
    assert any(
        "cloudsentinel_refresh=refresh-value" in cookie and "Max-Age" not in cookie
        for cookie in session_cookies
    )


def test_forgot_password_is_generic_for_known_and_unknown_email(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    settings = Settings(
        app_env="test",
        log_level="CRITICAL",
        database_url=f"sqlite+pysqlite:///{tmp_path / 'recovery.db'}",
        smtp_host="smtp.example.test",
        smtp_from_email="security@example.test",
    )
    redis = FakeRedis()
    application = create_app(settings, redis_client_factory=lambda _: redis)
    sent: list[str] = []
    monkeypatch.setattr(
        "app.auth.router.send_recovery_email",
        lambda _settings, delivery: sent.append(delivery.recipient),
    )

    async def exercise() -> tuple[Response, Response]:
        async with application.router.lifespan_context(application):
            Base.metadata.create_all(application.state.database_engine)
            with application.state.session_factory(info={"allow_unscoped": True}) as session:
                session.add(
                    User(
                        email="known@example.com",
                        display_name="Known User",
                        password_hash="unused-test-hash",
                    )
                )
                session.commit()
            transport = ASGITransport(app=application, raise_app_exceptions=False)
            async with AsyncClient(transport=transport, base_url="http://testserver") as http:
                known = await http.post(
                    "/auth/forgot-password", json={"email": "known@example.com"}
                )
                unknown = await http.post(
                    "/auth/forgot-password", json={"email": "unknown@example.com"}
                )
                return known, unknown

    known_response, unknown_response = asyncio.run(exercise())
    assert known_response.status_code == unknown_response.status_code == 202
    assert known_response.json() == unknown_response.json()
    assert sent == ["known@example.com"]
    assert redis.closed


def test_forgot_password_rate_limit_returns_retry_after(tmp_path: Path) -> None:
    settings = Settings(
        app_env="test",
        log_level="CRITICAL",
        database_url=f"sqlite+pysqlite:///{tmp_path / 'rate-limit.db'}",
        smtp_host="smtp.example.test",
        smtp_from_email="security@example.test",
    )
    redis = FakeRedis()
    redis.eval_result = [6, 1]
    application = create_app(settings, redis_client_factory=lambda _: redis)

    async def exercise() -> Response:
        async with application.router.lifespan_context(application):
            Base.metadata.create_all(application.state.database_engine)
            transport = ASGITransport(app=application, raise_app_exceptions=False)
            async with AsyncClient(transport=transport, base_url="http://testserver") as http:
                return await http.post(
                    "/auth/forgot-password", json={"email": "unknown@example.com"}
                )

    response = asyncio.run(exercise())
    assert response.status_code == 429
    assert response.headers["retry-after"] == "3600"
    assert redis.closed


def test_reset_token_validate_consume_and_replay_are_enforced(tmp_path: Path) -> None:
    settings = Settings(
        app_env="test",
        log_level="CRITICAL",
        database_url=f"sqlite+pysqlite:///{tmp_path / 'reset.db'}",
    )
    application = create_app(settings, redis_client_factory=lambda _: FakeRedis())

    async def exercise() -> tuple[Response, Response, Response, str]:
        async with application.router.lifespan_context(application):
            Base.metadata.create_all(application.state.database_engine)
            with application.state.session_factory(info={"allow_unscoped": True}) as session:
                user = User(
                    email="reset@example.com",
                    display_name="Reset User",
                    password_hash="initial-hash",
                )
                session.add(user)
                session.commit()
                delivery = create_recovery_request(session, settings, user.email)
                assert delivery is not None
                user_id = str(user.id)
                token = delivery.token
            transport = ASGITransport(app=application, raise_app_exceptions=False)
            async with AsyncClient(transport=transport, base_url="http://testserver") as http:
                valid = await http.post("/auth/password-reset/validate", json={"token": token})
                completed = await http.post(
                    "/auth/password-reset",
                    json={"token": token, "new_password": "new-secure-password-123"},
                )
                replay = await http.post(
                    "/auth/password-reset",
                    json={"token": token, "new_password": "another-secure-password-456"},
                )
            with application.state.session_factory(info={"allow_unscoped": True}) as session:
                updated_user = session.get(User, UUID(user_id))
                assert updated_user is not None
                assert verify_password("new-secure-password-123", updated_user.password_hash)
            return valid, completed, replay, token

    valid, completed, replay, token = asyncio.run(exercise())
    assert valid.status_code == 200
    assert valid.json() == {"valid": True, "minimum_length": 12}
    assert completed.status_code == 200
    assert completed.json() == {"status": "password_updated"}
    assert token not in completed.text
    assert replay.status_code == 400


def test_validation_error_does_not_reflect_submitted_values(settings: Settings) -> None:
    router = APIRouter()

    class Input(BaseModel):
        count: int

    @router.post("/test-validation")
    async def validation_endpoint(payload: Input) -> dict[str, int]:
        return {"count": payload.count}

    application = create_app(settings, redis_client_factory=lambda _: FakeRedis())
    application.include_router(router)
    response = ApiTestClient(application).post(
        "/test-validation", json={"count": "private-token-value"}
    )
    assert response.status_code == 422
    assert response.json() == {
        "error": {"code": "invalid_request", "message": "The request is invalid."}
    }
    assert "private-token-value" not in response.text


def test_http_error_does_not_reflect_detail(settings: Settings) -> None:
    router = APIRouter()

    @router.get("/test-http-error")
    async def http_error_endpoint() -> None:
        raise HTTPException(status_code=400, detail="secret-value")

    application = create_app(settings, redis_client_factory=lambda _: FakeRedis())
    application.include_router(router)
    response = ApiTestClient(application).get("/test-http-error")
    assert response.status_code == 400
    assert "secret-value" not in response.text


def test_unexpected_error_has_controlled_response(
    settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    router = APIRouter()

    @router.get("/test-server-error")
    async def failing_endpoint() -> None:
        raise RuntimeError("database-password-must-not-escape")

    application = create_app(settings, redis_client_factory=lambda _: FakeRedis())
    application.include_router(router)
    response = ApiTestClient(application).get("/test-server-error")
    assert response.status_code == 500
    assert response.json() == {
        "error": {
            "code": "internal_server_error",
            "message": "An unexpected error occurred.",
        }
    }
    assert "database-password-must-not-escape" not in response.text
    assert "database-password-must-not-escape" not in caplog.text
