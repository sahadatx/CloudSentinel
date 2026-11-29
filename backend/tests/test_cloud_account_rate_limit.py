"""AWS STS validation limits fail closed and do not expose scope identifiers."""

import asyncio
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from redis.exceptions import RedisError
from starlette.requests import Request

from app.auth.dependencies import Principal
from app.cloud_accounts.router import validate_account
from app.core.config import Settings


class FakeRedis:
    def __init__(self, result: object = 11, error: Exception | None = None) -> None:
        self.result = result
        self.error = error
        self.call: tuple[object, ...] | None = None

    async def eval(self, *args: object) -> object:
        self.call = args
        if self.error:
            raise self.error
        return self.result


def _request() -> Request:
    app = SimpleNamespace(
        state=SimpleNamespace(
            settings=Settings(app_env="test", aws_validation_rate_limit_requests=10)
        )
    )
    return Request({"type": "http", "client": ("192.0.2.10", 1200), "app": app})


def _principal() -> Principal:
    return Principal(
        {
            "sub": str(uuid4()),
            "mid": str(uuid4()),
            "org": str(uuid4()),
            "sid": str(uuid4()),
            "role": "ORG_ADMIN",
        },
        {"cloud_accounts:update"},
    )


def test_aws_validation_rate_limit_returns_429_before_sts() -> None:
    redis = FakeRedis(result=11)
    with pytest.raises(HTTPException) as error:
        asyncio.run(validate_account(uuid4(), _principal(), None, _request(), redis))  # type: ignore[arg-type]
    assert error.value.status_code == 429
    assert error.value.headers == {"Retry-After": "60"}
    assert redis.call is not None
    key = str(redis.call[2])
    assert "192.0.2.10" not in key


def test_aws_validation_fails_closed_when_redis_is_unavailable() -> None:
    redis = FakeRedis(error=RedisError("offline"))
    with pytest.raises(HTTPException) as error:
        asyncio.run(validate_account(uuid4(), _principal(), None, _request(), redis))  # type: ignore[arg-type]
    assert error.value.status_code == 503
