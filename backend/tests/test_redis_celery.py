"""Infrastructure-level Redis and Celery foundation tests."""

import asyncio

from app.core.celery_app import celery_app
from app.core.config import Settings
from app.core.redis import create_redis_client


def test_redis_client_uses_secret_url_without_connecting() -> None:
    settings = Settings(redis_url="redis://localhost:6388/2")

    client = create_redis_client(settings)
    try:
        assert client.connection_pool.connection_kwargs["host"] == "localhost"
        assert client.connection_pool.connection_kwargs["port"] == 6388
        assert client.connection_pool.connection_kwargs["db"] == 2
    finally:
        asyncio.run(client.aclose())


def test_celery_uses_configured_redis_urls() -> None:
    assert str(celery_app.conf.broker_url).startswith("redis://")
    assert str(celery_app.conf.result_backend).startswith("redis://")
    assert celery_app.conf.accept_content == ["json"]
    assert celery_app.conf.task_serializer == "json"
    assert celery_app.conf.result_serializer == "json"


def test_celery_registers_the_scan_worker_task() -> None:
    celery_app.loader.import_default_modules()
    registered_task_names = set(celery_app.tasks)
    assert "cloudsentinel.scan_jobs.process" in registered_task_names
