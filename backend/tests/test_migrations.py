"""Regression tests for the Alembic revision history."""

from alembic.config import Config
from alembic.script import ScriptDirectory


def test_revision_ids_fit_the_alembic_version_column() -> None:
    """Alembic's default version_num column holds at most 32 characters."""
    scripts = ScriptDirectory.from_config(Config("alembic.ini"))
    assert all(len(revision.revision) <= 32 for revision in scripts.walk_revisions())
