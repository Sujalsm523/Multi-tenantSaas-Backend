from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext

from app.models import Base


def test_models_match_the_migrated_schema(admin_engine):
    """Fails if someone edits app/models.py without writing a migration (or vice versa)."""
    with admin_engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []
