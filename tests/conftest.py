import os
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy.engine import make_url
from sqlalchemy.schema import CreateSchema, DropSchema

from sentinelflow.contracts import ROOT
from sentinelflow.database import make_engine


@pytest.fixture
def postgres_url(request):
    value = os.environ.get("SENTINELFLOW_TEST_DATABASE_URL")
    if not value:
        pytest.skip("Set SENTINELFLOW_TEST_DATABASE_URL for PostgreSQL integration tests")
    schema = f"sf_test_{uuid4().hex}"
    engine = make_engine(value)
    with engine.begin() as connection:
        connection.execute(CreateSchema(schema))
    url = make_url(value).update_query_dict({"options": f"-csearch_path={schema}"})
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setenv("SENTINELFLOW_DATABASE_URL", url.render_as_string(hide_password=False))
            command.upgrade(Config(str(ROOT / "alembic.ini")), getattr(request, "param", "head"))
        yield url
    finally:
        with engine.begin() as connection:
            connection.execute(DropSchema(schema, cascade=True))
        engine.dispose()
