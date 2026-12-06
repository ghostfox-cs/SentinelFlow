import os

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

DEFAULT_DATABASE_URL = (
    "postgresql+psycopg://sentinelflow:sentinelflow-local@127.0.0.1:5432/sentinelflow"
)


def database_url() -> str:
    return os.environ.get("SENTINELFLOW_DATABASE_URL") or DEFAULT_DATABASE_URL


def make_engine(url: str):
    return create_engine(url, pool_pre_ping=True, hide_parameters=True, connect_args={"connect_timeout": 3})


def make_session_factory(engine):
    return sessionmaker(engine, expire_on_commit=False)
