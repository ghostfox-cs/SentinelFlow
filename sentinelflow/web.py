"""Database sessions shared by the HTTP routes."""

from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session


def session_for(request: Request) -> Iterator[Session]:
    with request.app.state.sessions.begin() as session:
        yield session


Database = Annotated[Session, Depends(session_for, scope="function")]
