"""Database sessions shared by the HTTP routes."""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session


@contextmanager
def _transaction(request: Request, sessions) -> Iterator[Session]:
    with sessions.begin() as session:
        state = request.state
        session.info.update(investigation_principal=getattr(state, "investigation_principal", None),
                            investigation_request_id=getattr(state, "investigation_request_id", None),
                            investigation_state=state)
        yield session


def session_for(request: Request) -> Iterator[Session]:
    with _transaction(request, request.app.state.sessions) as session:
        yield session


def review_session_for(request: Request) -> Iterator[Session]:
    sessions = request.app.state.review_sessions
    if sessions is None:
        raise HTTPException(403, "Review writing is disabled")
    with _transaction(request, sessions) as session:
        yield session


ReviewDatabase = Annotated[Session, Depends(review_session_for, scope="function")]
Database = Annotated[Session, Depends(session_for, scope="function")]


def require_local_post(request: Request) -> None:
    origin = request.headers.get("origin")
    if request.headers.get("sec-fetch-site") == "cross-site" or (
        origin is not None and origin != str(request.base_url).rstrip("/")
    ):
        raise HTTPException(403, "Use the local exercise page")
