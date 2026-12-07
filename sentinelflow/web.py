"""Database sessions shared by the HTTP routes."""

from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session


def session_for(request: Request) -> Iterator[Session]:
    with request.app.state.sessions.begin() as session:
        state = request.state
        session.info.update(investigation_principal=getattr(state, "investigation_principal", None),
                            investigation_request_id=getattr(state, "investigation_request_id", None),
                            investigation_state=state)
        yield session


Database = Annotated[Session, Depends(session_for, scope="function")]


def require_local_post(request: Request) -> None:
    origin = request.headers.get("origin")
    if request.headers.get("sec-fetch-site") == "cross-site" or (
        origin is not None and origin != str(request.base_url).rstrip("/")
    ):
        raise HTTPException(403, "Use the local exercise page")
