"""FastAPI application for the notifications service.

Authentication: the gateway terminates user auth and forwards the tenant in the
`X-Tenant-ID` header together with a shared internal token in
`X-Internal-Token`. Requests without a valid internal token are rejected, so
the tenant header is trusted only after that check.
"""
from __future__ import annotations

import hmac

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from .config import Settings, load_settings
from .db import Database
from .repository import (
    VALID_CHANNELS,
    VALID_STATUSES,
    create_notification,
    get_notification,
    list_notifications,
    mark_status,
    search_notifications,
)
from .templating import TemplateError, render_template

settings: Settings = load_settings()
database = Database(settings.database_path)

app = FastAPI(title="notify-api", version="0.3.0")


@app.on_event("startup")
def _startup() -> None:
    database.migrate()


def require_internal(x_internal_token: str = Header(default="")) -> None:
    expected = settings.internal_token
    if not expected or not hmac.compare_digest(x_internal_token, expected):
        raise HTTPException(status_code=401, detail="unauthorized")


def tenant_id(x_tenant_id: str = Header(default="")) -> str:
    tid = x_tenant_id.strip()
    if not tid:
        raise HTTPException(status_code=400, detail="missing tenant")
    return tid


class CreateNotification(BaseModel):
    recipient: str = Field(min_length=1, max_length=320)
    channel: str
    template: str = Field(min_length=1, max_length=64)
    subject: str = Field(default="", max_length=200)
    variables: dict[str, str] = Field(default_factory=dict)


class NotificationOut(BaseModel):
    id: int
    recipient: str
    channel: str
    subject: str
    body: str
    status: str
    created_at: str


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/v1/notifications", response_model=NotificationOut, status_code=201)
def post_notification(
    payload: CreateNotification,
    tid: str = Depends(tenant_id),
    _: None = Depends(require_internal),
) -> NotificationOut:
    if payload.channel not in VALID_CHANNELS:
        raise HTTPException(status_code=422, detail="invalid channel")
    try:
        body = render_template(settings.template_dir, payload.template, payload.variables)
    except TemplateError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    with database.transaction() as conn:
        note_id = create_notification(
            conn, tid, payload.recipient, payload.channel, payload.subject, body
        )
        note = get_notification(conn, tid, note_id)
    assert note is not None
    return NotificationOut(**note.__dict__)


@app.get("/v1/notifications", response_model=list[NotificationOut])
def get_notifications(
    tid: str = Depends(tenant_id),
    _: None = Depends(require_internal),
    status: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[NotificationOut]:
    if status is not None and status not in VALID_STATUSES:
        raise HTTPException(status_code=422, detail="invalid status")
    with database.transaction() as conn:
        notes = list_notifications(conn, tid, status, limit, offset)
    return [NotificationOut(**n.__dict__) for n in notes]


@app.get("/v1/notifications-search", response_model=list[NotificationOut])
def search(
    tid: str = Depends(tenant_id),
    _: None = Depends(require_internal),
    q: str = Query(..., min_length=1, max_length=100),
    limit: int = Query(default=50, ge=1, le=200),
) -> list[NotificationOut]:
    with database.transaction() as conn:
        notes = search_notifications(conn, tid, q, limit)
    return [NotificationOut(**n.__dict__) for n in notes]


@app.get("/v1/notifications/{note_id}", response_model=NotificationOut)
def get_one(
    note_id: int,
    tid: str = Depends(tenant_id),
    _: None = Depends(require_internal),
) -> NotificationOut:
    with database.transaction() as conn:
        note = get_notification(conn, tid, note_id)
    if note is None:
        raise HTTPException(status_code=404, detail="not found")
    return NotificationOut(**note.__dict__)


@app.post("/v1/notifications/{note_id}/status", response_model=NotificationOut)
def set_status(
    note_id: int,
    status: str = Query(...),
    tid: str = Depends(tenant_id),
    _: None = Depends(require_internal),
) -> NotificationOut:
    if status not in VALID_STATUSES:
        raise HTTPException(status_code=422, detail="invalid status")
    with database.transaction() as conn:
        if not mark_status(conn, tid, note_id, status):
            raise HTTPException(status_code=404, detail="not found")
        note = get_notification(conn, tid, note_id)
    assert note is not None
    return NotificationOut(**note.__dict__)
