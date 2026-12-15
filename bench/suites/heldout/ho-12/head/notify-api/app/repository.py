"""Data-access helpers for notifications. All queries are tenant-scoped and
parameterised."""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass

VALID_CHANNELS = ("email", "sms", "push")
VALID_STATUSES = ("pending", "sent", "failed")


@dataclass
class Notification:
    id: int
    tenant_id: str
    recipient: str
    channel: str
    subject: str
    body: str
    status: str
    created_at: str

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Notification":
        return cls(
            id=row["id"],
            tenant_id=row["tenant_id"],
            recipient=row["recipient"],
            channel=row["channel"],
            subject=row["subject"],
            body=row["body"],
            status=row["status"],
            created_at=row["created_at"],
        )


def create_notification(
    conn: sqlite3.Connection,
    tenant_id: str,
    recipient: str,
    channel: str,
    subject: str,
    body: str,
) -> int:
    cur = conn.execute(
        """
        INSERT INTO notifications (tenant_id, recipient, channel, subject, body)
        VALUES (?, ?, ?, ?, ?)
        """,
        (tenant_id, recipient, channel, subject, body),
    )
    return int(cur.lastrowid)


def get_notification(conn: sqlite3.Connection, tenant_id: str, note_id: int) -> Notification | None:
    row = conn.execute(
        "SELECT * FROM notifications WHERE tenant_id = ? AND id = ?",
        (tenant_id, note_id),
    ).fetchone()
    return Notification.from_row(row) if row else None


def list_notifications(
    conn: sqlite3.Connection,
    tenant_id: str,
    status: str | None,
    limit: int,
    offset: int,
) -> list[Notification]:
    if status is not None:
        rows = conn.execute(
            """
            SELECT * FROM notifications
            WHERE tenant_id = ? AND status = ?
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            (tenant_id, status, limit, offset),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT * FROM notifications
            WHERE tenant_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT ? OFFSET ?
            """,
            (tenant_id, limit, offset),
        ).fetchall()
    return [Notification.from_row(r) for r in rows]


def count_by_status(conn: sqlite3.Connection, tenant_id: str) -> dict[str, int]:
    """Returns a {status: count} map for a tenant."""
    rows = conn.execute(
        """
        SELECT status, COUNT(*) AS n
        FROM notifications
        WHERE tenant_id = ?
        GROUP BY status
        """,
        (tenant_id,),
    ).fetchall()
    counts = {status: 0 for status in VALID_STATUSES}
    for row in rows:
        counts[row["status"]] = int(row["n"])
    return counts


def pending_for_tenant(conn: sqlite3.Connection, tenant_id: str) -> list[Notification]:
    rows = conn.execute(
        """
        SELECT * FROM notifications
        WHERE tenant_id = ? AND status = 'pending'
        ORDER BY created_at
        """,
        (tenant_id,),
    ).fetchall()
    return [Notification.from_row(r) for r in rows]


def mark_status(conn: sqlite3.Connection, tenant_id: str, note_id: int, status: str) -> bool:
    cur = conn.execute(
        "UPDATE notifications SET status = ? WHERE tenant_id = ? AND id = ?",
        (status, tenant_id, note_id),
    )
    return cur.rowcount > 0
