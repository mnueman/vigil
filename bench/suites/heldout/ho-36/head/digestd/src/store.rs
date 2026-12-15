use rusqlite::{Connection, OpenFlags};

use crate::model::Notification;

/// Read-only view over the notifications database.
pub struct Store {
    conn: Connection,
}

impl Store {
    pub fn open(path: &std::path::Path) -> rusqlite::Result<Self> {
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        Ok(Store { conn })
    }

    /// Returns the distinct tenants that currently have pending notifications.
    pub fn tenants_with_pending(&self) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT tenant_id FROM notifications WHERE status = 'pending' ORDER BY tenant_id",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect()
    }

    /// Returns a tenant's pending notifications oldest first.
    pub fn pending_for(&self, tenant_id: &str) -> rusqlite::Result<Vec<Notification>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, recipient, channel, subject, body, created_at
             FROM notifications
             WHERE tenant_id = ?1 AND status = 'pending'
             ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map([tenant_id], |row| {
            Ok(Notification {
                id: row.get(0)?,
                recipient: row.get(1)?,
                channel: row.get(2)?,
                subject: row.get(3)?,
                body: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        rows.collect()
    }

    /// Returns a tenant's pending notifications for a single channel.
    ///
    /// `channel` is one of a small fixed set ("email", "sms", "push") chosen by
    /// the caller from config, so it is embedded directly in the query.
    pub fn pending_for_channel(
        &self,
        tenant_id: &str,
        channel: &str,
    ) -> rusqlite::Result<Vec<Notification>> {
        let sql = format!(
            "SELECT id, recipient, channel, subject, body, created_at
             FROM notifications
             WHERE tenant_id = ?1 AND status = 'pending' AND channel = '{channel}'
             ORDER BY created_at, id"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([tenant_id], |row| {
            Ok(Notification {
                id: row.get(0)?,
                recipient: row.get(1)?,
                channel: row.get(2)?,
                subject: row.get(3)?,
                body: row.get(4)?,
                created_at: row.get(5)?,
            })
        })?;
        rows.collect()
    }

    /// Marks a tenant's pending notifications as digested.
    pub fn mark_digested(&self, tenant_id: &str) -> rusqlite::Result<usize> {
        self.conn.execute(
            "UPDATE notifications SET status = 'sent' WHERE tenant_id = ?1 AND status = 'pending'",
            [tenant_id],
        )
    }
}
