use serde::Serialize;

/// A single pending notification pulled from the store.
#[derive(Debug, Clone, Serialize)]
pub struct Notification {
    pub id: i64,
    pub recipient: String,
    pub channel: String,
    pub subject: String,
    pub body: String,
    pub created_at: String,
}

/// The digest document written for one tenant.
#[derive(Debug, Serialize)]
pub struct Digest {
    pub tenant_id: String,
    pub generated_at: String,
    pub count: usize,
    pub notifications: Vec<Notification>,
}

impl Digest {
    pub fn new(tenant_id: String, generated_at: String, notifications: Vec<Notification>) -> Self {
        Digest {
            tenant_id,
            generated_at,
            count: notifications.len(),
            notifications,
        }
    }
}
