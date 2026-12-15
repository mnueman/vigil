use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::model::Digest;

type HmacSha256 = Hmac<Sha256>;

/// Writes digests to disk, one file per tenant per day, each with a sidecar
/// signature so the delivery service can verify integrity.
pub struct DigestWriter {
    dir: PathBuf,
    key: Vec<u8>,
}

impl DigestWriter {
    pub fn new(dir: &Path, key: &str) -> Self {
        DigestWriter {
            dir: dir.to_path_buf(),
            key: key.as_bytes().to_vec(),
        }
    }

    /// Serialises digest to JSON, signs it and writes both files. The file name
    /// is derived from the tenant id and date; the tenant id is validated by
    /// the caller so it is safe to use as a path component.
    pub fn write(&self, day: &str, digest: &Digest) -> io::Result<PathBuf> {
        fs::create_dir_all(&self.dir)?;
        let body = serde_json::to_vec_pretty(digest)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let stem = format!("{}-{}", digest.tenant_id, day);
        let json_path = self.dir.join(format!("{stem}.json"));
        let sig_path = self.dir.join(format!("{stem}.sig"));

        fs::write(&json_path, &body)?;
        fs::write(&sig_path, self.sign(&body))?;
        Ok(json_path)
    }

    fn sign(&self, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("hmac accepts any key length");
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }
}

/// Reports whether tenant_id is a safe single path component.
pub fn valid_tenant_id(tenant_id: &str) -> bool {
    !tenant_id.is_empty()
        && tenant_id.len() <= 64
        && tenant_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::valid_tenant_id;

    #[test]
    fn accepts_simple_ids() {
        assert!(valid_tenant_id("tenant-01"));
        assert!(valid_tenant_id("ACME_42"));
    }

    #[test]
    fn rejects_unsafe_ids() {
        assert!(!valid_tenant_id(""));
        assert!(!valid_tenant_id("../etc"));
        assert!(!valid_tenant_id("a/b"));
        assert!(!valid_tenant_id(&"x".repeat(65)));
    }
}
