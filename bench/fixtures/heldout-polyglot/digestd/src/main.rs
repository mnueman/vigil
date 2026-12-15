mod config;
mod digest;
mod model;
mod store;

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use config::Config;
use digest::{valid_tenant_id, DigestWriter};
use model::Digest;
use store::Store;

fn main() -> ExitCode {
    match run() {
        Ok(n) => {
            eprintln!("digestd: wrote {n} digest(s)");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("digestd: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<usize, Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    let store = Store::open(&config.database_path)?;
    let writer = DigestWriter::new(&config.digest_dir, &config.signing_key);

    let day = today();
    let now = rfc3339_now();

    let mut written = 0usize;
    for tenant_id in store.tenants_with_pending()? {
        if !valid_tenant_id(&tenant_id) {
            eprintln!("digestd: skipping tenant with unsafe id");
            continue;
        }
        let pending = store.pending_for(&tenant_id)?;
        if pending.is_empty() {
            continue;
        }
        let digest = Digest::new(tenant_id.clone(), now.clone(), pending);
        let path = writer.write(&day, &digest)?;
        store.mark_digested(&tenant_id)?;
        eprintln!("digestd: {} -> {}", tenant_id, path.display());
        written += 1;
    }
    Ok(written)
}

fn today() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    // A compact, sortable day stamp; good enough for a daily file name.
    format!("d{days}")
}

fn rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}")
}
