use std::env;
use std::path::PathBuf;

/// Runtime configuration for the digest worker.
#[derive(Debug, Clone)]
pub struct Config {
    pub database_path: PathBuf,
    pub digest_dir: PathBuf,
    pub signing_key: String,
}

#[derive(Debug)]
pub enum ConfigError {
    Missing(&'static str),
    Invalid(&'static str),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Missing(name) => write!(f, "missing environment variable {name}"),
            ConfigError::Invalid(msg) => write!(f, "invalid configuration: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Loads configuration from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_path = env::var_os("NOTIFY_DB")
            .map(PathBuf::from)
            .ok_or(ConfigError::Missing("NOTIFY_DB"))?;
        let digest_dir = env::var_os("NOTIFY_DIGEST_DIR")
            .map(PathBuf::from)
            .ok_or(ConfigError::Missing("NOTIFY_DIGEST_DIR"))?;
        let signing_key =
            env::var("NOTIFY_DIGEST_KEY").map_err(|_| ConfigError::Missing("NOTIFY_DIGEST_KEY"))?;
        if signing_key.len() < 32 {
            return Err(ConfigError::Invalid(
                "NOTIFY_DIGEST_KEY must be at least 32 bytes",
            ));
        }
        Ok(Config {
            database_path,
            digest_dir,
            signing_key,
        })
    }
}
