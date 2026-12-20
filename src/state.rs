//! Shared application state handed to HTTP handlers and use cases.

use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;

use crate::clock::Clock;
use crate::config::SecurityConfig;
use crate::net::TrustedProxies;
use crate::security::password::{PasswordError, PasswordHasher};
use crate::security::secret_box::{SecretBox, SecretBoxError};

/// Cheap to clone: every field is reference-counted.
#[derive(Debug, Clone)]
pub struct AppState {
    pub db: PgPool,
    /// Upper bound for the readiness database check (acquire + query).
    pub readiness_timeout: Duration,
    pub clock: Arc<dyn Clock>,
    pub passwords: PasswordHasher,
    pub secrets: Arc<SecretBox>,
    pub trusted_proxies: Arc<TrustedProxies>,
    /// `Secure` cookies with the `__Host-` prefix (all environments except local).
    pub cookie_secure: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("invalid SECRETS_ENCRYPTION_KEY: {0}")]
    Secrets(#[from] SecretBoxError),
    #[error("password hasher initialization failed: {0}")]
    Password(#[from] PasswordError),
}

impl AppState {
    pub fn new(
        db: PgPool,
        readiness_timeout: Duration,
        security: &SecurityConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StateError> {
        // Bound concurrent Argon2 work to the available cores (each hash uses ~19 MiB).
        let hash_concurrency: usize = std::thread::available_parallelism().map_or(2, |n| n.get());
        Ok(Self {
            db,
            readiness_timeout,
            clock,
            passwords: PasswordHasher::new(hash_concurrency)?,
            secrets: Arc::new(SecretBox::from_base64(&security.encryption_key)?),
            trusted_proxies: Arc::new(TrustedProxies::new(security.trusted_proxies.clone())),
            cookie_secure: security.cookie_secure,
        })
    }
}
