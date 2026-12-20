//! Shared application state handed to HTTP handlers.

use std::time::Duration;

use sqlx::PgPool;

/// Cheap to clone: `PgPool` is internally reference-counted.
#[derive(Debug, Clone)]
pub struct AppState {
    pub db: PgPool,
    /// Upper bound for the readiness database check (acquire + query).
    pub readiness_timeout: Duration,
}

impl AppState {
    pub fn new(db: PgPool, readiness_timeout: Duration) -> Self {
        Self {
            db,
            readiness_timeout,
        }
    }
}
