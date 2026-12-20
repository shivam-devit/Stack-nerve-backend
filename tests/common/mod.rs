#![allow(dead_code)]

use std::time::Duration;

use secrecy::SecretString;
use stacknerve::config::{DatabaseConfig, DatabaseSslMode};
use stacknerve::db::{self, PoolPurpose};
use std::sync::Arc;

use stacknerve::clock::SystemClock;
use stacknerve::config::{ConnectorConfig, SecurityConfig};
use stacknerve::state::AppState;

/// A database config pointing at a port where nothing listens.
pub fn unreachable_database() -> DatabaseConfig {
    DatabaseConfig {
        host: "127.0.0.1".to_owned(),
        port: 1,
        name: "stacknerve_test".to_owned(),
        ssl_mode: DatabaseSslMode::Disable,
        ssl_root_cert: None,
        username: "sn_app".to_owned(),
        password: SecretString::from("unused"),
        pool_max_connections: 2,
        acquire_timeout: Duration::from_millis(500),
        statement_timeout: Duration::from_millis(500),
    }
}

/// State whose database is unavailable.
pub fn unavailable_state() -> AppState {
    let config: DatabaseConfig = unreachable_database();
    let pool = db::create_lazy_pool(&config, PoolPurpose::Api);
    AppState::new(
        pool,
        Duration::from_secs(1),
        &test_security(),
        Arc::new(SystemClock),
    )
    .unwrap()
}

/// Security settings with a fixed, test-only encryption key (never used outside tests).
pub fn test_security() -> SecurityConfig {
    SecurityConfig {
        encryption_key: SecretString::from("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
        trusted_proxies: Vec::new(),
        cookie_secure: false,
        connectors: ConnectorConfig::with_key(SecretString::from(
            "HyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4=",
        )),
    }
}
