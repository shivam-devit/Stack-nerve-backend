//! Application bootstrap: wires configuration, database and HTTP server together.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::PgPool;
use tokio::net::TcpListener;

use crate::clock::SystemClock;
use crate::config::{Config, ConfigError, ConfigProfile};
use crate::db::{self, MigrationError, MigrationReport, PoolPurpose};
use crate::http;
use crate::shutdown;
use crate::state::{AppState, StateError};
use crate::telemetry::{self, TelemetryError};

/// Failures before logging is available. Binaries print these to stderr.
#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error("failed to read .env: {0}")]
    DotEnv(#[from] dotenvy::Error),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Telemetry(#[from] TelemetryError),
}

/// Load the single `.env` file (if present), validate configuration for `profile`
/// and install diagnostic logging. Real environment variables take precedence over `.env`.
pub fn bootstrap(profile: ConfigProfile) -> Result<Config, BootstrapError> {
    if let Err(error) = dotenvy::dotenv()
        && !error.not_found()
    {
        return Err(BootstrapError::DotEnv(error));
    }
    let config: Config = Config::from_env(profile)?;
    telemetry::init(&config.log.filter)?;
    Ok(config)
}

#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("failed to bind {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("HTTP server error: {0}")]
    Serve(#[source] io::Error),
    #[error("security configuration missing (API profile required)")]
    MissingSecurity,
    #[error(transparent)]
    State(#[from] StateError),
}

/// Run the API server until a shutdown signal is received.
///
/// The server starts even if the database is unavailable: liveness stays green and
/// readiness reports 503 until connectivity recovers. Migrations are never run here.
pub async fn run_api(config: Config) -> Result<(), StartupError> {
    let addr: SocketAddr = config.server.socket_addr();
    let database = &config.database;
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        environment = %config.environment,
        "starting stacknerve-api"
    );
    tracing::info!(
        db_host = %database.host,
        db_port = database.port,
        db_name = %database.name,
        db_user = %database.username,
        db_ssl_mode = database.ssl_mode.as_str(),
        pool_max_connections = database.pool_max_connections,
        acquire_timeout_ms = database.acquire_timeout.as_millis() as u64,
        statement_timeout_ms = database.statement_timeout.as_millis() as u64,
        "platform database configuration"
    );

    let pool: PgPool = db::create_lazy_pool(database, PoolPurpose::Api);
    let readiness_timeout: Duration = database.acquire_timeout + database.statement_timeout;

    match db::check_connectivity(&pool, readiness_timeout).await {
        Ok(()) => tracing::info!("platform database connection verified"),
        Err(error) => tracing::error!(
            kind = error.kind(),
            error = %error,
            "platform database connection failed; server will start but /health/ready returns 503 until it recovers"
        ),
    }

    let listener: TcpListener = TcpListener::bind(addr)
        .await
        .map_err(|source| StartupError::Bind { addr, source })?;
    tracing::info!(address = %addr, "HTTP server listening");

    let security = config
        .security
        .as_ref()
        .ok_or(StartupError::MissingSecurity)?;
    let state: AppState = AppState::new(
        pool.clone(),
        readiness_timeout,
        security,
        Arc::new(SystemClock),
    )?;
    if !security.trusted_proxies.is_empty() {
        tracing::info!(
            trusted_proxies = security.trusted_proxies.len(),
            "X-Forwarded-For accepted only from configured trusted proxies"
        );
    }
    let pools = Arc::clone(&state.pools);
    tracing::info!(
        global_max_connections = security.connectors.global_max_connections,
        per_connection_max = security.connectors.per_connection_max,
        statement_timeout_ms = security.connectors.statement_timeout.as_millis() as u64,
        bulk_concurrency = state.bulk_concurrency,
        "customer database connector limits"
    );
    let result: io::Result<()> =
        http::serve(listener, http::router(state), shutdown::signal()).await;

    tracing::info!("HTTP server stopped; closing customer database pools");
    pools.close_all().await;
    tracing::info!("closing platform database pool");
    pool.close().await;
    tracing::info!("shutdown complete");

    result.map_err(StartupError::Serve)
}

/// Apply pending migrations using the migration role, then close the pool.
pub async fn run_migrations(config: Config) -> Result<MigrationReport, MigrationError> {
    let database = &config.database;
    tracing::info!(
        db_host = %database.host,
        db_port = database.port,
        db_name = %database.name,
        db_user = %database.username,
        db_ssl_mode = database.ssl_mode.as_str(),
        "running platform database migrations"
    );
    let pool: PgPool = db::create_lazy_pool(database, PoolPurpose::Migrations);
    let result: Result<MigrationReport, MigrationError> = async {
        db::check_connectivity(&pool, database.acquire_timeout + database.statement_timeout)
            .await?;
        db::run_migrations(&pool).await
    }
    .await;
    pool.close().await;
    result
}
