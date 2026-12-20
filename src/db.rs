//! Platform database infrastructure: connection options, bounded pool, connectivity checks
//! and explicit migrations.
//!
//! This module manages StackNerve's own platform database only. Customer database
//! connectivity is a separate, future connector subsystem (see docs/backend-architecture.md).

use std::collections::HashSet;
use std::time::Duration;

use secrecy::ExposeSecret;
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::config::{DatabaseConfig, DatabaseSslMode};

/// Migrations embedded at compile time from `./migrations`.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const POOL_MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);
/// Ends sessions that hold a transaction open without activity (API pool only).
const IDLE_IN_TRANSACTION_TIMEOUT: Duration = Duration::from_secs(30);
/// Fail migrations fast instead of queueing behind long-held locks.
const MIGRATION_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Row-level-security context for one transaction.
///
/// Every query against tenant tables runs inside a transaction opened by [`begin`], which sets
/// these values with `set_config(..., true)` (transaction-local, so pooled connections never
/// leak context). Constructors are the only way to build a scope; there is deliberately no
/// "all organizations" data scope.
#[derive(Debug, Clone, Copy, Default)]
pub struct DbScope {
    organization: Option<Uuid>,
    actor: Option<Uuid>,
    platform_registry: bool,
    platform_audit: bool,
    read_only: bool,
}

impl DbScope {
    /// No tenant context: only non-tenant tables and the narrow lookup functions are usable.
    pub fn anonymous() -> Self {
        Self::default()
    }

    /// An actor working inside its own organization (or, for platform users, on its own rows).
    pub fn tenant(actor: Uuid, organization: Option<Uuid>) -> Self {
        Self {
            organization,
            actor: Some(actor),
            ..Self::default()
        }
    }

    /// Super Admin organization registry. `new_organization` is set only while provisioning
    /// that organization (its first rows must satisfy the tenant policies).
    pub fn platform_registry(actor: Uuid, new_organization: Option<Uuid>) -> Self {
        Self {
            organization: new_organization,
            actor: Some(actor),
            platform_registry: true,
            ..Self::default()
        }
    }

    /// READ ONLY transaction inside one organization: the Super Admin's read-only view of an
    /// organization's users, and organization audit reads.
    pub fn tenant_read_only(actor: Uuid, organization: Uuid) -> Self {
        Self {
            organization: Some(organization),
            actor: Some(actor),
            read_only: true,
            ..Self::default()
        }
    }

    /// Background task inside one organization (e.g. audit checkpointing); no user actor.
    pub fn organization_task(organization: Uuid) -> Self {
        Self {
            organization: Some(organization),
            ..Self::default()
        }
    }

    /// PlatformAuditScope: read-only access to audit tables of every organization.
    /// Built only via `audit::PlatformAuditScope`.
    pub(crate) fn platform_audit(actor: Option<Uuid>) -> Self {
        Self {
            actor,
            platform_audit: true,
            read_only: true,
            ..Self::default()
        }
    }

    pub fn organization(&self) -> Option<Uuid> {
        self.organization
    }
}

/// Begin a transaction with the given RLS scope applied.
pub async fn begin(
    pool: &PgPool,
    scope: DbScope,
) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    let mut tx: Transaction<'static, Postgres> = if scope.read_only {
        pool.begin_with("BEGIN READ ONLY").await?
    } else {
        pool.begin().await?
    };
    sqlx::query(
        "SELECT set_config('stacknerve.org_id', $1, true), set_config('stacknerve.actor_id', $2, true), \
         set_config('stacknerve.platform_registry', $3, true), set_config('stacknerve.platform_audit', $4, true)",
    )
    .bind(scope.organization.map(|id| id.to_string()).unwrap_or_default())
    .bind(scope.actor.map(|id| id.to_string()).unwrap_or_default())
    .bind(if scope.platform_registry { "on" } else { "" })
    .bind(if scope.platform_audit { "on" } else { "" })
    .execute(&mut *tx)
    .await?;
    Ok(tx)
}

/// SQLSTATE of a database error, if any.
pub fn sqlstate(error: &sqlx::Error) -> Option<String> {
    error
        .as_database_error()
        .and_then(|e| e.code().map(|code| code.into_owned()))
}

/// Name of the violated constraint for unique/check violations.
pub fn constraint(error: &sqlx::Error) -> Option<&str> {
    error.as_database_error().and_then(|e| e.constraint())
}

/// Purpose of a pool. Determines session-level safety settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolPurpose {
    /// Request-serving runtime pool: statement and idle-transaction timeouts apply.
    Api,
    /// Single-connection migration pool: lock timeout applies, no statement timeout.
    Migrations,
}

impl PoolPurpose {
    fn application_name(self) -> &'static str {
        match self {
            Self::Api => "stacknerve-api",
            Self::Migrations => "stacknerve-migrate",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DatabaseError {
    #[error("database operation timed out after {0:?}")]
    Timeout(Duration),
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
}

impl DatabaseError {
    /// Short operator-facing classification used in diagnostic logs.
    /// Never includes credentials or query parameters.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Timeout(_) => "timeout",
            Self::Sqlx(error) => classify_sqlx_error(error),
        }
    }

    pub fn classify(error: &sqlx::Error) -> &'static str {
        classify_sqlx_error(error)
    }

    /// Server-side diagnostic text: SQLSTATE and primary message only (no DETAIL, which can
    /// echo row values; bind parameters are never part of either).
    pub fn describe(error: &sqlx::Error) -> String {
        match error {
            sqlx::Error::Database(db) => format!(
                "SQLSTATE {} {}",
                db.code().as_deref().unwrap_or("?"),
                db.message()
            ),
            other => other.to_string(),
        }
    }
}

fn classify_sqlx_error(error: &sqlx::Error) -> &'static str {
    match error {
        sqlx::Error::Io(_) => "unreachable",
        sqlx::Error::Tls(_) => "tls",
        sqlx::Error::PoolTimedOut => "pool_timeout",
        sqlx::Error::PoolClosed => "pool_closed",
        sqlx::Error::Database(db_error) => match db_error.code().as_deref() {
            // invalid_password, invalid_authorization_specification
            Some("28P01") | Some("28000") => "authentication",
            // invalid_catalog_name (database does not exist)
            Some("3D000") => "database_missing",
            // insufficient_privilege
            Some("42501") => "permission_denied",
            // query_canceled (statement_timeout)
            Some("57014") => "statement_timeout",
            // too_many_connections
            Some("53300") => "too_many_connections",
            _ => "database",
        },
        _ => "other",
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error(transparent)]
    Database(#[from] DatabaseError),
    #[error("migration failed: {0}")]
    Migrate(#[from] MigrateError),
}

/// Result of an explicit migration run.
#[derive(Debug)]
pub struct MigrationReport {
    /// Migrations applied by this run, as `(version, description)`.
    pub applied: Vec<(i64, String)>,
    /// Total migrations known to this binary.
    pub known: usize,
}

/// Connection options for the platform database. Ignores `PGPASSFILE` so the single
/// `.env` file remains the only credential source.
pub fn connect_options(config: &DatabaseConfig, purpose: PoolPurpose) -> PgConnectOptions {
    let mut options: PgConnectOptions = PgConnectOptions::new_without_pgpass()
        .host(&config.host)
        .port(config.port)
        .database(&config.name)
        .username(&config.username)
        .password(config.password.expose_secret())
        .ssl_mode(map_ssl_mode(config.ssl_mode))
        .application_name(purpose.application_name());

    if let Some(root_cert) = &config.ssl_root_cert {
        options = options.ssl_root_cert(root_cert);
    }

    match purpose {
        PoolPurpose::Api => options.options([
            (
                "statement_timeout",
                format!("{}ms", config.statement_timeout.as_millis()),
            ),
            (
                "idle_in_transaction_session_timeout",
                format!("{}ms", IDLE_IN_TRANSACTION_TIMEOUT.as_millis()),
            ),
        ]),
        PoolPurpose::Migrations => options.options([(
            "lock_timeout",
            format!("{}ms", MIGRATION_LOCK_TIMEOUT.as_millis()),
        )]),
    }
}

fn map_ssl_mode(mode: DatabaseSslMode) -> PgSslMode {
    match mode {
        DatabaseSslMode::Disable => PgSslMode::Disable,
        DatabaseSslMode::Prefer => PgSslMode::Prefer,
        DatabaseSslMode::Require => PgSslMode::Require,
        DatabaseSslMode::VerifyCa => PgSslMode::VerifyCa,
        DatabaseSslMode::VerifyFull => PgSslMode::VerifyFull,
    }
}

/// Pool options with bounded size, acquisition timeout and connection recycling.
pub fn pool_options(config: &DatabaseConfig, purpose: PoolPurpose) -> PgPoolOptions {
    let max_connections: u32 = match purpose {
        PoolPurpose::Api => config.pool_max_connections,
        // Migrations run sequentially on one connection.
        PoolPurpose::Migrations => 1,
    };
    PgPoolOptions::new()
        .max_connections(max_connections)
        .min_connections(0)
        .acquire_timeout(config.acquire_timeout)
        .idle_timeout(POOL_IDLE_TIMEOUT)
        .max_lifetime(POOL_MAX_LIFETIME)
        .test_before_acquire(true)
}

/// Create a pool without opening connections. Connections are established on first use,
/// so the API process can start (and report liveness) while the database is unavailable.
pub fn create_lazy_pool(config: &DatabaseConfig, purpose: PoolPurpose) -> PgPool {
    pool_options(config, purpose).connect_lazy_with(connect_options(config, purpose))
}

/// Verify connectivity with `SELECT 1`, bounded by `timeout` overall.
pub async fn check_connectivity(pool: &PgPool, timeout: Duration) -> Result<(), DatabaseError> {
    let query = sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(pool);
    match tokio::time::timeout(timeout, query).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(DatabaseError::Sqlx(error)),
        Err(_) => Err(DatabaseError::Timeout(timeout)),
    }
}

/// Apply pending embedded migrations. Only invoked by the explicit `stacknerve-migrate`
/// command, never on API startup.
pub async fn run_migrations(pool: &PgPool) -> Result<MigrationReport, MigrationError> {
    let already_applied: HashSet<i64> = applied_versions(pool).await?;
    MIGRATOR.run(pool).await?;

    let applied: Vec<(i64, String)> = MIGRATOR
        .iter()
        .filter(|migration| !already_applied.contains(&migration.version))
        .map(|migration| (migration.version, migration.description.to_string()))
        .collect();

    Ok(MigrationReport {
        applied,
        known: MIGRATOR.iter().count(),
    })
}

/// Versions already recorded in the migrations table (empty before the first run).
async fn applied_versions(pool: &PgPool) -> Result<HashSet<i64>, DatabaseError> {
    // The table name is a compile-time constant from sqlx.toml, never user input.
    let table: &str = &MIGRATOR.table_name;
    let table_exists: bool = sqlx::query_scalar::<_, bool>("SELECT to_regclass($1) IS NOT NULL")
        .bind(table)
        .fetch_one(pool)
        .await?;
    if !table_exists {
        return Ok(HashSet::new());
    }
    let sql: String = format!("SELECT version FROM {table} WHERE success");
    let versions: Vec<i64> = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql))
        .fetch_all(pool)
        .await?;
    Ok(versions.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    fn config() -> DatabaseConfig {
        DatabaseConfig {
            host: "db.internal".to_owned(),
            port: 6543,
            name: "stacknerve_dev".to_owned(),
            ssl_mode: DatabaseSslMode::VerifyFull,
            ssl_root_cert: None,
            username: "sn_app".to_owned(),
            password: SecretString::from("pw"),
            pool_max_connections: 7,
            acquire_timeout: Duration::from_millis(1500),
            statement_timeout: Duration::from_millis(4000),
        }
    }

    #[test]
    fn api_pool_is_bounded_by_configuration() {
        let options = pool_options(&config(), PoolPurpose::Api);
        assert_eq!(options.get_max_connections(), 7);
        assert_eq!(options.get_min_connections(), 0);
        assert_eq!(options.get_acquire_timeout(), Duration::from_millis(1500));
        assert_eq!(options.get_idle_timeout(), Some(POOL_IDLE_TIMEOUT));
        assert_eq!(options.get_max_lifetime(), Some(POOL_MAX_LIFETIME));
    }

    #[test]
    fn migration_pool_uses_single_connection() {
        let options = pool_options(&config(), PoolPurpose::Migrations);
        assert_eq!(options.get_max_connections(), 1);
    }

    #[test]
    fn connect_options_reflect_configuration() {
        let options = connect_options(&config(), PoolPurpose::Api);
        assert_eq!(options.get_host(), "db.internal");
        assert_eq!(options.get_port(), 6543);
        assert_eq!(options.get_database(), Some("stacknerve_dev"));
        assert_eq!(options.get_username(), "sn_app");
        assert!(matches!(options.get_ssl_mode(), PgSslMode::VerifyFull));
        assert_eq!(options.get_application_name(), Some("stacknerve-api"));
        let session: &str = options.get_options().unwrap_or_default();
        assert!(session.contains("statement_timeout=4000ms"), "{session}");
        assert!(
            session.contains("idle_in_transaction_session_timeout"),
            "{session}"
        );
    }

    #[test]
    fn migration_connections_have_lock_timeout_not_statement_timeout() {
        let options = connect_options(&config(), PoolPurpose::Migrations);
        let session: &str = options.get_options().unwrap_or_default();
        assert!(session.contains("lock_timeout=10000ms"), "{session}");
        assert!(!session.contains("statement_timeout"), "{session}");
    }

    #[test]
    fn migration_history_is_isolated_from_runtime_schema() {
        assert_eq!(
            MIGRATOR.table_name,
            "stacknerve_migrations._sqlx_migrations"
        );
    }

    #[test]
    fn embedded_migrations_are_present_and_ordered() {
        let versions: Vec<i64> = MIGRATOR.iter().map(|m| m.version).collect();
        assert!(!versions.is_empty());
        assert!(versions.windows(2).all(|pair| pair[0] < pair[1]));
    }
}
