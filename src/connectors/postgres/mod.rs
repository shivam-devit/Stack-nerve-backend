//! PostgreSQL connector.
//!
//! Sessions use the registered credentials (the customer's database privileges are the real
//! security boundary), a server-side statement timeout below the HTTP request timeout, an
//! idle-in-transaction timeout and a lock timeout. Every identifier placed in SQL comes from
//! catalog metadata and is quoted; every value is a bind parameter cast through `text` to the
//! column's catalog type. SQL text is never parsed as a security control.

pub mod catalog;
pub mod mutate;
pub mod records;

use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgConnection, PgPool, PgSslMode};
use sqlx::{Connection, Row};

use super::{
    Capability, CapabilitySet, ConnectTarget, ConnectionTester, Connector, ConnectorError,
    DatabaseDiscovery, DiscoveredDatabase, DiscoveryScope, Engine, SchemaDiscovery, ServerInfo,
    TlsMode,
};
use crate::schema::model::{RelationalSchema, TableRef};

pub const CAPABILITIES: CapabilitySet = CapabilitySet::of(&[
    Capability::ConnectionTest,
    Capability::DatabaseDiscovery,
    Capability::SchemaDiscovery,
    Capability::RelationshipDiscovery,
    Capability::RecordBrowse,
    Capability::DataModification,
    Capability::Transactions,
    Capability::Cancellation,
]);

const IDLE_IN_TRANSACTION_TIMEOUT: Duration = Duration::from_secs(15);
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// The PostgreSQL adapter. Stateless: pools are owned by the registry.
#[derive(Debug, Clone, Copy)]
pub struct Postgres {
    pub statement_timeout: Duration,
    pub connect_timeout: Duration,
}

impl Connector for Postgres {
    type Handle = PgPool;
    const ENGINE: Engine = Engine::PostgreSql;
}

pub fn connect_options(target: &ConnectTarget, statement_timeout: Duration) -> PgConnectOptions {
    use secrecy::ExposeSecret;
    PgConnectOptions::new_without_pgpass()
        .host(&target.host)
        .port(target.port)
        .database(&target.database)
        .username(&target.username)
        .password(target.password.expose_secret())
        .ssl_mode(match target.tls {
            TlsMode::Disable => PgSslMode::Disable,
            TlsMode::Prefer => PgSslMode::Prefer,
            TlsMode::Require => PgSslMode::Require,
            TlsMode::VerifyCa => PgSslMode::VerifyCa,
            TlsMode::VerifyFull => PgSslMode::VerifyFull,
        })
        .application_name("stacknerve-connector")
        .options([
            (
                "statement_timeout",
                format!("{}ms", statement_timeout.as_millis()),
            ),
            (
                "idle_in_transaction_session_timeout",
                format!("{}ms", IDLE_IN_TRANSACTION_TIMEOUT.as_millis()),
            ),
            ("lock_timeout", format!("{}ms", LOCK_TIMEOUT.as_millis())),
        ])
}

/// Classify a driver error without retaining its message (which can echo values).
pub fn map_error(error: &sqlx::Error) -> ConnectorError {
    match error {
        sqlx::Error::Io(_) => ConnectorError::Unreachable,
        sqlx::Error::Tls(_) => ConnectorError::Tls,
        sqlx::Error::PoolTimedOut => ConnectorError::Timeout,
        sqlx::Error::PoolClosed => ConnectorError::CapacityExhausted,
        sqlx::Error::Database(db) => {
            let code: String = db.code().map(|c| c.into_owned()).unwrap_or_default();
            match code.as_str() {
                "28P01" | "28000" => ConnectorError::Authentication,
                "3D000" => ConnectorError::DatabaseMissing,
                "42501" => ConnectorError::PermissionDenied,
                "57014" | "55P03" => ConnectorError::Timeout,
                "53300" => ConnectorError::CapacityExhausted,
                c if c.starts_with("22") || c == "42804" || c == "42883" => {
                    ConnectorError::InvalidValue
                }
                c if c.starts_with("23") => ConnectorError::ConstraintViolation,
                _ => ConnectorError::Database(code),
            }
        }
        other => ConnectorError::Internal(classify(other).to_owned()),
    }
}

fn classify(error: &sqlx::Error) -> &'static str {
    match error {
        sqlx::Error::Configuration(_) => "configuration",
        sqlx::Error::Protocol(_) => "protocol",
        sqlx::Error::RowNotFound => "row_not_found",
        sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => "decode",
        _ => "driver",
    }
}

pub(crate) fn err(error: sqlx::Error) -> ConnectorError {
    map_error(&error)
}

/// Quote an identifier (`"name"` with embedded quotes doubled).
pub fn quote_ident(name: &str) -> String {
    let mut out: String = String::with_capacity(name.len() + 2);
    out.push('"');
    for ch in name.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

pub fn qualified(table: &TableRef) -> String {
    format!(
        "{}.{}",
        quote_ident(&table.schema),
        quote_ident(&table.name)
    )
}

async fn connect_once(
    target: &ConnectTarget,
    statement_timeout: Duration,
    connect_timeout: Duration,
) -> Result<PgConnection, ConnectorError> {
    let options: PgConnectOptions = connect_options(target, statement_timeout);
    match tokio::time::timeout(connect_timeout, PgConnection::connect_with(&options)).await {
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(error)) => Err(map_error(&error)),
        Err(_) => Err(ConnectorError::Timeout),
    }
}

impl ConnectionTester for Postgres {
    async fn test(&self, target: &ConnectTarget) -> Result<ServerInfo, ConnectorError> {
        let mut conn: PgConnection =
            connect_once(target, self.statement_timeout, self.connect_timeout).await?;
        let row = sqlx::query(
            "SELECT current_setting('server_version') AS version, current_database() AS database, \
                    current_user::text AS username, current_setting('transaction_read_only') = 'on' AS read_only, \
                    coalesce((SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()), false) AS tls",
        )
        .fetch_one(&mut conn)
        .await
        .map_err(err)?;
        let info: ServerInfo = ServerInfo {
            engine: Engine::PostgreSql,
            engine_version: row.try_get("version").map_err(err)?,
            database: row.try_get("database").map_err(err)?,
            current_user: row.try_get("username").map_err(err)?,
            read_only_session: row.try_get("read_only").map_err(err)?,
            tls: row.try_get("tls").map_err(err)?,
        };
        // Closing politely is best effort; the result does not depend on it.
        let _ = conn.close().await;
        Ok(info)
    }
}

impl DatabaseDiscovery for Postgres {
    async fn list_databases(
        &self,
        target: &ConnectTarget,
        limit: u32,
    ) -> Result<Vec<DiscoveredDatabase>, ConnectorError> {
        let mut conn: PgConnection =
            connect_once(target, self.statement_timeout, self.connect_timeout).await?;
        let rows: Vec<(String, bool)> = sqlx::query_as(
            "SELECT datname::text, has_database_privilege(datname, 'CONNECT') FROM pg_database \
             WHERE NOT datistemplate AND datallowconn ORDER BY datname LIMIT $1",
        )
        .bind(i64::from(limit))
        .fetch_all(&mut conn)
        .await
        .map_err(err)?;
        let _ = conn.close().await;
        Ok(rows
            .into_iter()
            .map(|(name, can_connect)| DiscoveredDatabase { name, can_connect })
            .collect())
    }
}

impl SchemaDiscovery for Postgres {
    async fn discover(
        &self,
        handle: &PgPool,
        scope: DiscoveryScope<'_>,
    ) -> Result<RelationalSchema, ConnectorError> {
        catalog::discover(handle, scope).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    #[test]
    fn identifiers_are_quoted() {
        assert_eq!(quote_ident("orders"), "\"orders\"");
        assert_eq!(quote_ident("we\"ird"), "\"we\"\"ird\"");
        assert_eq!(qualified(&TableRef::new("s", "t")), "\"s\".\"t\"");
    }

    #[test]
    fn capabilities_exclude_unimplemented_features() {
        assert!(CAPABILITIES.contains(Capability::SchemaDiscovery));
        assert!(CAPABILITIES.contains(Capability::DataModification));
        assert!(!CAPABILITIES.contains(Capability::QueryExecution));
        assert!(!CAPABILITIES.contains(Capability::Monitoring));
    }

    #[test]
    fn target_debug_redacts_password() {
        let target = ConnectTarget {
            host: "h".into(),
            port: 5432,
            database: "d".into(),
            username: "u".into(),
            password: SecretString::from("hunter2"),
            tls: TlsMode::Require,
        };
        assert!(!format!("{target:?}").contains("hunter2"));
    }
}
