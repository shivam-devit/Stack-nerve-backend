//! Registered customer database connections.
//!
//! Domain concepts (each organization-owned, row-level-security protected):
//! - **Database endpoint**: engine, host, port, TLS policy.
//! - **Credential profile**: a username plus versioned, encrypted passwords on one endpoint;
//!   reusable by several connections; rotated by adding a version.
//! - **Logical database**: one database on an endpoint, permissioned independently.
//! - **Registered connection**: logical database + credential profile, assigned to exactly one
//!   environment (and so one project). This is the unit of permission, pooling and audit.
//!
//! Credentials are decrypted only to open a pool, never returned or logged.

pub mod registry;

use std::time::Instant;

use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::{PgConnection, PgPool, PgRow};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::RequestContext;
use crate::audit::activity::{self, ActivityCategory, ActivityResult, NewActivityEvent};
use crate::authorization::{Permission, Principal, ResourcePath};
use crate::connectors::pools::PoolKey;
use crate::connectors::{
    Capability, CapabilitySet, ConnectTarget, ConnectorError, Engine, TlsMode,
};
use crate::db::{self, DbScope};
use crate::error::ApiError;
use crate::security::keys::{CREDENTIAL_DOMAIN, aad};
use crate::state::AppState;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessMode {
    ReadOnly,
    ReadWrite,
}

impl AccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::ReadWrite => "read_write",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "read_only" => Some(Self::ReadOnly),
            "read_write" => Some(Self::ReadWrite),
            _ => None,
        }
    }
}

/// Everything needed to authorize, connect to and audit one registered connection, loaded with
/// a single query. Holds ciphertext only; the password is decrypted on demand.
#[derive(Debug, Clone)]
pub struct ConnectionRecord {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub name: String,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub is_production: bool,
    pub endpoint_id: Uuid,
    pub engine: Engine,
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    pub logical_database_id: Uuid,
    pub database: String,
    pub credential_profile_id: Uuid,
    pub username: String,
    pub credential_version: i32,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    key_version: i16,
    pub access_mode: AccessMode,
    pub active: bool,
    pub created_at: OffsetDateTime,
}

pub(crate) const RECORD_SELECT: &str = "SELECT c.id, c.organization_id, c.name, c.project_id, c.environment_id, \
       e.is_production, c.endpoint_id, de.engine, de.host, de.port, de.tls_mode, c.logical_database_id, \
       ld.database_name, c.credential_profile_id, cp.username, cp.current_version, cv.ciphertext, cv.nonce, \
       cv.key_version, c.access_mode, c.status, c.created_at \
     FROM database_connections c \
     JOIN environments e ON e.id = c.environment_id \
     JOIN database_endpoints de ON de.id = c.endpoint_id \
     JOIN logical_databases ld ON ld.id = c.logical_database_id \
     JOIN credential_profiles cp ON cp.id = c.credential_profile_id \
     JOIN credential_versions cv ON cv.profile_id = cp.id AND cv.version = cp.current_version";

pub(crate) fn record_from_row(row: &PgRow) -> Result<ConnectionRecord, ApiError> {
    let engine: String = row.try_get("engine")?;
    let tls: String = row.try_get("tls_mode")?;
    let access: String = row.try_get("access_mode")?;
    let status: String = row.try_get("status")?;
    let port: i32 = row.try_get("port")?;
    Ok(ConnectionRecord {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        name: row.try_get("name")?,
        project_id: row.try_get("project_id")?,
        environment_id: row.try_get("environment_id")?,
        is_production: row.try_get("is_production")?,
        endpoint_id: row.try_get("endpoint_id")?,
        engine: engine
            .parse()
            .map_err(|_| ApiError::Internal("unknown engine".into()))?,
        host: row.try_get("host")?,
        port: u16::try_from(port).map_err(|_| ApiError::Internal("invalid port".into()))?,
        tls: tls
            .parse()
            .map_err(|_| ApiError::Internal("unknown tls mode".into()))?,
        logical_database_id: row.try_get("logical_database_id")?,
        database: row.try_get("database_name")?,
        credential_profile_id: row.try_get("credential_profile_id")?,
        username: row.try_get("username")?,
        credential_version: row.try_get("current_version")?,
        ciphertext: row.try_get("ciphertext")?,
        nonce: row.try_get("nonce")?,
        key_version: row.try_get("key_version")?,
        access_mode: AccessMode::parse(&access)
            .ok_or_else(|| ApiError::Internal("unknown access mode".into()))?,
        active: status == "active",
        created_at: row.try_get("created_at")?,
    })
}

impl ConnectionRecord {
    pub fn path(&self) -> ResourcePath {
        ResourcePath {
            organization: self.organization_id,
            project: Some(self.project_id),
            environment: Some(self.environment_id),
            connection: Some(self.id),
            production: self.is_production,
        }
    }

    pub fn capabilities(&self) -> CapabilitySet {
        self.engine.capabilities()
    }
}

/// Load connections of the caller's organization by id (one query for any number of ids).
pub(crate) async fn load_records(
    conn: &mut PgConnection,
    organization: Uuid,
    ids: &[Uuid],
) -> Result<Vec<ConnectionRecord>, ApiError> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{RECORD_SELECT} WHERE c.organization_id = $1 AND c.id = ANY ($2)"
    )))
    .bind(organization)
    .bind(ids)
    .fetch_all(conn)
    .await?;
    rows.iter().map(record_from_row).collect()
}

/// Require `permission` on the connection. A caller without even `connection.read` there gets
/// 404, so connection ids of other scopes cannot be probed.
pub fn authorize(
    principal: &Principal,
    record: &ConnectionRecord,
    permission: Permission,
) -> Result<(), ApiError> {
    let path: ResourcePath = record.path();
    if principal.allows(permission, &path) {
        Ok(())
    } else if principal.allows(Permission::ConnectionRead, &path) {
        Err(ApiError::Forbidden)
    } else {
        Err(ApiError::NotFound)
    }
}

pub fn require_capability(
    record: &ConnectionRecord,
    capability: Capability,
) -> Result<(), ApiError> {
    if record.capabilities().contains(capability) {
        Ok(())
    } else {
        Err(ApiError::conflict(
            "capability_not_supported",
            "The database engine does not support this operation",
        ))
    }
}

/// Load one connection the caller may use with `permission`.
pub async fn resolve(
    state: &AppState,
    principal: &Principal,
    connection_id: Uuid,
    permission: Permission,
) -> Result<ConnectionRecord, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let mut records: Vec<ConnectionRecord> =
        load_records(&mut tx, organization, &[connection_id]).await?;
    tx.commit().await?;
    let record: ConnectionRecord = records.pop().ok_or(ApiError::NotFound)?;
    authorize(principal, &record, permission)?;
    if !record.active {
        return Err(ApiError::conflict(
            "connection_disabled",
            "Connection is disabled",
        ));
    }
    Ok(record)
}

/// Decrypt the current credential and build the connect target (never logged).
pub fn connect_target(
    state: &AppState,
    record: &ConnectionRecord,
) -> Result<ConnectTarget, ApiError> {
    let ad: Vec<u8> = aad(
        CREDENTIAL_DOMAIN,
        &[
            record.credential_profile_id.as_bytes(),
            &record.credential_version.to_be_bytes(),
        ],
    );
    let secret = state
        .keys
        .open(&record.ciphertext, &record.nonce, record.key_version, &ad)
        .map_err(|_| ApiError::Internal("credential decryption failed".into()))?;
    let password: String = String::from_utf8(secret.expose_secret().to_vec())
        .map_err(|_| ApiError::Internal("credential is not UTF-8".into()))?;
    Ok(ConnectTarget {
        host: record.host.clone(),
        port: record.port,
        database: record.database.clone(),
        username: record.username.clone(),
        password: SecretString::from(password),
        tls: record.tls,
    })
}

/// The pool for a connection (created lazily under the global budget).
pub async fn pool(state: &AppState, record: &ConnectionRecord) -> Result<PgPool, ApiError> {
    let target: ConnectTarget = connect_target(state, record)?;
    let key: PoolKey = PoolKey::new(record.id, record.credential_version, &target);
    Ok(state
        .pools
        .get(key, record.credential_profile_id, &target)
        .await?)
}

/// One compact database-activity audit event for a completed operation on `record`.
#[allow(clippy::too_many_arguments)]
pub fn activity_event(
    record: &ConnectionRecord,
    principal: &Principal,
    ctx: &RequestContext,
    category: ActivityCategory,
    result: ActivityResult,
    started: Instant,
    affected_rows: Option<u64>,
    now: OffsetDateTime,
) -> NewActivityEvent {
    NewActivityEvent {
        organization_id: record.organization_id,
        project_id: Some(record.project_id),
        environment_id: Some(record.environment_id),
        connection_id: Some(record.id),
        actor_user_id: principal.user_id,
        category,
        occurred_at: now,
        source_ip: Some(ctx.source_ip),
        result,
        duration_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
        affected_rows,
        request_id: Some(ctx.request_id),
    }
}

/// Persist activity events in their own short transaction (organization scope).
pub async fn record_activity(
    state: &AppState,
    principal: &Principal,
    events: &[NewActivityEvent],
) -> Result<(), ApiError> {
    let Some(first) = events.first() else {
        return Ok(());
    };
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(first.organization_id)),
    )
    .await?;
    activity::record_batch(&mut tx, events).await?;
    tx.commit().await?;
    Ok(())
}

pub fn result_of<T>(outcome: &Result<T, ApiError>) -> ActivityResult {
    match outcome {
        Ok(_) => ActivityResult::Success,
        Err(ApiError::Forbidden) => ActivityResult::Denied,
        Err(_) => ActivityResult::Failure,
    }
}

pub fn connector_result<T>(outcome: &Result<T, ConnectorError>) -> ActivityResult {
    match outcome {
        Ok(_) => ActivityResult::Success,
        Err(ConnectorError::PermissionDenied) => ActivityResult::Denied,
        Err(ConnectorError::Timeout) => ActivityResult::Cancelled,
        Err(_) => ActivityResult::Failure,
    }
}
