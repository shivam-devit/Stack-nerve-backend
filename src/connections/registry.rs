//! Organization Admin registration of endpoints, credential profiles, logical databases and
//! connections; credential rotation; connection tests and database discovery.

use std::time::Instant;

use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    AccessMode, ConnectionRecord, RECORD_SELECT, activity_event, connect_target, connector_result,
    load_records, record_activity, record_from_row, require_capability, resolve,
};
use crate::audit::activity::ActivityCategory;
use crate::audit::{
    Details, NewSecurityEvent, Outcome, RequestContext, SecurityAction, TargetType, chain,
};
use crate::authorization::{Permission, Principal};
use crate::connectors::{
    Capability, CapabilitySet, ConnectTarget, ConnectionTester, DatabaseDiscovery,
    DiscoveredDatabase, Engine, ServerInfo, TlsMode,
};
use crate::db::{self, DbScope};
use crate::error::{ApiError, FieldError};
use crate::organizations::{
    IdempotencyKey, fingerprint, idempotency_guard, idempotency_record, require_org_permission,
};
use crate::projects::valid_name;
use crate::security::keys::{CREDENTIAL_DOMAIN, aad};
use crate::state::AppState;

pub const MAX_ENDPOINTS: i64 = 200;
pub const MAX_CONNECTIONS: i64 = 500;
const MAX_PASSWORD_LEN: usize = 1_024;

fn conflict(error: sqlx::Error) -> ApiError {
    match db::constraint(&error) {
        Some("database_endpoints_org_name_key") => {
            ApiError::conflict("endpoint_name_taken", "Endpoint name already used")
        }
        Some("credential_profiles_endpoint_name_key") => ApiError::conflict(
            "credential_profile_name_taken",
            "Credential profile name already used on this endpoint",
        ),
        Some("logical_databases_endpoint_name_key") => ApiError::conflict(
            "logical_database_exists",
            "Database already registered on this endpoint",
        ),
        Some("database_connections_env_name_key") => ApiError::conflict(
            "connection_name_taken",
            "Connection name already used in this environment",
        ),
        Some(
            "database_connections_environment_fk"
            | "database_connections_environment_project_fk"
            | "database_connections_database_fk"
            | "database_connections_profile_fk"
            | "database_connections_endpoint_fk",
        ) => mismatch(),
        _ => error.into(),
    }
}

fn mismatch() -> ApiError {
    ApiError::validation(
        "body",
        "environment, logical database and credential profile must exist and belong to the same endpoint",
    )
}

// ---------------------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct Endpoint {
    pub id: Uuid,
    pub name: String,
    pub engine: Engine,
    pub host: String,
    pub port: u16,
    pub tls_mode: TlsMode,
    pub capabilities: CapabilitySet,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn endpoint(row: &PgRow) -> Result<Endpoint, ApiError> {
    let engine: Engine = row
        .try_get::<String, _>("engine")?
        .parse()
        .map_err(|_| ApiError::Internal("unknown engine".into()))?;
    Ok(Endpoint {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        engine,
        host: row.try_get("host")?,
        port: u16::try_from(row.try_get::<i32, _>("port")?).unwrap_or(0),
        tls_mode: row
            .try_get::<String, _>("tls_mode")?
            .parse()
            .map_err(|_| ApiError::Internal("unknown tls".into()))?,
        capabilities: engine.capabilities(),
        created_at: row.try_get("created_at")?,
    })
}

/// Hostname (RFC 1123 labels) or IP literal.
fn valid_host(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    (1..=253).contains(&host.len())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[derive(Debug)]
pub struct NewEndpoint<'a> {
    pub name: &'a str,
    pub engine: Engine,
    pub host: &'a str,
    pub port: u16,
    pub tls_mode: TlsMode,
}

pub async fn create_endpoint(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    input: NewEndpoint<'_>,
) -> Result<Endpoint, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    let mut errors: Vec<FieldError> = Vec::new();
    if !valid_name(input.name) {
        errors.push(FieldError::new("name", "1-200 characters"));
    }
    if !valid_host(input.host) {
        errors.push(FieldError::new("host", "a hostname or IP address"));
    }
    if input.port == 0 {
        errors.push(FieldError::new("port", "1-65535"));
    }
    if !errors.is_empty() {
        return Err(ApiError::Validation(errors));
    }
    let request: [u8; 32] = fingerprint(&[
        b"create_endpoint",
        input.name.trim().as_bytes(),
        input.engine.as_str().as_bytes(),
        input.host.as_bytes(),
        &input.port.to_be_bytes(),
        input.tls_mode.as_str().as_bytes(),
    ]);
    let now: OffsetDateTime = state.clock.now();
    let id: Uuid = Uuid::now_v7();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM database_endpoints WHERE organization_id = $1")
            .bind(organization)
            .fetch_one(&mut *tx)
            .await?;
    if count >= MAX_ENDPOINTS {
        return Err(ApiError::validation("name", "endpoint limit reached"));
    }
    let row = sqlx::query(
        "INSERT INTO database_endpoints (id, organization_id, name, engine, host, port, tls_mode, created_at, created_by, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $8) RETURNING id, name, engine, host, port, tls_mode, created_at",
    )
    .bind(id)
    .bind(organization)
    .bind(input.name.trim())
    .bind(input.engine.as_str())
    .bind(input.host)
    .bind(i32::from(input.port))
    .bind(input.tls_mode.as_str())
    .bind(now)
    .bind(principal.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(conflict)?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::EndpointRegistered,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Endpoint, id)
        .context(ctx)
        .details(
            Details::new()
                .text("engine", input.engine.as_str())
                .text("tls_mode", input.tls_mode.as_str()),
        ),
    )
    .await?;
    idempotency_record(&mut tx, principal.user_id, key, &request, id, now).await?;
    tx.commit().await?;
    endpoint(&row)
}

pub async fn list_endpoints(
    state: &AppState,
    principal: &Principal,
) -> Result<Vec<Endpoint>, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let rows = sqlx::query(
        "SELECT id, name, engine, host, port, tls_mode, created_at FROM database_endpoints \
         WHERE organization_id = $1 ORDER BY name LIMIT $2",
    )
    .bind(organization)
    .bind(MAX_ENDPOINTS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.iter().map(endpoint).collect()
}

async fn endpoint_exists(
    conn: &mut sqlx::PgConnection,
    organization: Uuid,
    endpoint_id: Uuid,
) -> Result<(), ApiError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM database_endpoints WHERE id = $1 AND organization_id = $2)",
    )
    .bind(endpoint_id)
    .bind(organization)
    .fetch_one(conn)
    .await?;
    if exists {
        Ok(())
    } else {
        Err(ApiError::NotFound)
    }
}

// ---------------------------------------------------------------------------------------
// Credential profiles
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct CredentialProfile {
    pub id: Uuid,
    pub endpoint_id: Uuid,
    pub name: String,
    pub username: String,
    pub current_version: i32,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub rotated_at: Option<OffsetDateTime>,
}

fn profile(row: &PgRow) -> Result<CredentialProfile, ApiError> {
    Ok(CredentialProfile {
        id: row.try_get("id")?,
        endpoint_id: row.try_get("endpoint_id")?,
        name: row.try_get("name")?,
        username: row.try_get("username")?,
        current_version: row.try_get("current_version")?,
        created_at: row.try_get("created_at")?,
        rotated_at: row.try_get("rotated_at")?,
    })
}

const PROFILE_COLUMNS: &str =
    "id, endpoint_id, name, username, current_version, created_at, rotated_at";

fn valid_password(password: &SecretString) -> bool {
    let p: &str = password.expose_secret();
    !p.is_empty() && p.len() <= MAX_PASSWORD_LEN
}

fn valid_username(username: &str) -> bool {
    (1..=128).contains(&username.len()) && !username.chars().any(char::is_control)
}

/// Encrypt and store one credential version, bound to (profile, version) by associated data.
#[allow(clippy::too_many_arguments)]
async fn store_version(
    state: &AppState,
    conn: &mut sqlx::PgConnection,
    organization: Uuid,
    profile_id: Uuid,
    version: i32,
    password: &SecretString,
    actor: Uuid,
    now: OffsetDateTime,
) -> Result<(), ApiError> {
    let ad: Vec<u8> = aad(
        CREDENTIAL_DOMAIN,
        &[profile_id.as_bytes(), &version.to_be_bytes()],
    );
    let sealed = state
        .keys
        .seal(password.expose_secret().as_bytes(), &ad)
        .map_err(|e| ApiError::Internal(format!("credential encryption failed: {e}")))?;
    sqlx::query(
        "INSERT INTO credential_versions (profile_id, organization_id, version, ciphertext, nonce, key_version, created_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(profile_id)
    .bind(organization)
    .bind(version)
    .bind(&sealed.ciphertext)
    .bind(sealed.nonce.as_slice())
    .bind(sealed.key_version)
    .bind(now)
    .bind(actor)
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug)]
pub struct NewCredentialProfile<'a> {
    pub endpoint_id: Uuid,
    pub name: &'a str,
    pub username: &'a str,
    pub password: &'a SecretString,
}

pub async fn create_credential_profile(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    input: NewCredentialProfile<'_>,
) -> Result<CredentialProfile, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    let mut errors: Vec<FieldError> = Vec::new();
    if !valid_name(input.name) {
        errors.push(FieldError::new("name", "1-200 characters"));
    }
    if !valid_username(input.username) {
        errors.push(FieldError::new("username", "1-128 characters"));
    }
    if !valid_password(input.password) {
        errors.push(FieldError::new("password", "1-1024 characters"));
    }
    if !errors.is_empty() {
        return Err(ApiError::Validation(errors));
    }
    // The password is not part of the fingerprint: it is never compared or echoed.
    let request: [u8; 32] = fingerprint(&[
        b"create_credential_profile",
        input.endpoint_id.as_bytes(),
        input.name.trim().as_bytes(),
        input.username.as_bytes(),
    ]);
    let now: OffsetDateTime = state.clock.now();
    let id: Uuid = Uuid::now_v7();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    endpoint_exists(&mut tx, organization, input.endpoint_id).await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO credential_profiles (id, organization_id, endpoint_id, name, username, current_version, created_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, 1, $6, $7) RETURNING {PROFILE_COLUMNS}"
    )))
    .bind(id)
    .bind(organization)
    .bind(input.endpoint_id)
    .bind(input.name.trim())
    .bind(input.username)
    .bind(now)
    .bind(principal.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(conflict)?;
    store_version(
        state,
        &mut tx,
        organization,
        id,
        1,
        input.password,
        principal.user_id,
        now,
    )
    .await?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::CredentialProfileCreated,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::CredentialProfile, id)
        .context(ctx)
        .details(
            Details::new()
                .text("endpoint_id", &input.endpoint_id.to_string())
                .int("version", 1),
        ),
    )
    .await?;
    idempotency_record(&mut tx, principal.user_id, key, &request, id, now).await?;
    tx.commit().await?;
    profile(&row)
}

pub async fn list_credential_profiles(
    state: &AppState,
    principal: &Principal,
    endpoint_id: Uuid,
) -> Result<Vec<CredentialProfile>, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    endpoint_exists(&mut tx, organization, endpoint_id).await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {PROFILE_COLUMNS} FROM credential_profiles WHERE endpoint_id = $1 AND organization_id = $2 \
         ORDER BY name LIMIT 200"
    )))
    .bind(endpoint_id)
    .bind(organization)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.iter().map(profile).collect()
}

#[derive(Debug, Serialize)]
pub struct RotationResult {
    pub profile: CredentialProfile,
    /// Whether the new credential was verified against a database before activation.
    pub verified: bool,
    /// Pools drained because they used the previous credential version.
    pub pools_drained: usize,
}

/// Rotate a credential profile: verify the new password against one of its connections'
/// databases (when any exist), then add a version, make it current and drain affected pools.
pub async fn rotate_credential(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    endpoint_id: Uuid,
    profile_id: Uuid,
    password: &SecretString,
) -> Result<RotationResult, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    if !valid_password(password) {
        return Err(ApiError::validation("password", "1-1024 characters"));
    }
    let request: [u8; 32] = fingerprint(&[
        b"rotate_credential",
        profile_id.as_bytes(),
        &rotation_marker(password),
    ]);
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let found: Option<(String, i32, String, String, Option<String>)> = sqlx::query_as(
        "SELECT de.host, de.port, de.tls_mode, cp.username, \
                (SELECT ld.database_name FROM database_connections c JOIN logical_databases ld ON ld.id = c.logical_database_id \
                 WHERE c.credential_profile_id = cp.id AND c.status = 'active' ORDER BY ld.database_name LIMIT 1) \
         FROM credential_profiles cp JOIN database_endpoints de ON de.id = cp.endpoint_id \
         WHERE cp.id = $1 AND cp.endpoint_id = $2 AND cp.organization_id = $3",
    )
    .bind(profile_id)
    .bind(endpoint_id)
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let (host, port, tls, username, database) = found.ok_or(ApiError::NotFound)?;
    let verified: bool = match database {
        Some(database) => {
            let target: ConnectTarget = ConnectTarget {
                host,
                port: u16::try_from(port).unwrap_or(0),
                database,
                username,
                password: password.clone(),
                tls: tls
                    .parse()
                    .map_err(|_| ApiError::Internal("unknown tls".into()))?,
            };
            if state.postgres.test(&target).await.is_err() {
                return Err(ApiError::conflict(
                    "credential_verification_failed",
                    "The new credential could not connect; nothing was changed",
                ));
            }
            true
        }
        None => false,
    };

    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    let version: i32 = sqlx::query_scalar(
        "SELECT current_version + 1 FROM credential_profiles WHERE id = $1 AND organization_id = $2 FOR UPDATE",
    )
    .bind(profile_id)
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    store_version(
        state,
        &mut tx,
        organization,
        profile_id,
        version,
        password,
        principal.user_id,
        now,
    )
    .await?;
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE credential_profiles SET current_version = $1, rotated_at = $2 WHERE id = $3 AND organization_id = $4 \
         RETURNING {PROFILE_COLUMNS}"
    )))
    .bind(version)
    .bind(now)
    .bind(profile_id)
    .bind(organization)
    .fetch_one(&mut *tx)
    .await?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::CredentialRotated,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::CredentialProfile, profile_id)
        .context(ctx)
        .details(
            Details::new()
                .int("version", i64::from(version))
                .flag("verified", verified),
        ),
    )
    .await?;
    idempotency_record(&mut tx, principal.user_id, key, &request, profile_id, now).await?;
    tx.commit().await?;
    // New requests already use the new version (it is part of the pool key); drain old pools.
    let pools_drained: usize = state.pools.invalidate_profile(profile_id);
    tracing::info!(%profile_id, version, pools_drained, "credential rotated");
    Ok(RotationResult {
        profile: profile(&row)?,
        verified,
        pools_drained,
    })
}

/// Distinguishes a retried rotation from a new one without retaining the password.
fn rotation_marker(password: &SecretString) -> [u8; 32] {
    let mut buf: Vec<u8> = b"stacknerve.rotation.marker".to_vec();
    buf.extend_from_slice(password.expose_secret().as_bytes());
    crate::security::token::sha256(&buf)
}

// ---------------------------------------------------------------------------------------
// Logical databases and database discovery
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct LogicalDatabase {
    pub id: Uuid,
    pub endpoint_id: Uuid,
    pub database_name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn logical(row: &PgRow) -> Result<LogicalDatabase, ApiError> {
    Ok(LogicalDatabase {
        id: row.try_get("id")?,
        endpoint_id: row.try_get("endpoint_id")?,
        database_name: row.try_get("database_name")?,
        created_at: row.try_get("created_at")?,
    })
}

fn valid_database_name(name: &str) -> bool {
    (1..=63).contains(&name.len()) && !name.chars().any(char::is_control)
}

pub async fn create_logical_database(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    endpoint_id: Uuid,
    database_name: &str,
) -> Result<LogicalDatabase, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    if !valid_database_name(database_name) {
        return Err(ApiError::validation("database_name", "1-63 characters"));
    }
    let request: [u8; 32] = fingerprint(&[
        b"create_logical_database",
        endpoint_id.as_bytes(),
        database_name.as_bytes(),
    ]);
    let now: OffsetDateTime = state.clock.now();
    let id: Uuid = Uuid::now_v7();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    endpoint_exists(&mut tx, organization, endpoint_id).await?;
    let row = sqlx::query(
        "INSERT INTO logical_databases (id, organization_id, endpoint_id, database_name, created_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, endpoint_id, database_name, created_at",
    )
    .bind(id)
    .bind(organization)
    .bind(endpoint_id)
    .bind(database_name)
    .bind(now)
    .bind(principal.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(conflict)?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::LogicalDatabaseRegistered,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::LogicalDatabase, id)
        .context(ctx)
        .details(Details::new().text("endpoint_id", &endpoint_id.to_string())),
    )
    .await?;
    idempotency_record(&mut tx, principal.user_id, key, &request, id, now).await?;
    tx.commit().await?;
    logical(&row)
}

pub async fn list_logical_databases(
    state: &AppState,
    principal: &Principal,
    endpoint_id: Uuid,
) -> Result<Vec<LogicalDatabase>, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    endpoint_exists(&mut tx, organization, endpoint_id).await?;
    let rows = sqlx::query(
        "SELECT id, endpoint_id, database_name, created_at FROM logical_databases \
         WHERE endpoint_id = $1 AND organization_id = $2 ORDER BY database_name LIMIT 500",
    )
    .bind(endpoint_id)
    .bind(organization)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.iter().map(logical).collect()
}

/// Databases visible on an endpoint with a credential profile (connects to `maintenance_database`).
pub async fn discover_databases(
    state: &AppState,
    principal: &Principal,
    endpoint_id: Uuid,
    profile_id: Uuid,
    maintenance_database: &str,
) -> Result<Vec<DiscoveredDatabase>, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    if !valid_database_name(maintenance_database) {
        return Err(ApiError::validation("database", "1-63 characters"));
    }
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let row = sqlx::query(
        "SELECT de.host, de.port, de.tls_mode, cp.username, cv.ciphertext, cv.nonce, cv.key_version, cp.current_version \
         FROM credential_profiles cp JOIN database_endpoints de ON de.id = cp.endpoint_id \
         JOIN credential_versions cv ON cv.profile_id = cp.id AND cv.version = cp.current_version \
         WHERE cp.id = $1 AND cp.endpoint_id = $2 AND cp.organization_id = $3",
    )
    .bind(profile_id)
    .bind(endpoint_id)
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    let version: i32 = row.try_get("current_version")?;
    let ad: Vec<u8> = aad(
        CREDENTIAL_DOMAIN,
        &[profile_id.as_bytes(), &version.to_be_bytes()],
    );
    let ciphertext: Vec<u8> = row.try_get("ciphertext")?;
    let nonce: Vec<u8> = row.try_get("nonce")?;
    let secret = state
        .keys
        .open(&ciphertext, &nonce, row.try_get("key_version")?, &ad)
        .map_err(|_| ApiError::Internal("credential decryption failed".into()))?;
    let password: String = String::from_utf8(secret.expose_secret().to_vec())
        .map_err(|_| ApiError::Internal("credential is not UTF-8".into()))?;
    let target: ConnectTarget = ConnectTarget {
        host: row.try_get("host")?,
        port: u16::try_from(row.try_get::<i32, _>("port")?).unwrap_or(0),
        database: maintenance_database.to_owned(),
        username: row.try_get("username")?,
        password: SecretString::from(password),
        tls: row
            .try_get::<String, _>("tls_mode")?
            .parse()
            .map_err(|_| ApiError::Internal("unknown tls".into()))?,
    };
    Ok(state.postgres.list_databases(&target, 500).await?)
}

// ---------------------------------------------------------------------------------------
// Registered connections
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ConnectionView {
    pub id: Uuid,
    pub name: String,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub is_production: bool,
    pub endpoint_id: Uuid,
    pub engine: Engine,
    pub logical_database_id: Uuid,
    pub database_name: String,
    pub credential_profile_id: Uuid,
    pub credential_version: i32,
    pub access_mode: AccessMode,
    pub status: &'static str,
    pub capabilities: CapabilitySet,
    /// The caller's effective database permissions on this connection.
    pub permissions: Vec<Permission>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

const DATABASE_PERMISSIONS: &[Permission] = &[
    Permission::ConnectionRead,
    Permission::ConnectionManage,
    Permission::SchemaRead,
    Permission::QueryExecuteRead,
    Permission::QueryExecuteWrite,
    Permission::DataUpdate,
    Permission::DataBulkUpdate,
    Permission::ProductionWrite,
];

pub fn view(principal: &Principal, record: &ConnectionRecord) -> ConnectionView {
    ConnectionView {
        id: record.id,
        name: record.name.clone(),
        project_id: record.project_id,
        environment_id: record.environment_id,
        is_production: record.is_production,
        endpoint_id: record.endpoint_id,
        engine: record.engine,
        logical_database_id: record.logical_database_id,
        database_name: record.database.clone(),
        credential_profile_id: record.credential_profile_id,
        credential_version: record.credential_version,
        access_mode: record.access_mode,
        status: if record.active { "active" } else { "disabled" },
        capabilities: record.capabilities(),
        permissions: DATABASE_PERMISSIONS
            .iter()
            .copied()
            .filter(|p| principal.allows(*p, &record.path()))
            .collect(),
        created_at: record.created_at,
    }
}

#[derive(Debug)]
pub struct NewConnection<'a> {
    pub name: &'a str,
    pub environment_id: Uuid,
    pub logical_database_id: Uuid,
    pub credential_profile_id: Uuid,
    pub access_mode: AccessMode,
}

pub async fn create_connection(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    input: NewConnection<'_>,
) -> Result<ConnectionView, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    if !valid_name(input.name) {
        return Err(ApiError::validation("name", "1-200 characters"));
    }
    let request: [u8; 32] = fingerprint(&[
        b"create_connection",
        input.name.trim().as_bytes(),
        input.environment_id.as_bytes(),
        input.logical_database_id.as_bytes(),
        input.credential_profile_id.as_bytes(),
        input.access_mode.as_str().as_bytes(),
    ]);
    let now: OffsetDateTime = state.clock.now();
    let id: Uuid = Uuid::now_v7();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM database_connections WHERE organization_id = $1")
            .bind(organization)
            .fetch_one(&mut *tx)
            .await?;
    if count >= MAX_CONNECTIONS {
        return Err(ApiError::validation("name", "connection limit reached"));
    }
    // Project and endpoint are derived from the environment and the logical database; the
    // composite foreign keys reject any mismatch (other organization, other endpoint).
    let inserted = sqlx::query(
        "INSERT INTO database_connections (id, organization_id, project_id, environment_id, endpoint_id, \
           logical_database_id, credential_profile_id, name, access_mode, status, created_at, created_by, updated_at) \
         SELECT $1, $2, e.project_id, e.id, ld.endpoint_id, ld.id, $5, $6, $7, 'active', $8, $9, $8 \
         FROM environments e, logical_databases ld \
         WHERE e.id = $3 AND e.organization_id = $2 AND ld.id = $4 AND ld.organization_id = $2",
    )
    .bind(id)
    .bind(organization)
    .bind(input.environment_id)
    .bind(input.logical_database_id)
    .bind(input.credential_profile_id)
    .bind(input.name.trim())
    .bind(input.access_mode.as_str())
    .bind(now)
    .bind(principal.user_id)
    .execute(&mut *tx)
    .await
    .map_err(conflict)?;
    if inserted.rows_affected() != 1 {
        return Err(mismatch());
    }
    let record: ConnectionRecord = load_records(&mut tx, organization, &[id])
        .await?
        .pop()
        .ok_or_else(|| ApiError::Internal("connection not visible after insert".into()))?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::ConnectionRegistered,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Connection, id)
        .context(ctx)
        .details(
            Details::new()
                .text("environment_id", &record.environment_id.to_string())
                .text("access_mode", input.access_mode.as_str())
                .int("credential_version", i64::from(record.credential_version)),
        ),
    )
    .await?;
    idempotency_record(&mut tx, principal.user_id, key, &request, id, now).await?;
    tx.commit().await?;
    Ok(view(principal, &record))
}

/// Connections the caller may read: one query for the organization, permission filtering in
/// memory (no per-connection permission queries).
pub async fn list_connections(
    state: &AppState,
    principal: &Principal,
) -> Result<Vec<ConnectionView>, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{RECORD_SELECT} WHERE c.organization_id = $1 ORDER BY c.created_at, c.id LIMIT $2"
    )))
    .bind(organization)
    .bind(MAX_CONNECTIONS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut out: Vec<ConnectionView> = Vec::with_capacity(rows.len());
    for row in &rows {
        let record: ConnectionRecord = record_from_row(row)?;
        if principal.allows(Permission::ConnectionRead, &record.path()) {
            out.push(view(principal, &record));
        }
    }
    Ok(out)
}

pub async fn get_connection(
    state: &AppState,
    principal: &Principal,
    connection_id: Uuid,
) -> Result<ConnectionView, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let record: ConnectionRecord = load_records(&mut tx, organization, &[connection_id])
        .await?
        .pop()
        .ok_or(ApiError::NotFound)?;
    tx.commit().await?;
    super::authorize(principal, &record, Permission::ConnectionRead)?;
    Ok(view(principal, &record))
}

#[derive(Debug, Default)]
pub struct ConnectionChanges {
    pub access_mode: Option<AccessMode>,
    pub active: Option<bool>,
    pub credential_profile_id: Option<Uuid>,
}

pub async fn update_connection(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    connection_id: Uuid,
    changes: ConnectionChanges,
) -> Result<ConnectionView, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    if changes.access_mode.is_none()
        && changes.active.is_none()
        && changes.credential_profile_id.is_none()
    {
        return Err(ApiError::validation("body", "no changes"));
    }
    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    let updated = sqlx::query(
        "UPDATE database_connections SET access_mode = coalesce($1, access_mode), \
           status = coalesce($2, status), credential_profile_id = coalesce($3, credential_profile_id), updated_at = $4 \
         WHERE id = $5 AND organization_id = $6",
    )
    .bind(changes.access_mode.map(AccessMode::as_str))
    .bind(changes.active.map(|a| if a { "active" } else { "disabled" }))
    .bind(changes.credential_profile_id)
    .bind(now)
    .bind(connection_id)
    .bind(organization)
    .execute(&mut *tx)
    .await
    .map_err(conflict)?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::NotFound);
    }
    let record: ConnectionRecord = load_records(&mut tx, organization, &[connection_id])
        .await?
        .pop()
        .ok_or(ApiError::NotFound)?;
    let mut details: Details = Details::new();
    if let Some(mode) = changes.access_mode {
        details = details.text("access_mode", mode.as_str());
    }
    if let Some(active) = changes.active {
        details = details.flag("active", active);
    }
    if changes.credential_profile_id.is_some() {
        details = details.flag("credential_profile_changed", true);
    }
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::ConnectionUpdated,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Connection, connection_id)
        .context(ctx)
        .details(details),
    )
    .await?;
    tx.commit().await?;
    state.pools.invalidate_connection(connection_id);
    Ok(view(principal, &record))
}

/// Test a registered connection with its stored credential (one activity event).
pub async fn test_connection(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    connection_id: Uuid,
) -> Result<ServerInfo, ApiError> {
    let record: ConnectionRecord =
        resolve(state, principal, connection_id, Permission::ConnectionRead).await?;
    require_capability(&record, Capability::ConnectionTest)?;
    let started: Instant = Instant::now();
    let target: ConnectTarget = connect_target(state, &record)?;
    let outcome = state.postgres.test(&target).await;
    record_activity(
        state,
        principal,
        &[activity_event(
            &record,
            principal,
            ctx,
            ActivityCategory::ConnectionTested,
            connector_result(&outcome),
            started,
            None,
            state.clock.now(),
        )],
    )
    .await?;
    Ok(outcome?)
}

/// Pool and budget statistics (Organization Admin diagnostics; no connection details).
pub fn pool_stats(
    state: &AppState,
    principal: &Principal,
) -> Result<crate::connectors::pools::PoolStats, ApiError> {
    require_org_permission(principal, Permission::ConnectionManage)?;
    Ok(state.pools.stats())
}
