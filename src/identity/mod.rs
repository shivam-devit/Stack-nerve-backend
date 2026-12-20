//! Identity and authentication: users' credential lifecycle, TOTP, sessions, throttling and
//! the one-time Super Admin bootstrap.

pub mod bootstrap;
pub mod enrollment;
pub mod login;
pub mod session;
pub mod throttle;

use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::Serialize;
use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::authorization::Role;
use crate::error::{ApiError, FieldError};
use crate::security::token::{OpaqueToken, new_token};

/// Temporary passwords are single-use and expire after this period.
pub const TEMP_PASSWORD_TTL: Duration = Duration::hours(24);
/// Window to complete the TOTP step after a successful password step.
pub const LOGIN_FLOW_TTL: Duration = Duration::minutes(5);
/// Window to complete TOTP enrollment (and the permanent password) after the password step.
pub const ENROLLMENT_FLOW_TTL: Duration = Duration::minutes(15);
/// Failed code attempts allowed per flow before it is invalidated.
pub const MAX_FLOW_ATTEMPTS: i32 = 5;
/// Absolute session lifetime, measured from successful password + TOTP authentication.
pub const SESSION_ABSOLUTE_TTL: Duration = Duration::minutes(120);
/// Idle timeout: a session unused for this long is rejected.
pub const SESSION_IDLE_TTL: Duration = Duration::minutes(30);
/// Maximum concurrent sessions per user; creating another revokes the oldest.
pub const MAX_SESSIONS_PER_USER: i64 = 3;
pub const RECOVERY_CODE_COUNT: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    PendingActivation,
    Active,
    Suspended,
    Revoked,
}

impl UserStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingActivation => "pending_activation",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
        }
    }
}

impl FromStr for UserStatus {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, ()> {
        match value {
            "pending_activation" => Ok(Self::PendingActivation),
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "revoked" => Ok(Self::Revoked),
            _ => Err(()),
        }
    }
}

/// Normalize and validate a username: lowercase, `^[a-z][a-z0-9._-]{2,63}$`.
pub fn normalize_username(input: &str) -> Result<String, FieldError> {
    let value: String = input.trim().to_lowercase();
    let mut chars = value.chars();
    let valid: bool = (3..=64).contains(&value.len())
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'));
    if valid {
        Ok(value)
    } else {
        Err(FieldError::new(
            "username",
            "must be 3-64 characters: a letter, then letters, digits, '.', '_' or '-'",
        ))
    }
}

pub fn validate_display_name(input: &str, field: &str) -> Result<String, FieldError> {
    let value: &str = input.trim();
    let chars: usize = value.chars().count();
    if (1..=100).contains(&chars) && !value.chars().any(char::is_control) {
        Ok(value.to_owned())
    } else {
        Err(FieldError::new(
            field,
            "must be 1-100 characters without control characters",
        ))
    }
}

pub(crate) fn parse_role(value: &str) -> Result<Role, ApiError> {
    value
        .parse::<Role>()
        .map_err(|_| ApiError::Internal("unknown role in database".into()))
}

pub(crate) fn parse_status(value: &str) -> Result<UserStatus, ApiError> {
    value
        .parse::<UserStatus>()
        .map_err(|_| ApiError::Internal("unknown status in database".into()))
}

/// Credential-relevant user state, loaded inside a tenant-scoped transaction.
#[derive(Debug)]
pub(crate) struct AuthUser {
    pub id: Uuid,
    pub organization_id: Option<Uuid>,
    pub username: String,
    pub status: UserStatus,
    pub password_hash: Option<String>,
    pub temp_password_hash: Option<String>,
    pub temp_password_expires_at: Option<OffsetDateTime>,
    pub totp_secret_ciphertext: Option<Vec<u8>>,
    pub totp_secret_nonce: Option<Vec<u8>>,
    pub totp_key_version: Option<i16>,
    pub totp_enrolled_at: Option<OffsetDateTime>,
    pub allowlist: Vec<IpNet>,
}

impl AuthUser {
    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        crate::net::allowlist_permits(&self.allowlist, ip)
    }
}

pub(crate) async fn load_auth_user(
    conn: &mut PgConnection,
    user_id: Uuid,
    lock: bool,
) -> Result<Option<AuthUser>, ApiError> {
    let sql: &'static str = if lock {
        "SELECT u.id, u.organization_id, u.username, u.status, u.password_hash, \
           u.temp_password_hash, u.temp_password_expires_at, u.totp_secret_ciphertext, u.totp_secret_nonce, \
           u.totp_key_version, u.totp_enrolled_at, \
           coalesce((SELECT array_agg(a.network) FROM user_ip_allowlist a WHERE a.user_id = u.id), '{}') AS allowlist \
         FROM users u WHERE u.id = $1 FOR UPDATE OF u"
    } else {
        "SELECT u.id, u.organization_id, u.username, u.status, u.password_hash, \
           u.temp_password_hash, u.temp_password_expires_at, u.totp_secret_ciphertext, u.totp_secret_nonce, \
           u.totp_key_version, u.totp_enrolled_at, \
           coalesce((SELECT array_agg(a.network) FROM user_ip_allowlist a WHERE a.user_id = u.id), '{}') AS allowlist \
         FROM users u WHERE u.id = $1"
    };
    let Some(row) = sqlx::query(sql).bind(user_id).fetch_optional(conn).await? else {
        return Ok(None);
    };
    let status: String = row.try_get("status")?;
    Ok(Some(AuthUser {
        id: row.try_get("id")?,
        organization_id: row.try_get("organization_id")?,
        username: row.try_get("username")?,
        status: parse_status(&status)?,
        password_hash: row.try_get("password_hash")?,
        temp_password_hash: row.try_get("temp_password_hash")?,
        temp_password_expires_at: row.try_get("temp_password_expires_at")?,
        totp_secret_ciphertext: row.try_get("totp_secret_ciphertext")?,
        totp_secret_nonce: row.try_get("totp_secret_nonce")?,
        totp_key_version: row.try_get("totp_key_version")?,
        totp_enrolled_at: row.try_get("totp_enrolled_at")?,
        allowlist: row.try_get("allowlist")?,
    }))
}

/// Purpose of a short-lived authentication flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowPurpose {
    LoginMfa,
    Onboarding,
    MfaEnrollment,
}

impl FlowPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LoginMfa => "login_mfa",
            Self::Onboarding => "onboarding",
            Self::MfaEnrollment => "mfa_enrollment",
        }
    }

    fn ttl(self) -> Duration {
        match self {
            Self::LoginMfa => LOGIN_FLOW_TTL,
            Self::Onboarding | Self::MfaEnrollment => ENROLLMENT_FLOW_TTL,
        }
    }
}

impl FromStr for FlowPurpose {
    type Err = ();
    fn from_str(value: &str) -> Result<Self, ()> {
        match value {
            "login_mfa" => Ok(Self::LoginMfa),
            "onboarding" => Ok(Self::Onboarding),
            "mfa_enrollment" => Ok(Self::MfaEnrollment),
            _ => Err(()),
        }
    }
}

pub(crate) struct NewFlow {
    pub token: OpaqueToken,
    pub expires_at: OffsetDateTime,
}

/// Start a flow, invalidating any other unfinished flow of the user (only one at a time).
pub(crate) async fn create_flow(
    conn: &mut PgConnection,
    user: &AuthUser,
    purpose: FlowPurpose,
    source_ip: IpAddr,
    now: OffsetDateTime,
) -> Result<NewFlow, ApiError> {
    sqlx::query(
        "UPDATE auth_flows SET consumed_at = $2 WHERE user_id = $1 AND consumed_at IS NULL",
    )
    .bind(user.id)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    let token: OpaqueToken = new_token().map_err(|e| ApiError::Internal(e.to_string()))?;
    let expires_at: OffsetDateTime = now + purpose.ttl();
    sqlx::query(
        "INSERT INTO auth_flows (id, user_id, organization_id, purpose, token_hash, source_ip, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(Uuid::now_v7())
    .bind(user.id)
    .bind(user.organization_id)
    .bind(purpose.as_str())
    .bind(token.hash.as_slice())
    .bind(crate::net::canonical(source_ip))
    .bind(now)
    .bind(expires_at)
    .execute(&mut *conn)
    .await?;
    Ok(NewFlow { token, expires_at })
}

/// Invalidate every open flow of a user (credential reset, suspension).
pub(crate) async fn consume_open_flows(
    conn: &mut PgConnection,
    user_id: Uuid,
    now: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE auth_flows SET consumed_at = $2 WHERE user_id = $1 AND consumed_at IS NULL",
    )
    .bind(user_id)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Identifiers of a flow resolved from its bearer token (pre-authentication lookup).
#[derive(Debug, Clone, Copy)]
pub(crate) struct FlowRef {
    pub flow_id: Uuid,
    pub user_id: Uuid,
    pub organization_id: Option<Uuid>,
}

pub(crate) async fn lookup_flow(pool: &sqlx::PgPool, token: &str) -> Result<FlowRef, ApiError> {
    if token.is_empty() || token.len() > 128 {
        return Err(ApiError::InvalidCredentials);
    }
    let hash: [u8; 32] = crate::security::token::hash_token(token);
    let mut tx = crate::db::begin(pool, crate::db::DbScope::anonymous()).await?;
    let row = sqlx::query("SELECT flow_id, user_id, organization_id FROM auth_lookup_flow($1)")
        .bind(hash.as_slice())
        .fetch_optional(&mut *tx)
        .await?;
    tx.commit().await?;
    let row = row.ok_or(ApiError::InvalidCredentials)?;
    Ok(FlowRef {
        flow_id: row.try_get("flow_id")?,
        user_id: row.try_get("user_id")?,
        organization_id: row.try_get("organization_id")?,
    })
}

/// A live flow row, locked for the rest of the transaction.
#[derive(Debug)]
pub(crate) struct Flow {
    pub id: Uuid,
    pub purpose: FlowPurpose,
    pub pending_totp_ciphertext: Option<Vec<u8>>,
    pub pending_totp_nonce: Option<Vec<u8>>,
    pub pending_recovery_hashes: Option<Vec<Vec<u8>>>,
    pub totp_verified_step: Option<i64>,
    pub failed_attempts: i32,
}

/// Lock a flow and check it is live and of an accepted purpose. Anything else is reported
/// as generic invalid credentials.
pub(crate) async fn lock_flow(
    conn: &mut PgConnection,
    flow: &FlowRef,
    accepted: &[FlowPurpose],
    now: OffsetDateTime,
) -> Result<Flow, ApiError> {
    let row = sqlx::query(
        "SELECT id, purpose, pending_totp_ciphertext, pending_totp_nonce, pending_recovery_hashes, \
           totp_verified_step, failed_attempts \
         FROM auth_flows WHERE id = $1 AND user_id = $2 AND consumed_at IS NULL AND expires_at > $3 \
           AND failed_attempts < $4 FOR UPDATE",
    )
    .bind(flow.flow_id)
    .bind(flow.user_id)
    .bind(now)
    .bind(MAX_FLOW_ATTEMPTS)
    .fetch_optional(conn)
    .await?
    .ok_or(ApiError::InvalidCredentials)?;
    let purpose: String = row.try_get("purpose")?;
    let purpose: FlowPurpose = purpose
        .parse()
        .map_err(|_| ApiError::Internal("unknown flow purpose".into()))?;
    if !accepted.contains(&purpose) {
        return Err(ApiError::InvalidCredentials);
    }
    Ok(Flow {
        id: row.try_get("id")?,
        purpose,
        pending_totp_ciphertext: row.try_get("pending_totp_ciphertext")?,
        pending_totp_nonce: row.try_get("pending_totp_nonce")?,
        pending_recovery_hashes: row.try_get("pending_recovery_hashes")?,
        totp_verified_step: row.try_get("totp_verified_step")?,
        failed_attempts: row.try_get("failed_attempts")?,
    })
}

/// Count a failed code attempt; the flow is invalidated when the limit is reached.
pub(crate) async fn record_flow_failure(
    conn: &mut PgConnection,
    flow: &Flow,
    now: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE auth_flows SET failed_attempts = failed_attempts + 1, \
           consumed_at = CASE WHEN failed_attempts + 1 >= $2 THEN $3 ELSE consumed_at END \
         WHERE id = $1",
    )
    .bind(flow.id)
    .bind(MAX_FLOW_ATTEMPTS)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

pub(crate) async fn consume_flow(
    conn: &mut PgConnection,
    flow_id: Uuid,
    now: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE auth_flows SET consumed_at = $2 WHERE id = $1")
        .bind(flow_id)
        .bind(now)
        .execute(conn)
        .await?;
    Ok(())
}

/// Associated data binding an encrypted TOTP secret to its user.
pub(crate) fn totp_aad(user_id: Uuid) -> Vec<u8> {
    let mut aad: Vec<u8> = b"stacknerve.totp.v1:".to_vec();
    aad.extend_from_slice(user_id.as_bytes());
    aad
}

/// Recovery codes have 50 bits of entropy and are stored as a user-bound SHA-256 hash.
pub(crate) fn recovery_hash(user_id: Uuid, code: &str) -> [u8; 32] {
    let normalized: String = crate::security::token::normalize_recovery_code(code);
    let mut input: Vec<u8> = b"stacknerve.recovery.v1:".to_vec();
    input.extend_from_slice(user_id.as_bytes());
    input.extend_from_slice(normalized.as_bytes());
    crate::security::token::sha256(&input)
}

/// Replace a user's recovery codes with the given hashes (set-based).
pub(crate) async fn replace_recovery_codes(
    conn: &mut PgConnection,
    user: &AuthUser,
    hashes: &[Vec<u8>],
    now: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user.id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO recovery_codes (user_id, organization_id, code_hash, created_at) \
         SELECT $1, $2, h, $4 FROM UNNEST($3::bytea[]) AS h",
    )
    .bind(user.id)
    .bind(user.organization_id)
    .bind(hashes)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Event builder for the user's own stream (organization, or platform for the Super Admin).
pub(crate) fn user_event(
    user: &AuthUser,
    action: crate::audit::SecurityAction,
    outcome: crate::audit::Outcome,
    ctx: &crate::audit::RequestContext,
) -> crate::audit::NewSecurityEvent {
    crate::audit::NewSecurityEvent::new(action, outcome, user.organization_id)
        .actor(user.id)
        .target(crate::audit::TargetType::User, user.id)
        .context(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rules() {
        assert_eq!(normalize_username("  Dev.One ").unwrap(), "dev.one");
        assert!(normalize_username("ab").is_err());
        assert!(normalize_username("1abc").is_err());
        assert!(normalize_username("abc def").is_err());
        assert!(normalize_username(&"a".repeat(65)).is_err());
        assert!(normalize_username("a_b-c.9").is_ok());
    }

    #[test]
    fn display_name_rules() {
        assert_eq!(
            validate_display_name(" Ada ", "display_name").unwrap(),
            "Ada"
        );
        assert!(validate_display_name("", "display_name").is_err());
        assert!(validate_display_name("a\nb", "display_name").is_err());
    }
}
