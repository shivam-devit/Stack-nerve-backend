//! Organization administration: the Super Admin's organization registry (platform) and an
//! Organization Admin's management of its own members, permission grants and IP allowlists.
//!
//! Authorization is enforced here, in the use cases, from the session principal; HTTP
//! handlers only translate. Every organization-owned query carries an explicit organization
//! filter in addition to row-level security.

pub mod access;
pub mod members;
pub mod platform;

use serde::Serialize;
use sqlx::PgConnection;
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::query::Cursor;
use crate::authorization::{Permission, Principal, ResourcePath, Role};
use crate::error::ApiError;
use crate::identity::{UserStatus, parse_role, parse_status};
use crate::security::token::sha256;

pub const DEFAULT_PAGE_SIZE: u32 = 50;
pub const MAX_PAGE_SIZE: u32 = 100;

#[derive(Debug, Serialize)]
pub struct Organization {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// Member view: identity and lifecycle state only (never credential material).
#[derive(Debug, Serialize)]
pub struct Member {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub role: Role,
    pub status: UserStatus,
    pub mfa_enrolled: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub activated_at: Option<OffsetDateTime>,
}

pub(crate) const MEMBER_COLUMNS: &str = "id, username, display_name, role, status, totp_enrolled_at IS NOT NULL AS mfa_enrolled, created_at, activated_at";

pub(crate) fn member_from_row(row: &PgRow) -> Result<Member, ApiError> {
    let role: String = row.try_get("role")?;
    let status: String = row.try_get("status")?;
    Ok(Member {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        display_name: row.try_get("display_name")?,
        role: parse_role(&role)?,
        status: parse_status(&status)?,
        mfa_enrolled: row.try_get("mfa_enrolled")?,
        created_at: row.try_get("created_at")?,
        activated_at: row.try_get("activated_at")?,
    })
}

#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// Validated paging input.
#[derive(Debug, Clone, Copy)]
pub struct PageRequest {
    pub cursor: Option<Cursor>,
    pub limit: u32,
}

impl PageRequest {
    pub fn parse(cursor: Option<&str>, limit: Option<u32>) -> Result<Self, ApiError> {
        let limit: u32 = limit.unwrap_or(DEFAULT_PAGE_SIZE);
        if !(1..=MAX_PAGE_SIZE).contains(&limit) {
            return Err(ApiError::validation("limit", "must be between 1 and 100"));
        }
        let cursor: Option<Cursor> = match cursor {
            Some(raw) => Some(
                Cursor::decode(raw)
                    .ok_or_else(|| ApiError::validation("cursor", "invalid cursor"))?,
            ),
            None => None,
        };
        Ok(Self { cursor, limit })
    }

    pub(crate) fn fetch_limit(self) -> i64 {
        i64::from(self.limit) + 1
    }

    pub(crate) fn after(self) -> (Option<OffsetDateTime>, Option<Uuid>) {
        match self.cursor {
            Some(cursor) => (cursor.timestamp(), Some(cursor.id)),
            None => (None, None),
        }
    }

    /// Trim the over-fetched row and derive the next cursor from `(created_at, id)`.
    pub(crate) fn finish<T>(
        self,
        mut items: Vec<T>,
        key: impl Fn(&T) -> (OffsetDateTime, Uuid),
    ) -> Page<T> {
        let limit: usize = usize::try_from(self.limit).unwrap_or(usize::MAX);
        let next_cursor: Option<String> = if items.len() > limit {
            items.truncate(limit);
            items.last().map(|item| {
                let (at, id) = key(item);
                Cursor {
                    occurred_at_micros: crate::audit::chain::micros(at),
                    id,
                }
                .encode()
            })
        } else {
            None
        };
        Page { items, next_cursor }
    }
}

/// The caller's organization, if the principal holds `permission` there.
pub(crate) fn require_org_permission(
    principal: &Principal,
    permission: Permission,
) -> Result<Uuid, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    if principal.allows(permission, &ResourcePath::organization(organization)) {
        Ok(organization)
    } else {
        Err(ApiError::Forbidden)
    }
}

pub(crate) fn require_platform_permission(
    principal: &Principal,
    permission: Permission,
) -> Result<(), ApiError> {
    if principal.has_platform_permission(permission) {
        Ok(())
    } else {
        Err(ApiError::Forbidden)
    }
}

/// Validated `Idempotency-Key` header value.
#[derive(Debug, Clone)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    pub fn parse(value: Option<&str>) -> Result<Self, ApiError> {
        match value {
            Some(v)
                if (8..=128).contains(&v.len())
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                Ok(Self(v.to_owned()))
            }
            _ => Err(ApiError::IdempotencyKeyRequired),
        }
    }
}

/// Fingerprint of an operation and its significant inputs (length-prefixed, unambiguous).
pub(crate) fn fingerprint(parts: &[&[u8]]) -> [u8; 32] {
    let mut buf: Vec<u8> = Vec::new();
    for part in parts {
        buf.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        buf.extend_from_slice(part);
    }
    sha256(&buf)
}

/// Serialize requests with the same key (transaction-scoped advisory lock) and reject replays.
pub(crate) async fn idempotency_guard(
    conn: &mut PgConnection,
    actor: Uuid,
    key: &IdempotencyKey,
    request: &[u8; 32],
) -> Result<(), ApiError> {
    let lock: [u8; 32] = fingerprint(&[b"idempotency", actor.as_bytes(), key.0.as_bytes()]);
    let lock_key: i64 = i64::from_be_bytes([
        lock[0], lock[1], lock[2], lock[3], lock[4], lock[5], lock[6], lock[7],
    ]);
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *conn)
        .await?;
    let existing: Option<(Vec<u8>, Uuid)> = sqlx::query_as(
        "SELECT request_fingerprint, resource_id FROM idempotency_keys WHERE actor_id = $1 AND idempotency_key = $2",
    )
    .bind(actor)
    .bind(&key.0)
    .fetch_optional(conn)
    .await?;
    match existing {
        Some((stored, resource_id)) if stored.as_slice() == request.as_slice() => {
            Err(ApiError::IdempotentReplay { resource_id })
        }
        Some(_) => Err(ApiError::IdempotencyKeyReused),
        None => Ok(()),
    }
}

pub(crate) async fn idempotency_record(
    conn: &mut PgConnection,
    actor: Uuid,
    key: &IdempotencyKey,
    request: &[u8; 32],
    resource_id: Uuid,
    now: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO idempotency_keys (actor_id, idempotency_key, request_fingerprint, resource_id, created_at) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(actor)
    .bind(&key.0)
    .bind(request.as_slice())
    .bind(resource_id)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Map unique violations to stable conflict codes.
pub(crate) fn unique_conflict(error: sqlx::Error) -> ApiError {
    match crate::db::constraint(&error) {
        Some("users_username_key") => {
            ApiError::conflict("username_taken", "Username already taken")
        }
        Some("organizations_slug_key") => ApiError::conflict(
            "organization_slug_taken",
            "Organization identifier already taken",
        ),
        Some("permission_grants_unique") => {
            ApiError::conflict("grant_exists", "Grant already exists")
        }
        _ => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idempotency_key_format() {
        assert!(IdempotencyKey::parse(Some("abcd-1234_XY")).is_ok());
        assert!(IdempotencyKey::parse(Some("short")).is_err());
        assert!(IdempotencyKey::parse(Some("has space 123")).is_err());
        assert!(IdempotencyKey::parse(Some(&"a".repeat(129))).is_err());
        assert!(IdempotencyKey::parse(None).is_err());
    }

    #[test]
    fn fingerprint_is_unambiguous() {
        assert_ne!(fingerprint(&[b"ab", b"c"]), fingerprint(&[b"a", b"bc"]));
    }

    #[test]
    fn page_request_bounds() {
        assert!(PageRequest::parse(None, Some(0)).is_err());
        assert!(PageRequest::parse(None, Some(101)).is_err());
        assert!(PageRequest::parse(Some("garbage!"), None).is_err());
        assert_eq!(PageRequest::parse(None, None).unwrap().limit, 50);
    }
}
