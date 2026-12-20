//! Server-side sessions.
//!
//! * 256-bit random token in an HttpOnly cookie; only its SHA-256 is stored.
//! * Absolute lifetime 120 minutes from successful password + TOTP; idle timeout 30 minutes.
//!   Both are enforced by the server on every request; client timers are not authoritative.
//! * At most three concurrent sessions per user; a fourth revokes the oldest.
//! * Each authenticated request costs two statements: a narrow token lookup, then one
//!   statement that touches the session and returns the user, allowlist and all grants.

use std::net::IpAddr;

use ipnet::IpNet;
use serde::Serialize;
use sqlx::{PgConnection, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    AuthUser, MAX_SESSIONS_PER_USER, SESSION_ABSOLUTE_TTL, SESSION_IDLE_TTL, UserStatus,
    parse_role, parse_status,
};
use crate::audit::{
    Details, NewSecurityEvent, Outcome, RequestContext, SecurityAction, TargetType, chain,
};
use crate::authorization::{Bundle, Grants, Principal, Scope, ScopeType};
use crate::db::{self, DbScope};
use crate::error::ApiError;
use crate::net::{allowlist_permits, canonical};
use crate::security::token::{OpaqueToken, hash_token, new_token};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct SessionUserView {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub role: crate::authorization::Role,
    pub organization_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct CurrentSessionView {
    pub session_id: Uuid,
    pub user: SessionUserView,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub idle_expires_at: OffsetDateTime,
    pub permissions: Vec<crate::authorization::Permission>,
}

/// A newly issued session. `token` and `csrf_token` go to the client once.
#[derive(Debug)]
pub struct IssuedSession {
    pub token: OpaqueToken,
    pub csrf_token: OpaqueToken,
    pub session_id: Uuid,
    pub expires_at: OffsetDateTime,
    pub idle_expires_at: OffsetDateTime,
}

/// An authenticated request's session.
#[derive(Debug, Clone)]
pub struct AuthenticatedSession {
    pub principal: Principal,
    pub csrf_hash: Vec<u8>,
    pub expires_at: OffsetDateTime,
    pub idle_expires_at: OffsetDateTime,
}

impl AuthenticatedSession {
    pub fn view(&self) -> CurrentSessionView {
        let p: &Principal = &self.principal;
        CurrentSessionView {
            session_id: p.session_id,
            user: SessionUserView {
                id: p.user_id,
                username: p.username.clone(),
                display_name: p.display_name.clone(),
                role: p.role,
                organization_id: p.organization_id,
            },
            expires_at: self.expires_at,
            idle_expires_at: self.idle_expires_at,
            permissions: p.own_scope_permissions().iter().collect(),
        }
    }
}

/// Create a session for `user` (already fully authenticated) inside the caller's tenant
/// transaction. Locks the user row so concurrent logins cannot exceed the session cap.
pub(crate) async fn create(
    conn: &mut PgConnection,
    user: &AuthUser,
    ctx: &RequestContext,
    now: OffsetDateTime,
    events: &mut Vec<NewSecurityEvent>,
) -> Result<IssuedSession, ApiError> {
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(user.id)
        .execute(&mut *conn)
        .await?;
    let token: OpaqueToken = new_token().map_err(|e| ApiError::Internal(e.to_string()))?;
    let csrf: OpaqueToken = new_token().map_err(|e| ApiError::Internal(e.to_string()))?;
    let session_id: Uuid = Uuid::now_v7();
    let expires_at: OffsetDateTime = now + SESSION_ABSOLUTE_TTL;
    sqlx::query(
        "INSERT INTO sessions (id, user_id, organization_id, token_hash, csrf_hash, source_ip, created_at, last_seen_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8)",
    )
    .bind(session_id)
    .bind(user.id)
    .bind(user.organization_id)
    .bind(token.hash.as_slice())
    .bind(csrf.hash.as_slice())
    .bind(canonical(ctx.source_ip))
    .bind(now)
    .bind(expires_at)
    .execute(&mut *conn)
    .await?;

    // Keep the newest MAX_SESSIONS_PER_USER live sessions; revoke the rest (set-based).
    let revoked: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE sessions SET revoked_at = $2, revoke_reason = 'session_limit' WHERE id IN ( \
           SELECT id FROM sessions WHERE user_id = $1 AND revoked_at IS NULL \
             AND expires_at > $2 AND last_seen_at > $2 - $3 \
           ORDER BY created_at DESC, id DESC OFFSET $4) RETURNING id",
    )
    .bind(user.id)
    .bind(now)
    .bind(SESSION_IDLE_TTL)
    .bind(MAX_SESSIONS_PER_USER)
    .fetch_all(&mut *conn)
    .await?;

    events.push(
        NewSecurityEvent::new(
            SecurityAction::SessionCreated,
            Outcome::Success,
            user.organization_id,
        )
        .actor(user.id)
        .target(TargetType::Session, session_id)
        .context(ctx),
    );
    for id in revoked {
        events.push(
            NewSecurityEvent::new(
                SecurityAction::SessionRevoked,
                Outcome::Success,
                user.organization_id,
            )
            .actor(user.id)
            .target(TargetType::Session, id)
            .context(ctx)
            .details(Details::new().text("reason", "session_limit")),
        );
    }
    Ok(IssuedSession {
        token,
        csrf_token: csrf,
        session_id,
        expires_at,
        idle_expires_at: now + SESSION_IDLE_TTL,
    })
}

/// Resolve a session token. Returns `Unauthenticated` for unknown, revoked, expired or
/// idle sessions (recording `session.expired` the first time expiry is observed) and
/// `IpNotAllowed` when the user's allowlist rejects the source address.
pub async fn authenticate(
    state: &AppState,
    token: &str,
    ctx: &RequestContext,
) -> Result<AuthenticatedSession, ApiError> {
    if token.is_empty() || token.len() > 128 {
        return Err(ApiError::Unauthenticated);
    }
    let token_hash: [u8; 32] = hash_token(token);
    let now: OffsetDateTime = state.clock.now();

    let mut tx = db::begin(&state.db, DbScope::anonymous()).await?;
    let found =
        sqlx::query("SELECT session_id, user_id, organization_id FROM auth_lookup_session($1)")
            .bind(token_hash.as_slice())
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    let Some(found) = found else {
        return Err(ApiError::Unauthenticated);
    };
    let session_id: Uuid = found.try_get("session_id")?;
    let user_id: Uuid = found.try_get("user_id")?;
    let organization_id: Option<Uuid> = found.try_get("organization_id")?;

    let mut tx = db::begin(&state.db, DbScope::tenant(user_id, organization_id)).await?;
    let row = sqlx::query(
        "WITH touched AS ( \
           UPDATE sessions SET last_seen_at = $2 \
           WHERE id = $1 AND revoked_at IS NULL AND expires_at > $2 AND last_seen_at > $2 - $3 \
           RETURNING user_id, csrf_hash, expires_at) \
         SELECT t.csrf_hash, t.expires_at, u.username, u.display_name, u.role, u.status, \
           coalesce((SELECT array_agg(a.network) FROM user_ip_allowlist a WHERE a.user_id = u.id), '{}') AS allowlist, \
           coalesce(g.bundles, '{}') AS bundles, coalesce(g.scope_types, '{}') AS scope_types, \
           coalesce(g.scope_ids, '{}') AS scope_ids \
         FROM touched t JOIN users u ON u.id = t.user_id \
         LEFT JOIN LATERAL ( \
           SELECT array_agg(x.bundle) AS bundles, array_agg(x.scope_type) AS scope_types, array_agg(x.scope_id) AS scope_ids \
           FROM (SELECT bundle, scope_type, scope_id FROM permission_grants WHERE user_id = u.id ORDER BY id LIMIT $4) x \
         ) g ON true",
    )
    .bind(session_id)
    .bind(now)
    .bind(SESSION_IDLE_TTL)
    .bind(i64::try_from(crate::authorization::MAX_GRANTS_PER_USER).unwrap_or(100))
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        // Not live: if it was still marked active, record why it ended (once).
        let reason: Option<String> = sqlx::query_scalar(
            "UPDATE sessions SET revoked_at = $2, \
               revoke_reason = CASE WHEN expires_at <= $2 THEN 'expired' ELSE 'idle_timeout' END \
             WHERE id = $1 AND revoked_at IS NULL RETURNING revoke_reason",
        )
        .bind(session_id)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(reason) = reason {
            chain::append(
                &mut tx,
                now,
                NewSecurityEvent::new(
                    SecurityAction::SessionExpired,
                    Outcome::Success,
                    organization_id,
                )
                .actor(user_id)
                .target(TargetType::Session, session_id)
                .context(ctx)
                .details(Details::new().text("reason", &reason)),
            )
            .await?;
        }
        tx.commit().await?;
        return Err(ApiError::Unauthenticated);
    };

    let status: String = row.try_get("status")?;
    if parse_status(&status)? != UserStatus::Active {
        tx.rollback().await?;
        return Err(ApiError::Unauthenticated);
    }
    let allowlist: Vec<IpNet> = row.try_get("allowlist")?;
    if !allowlist_permits(&allowlist, ctx.source_ip) {
        chain::append(
            &mut tx,
            now,
            NewSecurityEvent::new(SecurityAction::IpDenied, Outcome::Denied, organization_id)
                .actor(user_id)
                .target(TargetType::Session, session_id)
                .context(ctx)
                .details(Details::new().text("stage", "session")),
        )
        .await?;
        tx.commit().await?;
        return Err(ApiError::IpNotAllowed);
    }

    let bundles: Vec<String> = row.try_get("bundles")?;
    let scope_types: Vec<String> = row.try_get("scope_types")?;
    let scope_ids: Vec<Uuid> = row.try_get("scope_ids")?;
    let mut grant_rows: Vec<(Bundle, Scope)> = Vec::with_capacity(bundles.len());
    for ((bundle, kind), id) in bundles.iter().zip(&scope_types).zip(&scope_ids) {
        let bundle: Bundle = bundle
            .parse()
            .map_err(|_| ApiError::Internal("unknown bundle in database".into()))?;
        let kind: ScopeType = kind
            .parse()
            .map_err(|_| ApiError::Internal("unknown scope in database".into()))?;
        grant_rows.push((bundle, Scope { kind, id: *id }));
    }
    let role: String = row.try_get("role")?;
    let expires_at: OffsetDateTime = row.try_get("expires_at")?;
    let principal: Principal = Principal {
        user_id,
        session_id,
        organization_id,
        role: parse_role(&role)?,
        username: row.try_get("username")?,
        display_name: row.try_get("display_name")?,
        grants: Grants::from_rows(grant_rows),
    };
    let csrf_hash: Vec<u8> = row.try_get("csrf_hash")?;
    tx.commit().await?;

    Ok(AuthenticatedSession {
        principal,
        csrf_hash,
        expires_at,
        idle_expires_at: (now + SESSION_IDLE_TTL).min(expires_at),
    })
}

/// Revoke every live session of a user (suspension, revocation, TOTP reset) inside the
/// caller's organization-scoped transaction. Returns the revoked session ids.
pub(crate) async fn revoke_all_for_user(
    conn: &mut PgConnection,
    user_id: Uuid,
    reason: &'static str,
    now: OffsetDateTime,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "UPDATE sessions SET revoked_at = $3, revoke_reason = $2 \
         WHERE user_id = $1 AND revoked_at IS NULL RETURNING id",
    )
    .bind(user_id)
    .bind(reason)
    .bind(now)
    .fetch_all(conn)
    .await
}

#[derive(Debug, Serialize)]
pub struct SessionSummary {
    pub id: Uuid,
    pub source_ip: Option<IpAddr>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub current: bool,
}

pub async fn list_own(
    state: &AppState,
    principal: &Principal,
) -> Result<Vec<SessionSummary>, ApiError> {
    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, principal.organization_id),
    )
    .await?;
    let rows = sqlx::query(
        "SELECT id, source_ip, created_at, last_seen_at, expires_at FROM sessions \
         WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2 AND last_seen_at > $2 - $3 \
         ORDER BY created_at DESC LIMIT $4",
    )
    .bind(principal.user_id)
    .bind(now)
    .bind(SESSION_IDLE_TTL)
    .bind(MAX_SESSIONS_PER_USER)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut out: Vec<SessionSummary> = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.try_get("id")?;
        out.push(SessionSummary {
            id,
            source_ip: row.try_get("source_ip")?,
            created_at: row.try_get("created_at")?,
            last_seen_at: row.try_get("last_seen_at")?,
            expires_at: row.try_get("expires_at")?,
            current: id == principal.session_id,
        });
    }
    Ok(out)
}

/// Revoke one of the caller's own sessions (`logout` when it is the current one).
pub async fn revoke_own(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    session_id: Uuid,
) -> Result<(), ApiError> {
    let now: OffsetDateTime = state.clock.now();
    let reason: &'static str = if session_id == principal.session_id {
        "logout"
    } else {
        "revoked_by_user"
    };
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, principal.organization_id),
    )
    .await?;
    let revoked: Option<Uuid> = sqlx::query_scalar(
        "UPDATE sessions SET revoked_at = $3, revoke_reason = $4 \
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL RETURNING id",
    )
    .bind(session_id)
    .bind(principal.user_id)
    .bind(now)
    .bind(reason)
    .fetch_optional(&mut *tx)
    .await?;
    if revoked.is_none() {
        tx.rollback().await?;
        return Err(ApiError::NotFound);
    }
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::SessionRevoked,
            Outcome::Success,
            principal.organization_id,
        )
        .actor(principal.user_id)
        .target(TargetType::Session, session_id)
        .context(ctx)
        .details(Details::new().text("reason", reason)),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
