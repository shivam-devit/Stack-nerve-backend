//! Fixed permission-bundle grants and per-user IP allowlists (Organization Admin).

use std::collections::HashSet;

use ipnet::IpNet;
use serde::Serialize;
use sqlx::Row;
use time::OffsetDateTime;
use uuid::Uuid;

use super::members::lock_member;
use super::{
    IdempotencyKey, fingerprint, idempotency_guard, idempotency_record, require_org_permission,
    unique_conflict,
};
use crate::audit::{
    Details, NewSecurityEvent, Outcome, RequestContext, SecurityAction, TargetType, chain,
};
use crate::authorization::{Bundle, MAX_GRANTS_PER_USER, Permission, Principal, ScopeType};
use crate::db::{self, DbScope};
use crate::error::{ApiError, FieldError};
use crate::identity::UserStatus;
use crate::net::{MAX_ALLOWLIST_ENTRIES, allowlist_permits, parse_network};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct GrantScopeView {
    #[serde(rename = "type")]
    pub kind: ScopeType,
    pub id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct Grant {
    pub id: Uuid,
    pub user_id: Uuid,
    pub bundle: Bundle,
    pub scope: GrantScopeView,
    pub permissions: Vec<Permission>,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub created_by: Uuid,
}

fn grant_from_row(row: &sqlx::postgres::PgRow) -> Result<Grant, ApiError> {
    let bundle: String = row.try_get("bundle")?;
    let bundle: Bundle = bundle
        .parse()
        .map_err(|_| ApiError::Internal("unknown bundle".into()))?;
    let kind: String = row.try_get("scope_type")?;
    let kind: ScopeType = kind
        .parse()
        .map_err(|_| ApiError::Internal("unknown scope".into()))?;
    Ok(Grant {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        bundle,
        scope: GrantScopeView {
            kind,
            id: row.try_get("scope_id")?,
        },
        permissions: bundle.permissions().iter().collect(),
        created_at: row.try_get("created_at")?,
        created_by: row.try_get("created_by")?,
    })
}

const GRANT_COLUMNS: &str = "id, user_id, bundle, scope_type, scope_id, created_at, created_by";

pub async fn list_grants(
    state: &AppState,
    principal: &Principal,
    user_id: Uuid,
) -> Result<Vec<Grant>, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationPermissionsManage)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND organization_id = $2)",
    )
    .bind(user_id)
    .bind(organization)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        tx.rollback().await?;
        return Err(ApiError::NotFound);
    }
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {GRANT_COLUMNS} FROM permission_grants WHERE organization_id = $1 AND user_id = $2 \
         ORDER BY created_at, id LIMIT $3"
    )))
    .bind(organization)
    .bind(user_id)
    .bind(i64::try_from(MAX_GRANTS_PER_USER).unwrap_or(100))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.iter().map(grant_from_row).collect()
}

/// Requested scope. Organization scope may omit the id; other scopes name a project,
/// environment or registered connection of the caller's organization.
#[derive(Debug, Clone, Copy)]
pub struct RequestedScope {
    pub kind: ScopeType,
    pub id: Option<Uuid>,
}

pub async fn create_grant(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    user_id: Uuid,
    bundle: Bundle,
    scope: RequestedScope,
) -> Result<Grant, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationPermissionsManage)?;
    let scope_id: Uuid = match scope.kind {
        ScopeType::Organization => {
            if scope.id.is_some_and(|id| id != organization) {
                return Err(ApiError::validation(
                    "scope.id",
                    "must be omitted or equal the caller's organization",
                ));
            }
            organization
        }
        _ => scope
            .id
            .ok_or_else(|| ApiError::validation("scope.id", "required for this scope type"))?,
    };
    let request: [u8; 32] = fingerprint(&[
        b"create_grant",
        user_id.as_bytes(),
        bundle.as_str().as_bytes(),
        scope.kind.as_str().as_bytes(),
        scope_id.as_bytes(),
    ]);
    let now: OffsetDateTime = state.clock.now();
    let grant_id: Uuid = Uuid::now_v7();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    let target = lock_member(&mut tx, organization, user_id).await?;
    if target.status == UserStatus::Revoked {
        return Err(ApiError::conflict(
            "member_not_eligible",
            "Member is not eligible for this action",
        ));
    }
    if scope.kind != ScopeType::Organization {
        // The scope must exist in this organization (RLS and the explicit filter both apply).
        let table: &str = match scope.kind {
            ScopeType::Project => "projects",
            ScopeType::Environment => "environments",
            _ => "database_connections",
        };
        let exists: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT 1 FROM {table} WHERE id = $1 AND organization_id = $2)"
        )))
        .bind(scope_id)
        .bind(organization)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(ApiError::validation(
                "scope.id",
                "no such resource in this organization",
            ));
        }
    }
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM permission_grants WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
    if count >= i64::try_from(MAX_GRANTS_PER_USER).unwrap_or(100) {
        return Err(ApiError::validation(
            "bundle",
            "grant limit per member reached",
        ));
    }
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO permission_grants (id, organization_id, user_id, bundle, scope_type, scope_id, created_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {GRANT_COLUMNS}"
    )))
    .bind(grant_id)
    .bind(organization)
    .bind(user_id)
    .bind(bundle.as_str())
    .bind(scope.kind.as_str())
    .bind(scope_id)
    .bind(now)
    .bind(principal.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(unique_conflict)?;
    let grant: Grant = grant_from_row(&row)?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::PermissionGranted,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Grant, grant_id)
        .context(ctx)
        .details(
            Details::new()
                .text("bundle", bundle.as_str())
                .text("scope_type", scope.kind.as_str())
                .text("scope_id", &scope_id.to_string())
                .text("user_id", &user_id.to_string()),
        ),
    )
    .await?;
    idempotency_record(&mut tx, principal.user_id, key, &request, grant_id, now).await?;
    tx.commit().await?;
    Ok(grant)
}

pub async fn revoke_grant(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    user_id: Uuid,
    grant_id: Uuid,
) -> Result<(), ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationPermissionsManage)?;
    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    let removed: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM permission_grants WHERE id = $1 AND user_id = $2 AND organization_id = $3 \
         RETURNING bundle, scope_type",
    )
    .bind(grant_id)
    .bind(user_id)
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((bundle, scope_type)) = removed else {
        tx.rollback().await?;
        return Err(ApiError::NotFound);
    };
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::PermissionRevoked,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Grant, grant_id)
        .context(ctx)
        .details(
            Details::new()
                .text("bundle", &bundle)
                .text("scope_type", &scope_type)
                .text("user_id", &user_id.to_string()),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct IpAllowlist {
    pub entries: Vec<String>,
}

pub async fn get_allowlist(
    state: &AppState,
    principal: &Principal,
    user_id: Uuid,
) -> Result<IpAllowlist, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationUsersManage)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let row: Option<(Vec<IpNet>,)> = sqlx::query_as(
        "SELECT coalesce((SELECT array_agg(a.network ORDER BY a.network) FROM user_ip_allowlist a \
           WHERE a.user_id = u.id AND a.organization_id = $2), '{}') \
         FROM users u WHERE u.id = $1 AND u.organization_id = $2",
    )
    .bind(user_id)
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let (networks,) = row.ok_or(ApiError::NotFound)?;
    Ok(IpAllowlist {
        entries: networks.iter().map(ToString::to_string).collect(),
    })
}

/// Replace a member's allowlist. An admin cannot lock out its own current address.
pub async fn replace_allowlist(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    user_id: Uuid,
    entries: &[String],
) -> Result<IpAllowlist, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationUsersManage)?;
    if entries.len() > MAX_ALLOWLIST_ENTRIES {
        return Err(ApiError::validation("entries", "at most 32 entries"));
    }
    let mut problems: Vec<FieldError> = Vec::new();
    let mut seen: HashSet<IpNet> = HashSet::with_capacity(entries.len());
    let mut networks: Vec<IpNet> = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        match (entry.len() <= 64).then(|| parse_network(entry)).flatten() {
            Some(net) => {
                if seen.insert(net) {
                    networks.push(net);
                }
            }
            None => problems.push(FieldError::new(
                &format!("entries[{index}]"),
                "not an IP address or CIDR range",
            )),
        }
    }
    if !problems.is_empty() {
        return Err(ApiError::Validation(problems));
    }
    if user_id == principal.user_id && !allowlist_permits(&networks, ctx.source_ip) {
        return Err(ApiError::validation(
            "entries",
            "would block your current source address",
        ));
    }
    networks.sort();
    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    lock_member(&mut tx, organization, user_id).await?;
    let previous: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM user_ip_allowlist WHERE user_id = $1 AND organization_id = $2",
    )
    .bind(user_id)
    .bind(organization)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM user_ip_allowlist WHERE user_id = $1 AND organization_id = $2")
        .bind(user_id)
        .bind(organization)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO user_ip_allowlist (organization_id, user_id, network, created_at, created_by) \
         SELECT $1, $2, n, $4, $5 FROM UNNEST($3::cidr[]) AS n",
    )
    .bind(organization)
    .bind(user_id)
    .bind(&networks)
    .bind(now)
    .bind(principal.user_id)
    .execute(&mut *tx)
    .await?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::IpAllowlistChanged,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::User, user_id)
        .context(ctx)
        .details(
            Details::new()
                .int("previous_entries", previous)
                .int("entries", i64::try_from(networks.len()).unwrap_or(0)),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(IpAllowlist {
        entries: networks.iter().map(ToString::to_string).collect(),
    })
}
