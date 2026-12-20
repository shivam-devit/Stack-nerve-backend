//! PLATFORM_SUPER_ADMIN use cases: create organizations (with the initial Organization Admin),
//! list and inspect organizations, and a strictly read-only view of an organization's users.
//! The Super Admin cannot change any organization member, grant or credential, with one
//! narrow exception: reissuing the temporary password of an organization's initial
//! Organization Admin while that organization has no active admin (nobody else can).

use std::collections::HashMap;

use serde::Serialize;
use sqlx::Row;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{
    IdempotencyKey, MEMBER_COLUMNS, Member, Organization, Page, PageRequest, fingerprint,
    idempotency_guard, idempotency_record, member_from_row, require_platform_permission,
    unique_conflict,
};
use crate::audit::{
    Details, NewSecurityEvent, Outcome, RequestContext, SecurityAction, TargetType, chain,
};
use crate::authorization::{Permission, Principal};
use crate::db::{self, DbScope};
use crate::error::{ApiError, FieldError};
use crate::identity::{
    TEMP_PASSWORD_TTL, UserStatus, consume_open_flows, normalize_username, validate_display_name,
};
use crate::security::token;
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct OrganizationSummary {
    #[serde(flatten)]
    pub organization: Organization,
    pub member_count: i64,
    pub active_admin_count: i64,
}

/// One-time credential. `Debug` is redacted; serialized only into the creating response.
#[derive(Serialize)]
pub struct TemporaryCredential {
    pub temporary_password: String,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

impl std::fmt::Debug for TemporaryCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TemporaryCredential([REDACTED])")
    }
}

#[derive(Debug, Serialize)]
pub struct OrganizationCreated {
    pub organization: Organization,
    pub initial_admin: Member,
    pub credential: TemporaryCredential,
}

#[derive(Debug, Serialize)]
pub struct InitialAdminCredential {
    pub member: Member,
    pub credential: TemporaryCredential,
}

#[derive(Debug)]
pub struct NewOrganization<'a> {
    pub slug: &'a str,
    pub name: &'a str,
    pub admin_username: &'a str,
    pub admin_display_name: &'a str,
}

fn validate_slug(slug: &str) -> Result<String, FieldError> {
    let mut chars = slug.chars();
    let ok: bool = (2..=63).contains(&slug.len())
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        Ok(slug.to_owned())
    } else {
        Err(FieldError::new(
            "slug",
            "2-63 characters: lowercase letters, digits and '-'; must not start with '-'",
        ))
    }
}

fn validate_org_name(name: &str) -> Result<String, FieldError> {
    let value: &str = name.trim();
    if (1..=200).contains(&value.chars().count()) && !value.chars().any(char::is_control) {
        Ok(value.to_owned())
    } else {
        Err(FieldError::new(
            "name",
            "must be 1-200 characters without control characters",
        ))
    }
}

/// Generate a temporary password and its hash (hashing happens outside any transaction).
pub(crate) async fn temporary_credential(
    state: &AppState,
) -> Result<(TemporaryCredential, String), ApiError> {
    let password: String =
        token::temporary_password().map_err(|e| ApiError::Internal(e.to_string()))?;
    let secret: secrecy::SecretString = secrecy::SecretString::from(password.clone());
    let hash: String = state
        .passwords
        .hash(&secret)
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let expires_at: OffsetDateTime = state.clock.now() + TEMP_PASSWORD_TTL;
    Ok((
        TemporaryCredential {
            temporary_password: password,
            expires_at,
        },
        hash,
    ))
}

pub async fn create_organization(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    input: &NewOrganization<'_>,
) -> Result<OrganizationCreated, ApiError> {
    require_platform_permission(principal, Permission::PlatformOrganizationCreate)?;
    let mut problems: Vec<FieldError> = Vec::new();
    let slug = validate_slug(input.slug).map_err(|e| problems.push(e)).ok();
    let name = validate_org_name(input.name)
        .map_err(|e| problems.push(e))
        .ok();
    let username = normalize_username(input.admin_username)
        .map_err(|e| problems.push(FieldError::new("initial_admin.username", &e.message)))
        .ok();
    let display_name =
        validate_display_name(input.admin_display_name, "initial_admin.display_name")
            .map_err(|e| problems.push(e))
            .ok();
    let (Some(slug), Some(name), Some(username), Some(display_name)) =
        (slug, name, username, display_name)
    else {
        return Err(ApiError::Validation(problems));
    };
    let request: [u8; 32] = fingerprint(&[
        b"create_organization",
        slug.as_bytes(),
        name.as_bytes(),
        username.as_bytes(),
        display_name.as_bytes(),
    ]);
    let (credential, hash) = temporary_credential(state).await?;
    let now: OffsetDateTime = state.clock.now();
    let organization_id: Uuid = Uuid::now_v7();
    let admin_id: Uuid = Uuid::now_v7();

    let mut tx = db::begin(
        &state.db,
        DbScope::platform_registry(principal.user_id, Some(organization_id)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    sqlx::query("INSERT INTO organizations (id, slug, name, created_at, created_by) VALUES ($1, $2, $3, $4, $5)")
        .bind(organization_id)
        .bind(&slug)
        .bind(&name)
        .bind(now)
        .bind(principal.user_id)
        .execute(&mut *tx)
        .await
        .map_err(unique_conflict)?;
    chain::create_stream(&mut tx, organization_id).await?;
    let admin_row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO users (id, organization_id, username, display_name, role, status, temp_password_hash, \
           temp_password_expires_at, created_at, created_by, updated_at) \
         VALUES ($1, $2, $3, $4, 'ORGANIZATION_ADMIN', 'pending_activation', $5, $6, $7, $8, $7) RETURNING {MEMBER_COLUMNS}"
    )))
    .bind(admin_id)
    .bind(organization_id)
    .bind(&username)
    .bind(&display_name)
    .bind(&hash)
    .bind(credential.expires_at)
    .bind(now)
    .bind(principal.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(unique_conflict)?;
    let initial_admin: Member = member_from_row(&admin_row)?;
    chain::append_all(
        &mut tx,
        now,
        &[
            NewSecurityEvent::new(
                SecurityAction::OrganizationCreated,
                Outcome::Success,
                Some(organization_id),
            )
            .actor(principal.user_id)
            .target(TargetType::Organization, organization_id)
            .context(ctx)
            .details(Details::new().text("slug", &slug)),
            NewSecurityEvent::new(
                SecurityAction::UserCreated,
                Outcome::Success,
                Some(organization_id),
            )
            .actor(principal.user_id)
            .target(TargetType::User, admin_id)
            .context(ctx)
            .details(
                Details::new()
                    .text("role", "ORGANIZATION_ADMIN")
                    .text("initial_access", "enabled"),
            ),
        ],
    )
    .await?;
    idempotency_record(
        &mut tx,
        principal.user_id,
        key,
        &request,
        organization_id,
        now,
    )
    .await?;
    tx.commit().await?;
    Ok(OrganizationCreated {
        organization: Organization {
            id: organization_id,
            slug,
            name,
            created_at: now,
        },
        initial_admin,
        credential,
    })
}

fn organization_from_row(row: &sqlx::postgres::PgRow) -> Result<Organization, sqlx::Error> {
    Ok(Organization {
        id: row.try_get("id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        created_at: row.try_get("created_at")?,
    })
}

/// Organizations, newest first, with member counts from one aggregate call (no N+1).
pub async fn list_organizations(
    state: &AppState,
    principal: &Principal,
    page: PageRequest,
) -> Result<Page<OrganizationSummary>, ApiError> {
    require_platform_permission(principal, Permission::PlatformOrganizationRead)?;
    let (after_at, after_id) = page.after();
    let mut tx = db::begin(
        &state.db,
        DbScope::platform_registry(principal.user_id, None),
    )
    .await?;
    let rows = sqlx::query(
        "SELECT id, slug, name, created_at FROM organizations \
         WHERE ($1::timestamptz IS NULL OR (created_at, id) < ($1, $2)) \
         ORDER BY created_at DESC, id DESC LIMIT $3",
    )
    .bind(after_at)
    .bind(after_id)
    .bind(page.fetch_limit())
    .fetch_all(&mut *tx)
    .await?;
    let mut organizations: Vec<Organization> = Vec::with_capacity(rows.len());
    for row in &rows {
        organizations.push(organization_from_row(row)?);
    }
    let ids: Vec<Uuid> = organizations.iter().map(|o| o.id).collect();
    let counts: HashMap<Uuid, (i64, i64)> = sqlx::query_as::<_, (Uuid, i64, i64)>(
        "SELECT organization_id, member_count, active_admin_count FROM platform_member_counts($1)",
    )
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|(id, members, admins)| (id, (members, admins)))
    .collect();
    tx.commit().await?;
    let items: Vec<OrganizationSummary> = organizations
        .into_iter()
        .map(|organization| {
            let (member_count, active_admin_count) =
                counts.get(&organization.id).copied().unwrap_or((0, 0));
            OrganizationSummary {
                organization,
                member_count,
                active_admin_count,
            }
        })
        .collect();
    Ok(page.finish(items, |s| (s.organization.created_at, s.organization.id)))
}

pub async fn get_organization(
    state: &AppState,
    principal: &Principal,
    organization_id: Uuid,
) -> Result<OrganizationSummary, ApiError> {
    require_platform_permission(principal, Permission::PlatformOrganizationRead)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::platform_registry(principal.user_id, None),
    )
    .await?;
    let row = sqlx::query("SELECT id, slug, name, created_at FROM organizations WHERE id = $1")
        .bind(organization_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(ApiError::NotFound)?;
    let counts: Option<(i64, i64)> = sqlx::query_as(
        "SELECT member_count, active_admin_count FROM platform_member_counts(ARRAY[$1]::uuid[])",
    )
    .bind(organization_id)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let (member_count, active_admin_count) = counts.unwrap_or((0, 0));
    Ok(OrganizationSummary {
        organization: organization_from_row(&row)?,
        member_count,
        active_admin_count,
    })
}

/// Read-only member list of any organization. Runs in a READ ONLY transaction scoped to that
/// organization, so no write is possible even by mistake.
pub async fn list_organization_users(
    state: &AppState,
    principal: &Principal,
    organization_id: Uuid,
    page: PageRequest,
) -> Result<Page<Member>, ApiError> {
    require_platform_permission(principal, Permission::PlatformOrganizationRead)?;
    let (after_at, after_id) = page.after();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization_id),
    )
    .await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM organizations WHERE id = $1)")
            .bind(organization_id)
            .fetch_one(&mut *tx)
            .await?;
    if !exists {
        tx.rollback().await?;
        return Err(ApiError::NotFound);
    }
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {MEMBER_COLUMNS} FROM users WHERE organization_id = $1 \
           AND ($2::timestamptz IS NULL OR (created_at, id) > ($2, $3)) \
         ORDER BY created_at, id LIMIT $4"
    )))
    .bind(organization_id)
    .bind(after_at)
    .bind(after_id)
    .bind(page.fetch_limit())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut items: Vec<Member> = Vec::with_capacity(rows.len());
    for row in &rows {
        items.push(member_from_row(row)?);
    }
    Ok(page.finish(items, |m| (m.created_at, m.id)))
}

/// Recovery for an organization whose initial Organization Admin never activated (lost or
/// expired temporary password). Allowed only while the organization has **no** active
/// Organization Admin; otherwise its own admins handle reissues. The target is the
/// never-activated Organization Admin; the previous temporary password and any open
/// onboarding flow stop working. Audited in the organization's stream.
pub async fn reissue_initial_admin_credential(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    organization_id: Uuid,
) -> Result<InitialAdminCredential, ApiError> {
    require_platform_permission(principal, Permission::PlatformOrganizationCreate)?;
    // Hash outside the transaction (Argon2id is slow by design).
    let (credential, hash) = temporary_credential(state).await?;
    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::platform_registry(principal.user_id, Some(organization_id)),
    )
    .await?;
    // Serializes with member administration in that organization (same row lock).
    let exists: Option<i32> =
        sqlx::query_scalar("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(organization_id)
            .fetch_optional(&mut *tx)
            .await?;
    if exists.is_none() {
        tx.rollback().await?;
        return Err(ApiError::NotFound);
    }
    let active_admins: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM users WHERE organization_id = $1 \
           AND role = 'ORGANIZATION_ADMIN' AND status = 'active'",
    )
    .bind(organization_id)
    .fetch_one(&mut *tx)
    .await?;
    if active_admins > 0 {
        tx.rollback().await?;
        return Err(ApiError::conflict(
            "organization_has_active_admin",
            "This organization has an active Organization Admin, who manages its members",
        ));
    }
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {MEMBER_COLUMNS} FROM users WHERE organization_id = $1 \
           AND role = 'ORGANIZATION_ADMIN' AND status = 'pending_activation' AND activated_at IS NULL \
         ORDER BY created_at, id LIMIT 1 FOR UPDATE"
    )))
    .bind(organization_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(row) = row else {
        tx.rollback().await?;
        return Err(ApiError::conflict(
            "member_not_eligible",
            "There is no never-activated Organization Admin to reissue a password for",
        ));
    };
    let member: Member = member_from_row(&row)?;
    debug_assert_eq!(member.status, UserStatus::PendingActivation);
    sqlx::query(
        "UPDATE users SET temp_password_hash = $2, temp_password_expires_at = $3, updated_at = $4 WHERE id = $1",
    )
    .bind(member.id)
    .bind(&hash)
    .bind(credential.expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    consume_open_flows(&mut tx, member.id, now).await?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::UserTemporaryPasswordReissued,
            Outcome::Success,
            Some(organization_id),
        )
        .actor(principal.user_id)
        .target(TargetType::User, member.id)
        .context(ctx)
        .details(Details::new().text("reason", "initial_admin_not_activated")),
    )
    .await?;
    tx.commit().await?;
    Ok(InitialAdminCredential { member, credential })
}
