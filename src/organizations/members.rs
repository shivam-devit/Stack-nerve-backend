//! ORGANIZATION_ADMIN use cases on members of its own organization.
//!
//! Every mutation locks the organization row first (per-organization serialization, no global
//! lock), so the "last active Organization Admin" invariant cannot be broken by concurrent
//! requests, and writes its audit record in the same transaction.

use serde::Serialize;
use sqlx::{PgConnection, Postgres, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::platform::{TemporaryCredential, temporary_credential};
use super::{
    IdempotencyKey, MEMBER_COLUMNS, Member, Organization, Page, PageRequest, fingerprint,
    idempotency_guard, idempotency_record, member_from_row, require_org_permission,
    unique_conflict,
};
use crate::audit::{
    Details, NewSecurityEvent, Outcome, RequestContext, SecurityAction, TargetType, chain,
};
use crate::authorization::{Permission, Principal, Role};
use crate::db::{self, DbScope};
use crate::error::{ApiError, FieldError};
use crate::identity::{
    UserStatus, consume_open_flows, normalize_username, session, validate_display_name,
};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct MemberCreated {
    pub member: Member,
    pub credential: TemporaryCredential,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitialAccess {
    Enabled,
    Suspended,
}

#[derive(Debug)]
pub struct NewMember<'a> {
    pub username: &'a str,
    pub display_name: &'a str,
    pub role: Role,
    pub initial_access: InitialAccess,
}

fn not_eligible() -> ApiError {
    ApiError::conflict(
        "member_not_eligible",
        "Member is not eligible for this action",
    )
}

fn sql(text: String) -> sqlx::AssertSqlSafe<String> {
    sqlx::AssertSqlSafe(text)
}

/// Begin an organization-scoped transaction and lock the organization row.
async fn begin_admin(
    state: &AppState,
    principal: &Principal,
    organization: Uuid,
) -> Result<Transaction<'static, Postgres>, ApiError> {
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(organization)
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Lock a member of `organization`; absent or other-organization ids are `NotFound` (IDOR safe).
pub(crate) async fn lock_member(
    conn: &mut PgConnection,
    organization: Uuid,
    user_id: Uuid,
) -> Result<Member, ApiError> {
    let row = sqlx::query(sql(format!(
        "SELECT {MEMBER_COLUMNS} FROM users WHERE id = $1 AND organization_id = $2 FOR UPDATE"
    )))
    .bind(user_id)
    .bind(organization)
    .fetch_optional(conn)
    .await?
    .ok_or(ApiError::NotFound)?;
    member_from_row(&row)
}

async fn update_status(
    conn: &mut PgConnection,
    user_id: Uuid,
    status: UserStatus,
    now: OffsetDateTime,
) -> Result<Member, ApiError> {
    let row = sqlx::query(sql(format!(
        "UPDATE users SET status = $2, updated_at = $3, \
           temp_password_hash = CASE WHEN $2 = 'revoked' THEN NULL ELSE temp_password_hash END, \
           temp_password_expires_at = CASE WHEN $2 = 'revoked' THEN NULL ELSE temp_password_expires_at END \
         WHERE id = $1 RETURNING {MEMBER_COLUMNS}"
    )))
    .bind(user_id)
    .bind(status.as_str())
    .bind(now)
    .fetch_one(conn)
    .await?;
    member_from_row(&row)
}

/// Fails with `last_organization_admin` if removing `target` would leave no active admin.
async fn ensure_not_last_admin(
    conn: &mut PgConnection,
    organization: Uuid,
    target: &Member,
) -> Result<(), ApiError> {
    if target.role != Role::OrganizationAdmin || target.status != UserStatus::Active {
        return Ok(());
    }
    let others: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM users WHERE organization_id = $1 AND role = 'ORGANIZATION_ADMIN' \
           AND status = 'active' AND id <> $2",
    )
    .bind(organization)
    .bind(target.id)
    .fetch_one(conn)
    .await?;
    if others == 0 {
        return Err(ApiError::conflict(
            "last_organization_admin",
            "The last active Organization Admin cannot be suspended or revoked",
        ));
    }
    Ok(())
}

fn member_event(
    principal: &Principal,
    organization: Uuid,
    action: SecurityAction,
    target: Uuid,
    ctx: &RequestContext,
) -> NewSecurityEvent {
    NewSecurityEvent::new(action, Outcome::Success, Some(organization))
        .actor(principal.user_id)
        .target(TargetType::User, target)
        .context(ctx)
}

pub async fn get_own_organization(
    state: &AppState,
    principal: &Principal,
) -> Result<Organization, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let row: Option<(Uuid, String, String, OffsetDateTime)> =
        sqlx::query_as("SELECT id, slug, name, created_at FROM organizations WHERE id = $1")
            .bind(organization)
            .fetch_optional(&mut *tx)
            .await?;
    tx.commit().await?;
    let (id, slug, name, created_at) = row.ok_or(ApiError::NotFound)?;
    Ok(Organization {
        id,
        slug,
        name,
        created_at,
    })
}

pub async fn list_members(
    state: &AppState,
    principal: &Principal,
    status: Option<UserStatus>,
    page: PageRequest,
) -> Result<Page<Member>, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::OrganizationUsersRead)?;
    let (after_at, after_id) = page.after();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let rows = sqlx::query(sql(format!(
        "SELECT {MEMBER_COLUMNS} FROM users WHERE organization_id = $1 \
           AND ($2::text IS NULL OR status = $2) \
           AND ($3::timestamptz IS NULL OR (created_at, id) > ($3, $4)) \
         ORDER BY created_at, id LIMIT $5"
    )))
    .bind(organization)
    .bind(status.map(UserStatus::as_str))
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

pub async fn get_member(
    state: &AppState,
    principal: &Principal,
    user_id: Uuid,
) -> Result<Member, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::OrganizationUsersRead)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let row = sqlx::query(sql(format!(
        "SELECT {MEMBER_COLUMNS} FROM users WHERE id = $1 AND organization_id = $2"
    )))
    .bind(user_id)
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    member_from_row(&row.ok_or(ApiError::NotFound)?)
}

pub async fn create_member(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    input: &NewMember<'_>,
) -> Result<MemberCreated, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationUsersManage)?;
    match input.role {
        Role::PlatformSuperAdmin => return Err(ApiError::Forbidden),
        Role::OrganizationAdmin => {
            require_org_permission(principal, Permission::OrganizationAdminPromote)?;
        }
        Role::Developer => {}
    }
    let mut problems: Vec<FieldError> = Vec::new();
    let username = normalize_username(input.username)
        .map_err(|e| problems.push(e))
        .ok();
    let display_name = validate_display_name(input.display_name, "display_name")
        .map_err(|e| problems.push(e))
        .ok();
    let (Some(username), Some(display_name)) = (username, display_name) else {
        return Err(ApiError::Validation(problems));
    };
    let (status, access): (UserStatus, &str) = match input.initial_access {
        InitialAccess::Enabled => (UserStatus::PendingActivation, "enabled"),
        InitialAccess::Suspended => (UserStatus::Suspended, "suspended"),
    };
    let request: [u8; 32] = fingerprint(&[
        b"create_member",
        organization.as_bytes(),
        username.as_bytes(),
        display_name.as_bytes(),
        input.role.as_str().as_bytes(),
        access.as_bytes(),
    ]);
    let (credential, hash) = temporary_credential(state).await?;
    let now: OffsetDateTime = state.clock.now();
    let user_id: Uuid = Uuid::now_v7();

    let mut tx = begin_admin(state, principal, organization).await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    let row = sqlx::query(sql(format!(
        "INSERT INTO users (id, organization_id, username, display_name, role, status, temp_password_hash, \
           temp_password_expires_at, created_at, created_by, updated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $9) RETURNING {MEMBER_COLUMNS}"
    )))
    .bind(user_id)
    .bind(organization)
    .bind(&username)
    .bind(&display_name)
    .bind(input.role.as_str())
    .bind(status.as_str())
    .bind(&hash)
    .bind(credential.expires_at)
    .bind(now)
    .bind(principal.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(unique_conflict)?;
    let member: Member = member_from_row(&row)?;
    chain::append(
        &mut tx,
        now,
        member_event(
            principal,
            organization,
            SecurityAction::UserCreated,
            user_id,
            ctx,
        )
        .details(
            Details::new()
                .text("role", input.role.as_str())
                .text("initial_access", access),
        ),
    )
    .await?;
    idempotency_record(&mut tx, principal.user_id, key, &request, user_id, now).await?;
    tx.commit().await?;
    Ok(MemberCreated { member, credential })
}

pub async fn promote(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    user_id: Uuid,
) -> Result<Member, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationAdminPromote)?;
    let now: OffsetDateTime = state.clock.now();
    let mut tx = begin_admin(state, principal, organization).await?;
    let target: Member = lock_member(&mut tx, organization, user_id).await?;
    if target.role != Role::Developer
        || !matches!(
            target.status,
            UserStatus::Active | UserStatus::PendingActivation
        )
    {
        return Err(not_eligible());
    }
    let row = sqlx::query(sql(format!(
        "UPDATE users SET role = 'ORGANIZATION_ADMIN', updated_at = $2 WHERE id = $1 RETURNING {MEMBER_COLUMNS}"
    )))
    .bind(user_id)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    let member: Member = member_from_row(&row)?;
    chain::append(
        &mut tx,
        now,
        member_event(
            principal,
            organization,
            SecurityAction::OrganizationAdminPromoted,
            user_id,
            ctx,
        )
        .details(
            Details::new()
                .text("from_role", "DEVELOPER")
                .text("to_role", "ORGANIZATION_ADMIN"),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(member)
}

/// Suspend or revoke: last-admin guard, then revoke sessions and open flows immediately.
async fn deactivate(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    user_id: Uuid,
    revoke: bool,
) -> Result<Member, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationUsersManage)?;
    let now: OffsetDateTime = state.clock.now();
    let mut tx = begin_admin(state, principal, organization).await?;
    let target: Member = lock_member(&mut tx, organization, user_id).await?;
    let eligible: bool = if revoke {
        target.status != UserStatus::Revoked
    } else {
        matches!(
            target.status,
            UserStatus::Active | UserStatus::PendingActivation
        )
    };
    if !eligible {
        return Err(not_eligible());
    }
    ensure_not_last_admin(&mut tx, organization, &target).await?;
    let (status, action, reason) = if revoke {
        (
            UserStatus::Revoked,
            SecurityAction::UserRevoked,
            "user_revoked",
        )
    } else {
        (
            UserStatus::Suspended,
            SecurityAction::UserSuspended,
            "user_suspended",
        )
    };
    let member: Member = update_status(&mut tx, user_id, status, now).await?;
    let sessions: Vec<Uuid> = session::revoke_all_for_user(&mut tx, user_id, reason, now).await?;
    consume_open_flows(&mut tx, user_id, now).await?;
    let mut events: Vec<NewSecurityEvent> = vec![
        member_event(principal, organization, action, user_id, ctx)
            .details(Details::new().text("previous_status", target.status.as_str())),
    ];
    for session_id in sessions {
        events.push(
            NewSecurityEvent::new(
                SecurityAction::SessionRevoked,
                Outcome::Success,
                Some(organization),
            )
            .actor(principal.user_id)
            .target(TargetType::Session, session_id)
            .context(ctx)
            .details(Details::new().text("reason", reason)),
        );
    }
    chain::append_all(&mut tx, now, &events).await?;
    tx.commit().await?;
    Ok(member)
}

pub async fn suspend(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    user_id: Uuid,
) -> Result<Member, ApiError> {
    deactivate(state, principal, ctx, user_id, false).await
}

pub async fn revoke(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    user_id: Uuid,
) -> Result<Member, ApiError> {
    deactivate(state, principal, ctx, user_id, true).await
}

/// Suspended -> active (if it was ever activated) or pending_activation.
pub async fn reinstate(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    user_id: Uuid,
) -> Result<Member, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationUsersManage)?;
    let now: OffsetDateTime = state.clock.now();
    let mut tx = begin_admin(state, principal, organization).await?;
    let target: Member = lock_member(&mut tx, organization, user_id).await?;
    if target.status != UserStatus::Suspended {
        return Err(not_eligible());
    }
    let status: UserStatus = if target.activated_at.is_some() {
        UserStatus::Active
    } else {
        UserStatus::PendingActivation
    };
    let member: Member = update_status(&mut tx, user_id, status, now).await?;
    chain::append(
        &mut tx,
        now,
        member_event(
            principal,
            organization,
            SecurityAction::UserReinstated,
            user_id,
            ctx,
        )
        .details(Details::new().text("status", status.as_str())),
    )
    .await?;
    tx.commit().await?;
    Ok(member)
}

/// New single-use temporary password for a member that has never been activated.
pub async fn reissue_temporary_password(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    user_id: Uuid,
) -> Result<TemporaryCredential, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationUsersManage)?;
    let (credential, hash) = temporary_credential(state).await?;
    let now: OffsetDateTime = state.clock.now();
    let mut tx = begin_admin(state, principal, organization).await?;
    let target: Member = lock_member(&mut tx, organization, user_id).await?;
    if target.status != UserStatus::PendingActivation || target.activated_at.is_some() {
        return Err(not_eligible());
    }
    sqlx::query(
        "UPDATE users SET temp_password_hash = $2, temp_password_expires_at = $3, updated_at = $4 WHERE id = $1",
    )
    .bind(user_id)
    .bind(&hash)
    .bind(credential.expires_at)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    consume_open_flows(&mut tx, user_id, now).await?;
    chain::append(
        &mut tx,
        now,
        member_event(
            principal,
            organization,
            SecurityAction::UserTemporaryPasswordReissued,
            user_id,
            ctx,
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(credential)
}

/// Administrator-assisted TOTP reset for another active member: clears the authenticator and
/// recovery codes and revokes sessions; the next login requires re-enrollment.
pub async fn reset_totp(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    user_id: Uuid,
) -> Result<Member, ApiError> {
    let organization: Uuid =
        require_org_permission(principal, Permission::OrganizationUsersManage)?;
    if user_id == principal.user_id {
        return Err(not_eligible());
    }
    let now: OffsetDateTime = state.clock.now();
    let mut tx = begin_admin(state, principal, organization).await?;
    let target: Member = lock_member(&mut tx, organization, user_id).await?;
    if target.status != UserStatus::Active || !target.mfa_enrolled {
        return Err(not_eligible());
    }
    let row = sqlx::query(sql(format!(
        "UPDATE users SET totp_secret_ciphertext = NULL, totp_secret_nonce = NULL, totp_key_version = NULL, \
           totp_enrolled_at = NULL, updated_at = $2 WHERE id = $1 RETURNING {MEMBER_COLUMNS}"
    )))
    .bind(user_id)
    .bind(now)
    .fetch_one(&mut *tx)
    .await?;
    let member: Member = member_from_row(&row)?;
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    let sessions: Vec<Uuid> =
        session::revoke_all_for_user(&mut tx, user_id, "totp_reset", now).await?;
    consume_open_flows(&mut tx, user_id, now).await?;
    let mut events: Vec<NewSecurityEvent> = vec![member_event(
        principal,
        organization,
        SecurityAction::UserTotpReset,
        user_id,
        ctx,
    )];
    for session_id in sessions {
        events.push(
            NewSecurityEvent::new(
                SecurityAction::SessionRevoked,
                Outcome::Success,
                Some(organization),
            )
            .actor(principal.user_id)
            .target(TargetType::Session, session_id)
            .context(ctx)
            .details(Details::new().text("reason", "totp_reset")),
        );
    }
    chain::append_all(&mut tx, now, &events).await?;
    tx.commit().await?;
    Ok(member)
}
