//! `/api/v1/platform/*` and `/api/v1/organization/*` handlers (translation only; all
//! authorization happens in the use cases).

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use super::auth::Items;
use super::extract::{Auth, Body, IdempotencyHeader, P, Q};
use crate::audit::activity::ActivityCategory;
use crate::audit::query::{
    self, ActivityEventView, Cursor, EventFilter, Page as AuditPage, SecurityEventView,
};
use crate::audit::{AuditReadScope, Outcome, PlatformAuditScope, SecurityAction};
use crate::authorization::{Bundle, Role, ScopeType};
use crate::error::{ApiError, FieldError};
use crate::identity::UserStatus;
use crate::organizations::access::{self, Grant, IpAllowlist, RequestedScope};
use crate::organizations::members::{self, InitialAccess, MemberCreated, NewMember};
use crate::organizations::platform::{
    self, InitialAdminCredential, NewOrganization, OrganizationCreated, OrganizationSummary,
    TemporaryCredential,
};
use crate::organizations::{IdempotencyKey, Member, Organization, Page, PageRequest};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageQuery {
    limit: Option<u32>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitialAdminInput {
    username: String,
    display_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateOrganizationRequest {
    slug: String,
    name: String,
    initial_admin: InitialAdminInput,
}

pub async fn create_organization(
    State(state): State<AppState>,
    auth: Auth,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<CreateOrganizationRequest>,
) -> Result<(StatusCode, Json<OrganizationCreated>), ApiError> {
    let key: IdempotencyKey = IdempotencyKey::parse(key.as_deref())?;
    let input = NewOrganization {
        slug: &req.slug,
        name: &req.name,
        admin_username: &req.initial_admin.username,
        admin_display_name: &req.initial_admin.display_name,
    };
    let created =
        platform::create_organization(&state, &auth.session.principal, &auth.ctx, &key, &input)
            .await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn list_organizations(
    State(state): State<AppState>,
    auth: Auth,
    Q(q): Q<PageQuery>,
) -> Result<Json<Page<OrganizationSummary>>, ApiError> {
    let page: PageRequest = PageRequest::parse(q.cursor.as_deref(), q.limit)?;
    platform::list_organizations(&state, &auth.session.principal, page)
        .await
        .map(Json)
}

pub async fn get_organization(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<OrganizationSummary>, ApiError> {
    platform::get_organization(&state, &auth.session.principal, id)
        .await
        .map(Json)
}

pub async fn list_organization_users(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
    Q(q): Q<PageQuery>,
) -> Result<Json<Page<Member>>, ApiError> {
    let page: PageRequest = PageRequest::parse(q.cursor.as_deref(), q.limit)?;
    platform::list_organization_users(&state, &auth.session.principal, id, page)
        .await
        .map(Json)
}

/// Super Admin recovery: new temporary password for a never-activated initial
/// Organization Admin while the organization has no active admin.
pub async fn reissue_initial_admin_credential(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<InitialAdminCredential>, ApiError> {
    platform::reissue_initial_admin_credential(&state, &auth.session.principal, &auth.ctx, id)
        .await
        .map(Json)
}

// ------------------------------------------------------------------ audit listing

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityEventQuery {
    organization_id: Option<Uuid>,
    action: Option<String>,
    outcome: Option<String>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityQuery {
    organization_id: Option<Uuid>,
    category: Option<String>,
    from: Option<String>,
    to: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

fn parse_time(
    field: &str,
    value: Option<&str>,
    problems: &mut Vec<FieldError>,
) -> Option<OffsetDateTime> {
    let value: &str = value?;
    match OffsetDateTime::parse(value, &Rfc3339) {
        Ok(t) => Some(t),
        Err(_) => {
            problems.push(FieldError::new(field, "must be an RFC 3339 date-time"));
            None
        }
    }
}

fn event_filter(
    organization: Option<Uuid>,
    from: Option<&str>,
    to: Option<&str>,
    limit: Option<u32>,
    cursor: Option<&str>,
    problems: &mut Vec<FieldError>,
) -> EventFilter {
    let limit: u32 = limit.unwrap_or(query::DEFAULT_PAGE_SIZE);
    if !(1..=query::MAX_PAGE_SIZE).contains(&limit) {
        problems.push(FieldError::new("limit", "must be between 1 and 100"));
    }
    let cursor: Option<Cursor> = cursor.and_then(|c| {
        let decoded: Option<Cursor> = Cursor::decode(c);
        if decoded.is_none() {
            problems.push(FieldError::new("cursor", "invalid cursor"));
        }
        decoded
    });
    EventFilter {
        organization,
        from: parse_time("from", from, problems),
        to: parse_time("to", to, problems),
        cursor,
        limit,
    }
}

async fn security_events(
    state: &AppState,
    scope: AuditReadScope,
    q: SecurityEventQuery,
) -> Result<AuditPage<SecurityEventView>, ApiError> {
    let mut problems: Vec<FieldError> = Vec::new();
    let action: Option<SecurityAction> = q.action.as_deref().and_then(|a| {
        let parsed = a.parse::<SecurityAction>().ok();
        if parsed.is_none() {
            problems.push(FieldError::new("action", "unknown action"));
        }
        parsed
    });
    let outcome: Option<Outcome> = q.outcome.as_deref().and_then(|o| {
        let parsed = o.parse::<Outcome>().ok();
        if parsed.is_none() {
            problems.push(FieldError::new("outcome", "unknown outcome"));
        }
        parsed
    });
    let filter = event_filter(
        q.organization_id,
        q.from.as_deref(),
        q.to.as_deref(),
        q.limit,
        q.cursor.as_deref(),
        &mut problems,
    );
    if !problems.is_empty() {
        return Err(ApiError::Validation(problems));
    }
    Ok(query::list_security_events(&state.db, scope, &filter, action, outcome).await?)
}

async fn activity_events(
    state: &AppState,
    scope: AuditReadScope,
    q: ActivityQuery,
) -> Result<AuditPage<ActivityEventView>, ApiError> {
    let mut problems: Vec<FieldError> = Vec::new();
    let category: Option<ActivityCategory> = q.category.as_deref().and_then(|c| {
        let parsed = c.parse::<ActivityCategory>().ok();
        if parsed.is_none() {
            problems.push(FieldError::new("category", "unknown category"));
        }
        parsed
    });
    let filter = event_filter(
        q.organization_id,
        q.from.as_deref(),
        q.to.as_deref(),
        q.limit,
        q.cursor.as_deref(),
        &mut problems,
    );
    if !problems.is_empty() {
        return Err(ApiError::Validation(problems));
    }
    Ok(query::list_activity_events(&state.db, scope, &filter, category).await?)
}

pub async fn platform_security_events(
    State(state): State<AppState>,
    auth: Auth,
    Q(q): Q<SecurityEventQuery>,
) -> Result<Json<AuditPage<SecurityEventView>>, ApiError> {
    let scope = AuditReadScope::Platform(PlatformAuditScope::authorize(&auth.session.principal)?);
    security_events(&state, scope, q).await.map(Json)
}

pub async fn platform_activity(
    State(state): State<AppState>,
    auth: Auth,
    Q(q): Q<ActivityQuery>,
) -> Result<Json<AuditPage<ActivityEventView>>, ApiError> {
    let scope = AuditReadScope::Platform(PlatformAuditScope::authorize(&auth.session.principal)?);
    activity_events(&state, scope, q).await.map(Json)
}

pub async fn organization_security_events(
    State(state): State<AppState>,
    auth: Auth,
    Q(mut q): Q<SecurityEventQuery>,
) -> Result<Json<AuditPage<SecurityEventView>>, ApiError> {
    let scope = AuditReadScope::own_organization(&auth.session.principal)?;
    // Not part of this endpoint's contract; the scope pins the organization anyway.
    if q.organization_id.take().is_some() {
        return Err(ApiError::validation(
            "organization_id",
            "not supported on this endpoint",
        ));
    }
    security_events(&state, scope, q).await.map(Json)
}

pub async fn organization_activity(
    State(state): State<AppState>,
    auth: Auth,
    Q(mut q): Q<ActivityQuery>,
) -> Result<Json<AuditPage<ActivityEventView>>, ApiError> {
    let scope = AuditReadScope::own_organization(&auth.session.principal)?;
    if q.organization_id.take().is_some() {
        return Err(ApiError::validation(
            "organization_id",
            "not supported on this endpoint",
        ));
    }
    activity_events(&state, scope, q).await.map(Json)
}

// ------------------------------------------------------------------ organization members

pub async fn own_organization(
    State(state): State<AppState>,
    auth: Auth,
) -> Result<Json<Organization>, ApiError> {
    members::get_own_organization(&state, &auth.session.principal)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberListQuery {
    status: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

pub async fn list_members(
    State(state): State<AppState>,
    auth: Auth,
    Q(q): Q<MemberListQuery>,
) -> Result<Json<Page<Member>>, ApiError> {
    let status: Option<UserStatus> = match q.status.as_deref() {
        Some(s) => Some(
            s.parse()
                .map_err(|_| ApiError::validation("status", "unknown status"))?,
        ),
        None => None,
    };
    let page: PageRequest = PageRequest::parse(q.cursor.as_deref(), q.limit)?;
    members::list_members(&state, &auth.session.principal, status, page)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateMemberRequest {
    username: String,
    display_name: String,
    role: String,
    initial_access: Option<String>,
}

pub async fn create_member(
    State(state): State<AppState>,
    auth: Auth,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<CreateMemberRequest>,
) -> Result<(StatusCode, Json<MemberCreated>), ApiError> {
    let key: IdempotencyKey = IdempotencyKey::parse(key.as_deref())?;
    let role: Role = match req.role.as_str() {
        "ORGANIZATION_ADMIN" => Role::OrganizationAdmin,
        "DEVELOPER" => Role::Developer,
        // PLATFORM_SUPER_ADMIN (or anything else) is never assignable here.
        _ => {
            return Err(ApiError::validation(
                "role",
                "must be ORGANIZATION_ADMIN or DEVELOPER",
            ));
        }
    };
    let initial_access: InitialAccess = match req.initial_access.as_deref() {
        None | Some("enabled") => InitialAccess::Enabled,
        Some("suspended") => InitialAccess::Suspended,
        Some(_) => {
            return Err(ApiError::validation(
                "initial_access",
                "must be enabled or suspended",
            ));
        }
    };
    let input = NewMember {
        username: &req.username,
        display_name: &req.display_name,
        role,
        initial_access,
    };
    let created =
        members::create_member(&state, &auth.session.principal, &auth.ctx, &key, &input).await?;
    Ok((StatusCode::CREATED, Json(created)))
}

pub async fn get_member(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<Member>, ApiError> {
    members::get_member(&state, &auth.session.principal, id)
        .await
        .map(Json)
}

pub async fn promote(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<Member>, ApiError> {
    members::promote(&state, &auth.session.principal, &auth.ctx, id)
        .await
        .map(Json)
}

pub async fn suspend(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<Member>, ApiError> {
    members::suspend(&state, &auth.session.principal, &auth.ctx, id)
        .await
        .map(Json)
}

pub async fn reinstate(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<Member>, ApiError> {
    members::reinstate(&state, &auth.session.principal, &auth.ctx, id)
        .await
        .map(Json)
}

pub async fn revoke(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<Member>, ApiError> {
    members::revoke(&state, &auth.session.principal, &auth.ctx, id)
        .await
        .map(Json)
}

pub async fn reissue_temporary_password(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<TemporaryCredential>, ApiError> {
    members::reissue_temporary_password(&state, &auth.session.principal, &auth.ctx, id)
        .await
        .map(Json)
}

pub async fn reset_totp(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<Member>, ApiError> {
    members::reset_totp(&state, &auth.session.principal, &auth.ctx, id)
        .await
        .map(Json)
}

pub async fn get_allowlist(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<IpAllowlist>, ApiError> {
    access::get_allowlist(&state, &auth.session.principal, id)
        .await
        .map(Json)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistRequest {
    entries: Vec<String>,
}

pub async fn replace_allowlist(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
    Body(req): Body<AllowlistRequest>,
) -> Result<Json<IpAllowlist>, ApiError> {
    access::replace_allowlist(&state, &auth.session.principal, &auth.ctx, id, &req.entries)
        .await
        .map(Json)
}

pub async fn list_grants(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
) -> Result<Json<Items<Grant>>, ApiError> {
    let items = access::list_grants(&state, &auth.session.principal, id).await?;
    Ok(Json(Items { items }))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantScopeInput {
    #[serde(rename = "type")]
    kind: String,
    id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGrantRequest {
    bundle: String,
    scope: GrantScopeInput,
}

pub async fn create_grant(
    State(state): State<AppState>,
    auth: Auth,
    P(id): P<Uuid>,
    IdempotencyHeader(key): IdempotencyHeader,
    Body(req): Body<CreateGrantRequest>,
) -> Result<(StatusCode, Json<Grant>), ApiError> {
    let key: IdempotencyKey = IdempotencyKey::parse(key.as_deref())?;
    let bundle: Bundle = req
        .bundle
        .parse()
        .map_err(|_| ApiError::validation("bundle", "unknown bundle"))?;
    let kind: ScopeType = req
        .scope
        .kind
        .parse()
        .map_err(|_| ApiError::validation("scope.type", "unknown scope type"))?;
    let scope = RequestedScope {
        kind,
        id: req.scope.id,
    };
    let grant = access::create_grant(
        &state,
        &auth.session.principal,
        &auth.ctx,
        &key,
        id,
        bundle,
        scope,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(grant)))
}

pub async fn revoke_grant(
    State(state): State<AppState>,
    auth: Auth,
    P((user_id, grant_id)): P<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    access::revoke_grant(
        &state,
        &auth.session.principal,
        &auth.ctx,
        user_id,
        grant_id,
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
