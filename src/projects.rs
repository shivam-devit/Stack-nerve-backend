//! Projects and environments of an organization (Organization Admin manages; members read).

use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::audit::{
    Details, NewSecurityEvent, Outcome, RequestContext, SecurityAction, TargetType, chain,
};
use crate::authorization::{Permission, Principal};
use crate::db::{self, DbScope};
use crate::error::ApiError;
use crate::organizations::{
    IdempotencyKey, fingerprint, idempotency_guard, idempotency_record, require_org_permission,
};
use crate::state::AppState;

pub const MAX_PROJECTS: i64 = 500;
pub const MAX_ENVIRONMENTS_PER_PROJECT: i64 = 50;

#[derive(Debug, Serialize)]
pub struct Project {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
pub struct Environment {
    pub id: Uuid,
    pub project_id: Uuid,
    pub slug: String,
    pub name: String,
    pub is_production: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

fn project(row: &PgRow) -> Result<Project, ApiError> {
    Ok(Project {
        id: row.try_get("id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        created_at: row.try_get("created_at")?,
    })
}

fn environment(row: &PgRow) -> Result<Environment, ApiError> {
    Ok(Environment {
        id: row.try_get("id")?,
        project_id: row.try_get("project_id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        is_production: row.try_get("is_production")?,
        created_at: row.try_get("created_at")?,
    })
}

pub(crate) fn valid_slug(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    (2..=63).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub(crate) fn valid_name(value: &str) -> bool {
    let n: usize = value.trim().chars().count();
    (1..=200).contains(&n) && !value.chars().any(char::is_control)
}

fn member_org(principal: &Principal) -> Result<Uuid, ApiError> {
    principal.organization_id.ok_or(ApiError::Forbidden)
}

fn conflict(error: sqlx::Error) -> ApiError {
    match db::constraint(&error) {
        Some("projects_org_slug_key") => {
            ApiError::conflict("project_slug_taken", "Project identifier already taken")
        }
        Some("environments_project_slug_key") => ApiError::conflict(
            "environment_slug_taken",
            "Environment identifier already taken in this project",
        ),
        _ => error.into(),
    }
}

pub async fn create_project(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    slug: &str,
    name: &str,
) -> Result<Project, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    let mut errors = Vec::new();
    if !valid_slug(slug) {
        errors.push(crate::error::FieldError::new(
            "slug",
            "2-63 characters: a-z, 0-9 and '-', starting with a letter or digit",
        ));
    }
    if !valid_name(name) {
        errors.push(crate::error::FieldError::new("name", "1-200 characters"));
    }
    if !errors.is_empty() {
        return Err(ApiError::Validation(errors));
    }
    let request: [u8; 32] =
        fingerprint(&[b"create_project", slug.as_bytes(), name.trim().as_bytes()]);
    let now: OffsetDateTime = state.clock.now();
    let id: Uuid = Uuid::now_v7();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM projects WHERE organization_id = $1")
        .bind(organization)
        .fetch_one(&mut *tx)
        .await?;
    if count >= MAX_PROJECTS {
        return Err(ApiError::validation("slug", "project limit reached"));
    }
    let row = sqlx::query(
        "INSERT INTO projects (id, organization_id, slug, name, created_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, slug, name, created_at",
    )
    .bind(id)
    .bind(organization)
    .bind(slug)
    .bind(name.trim())
    .bind(now)
    .bind(principal.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(conflict)?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::ProjectCreated,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Project, id)
        .context(ctx)
        .details(Details::new().text("slug", slug)),
    )
    .await?;
    idempotency_record(&mut tx, principal.user_id, key, &request, id, now).await?;
    tx.commit().await?;
    project(&row)
}

pub async fn list_projects(
    state: &AppState,
    principal: &Principal,
) -> Result<Vec<Project>, ApiError> {
    let organization: Uuid = member_org(principal)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let rows = sqlx::query(
        "SELECT id, slug, name, created_at FROM projects WHERE organization_id = $1 ORDER BY slug LIMIT $2",
    )
    .bind(organization)
    .bind(MAX_PROJECTS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.iter().map(project).collect()
}

#[allow(clippy::too_many_arguments)]
pub async fn create_environment(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    project_id: Uuid,
    slug: &str,
    name: &str,
    is_production: bool,
) -> Result<Environment, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    let mut errors = Vec::new();
    if !valid_slug(slug) {
        errors.push(crate::error::FieldError::new(
            "slug",
            "2-63 characters: a-z, 0-9 and '-', starting with a letter or digit",
        ));
    }
    if !valid_name(name) {
        errors.push(crate::error::FieldError::new("name", "1-200 characters"));
    }
    if !errors.is_empty() {
        return Err(ApiError::Validation(errors));
    }
    let request: [u8; 32] = fingerprint(&[
        b"create_environment",
        project_id.as_bytes(),
        slug.as_bytes(),
        name.trim().as_bytes(),
        &[u8::from(is_production)],
    ]);
    let now: OffsetDateTime = state.clock.now();
    let id: Uuid = Uuid::now_v7();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    let count: Option<i64> = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM environments e WHERE e.project_id = p.id) FROM projects p \
         WHERE p.id = $1 AND p.organization_id = $2 FOR UPDATE",
    )
    .bind(project_id)
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    match count {
        None => return Err(ApiError::NotFound),
        Some(n) if n >= MAX_ENVIRONMENTS_PER_PROJECT => {
            return Err(ApiError::validation("slug", "environment limit reached"));
        }
        Some(_) => {}
    }
    let row = sqlx::query(
        "INSERT INTO environments (id, organization_id, project_id, slug, name, is_production, created_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id, project_id, slug, name, is_production, created_at",
    )
    .bind(id)
    .bind(organization)
    .bind(project_id)
    .bind(slug)
    .bind(name.trim())
    .bind(is_production)
    .bind(now)
    .bind(principal.user_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(conflict)?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::EnvironmentCreated,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Environment, id)
        .context(ctx)
        .details(
            Details::new()
                .text("slug", slug)
                .text("project_id", &project_id.to_string())
                .flag("is_production", is_production),
        ),
    )
    .await?;
    idempotency_record(&mut tx, principal.user_id, key, &request, id, now).await?;
    tx.commit().await?;
    environment(&row)
}

pub async fn list_environments(
    state: &AppState,
    principal: &Principal,
    project_id: Uuid,
) -> Result<Vec<Environment>, ApiError> {
    let organization: Uuid = member_org(principal)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM projects WHERE id = $1 AND organization_id = $2)",
    )
    .bind(project_id)
    .bind(organization)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        return Err(ApiError::NotFound);
    }
    let rows = sqlx::query(
        "SELECT id, project_id, slug, name, is_production, created_at FROM environments \
         WHERE project_id = $1 AND organization_id = $2 ORDER BY slug LIMIT $3",
    )
    .bind(project_id)
    .bind(organization)
    .bind(MAX_ENVIRONMENTS_PER_PROJECT)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    rows.iter().map(environment).collect()
}
