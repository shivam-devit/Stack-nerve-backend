//! Audit listing with keyset pagination on `(occurred_at DESC, id DESC)`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use data_encoding::BASE64URL_NOPAD;
use serde::Serialize;
use sqlx::{PgConnection, PgPool, Postgres, QueryBuilder, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::activity::{ActivityCategory, ActivityResult};
use super::chain::micros;
use super::{AuditReadScope, Outcome, SecurityAction};
use crate::db;

pub const DEFAULT_PAGE_SIZE: u32 = 50;
pub const MAX_PAGE_SIZE: u32 = 100;

/// Opaque keyset cursor: position of the last returned row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub occurred_at_micros: i64,
    pub id: Uuid,
}

impl Cursor {
    pub fn encode(&self) -> String {
        BASE64URL_NOPAD.encode(format!("{}:{}", self.occurred_at_micros, self.id).as_bytes())
    }

    pub fn decode(value: &str) -> Option<Self> {
        if value.len() > 200 {
            return None;
        }
        let raw: Vec<u8> = BASE64URL_NOPAD.decode(value.as_bytes()).ok()?;
        let text: &str = std::str::from_utf8(&raw).ok()?;
        let (micros, id) = text.split_once(':')?;
        Some(Self {
            occurred_at_micros: micros.parse().ok()?,
            id: id.parse().ok()?,
        })
    }

    pub fn timestamp(&self) -> Option<OffsetDateTime> {
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(self.occurred_at_micros) * 1_000).ok()
    }
}

#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    pub organization: Option<Uuid>,
    pub from: Option<OffsetDateTime>,
    pub to: Option<OffsetDateTime>,
    pub cursor: Option<Cursor>,
    pub limit: u32,
}

#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SecurityEventView {
    pub id: Uuid,
    pub organization_id: Option<Uuid>,
    /// Display label: slug of `organization_id` (immutable), resolved per page.
    pub organization_slug: Option<String>,
    pub seq: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    pub action: String,
    pub outcome: String,
    pub actor_user_id: Option<Uuid>,
    /// Display label: username of `actor_user_id` (immutable), resolved per page.
    pub actor_username: Option<String>,
    pub target_type: Option<String>,
    pub target_id: Option<Uuid>,
    pub source_ip: Option<IpAddr>,
    pub request_id: Option<Uuid>,
    pub details: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct ActivityEventView {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub organization_slug: Option<String>,
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    pub connection_id: Option<Uuid>,
    pub actor_user_id: Uuid,
    pub actor_username: Option<String>,
    pub category: String,
    #[serde(with = "time::serde::rfc3339")]
    pub occurred_at: OffsetDateTime,
    pub source_ip: Option<IpAddr>,
    pub result: String,
    pub duration_ms: i32,
    pub affected_rows: Option<i64>,
    pub request_id: Option<Uuid>,
}

/// Apply organization / time / keyset predicates shared by both event tables.
fn push_common(qb: &mut QueryBuilder<Postgres>, scope: AuditReadScope, filter: &EventFilter) {
    // An organization-scoped reader is always pinned to its own organization (RLS enforces
    // this as well); the platform reader may optionally filter.
    if let Some(org) = scope.forced_organization().or(filter.organization) {
        qb.push(" AND organization_id = ").push_bind(org);
    }
    if let Some(from) = filter.from {
        qb.push(" AND occurred_at >= ").push_bind(from);
    }
    if let Some(to) = filter.to {
        qb.push(" AND occurred_at < ").push_bind(to);
    }
    if let Some(cursor) = filter.cursor
        && let Some(at) = cursor.timestamp()
    {
        qb.push(" AND (occurred_at, id) < (")
            .push_bind(at)
            .push(", ")
            .push_bind(cursor.id)
            .push(")");
    }
}

/// Username and organization-slug labels for one page of events: a single call regardless
/// of page size (no per-row lookups). Visibility is decided by `audit_labels` from the
/// transaction's audit scope; ids the reader may not see simply get no label.
async fn labels(
    conn: &mut PgConnection,
    users: HashSet<Uuid>,
    organizations: HashSet<Uuid>,
) -> Result<HashMap<Uuid, String>, sqlx::Error> {
    if users.is_empty() && organizations.is_empty() {
        return Ok(HashMap::new());
    }
    let users: Vec<Uuid> = users.into_iter().collect();
    let organizations: Vec<Uuid> = organizations.into_iter().collect();
    let rows: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, label FROM audit_labels($1, $2)")
        .bind(&users)
        .bind(&organizations)
        .fetch_all(conn)
        .await?;
    Ok(rows.into_iter().collect())
}

fn page_limit(filter: &EventFilter) -> i64 {
    i64::from(filter.limit.clamp(1, MAX_PAGE_SIZE))
}

fn finish<T, F>(mut items: Vec<T>, limit: i64, key: F) -> Page<T>
where
    F: Fn(&T) -> Cursor,
{
    let limit: usize = usize::try_from(limit).unwrap_or(usize::MAX);
    let next_cursor: Option<String> = if items.len() > limit {
        items.truncate(limit);
        items.last().map(|last| key(last).encode())
    } else {
        None
    };
    Page { items, next_cursor }
}

pub async fn list_security_events(
    pool: &PgPool,
    scope: AuditReadScope,
    filter: &EventFilter,
    action: Option<SecurityAction>,
    outcome: Option<Outcome>,
) -> Result<Page<SecurityEventView>, sqlx::Error> {
    let limit: i64 = page_limit(filter);
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT id, organization_id, seq, occurred_at, action, outcome, actor_user_id, target_type, \
         target_id, source_ip, request_id, details FROM audit_security_events WHERE true",
    );
    push_common(&mut qb, scope, filter);
    if let Some(action) = action {
        qb.push(" AND action = ").push_bind(action.as_str());
    }
    if let Some(outcome) = outcome {
        qb.push(" AND outcome = ").push_bind(outcome.as_str());
    }
    qb.push(" ORDER BY occurred_at DESC, id DESC LIMIT ")
        .push_bind(limit + 1);

    let mut tx = db::begin(pool, scope.db_scope()).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;

    let mut items: Vec<SecurityEventView> = Vec::with_capacity(rows.len());
    for row in rows {
        items.push(SecurityEventView {
            id: row.try_get("id")?,
            organization_id: row.try_get("organization_id")?,
            organization_slug: None,
            seq: row.try_get("seq")?,
            occurred_at: row.try_get("occurred_at")?,
            action: row.try_get("action")?,
            outcome: row.try_get("outcome")?,
            actor_user_id: row.try_get("actor_user_id")?,
            actor_username: None,
            target_type: row.try_get("target_type")?,
            target_id: row.try_get("target_id")?,
            source_ip: row.try_get("source_ip")?,
            request_id: row.try_get("request_id")?,
            details: row.try_get("details")?,
        });
    }
    let label: HashMap<Uuid, String> = labels(
        &mut tx,
        items.iter().filter_map(|e| e.actor_user_id).collect(),
        items.iter().filter_map(|e| e.organization_id).collect(),
    )
    .await?;
    tx.commit().await?;
    for item in &mut items {
        item.actor_username = item.actor_user_id.and_then(|id| label.get(&id).cloned());
        item.organization_slug = item.organization_id.and_then(|id| label.get(&id).cloned());
    }
    Ok(finish(items, limit, |e| Cursor {
        occurred_at_micros: micros(e.occurred_at),
        id: e.id,
    }))
}

pub async fn list_activity_events(
    pool: &PgPool,
    scope: AuditReadScope,
    filter: &EventFilter,
    category: Option<ActivityCategory>,
) -> Result<Page<ActivityEventView>, sqlx::Error> {
    let limit: i64 = page_limit(filter);
    let mut qb: QueryBuilder<Postgres> = QueryBuilder::new(
        "SELECT id, organization_id, project_id, environment_id, connection_id, actor_user_id, category, \
         occurred_at, source_ip, result, duration_ms, affected_rows, request_id \
         FROM audit_database_activity WHERE true",
    );
    push_common(&mut qb, scope, filter);
    if let Some(category) = category {
        qb.push(" AND category = ").push_bind(category.as_str());
    }
    qb.push(" ORDER BY occurred_at DESC, id DESC LIMIT ")
        .push_bind(limit + 1);

    let mut tx = db::begin(pool, scope.db_scope()).await?;
    let rows = qb.build().fetch_all(&mut *tx).await?;

    let mut items: Vec<ActivityEventView> = Vec::with_capacity(rows.len());
    for row in rows {
        let category: String = row.try_get("category")?;
        let result: String = row.try_get("result")?;
        // Values are constrained by CHECKs; parsing guards against drift.
        if category.parse::<ActivityCategory>().is_err()
            || result.parse::<ActivityResult>().is_err()
        {
            return Err(sqlx::Error::Protocol("unexpected activity value".into()));
        }
        items.push(ActivityEventView {
            id: row.try_get("id")?,
            organization_id: row.try_get("organization_id")?,
            organization_slug: None,
            project_id: row.try_get("project_id")?,
            environment_id: row.try_get("environment_id")?,
            connection_id: row.try_get("connection_id")?,
            actor_user_id: row.try_get("actor_user_id")?,
            actor_username: None,
            category,
            occurred_at: row.try_get("occurred_at")?,
            source_ip: row.try_get("source_ip")?,
            result,
            duration_ms: row.try_get("duration_ms")?,
            affected_rows: row.try_get("affected_rows")?,
            request_id: row.try_get("request_id")?,
        });
    }
    let label: HashMap<Uuid, String> = labels(
        &mut tx,
        items.iter().map(|e| e.actor_user_id).collect(),
        items.iter().map(|e| e.organization_id).collect(),
    )
    .await?;
    tx.commit().await?;
    for item in &mut items {
        item.actor_username = label.get(&item.actor_user_id).cloned();
        item.organization_slug = label.get(&item.organization_id).cloned();
    }
    Ok(finish(items, limit, |e| Cursor {
        occurred_at_micros: micros(e.occurred_at),
        id: e.id,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trip_and_rejects_garbage() {
        let cursor = Cursor {
            occurred_at_micros: 1_700_000_000_123_456,
            id: Uuid::now_v7(),
        };
        assert_eq!(Cursor::decode(&cursor.encode()), Some(cursor));
        assert_eq!(Cursor::decode("!!!"), None);
        assert_eq!(Cursor::decode(&BASE64URL_NOPAD.encode(b"x:y")), None);
        assert_eq!(Cursor::decode(&"A".repeat(500)), None);
    }
}
