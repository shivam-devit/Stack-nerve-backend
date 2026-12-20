//! Schema snapshots, relationship graph and drift comparison for registered connections.
//!
//! Snapshots are versioned per connection and deduplicated by digest (a refresh that finds no
//! structural change returns the existing version). Reads use the validated in-process cache
//! (`cache`); CPU-heavy work (document (de)serialization, graph building, comparison) runs on
//! the blocking thread pool so request workers stay responsive.

pub mod cache;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use serde::Serialize;
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::PgRow;
use time::OffsetDateTime;
use tokio::task::JoinSet;
use uuid::Uuid;

use self::cache::{CachedSnapshot, Stamp};
use crate::audit::activity::ActivityCategory;
use crate::audit::{
    Details, NewSecurityEvent, Outcome, RequestContext, SecurityAction, TargetType, chain,
};
use crate::authorization::{Permission, Principal};
use crate::connections::{
    self, ConnectionRecord, activity_event, connector_result, load_records, record_activity,
    require_capability, resolve,
};
use crate::connectors::postgres::records::{RowIdentity, identity_of};
use crate::connectors::{Capability, DiscoveryScope, SchemaDiscovery};
use crate::db::{self, DbScope};
use crate::error::ApiError;
use crate::organizations::{Page, PageRequest, require_org_permission};
use crate::schema::drift::{self, DriftReport};
use crate::schema::graph::{Edge, LogicalRelationship, Neighborhood, RelationshipGraph};
use crate::schema::model::{RelationalSchema, SnapshotDocument, Table, TableKind, TableRef};
use crate::state::AppState;

/// Tables captured per snapshot (larger catalogs are marked truncated).
pub const MAX_TABLES: u32 = 5_000;
pub const MAX_DRIFT_TARGETS: usize = 20;
pub const MAX_TABLE_PAGE: u32 = 200;

#[derive(Debug, Serialize)]
pub struct SnapshotSummary {
    pub id: Uuid,
    pub connection_id: Uuid,
    pub version: i32,
    pub engine: String,
    pub engine_version: String,
    pub database_name: String,
    #[serde(with = "time::serde::rfc3339")]
    pub captured_at: OffsetDateTime,
    pub digest: String,
    pub object_count: i32,
    pub relationship_count: i32,
    pub truncated: bool,
}

const SUMMARY_COLUMNS: &str = "id, connection_id, version, engine, engine_version, database_name, captured_at, \
     digest, object_count, relationship_count, truncated";

fn summary(row: &PgRow) -> Result<SnapshotSummary, ApiError> {
    let digest: Vec<u8> = row.try_get("digest")?;
    Ok(SnapshotSummary {
        id: row.try_get("id")?,
        connection_id: row.try_get("connection_id")?,
        version: row.try_get("version")?,
        engine: row.try_get("engine")?,
        engine_version: row.try_get("engine_version")?,
        database_name: row.try_get("database_name")?,
        captured_at: row.try_get("captured_at")?,
        digest: HEXLOWER.encode(&digest),
        object_count: row.try_get("object_count")?,
        relationship_count: row.try_get("relationship_count")?,
        truncated: row.try_get("truncated")?,
    })
}

#[derive(Debug, Serialize)]
pub struct RefreshResult {
    pub snapshot: SnapshotSummary,
    /// False when the catalog is unchanged since the latest version (no new version stored).
    pub changed: bool,
}

async fn blocking<T, F>(work: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| ApiError::Internal("background task failed".into()))
}

/// Capture the connection's catalog and store a new snapshot version if it changed.
pub async fn refresh(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    connection_id: Uuid,
) -> Result<RefreshResult, ApiError> {
    let record: ConnectionRecord =
        resolve(state, principal, connection_id, Permission::SchemaRead).await?;
    require_capability(&record, Capability::SchemaDiscovery)?;
    let pool = connections::pool(state, &record).await?;
    let started: Instant = Instant::now();
    let outcome = state
        .postgres
        .discover(
            &pool,
            DiscoveryScope::Database {
                max_tables: MAX_TABLES,
            },
        )
        .await;
    record_activity(
        state,
        principal,
        &[activity_event(
            &record,
            principal,
            ctx,
            ActivityCategory::SchemaViewed,
            connector_result(&outcome),
            started,
            None,
            state.clock.now(),
        )],
    )
    .await?;
    let schema: RelationalSchema = outcome?;
    let (schema, digest, document) = blocking(move || {
        let digest: [u8; 32] = schema.digest();
        let document: Result<Value, serde_json::Error> =
            serde_json::to_value(SnapshotDocument::Relational(schema.clone()));
        (schema, digest, document)
    })
    .await?;
    let document: Value =
        document.map_err(|e| ApiError::Internal(format!("snapshot serialization: {e}")))?;

    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(record.organization_id)),
    )
    .await?;
    // Serialize refreshes of one connection (version numbering).
    sqlx::query(
        "SELECT 1 FROM database_connections WHERE id = $1 AND organization_id = $2 FOR UPDATE",
    )
    .bind(record.id)
    .bind(record.organization_id)
    .execute(&mut *tx)
    .await?;
    let latest: Option<PgRow> = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SUMMARY_COLUMNS} FROM schema_snapshots WHERE connection_id = $1 ORDER BY version DESC LIMIT 1"
    )))
    .bind(record.id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(row) = &latest {
        let stored: Vec<u8> = row.try_get("digest")?;
        if stored.as_slice() == digest.as_slice() {
            tx.commit().await?;
            return Ok(RefreshResult {
                snapshot: summary(row)?,
                changed: false,
            });
        }
    }
    let version: i32 = match &latest {
        Some(row) => row.try_get::<i32, _>("version")? + 1,
        None => 1,
    };
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO schema_snapshots (id, organization_id, connection_id, version, engine, engine_version, database_name, \
           captured_at, captured_by, digest, object_count, relationship_count, truncated, document) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) RETURNING {SUMMARY_COLUMNS}"
    )))
    .bind(Uuid::now_v7())
    .bind(record.organization_id)
    .bind(record.id)
    .bind(version)
    .bind(&schema.engine)
    .bind(&schema.engine_version)
    .bind(&schema.database)
    .bind(now)
    .bind(principal.user_id)
    .bind(digest.as_slice())
    .bind(i32::try_from(schema.tables.len()).unwrap_or(i32::MAX))
    .bind(i32::try_from(schema.relationship_count()).unwrap_or(i32::MAX))
    .bind(schema.truncated)
    .bind(&document)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    tracing::info!(connection_id = %record.id, version, tables = schema.tables.len(), "schema snapshot stored");
    Ok(RefreshResult {
        snapshot: summary(&row)?,
        changed: true,
    })
}

fn snapshot_required() -> ApiError {
    ApiError::conflict(
        "snapshot_required",
        "Capture a schema snapshot of this connection first",
    )
}

/// The latest snapshot and its relationship graph, from the validated cache.
pub async fn latest(
    state: &AppState,
    actor: Uuid,
    record: &ConnectionRecord,
) -> Result<Arc<CachedSnapshot>, ApiError> {
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(actor, record.organization_id),
    )
    .await?;
    let head: Option<PgRow> = sqlx::query(
        "SELECT s.id, s.version, s.captured_at, s.digest, \
                (SELECT count(*) FROM configured_relationships r WHERE r.connection_id = s.connection_id) AS rel_count, \
                (SELECT max(r.created_at) FROM configured_relationships r WHERE r.connection_id = s.connection_id) AS rel_changed \
         FROM schema_snapshots s WHERE s.connection_id = $1 ORDER BY s.version DESC LIMIT 1",
    )
    .bind(record.id)
    .fetch_optional(&mut *tx)
    .await?;
    let head: PgRow = head.ok_or_else(snapshot_required)?;
    let stamp: Stamp = Stamp {
        snapshot_id: head.try_get("id")?,
        relationship_count: head.try_get("rel_count")?,
        relationships_changed_at: head.try_get("rel_changed")?,
    };
    if let Some(hit) = state.snapshots.get(record.id, &stamp) {
        tx.commit().await?;
        return Ok(hit);
    }
    let document: Value = sqlx::query_scalar("SELECT document FROM schema_snapshots WHERE id = $1")
        .bind(stamp.snapshot_id)
        .fetch_one(&mut *tx)
        .await?;
    let relationships: Vec<LogicalRelationship> = load_relationships(&mut tx, record.id)
        .await?
        .into_iter()
        .map(|r| r.relationship)
        .collect();
    tx.commit().await?;
    let version: i32 = head.try_get("version")?;
    let captured_at: OffsetDateTime = head.try_get("captured_at")?;
    let digest: Vec<u8> = head.try_get("digest")?;
    let entry: Arc<CachedSnapshot> = blocking(move || -> Result<CachedSnapshot, String> {
        let SnapshotDocument::Relational(schema) =
            serde_json::from_value::<SnapshotDocument>(document).map_err(|e| e.to_string())?;
        let graph: RelationshipGraph = RelationshipGraph::build(&schema, &relationships);
        Ok(CachedSnapshot {
            stamp,
            version,
            captured_at,
            digest,
            schema,
            graph,
        })
    })
    .await?
    .map(Arc::new)
    .map_err(|e| ApiError::Internal(format!("snapshot document: {e}")))?;
    state.snapshots.put(record.id, Arc::clone(&entry));
    Ok(entry)
}

pub async fn list_snapshots(
    state: &AppState,
    principal: &Principal,
    connection_id: Uuid,
    page: PageRequest,
) -> Result<Page<SnapshotSummary>, ApiError> {
    let record: ConnectionRecord =
        resolve(state, principal, connection_id, Permission::SchemaRead).await?;
    let (after_at, after_id) = page.after();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, record.organization_id),
    )
    .await?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {SUMMARY_COLUMNS} FROM schema_snapshots WHERE connection_id = $1 \
           AND ($2::timestamptz IS NULL OR (captured_at, id) < ($2, $3)) \
         ORDER BY captured_at DESC, id DESC LIMIT $4"
    )))
    .bind(record.id)
    .bind(after_at)
    .bind(after_id)
    .bind(page.fetch_limit())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let items: Vec<SnapshotSummary> = rows.iter().map(summary).collect::<Result<_, _>>()?;
    Ok(page.finish(items, |s| (s.captured_at, s.id)))
}

// ---------------------------------------------------------------------------------------
// Tables, table detail and the relationship graph
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct TableSummary {
    pub schema: String,
    pub name: String,
    pub kind: TableKind,
    pub estimated_rows: i64,
    pub column_count: usize,
    pub primary_key: Option<Vec<String>>,
    pub row_identity: RowIdentity,
    pub foreign_key_count: usize,
    pub referenced_by_count: usize,
}

#[derive(Debug, Serialize)]
pub struct TablePage {
    pub snapshot_version: i32,
    pub truncated_catalog: bool,
    pub items: Vec<TableSummary>,
    pub next_cursor: Option<String>,
}

fn encode_table_cursor(t: &Table) -> String {
    BASE64URL_NOPAD.encode(
        serde_json::to_string(&[&t.schema, &t.name])
            .unwrap_or_default()
            .as_bytes(),
    )
}

fn decode_table_cursor(raw: &str) -> Option<(String, String)> {
    let bytes: Vec<u8> = BASE64URL_NOPAD.decode(raw.as_bytes()).ok()?;
    let [schema, name]: [String; 2] = serde_json::from_slice(&bytes).ok()?;
    Some((schema, name))
}

pub async fn list_tables(
    state: &AppState,
    principal: &Principal,
    connection_id: Uuid,
    schema_filter: Option<&str>,
    cursor: Option<&str>,
    limit: Option<u32>,
) -> Result<TablePage, ApiError> {
    let limit: usize = usize::try_from(limit.unwrap_or(50)).unwrap_or(50);
    if !(1..=usize::try_from(MAX_TABLE_PAGE).unwrap_or(200)).contains(&limit) {
        return Err(ApiError::validation("limit", "must be between 1 and 200"));
    }
    let after: Option<(String, String)> = match cursor {
        Some(raw) => Some(
            decode_table_cursor(raw)
                .ok_or_else(|| ApiError::validation("cursor", "invalid cursor"))?,
        ),
        None => None,
    };
    let record: ConnectionRecord =
        resolve(state, principal, connection_id, Permission::SchemaRead).await?;
    let snap: Arc<CachedSnapshot> = latest(state, principal.user_id, &record).await?;
    let tables: &[Table] = &snap.schema.tables;
    // Tables are sorted by (schema, name): binary search the cursor position.
    let start: usize = match &after {
        Some((s, n)) => tables
            .partition_point(|t| (t.schema.as_str(), t.name.as_str()) <= (s.as_str(), n.as_str())),
        None => 0,
    };
    let mut items: Vec<TableSummary> = Vec::with_capacity(limit);
    let mut last: Option<&Table> = None;
    let mut more: bool = false;
    for t in tables.iter().skip(start) {
        if schema_filter.is_some_and(|s| s != t.schema) {
            continue;
        }
        if items.len() == limit {
            more = true;
            break;
        }
        let (identity, _) = identity_of(t);
        items.push(TableSummary {
            schema: t.schema.clone(),
            name: t.name.clone(),
            kind: t.kind,
            estimated_rows: t.estimated_rows,
            column_count: t.columns.len(),
            primary_key: t.primary_key.as_ref().map(|k| k.columns.clone()),
            row_identity: identity,
            foreign_key_count: t.foreign_keys.len(),
            referenced_by_count: snap.graph.dependents(&t.table_ref()).len(),
        });
        last = Some(t);
    }
    Ok(TablePage {
        snapshot_version: snap.version,
        truncated_catalog: snap.schema.truncated,
        items,
        next_cursor: if more {
            last.map(encode_table_cursor)
        } else {
            None
        },
    })
}

#[derive(Debug, Serialize)]
pub struct TableDetail<'a> {
    pub snapshot_version: i32,
    pub table: &'a Table,
    pub row_identity: RowIdentity,
    pub identity_columns: Vec<String>,
    /// Verified and configured relationships whose rows depend on this table.
    pub referenced_by: Vec<&'a Edge>,
    pub structure_digest: String,
}

pub async fn table_detail(
    state: &AppState,
    principal: &Principal,
    connection_id: Uuid,
    table: &TableRef,
) -> Result<Value, ApiError> {
    let record: ConnectionRecord =
        resolve(state, principal, connection_id, Permission::SchemaRead).await?;
    let snap: Arc<CachedSnapshot> = latest(state, principal.user_id, &record).await?;
    let t: &Table = snap.schema.table(table).ok_or(ApiError::NotFound)?;
    let (identity, cols) = identity_of(t);
    let detail: TableDetail<'_> = TableDetail {
        snapshot_version: snap.version,
        table: t,
        row_identity: identity,
        identity_columns: cols.into_iter().map(|(c, _)| c).collect(),
        referenced_by: snap.graph.dependents(table),
        structure_digest: HEXLOWER.encode(&t.digest()),
    };
    serde_json::to_value(&detail).map_err(|e| ApiError::Internal(e.to_string()))
}

pub async fn graph(
    state: &AppState,
    principal: &Principal,
    connection_id: Uuid,
    root: &TableRef,
    depth: u8,
    max_nodes: usize,
) -> Result<Neighborhood, ApiError> {
    let record: ConnectionRecord =
        resolve(state, principal, connection_id, Permission::SchemaRead).await?;
    require_capability(&record, Capability::RelationshipDiscovery)?;
    let snap: Arc<CachedSnapshot> = latest(state, principal.user_id, &record).await?;
    snap.graph
        .neighborhood(root, depth, max_nodes)
        .ok_or(ApiError::NotFound)
}

// ---------------------------------------------------------------------------------------
// Comparison: two versions of one connection, or a baseline against other connections
// ---------------------------------------------------------------------------------------

pub async fn compare_versions(
    state: &AppState,
    principal: &Principal,
    connection_id: Uuid,
    from: i32,
    to: i32,
) -> Result<DriftReport, ApiError> {
    let record: ConnectionRecord =
        resolve(state, principal, connection_id, Permission::SchemaRead).await?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, record.organization_id),
    )
    .await?;
    let rows: Vec<(i32, Value)> = sqlx::query_as(
        "SELECT version, document FROM schema_snapshots WHERE connection_id = $1 AND version = ANY ($2)",
    )
    .bind(record.id)
    .bind([from, to].as_slice())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let docs: HashMap<i32, Value> = rows.into_iter().collect();
    let a: Value = docs.get(&from).cloned().ok_or(ApiError::NotFound)?;
    let b: Value = docs.get(&to).cloned().ok_or(ApiError::NotFound)?;
    blocking(move || -> Result<DriftReport, String> {
        let SnapshotDocument::Relational(base) =
            serde_json::from_value::<SnapshotDocument>(a).map_err(|e| e.to_string())?;
        let SnapshotDocument::Relational(target) =
            serde_json::from_value::<SnapshotDocument>(b).map_err(|e| e.to_string())?;
        Ok(drift::compare(&base, &target, &HashSet::new()))
    })
    .await?
    .map_err(|e| ApiError::Internal(format!("snapshot document: {e}")))
}

#[derive(Debug, Serialize)]
pub struct TargetDrift {
    pub connection_id: Uuid,
    pub snapshot_version: i32,
    pub report: DriftReport,
}

#[derive(Debug, Serialize)]
pub struct DriftResult {
    pub baseline_connection_id: Uuid,
    pub baseline_snapshot_version: i32,
    pub targets: Vec<TargetDrift>,
}

/// Compare the baseline connection's latest snapshot with each target's latest snapshot.
/// Snapshots load concurrently; comparisons run in parallel on the blocking pool.
pub async fn drift(
    state: &AppState,
    principal: &Principal,
    baseline_id: Uuid,
    target_ids: &[Uuid],
) -> Result<DriftResult, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let unique: HashSet<Uuid> = target_ids.iter().copied().collect();
    if unique.is_empty() || unique.len() > MAX_DRIFT_TARGETS || unique.contains(&baseline_id) {
        return Err(ApiError::validation(
            "targets",
            "1-20 distinct connections other than the baseline",
        ));
    }
    let mut ids: Vec<Uuid> = unique.iter().copied().collect();
    ids.push(baseline_id);
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let records: Vec<ConnectionRecord> = load_records(&mut tx, organization, &ids).await?;
    let accepted_rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT target_connection_id, difference_key FROM schema_drift_acceptances \
         WHERE baseline_connection_id = $1 AND target_connection_id = ANY ($2)",
    )
    .bind(baseline_id)
    .bind(&ids)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    if records.len() != ids.len() {
        return Err(ApiError::NotFound);
    }
    for record in &records {
        connections::authorize(principal, record, Permission::SchemaRead)?;
    }
    let mut accepted: HashMap<Uuid, HashSet<String>> = HashMap::new();
    for (target, key) in accepted_rows {
        accepted.entry(target).or_default().insert(key);
    }

    let mut loads: JoinSet<Result<(Uuid, Arc<CachedSnapshot>), ApiError>> = JoinSet::new();
    for record in records {
        let state: AppState = state.clone();
        let actor: Uuid = principal.user_id;
        loads.spawn(async move { Ok((record.id, latest(&state, actor, &record).await?)) });
    }
    let mut snapshots: HashMap<Uuid, Arc<CachedSnapshot>> = HashMap::with_capacity(ids.len());
    while let Some(joined) = loads.join_next().await {
        let (id, snap) =
            joined.map_err(|_| ApiError::Internal("snapshot load task failed".into()))??;
        snapshots.insert(id, snap);
    }
    let baseline: Arc<CachedSnapshot> = snapshots
        .get(&baseline_id)
        .cloned()
        .ok_or_else(snapshot_required)?;

    let mut comparisons: JoinSet<TargetDrift> = JoinSet::new();
    for target in unique {
        let Some(snap) = snapshots.get(&target).cloned() else {
            continue;
        };
        let base: Arc<CachedSnapshot> = Arc::clone(&baseline);
        let keys: HashSet<String> = accepted.remove(&target).unwrap_or_default();
        comparisons.spawn_blocking(move || TargetDrift {
            connection_id: target,
            snapshot_version: snap.version,
            report: drift::compare(&base.schema, &snap.schema, &keys),
        });
    }
    let mut targets: Vec<TargetDrift> = Vec::with_capacity(comparisons.len());
    while let Some(joined) = comparisons.join_next().await {
        targets.push(joined.map_err(|_| ApiError::Internal("comparison task failed".into()))?);
    }
    targets.sort_by_key(|t| t.connection_id);
    Ok(DriftResult {
        baseline_connection_id: baseline_id,
        baseline_snapshot_version: baseline.version,
        targets,
    })
}

#[allow(clippy::too_many_arguments)]
pub async fn accept_drift(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    baseline_id: Uuid,
    target_id: Uuid,
    difference_key: &str,
    reason: &str,
) -> Result<(), ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    let reason: &str = reason.trim();
    if difference_key.is_empty() || difference_key.len() > 512 {
        return Err(ApiError::validation("difference_key", "1-512 characters"));
    }
    if reason.is_empty() || reason.chars().count() > 500 {
        return Err(ApiError::validation("reason", "1-500 characters"));
    }
    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM database_connections WHERE organization_id = $1 AND id = ANY ($2)",
    )
    .bind(organization)
    .bind([baseline_id, target_id].as_slice())
    .fetch_one(&mut *tx)
    .await?;
    if found != 2 || baseline_id == target_id {
        return Err(ApiError::NotFound);
    }
    sqlx::query(
        "INSERT INTO schema_drift_acceptances (organization_id, baseline_connection_id, target_connection_id, \
           difference_key, reason, accepted_at, accepted_by) VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (baseline_connection_id, target_connection_id, difference_key) \
         DO UPDATE SET reason = EXCLUDED.reason, accepted_at = EXCLUDED.accepted_at, accepted_by = EXCLUDED.accepted_by",
    )
    .bind(organization)
    .bind(baseline_id)
    .bind(target_id)
    .bind(difference_key)
    .bind(reason)
    .bind(now)
    .bind(principal.user_id)
    .execute(&mut *tx)
    .await?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::DriftAccepted,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Connection, target_id)
        .context(ctx)
        .details(
            Details::new()
                .text("baseline_connection_id", &baseline_id.to_string())
                .text(
                    "difference_key",
                    &difference_key.chars().take(200).collect::<String>(),
                ),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------
// Configured logical relationships
// ---------------------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ConfiguredRelationship {
    pub id: Uuid,
    pub from: TableRef,
    pub columns: Vec<String>,
    pub to: TableRef,
    pub referenced_columns: Vec<String>,
    pub origin: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(skip)]
    relationship: LogicalRelationship,
}

async fn load_relationships(
    conn: &mut sqlx::PgConnection,
    connection_id: Uuid,
) -> Result<Vec<ConfiguredRelationship>, ApiError> {
    let rows = sqlx::query(
        "SELECT id, from_schema, from_table, from_columns, to_schema, to_table, to_columns, origin, created_at \
         FROM configured_relationships WHERE connection_id = $1 ORDER BY created_at, id LIMIT 1000",
    )
    .bind(connection_id)
    .fetch_all(conn)
    .await?;
    rows.iter()
        .map(|row| {
            let from: TableRef = TableRef {
                schema: row.try_get("from_schema")?,
                name: row.try_get("from_table")?,
            };
            let to: TableRef = TableRef {
                schema: row.try_get("to_schema")?,
                name: row.try_get("to_table")?,
            };
            let columns: Vec<String> = row.try_get("from_columns")?;
            let referenced_columns: Vec<String> = row.try_get("to_columns")?;
            Ok(ConfiguredRelationship {
                id: row.try_get("id")?,
                relationship: LogicalRelationship {
                    from: from.clone(),
                    columns: columns.clone(),
                    to: to.clone(),
                    referenced_columns: referenced_columns.clone(),
                },
                from,
                columns,
                to,
                referenced_columns,
                origin: row.try_get("origin")?,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect()
}

pub async fn list_relationships(
    state: &AppState,
    principal: &Principal,
    connection_id: Uuid,
) -> Result<Vec<ConfiguredRelationship>, ApiError> {
    let record: ConnectionRecord =
        resolve(state, principal, connection_id, Permission::SchemaRead).await?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, record.organization_id),
    )
    .await?;
    let out: Vec<ConfiguredRelationship> = load_relationships(&mut tx, record.id).await?;
    tx.commit().await?;
    Ok(out)
}

#[derive(Debug)]
pub struct NewRelationship {
    pub from: TableRef,
    pub columns: Vec<String>,
    pub to: TableRef,
    pub referenced_columns: Vec<String>,
    pub accepted_inference: bool,
}

/// Configure a logical relationship, validated against the latest snapshot.
pub async fn configure_relationship(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    connection_id: Uuid,
    input: NewRelationship,
) -> Result<ConfiguredRelationship, ApiError> {
    let organization: Uuid = require_org_permission(principal, Permission::ConnectionManage)?;
    let record: ConnectionRecord = resolve(
        state,
        principal,
        connection_id,
        Permission::ConnectionManage,
    )
    .await?;
    if input.columns.is_empty()
        || input.columns.len() > 32
        || input.columns.len() != input.referenced_columns.len()
    {
        return Err(ApiError::validation(
            "columns",
            "1-32 columns, as many as referenced_columns",
        ));
    }
    let snap: Arc<CachedSnapshot> = latest(state, principal.user_id, &record).await?;
    let check = |table: &TableRef, columns: &[String], field: &str| -> Result<(), ApiError> {
        let t: &Table = snap
            .schema
            .table(table)
            .ok_or_else(|| ApiError::validation(field, "table not found in the latest snapshot"))?;
        if columns.iter().all(|c| t.column(c).is_some()) {
            Ok(())
        } else {
            Err(ApiError::validation(
                field,
                "column not found in the latest snapshot",
            ))
        }
    };
    check(&input.from, &input.columns, "from")?;
    check(&input.to, &input.referenced_columns, "to")?;
    let now: OffsetDateTime = state.clock.now();
    let id: Uuid = Uuid::now_v7();
    let origin: &str = if input.accepted_inference {
        "accepted_inference"
    } else {
        "configured"
    };
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    sqlx::query(
        "INSERT INTO configured_relationships (id, organization_id, connection_id, from_schema, from_table, from_columns, \
           to_schema, to_table, to_columns, origin, created_at, created_by) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(id)
    .bind(organization)
    .bind(record.id)
    .bind(&input.from.schema)
    .bind(&input.from.name)
    .bind(&input.columns)
    .bind(&input.to.schema)
    .bind(&input.to.name)
    .bind(&input.referenced_columns)
    .bind(origin)
    .bind(now)
    .bind(principal.user_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| match db::constraint(&e) {
        Some("configured_relationships_key") => {
            ApiError::conflict("relationship_exists", "Relationship already configured")
        }
        _ => e.into(),
    })?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::RelationshipConfigured,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Connection, record.id)
        .context(ctx)
        .details(
            Details::new()
                .text("origin", origin)
                .int("columns", i64::try_from(input.columns.len()).unwrap_or(0)),
        ),
    )
    .await?;
    tx.commit().await?;
    Ok(ConfiguredRelationship {
        id,
        relationship: LogicalRelationship {
            from: input.from.clone(),
            columns: input.columns.clone(),
            to: input.to.clone(),
            referenced_columns: input.referenced_columns.clone(),
        },
        from: input.from,
        columns: input.columns,
        to: input.to,
        referenced_columns: input.referenced_columns,
        origin: origin.to_owned(),
        created_at: now,
    })
}
