//! Safe data operations: Inspect → Validate → Preview → Approve → Execute → Verify → Audit.
//!
//! - **Preview** resolves every target connection, authorizes each independently, verifies the
//!   live table metadata against the latest snapshot (stale metadata blocks the target),
//!   checks compatibility with the baseline target, builds a parameterized change per target
//!   and counts the rows it will change. Nothing is written to customer databases. The change
//!   specification is encrypted at rest; the platform stores only counts and statuses.
//! - **Approve** is an explicit human step bound to the preview digest.
//! - **Execute** claims eligible targets durably (the audit intent) before touching any
//!   customer database, then runs them concurrently (bounded) with one transaction per target:
//!   metadata re-check, expected-row check, update, verification, commit. There is no
//!   distributed transaction: each target succeeds or fails on its own.
//! - **Retry** re-executes only `failed` targets (never succeeded ones); `not_applied` targets
//!   need a fresh preview; `uncertain` targets (commit outcome unknown) must be reconciled.
//! - **Audit**: one compact activity event per executed target (counts and outcome only).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::{PgConnection, PgRow};
use time::OffsetDateTime;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

use super::records::identity_values;
use super::value_to_text;
use crate::audit::activity::{self, ActivityCategory, ActivityResult, NewActivityEvent};
use crate::audit::{
    Details, NewSecurityEvent, Outcome, RequestContext, SecurityAction, TargetType, chain,
};
use crate::authorization::{Permission, Principal, ResourcePath};
use crate::catalog::{self, cache::CachedSnapshot};
use crate::connections::{self, AccessMode, ConnectionRecord, load_records};
use crate::connectors::Capability;
use crate::connectors::postgres::catalog::live_table;
use crate::connectors::postgres::mutate::{self, Assignment, Condition, TargetOutcome, UpdateSpec};
use crate::connectors::postgres::records::{self as pg_records, identity_of};
use crate::db::{self, DbScope};
use crate::error::ApiError;
use crate::organizations::{
    IdempotencyKey, Page, PageRequest, fingerprint, idempotency_guard, idempotency_record,
};
use crate::schema::graph::{Edge, EdgeStatus};
use crate::schema::model::{Table, TableRef};
use crate::security::keys::{OPERATION_SPEC_DOMAIN, aad};
use crate::security::token::sha256;
use crate::state::AppState;

pub const MAX_TARGETS: usize = 50;
pub const MAX_CHANGES: usize = 32;
pub const MAX_CONDITIONS: usize = 16;
pub const MAX_IN_VALUES: usize = 1_000;
pub const DEFAULT_MAX_ROWS: i64 = 1_000;
pub const MAX_ROWS_LIMIT: i64 = 10_000;
pub const PREVIEW_VALIDITY: time::Duration = time::Duration::minutes(15);
/// `executing` targets older than this (e.g. after a crash) can be reconciled.
const STALE_EXECUTION: time::Duration = time::Duration::minutes(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationKind {
    RecordUpdate,
    BulkUpdate,
}

impl OperationKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::RecordUpdate => "record_update",
            Self::BulkUpdate => "bulk_update",
        }
    }

    fn parse(value: &str) -> Option<Self> {
        match value {
            "record_update" => Some(Self::RecordUpdate),
            "bulk_update" => Some(Self::BulkUpdate),
            _ => None,
        }
    }

    fn category(self) -> ActivityCategory {
        match self {
            Self::RecordUpdate => ActivityCategory::DataUpdated,
            Self::BulkUpdate => ActivityCategory::DataBulkUpdated,
        }
    }

    fn permissions(self) -> &'static [Permission] {
        match self {
            Self::RecordUpdate => &[Permission::DataUpdate],
            Self::BulkUpdate => &[Permission::DataUpdate, Permission::DataBulkUpdate],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterOp {
    Eq,
    In,
    IsNull,
    IsNotNull,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterInput {
    pub column: String,
    pub op: FilterOp,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub values: Option<Vec<Value>>,
}

#[derive(Debug, Clone)]
pub struct RecordUpdateInput {
    pub table: TableRef,
    pub key: BTreeMap<String, Value>,
    pub changes: BTreeMap<String, Value>,
    pub acknowledge_primary_key_change: bool,
}

#[derive(Debug, Clone)]
pub struct BulkUpdateInput {
    pub connection_ids: Vec<Uuid>,
    pub baseline_connection_id: Option<Uuid>,
    pub table: TableRef,
    pub filter: Vec<FilterInput>,
    pub changes: BTreeMap<String, Value>,
    pub max_rows_per_target: Option<i64>,
}

/// Encrypted at rest: per-target parameterized changes (contain customer values).
#[derive(Debug, Serialize, Deserialize)]
struct StoredSpec {
    specs: BTreeMap<Uuid, UpdateSpec>,
}

#[derive(Debug, Serialize)]
pub struct TargetView {
    pub connection_id: Uuid,
    pub project_id: Uuid,
    pub environment_id: Uuid,
    pub status: String,
    pub blocked_reason: Option<String>,
    pub expected_rows: Option<i64>,
    pub affected_rows: Option<i64>,
    pub error_code: Option<String>,
    pub attempts: i32,
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
}

#[derive(Debug, Default, Serialize)]
pub struct OperationSummary {
    pub targets: usize,
    pub ready: usize,
    pub blocked: usize,
    pub executing: usize,
    pub succeeded: usize,
    pub failed: usize,
    pub not_applied: usize,
    pub uncertain: usize,
    pub expected_rows: i64,
    pub affected_rows: i64,
}

#[derive(Debug, Serialize)]
pub struct OperationView {
    pub id: Uuid,
    pub kind: OperationKind,
    pub status: String,
    pub schema: String,
    pub table: String,
    pub changed_columns: Vec<String>,
    pub primary_key_change: bool,
    pub warnings: Vec<String>,
    /// Echo this value to approve (binds the approval to exactly this preview).
    pub preview_digest: String,
    pub created_by: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
    pub approved_by: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub approved_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub executed_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
    pub summary: OperationSummary,
    pub targets: Vec<TargetView>,
}

const PK_WARNING: &str = "Primary-key change: dependent rows, caches and external systems may still reference the old \
     key. Prefer immutable technical identifiers and correct mutable business identifiers in separate columns.";

// ---------------------------------------------------------------------------------------
// Preview
// ---------------------------------------------------------------------------------------

/// Per-target preview result.
#[derive(Debug)]
struct Plan {
    record: ConnectionRecord,
    blocked_reason: Option<String>,
    expected_rows: Option<i64>,
    table_digest: Option<[u8; 32]>,
    spec: Option<UpdateSpec>,
}

impl Plan {
    fn blocked(record: ConnectionRecord, reason: impl Into<String>) -> Self {
        Self {
            record,
            blocked_reason: Some(reason.into()),
            expected_rows: None,
            table_digest: None,
            spec: None,
        }
    }
}

/// What the change touches, independent of any one target's column types.
#[derive(Debug, Clone)]
enum Shape {
    Record {
        key: BTreeMap<String, Value>,
    },
    Filter {
        filter: Vec<FilterInput>,
        max_rows: i64,
    },
}

fn authorize_target(
    principal: &Principal,
    record: &ConnectionRecord,
    kind: OperationKind,
) -> Result<(), ApiError> {
    for permission in kind.permissions() {
        connections::authorize(principal, record, *permission)?;
    }
    Ok(())
}

/// Problems that make a target ineligible regardless of its data.
fn eligibility(record: &ConnectionRecord) -> Option<&'static str> {
    if !record.active {
        Some("connection_disabled")
    } else if record.access_mode != AccessMode::ReadWrite {
        Some("connection_read_only")
    } else if !record.capabilities().contains(Capability::DataModification)
        || !record.capabilities().contains(Capability::Transactions)
    {
        Some("capability_not_supported")
    } else {
        None
    }
}

fn referenced_columns<'a>(shape: &'a Shape, changes: &'a BTreeMap<String, Value>) -> Vec<&'a str> {
    let mut cols: Vec<&str> = changes.keys().map(String::as_str).collect();
    match shape {
        Shape::Record { key } => cols.extend(key.keys().map(String::as_str)),
        Shape::Filter { filter, .. } => cols.extend(filter.iter().map(|f| f.column.as_str())),
    }
    cols.sort_unstable();
    cols.dedup();
    cols
}

/// Validate the change against one target's live table and build its parameterized spec.
fn build_spec(
    table: &Table,
    shape: &Shape,
    changes: &BTreeMap<String, Value>,
    current: Option<&[Option<String>]>,
) -> Result<UpdateSpec, ApiError> {
    let mut assignments: Vec<Assignment> = Vec::with_capacity(changes.len());
    for (column, value) in changes {
        let col = table
            .column(column)
            .ok_or_else(|| ApiError::validation("changes", "unknown column"))?;
        if col.generated {
            return Err(ApiError::validation(
                "changes",
                "generated columns cannot be assigned",
            ));
        }
        if value.is_null() && !col.nullable {
            return Err(ApiError::validation(
                "changes",
                "column does not accept null",
            ));
        }
        assignments.push(Assignment {
            column: column.clone(),
            data_type: col.data_type.clone(),
            value: value_to_text(value, &col.data_type)
                .map_err(|m| ApiError::validation("changes", m))?,
        });
    }
    let mut conditions: Vec<Condition> = Vec::new();
    match shape {
        Shape::Record { key } => {
            for (column, data_type, value) in identity_values(table, key)? {
                conditions.push(Condition::Equals {
                    column,
                    data_type,
                    value,
                });
            }
            // Optimistic concurrency: the changed columns still hold the previewed values.
            if let Some(current) = current {
                for (assignment, old) in assignments.iter().zip(current) {
                    conditions.push(Condition::Unchanged {
                        column: assignment.column.clone(),
                        data_type: assignment.data_type.clone(),
                        value: old.clone(),
                    });
                }
            }
        }
        Shape::Filter { filter, .. } => {
            for f in filter {
                let col = table
                    .column(&f.column)
                    .ok_or_else(|| ApiError::validation("filter", "unknown column"))?;
                let ty: &str = &col.data_type;
                conditions.push(match f.op {
                    FilterOp::Eq => {
                        let v: &Value =
                            f.value.as_ref().filter(|v| !v.is_null()).ok_or_else(|| {
                                ApiError::validation(
                                    "filter",
                                    "eq needs a non-null value (use is_null)",
                                )
                            })?;
                        Condition::Equals {
                            column: f.column.clone(),
                            data_type: ty.to_owned(),
                            value: value_to_text(v, ty)
                                .map_err(|m| ApiError::validation("filter", m))?
                                .unwrap_or_default(),
                        }
                    }
                    FilterOp::In => {
                        let values: &Vec<Value> = f
                            .values
                            .as_ref()
                            .filter(|v| (1..=MAX_IN_VALUES).contains(&v.len()))
                            .ok_or_else(|| {
                                ApiError::validation("filter", "in needs 1-1000 values")
                            })?;
                        let texts: Vec<String> = values
                            .iter()
                            .map(|v| {
                                value_to_text(v, ty)
                                    .map_err(|m| ApiError::validation("filter", m))?
                                    .ok_or_else(|| {
                                        ApiError::validation("filter", "in values cannot be null")
                                    })
                            })
                            .collect::<Result<_, _>>()?;
                        Condition::In {
                            column: f.column.clone(),
                            data_type: ty.to_owned(),
                            values: texts,
                        }
                    }
                    FilterOp::IsNull => Condition::IsNull {
                        column: f.column.clone(),
                    },
                    FilterOp::IsNotNull => Condition::IsNotNull {
                        column: f.column.clone(),
                    },
                });
            }
        }
    }
    Ok(UpdateSpec {
        table: table.table_ref(),
        assignments,
        conditions,
    })
}

/// Inspect one target: snapshot freshness, compatibility, spec, expected rows.
async fn plan_target(
    state: AppState,
    actor: Uuid,
    record: ConnectionRecord,
    table: TableRef,
    shape: Shape,
    changes: Arc<BTreeMap<String, Value>>,
    baseline: Option<Arc<Table>>,
) -> Result<(Plan, Option<Table>), ApiError> {
    if let Some(reason) = eligibility(&record) {
        return Ok((Plan::blocked(record, reason), None));
    }
    let snap: Arc<CachedSnapshot> = match catalog::latest(&state, actor, &record).await {
        Ok(s) => s,
        Err(ApiError::Conflict {
            code: "snapshot_required",
            ..
        }) => {
            return Ok((Plan::blocked(record, "snapshot_required"), None));
        }
        Err(e) => return Err(e),
    };
    let Some(snapshot_table) = snap.schema.table(&table) else {
        return Ok((Plan::blocked(record, "table_not_in_snapshot"), None));
    };
    let pool = match connections::pool(&state, &record).await {
        Ok(p) => p,
        Err(ApiError::Connector(e)) => return Ok((Plan::blocked(record, e.code()), None)),
        Err(e) => return Err(e),
    };
    let live: Table = match live_table(&pool, &table).await {
        Ok(Some(t)) => t,
        Ok(None) => return Ok((Plan::blocked(record, "table_missing"), None)),
        Err(e) => return Ok((Plan::blocked(record, e.code()), None)),
    };
    let digest: [u8; 32] = live.digest();
    if digest != snapshot_table.digest() {
        return Ok((
            Plan::blocked(record, "metadata_stale: refresh the schema snapshot"),
            None,
        ));
    }
    if !live.kind.is_writable() {
        return Ok((Plan::blocked(record, "table_not_writable"), None));
    }
    if let Some(base) = &baseline {
        for column in referenced_columns(&shape, &changes) {
            match (base.column(column), live.column(column)) {
                (Some(b), Some(t)) if b.data_type == t.data_type => {}
                (Some(b), Some(t)) => {
                    return Ok((
                        Plan::blocked(
                            record,
                            format!(
                                "incompatible_schema: {column} is {} (baseline {})",
                                t.data_type, b.data_type
                            ),
                        ),
                        None,
                    ));
                }
                _ => {
                    return Ok((
                        Plan::blocked(
                            record,
                            format!("incompatible_schema: column {column} missing"),
                        ),
                        None,
                    ));
                }
            }
        }
    }
    let current: Option<Vec<Option<String>>> = match &shape {
        Shape::Record { key } => {
            let identity = identity_values(&live, key)?;
            let columns: Vec<String> = changes.keys().cloned().collect();
            match mutate::current_values(&pool, &table, &identity, &columns).await {
                Ok(Some(values)) => Some(values),
                Ok(None) => {
                    return Err(ApiError::conflict(
                        "record_not_found",
                        "No row has this key",
                    ));
                }
                Err(e) => return Ok((Plan::blocked(record, e.code()), None)),
            }
        }
        Shape::Filter { .. } => None,
    };
    let spec: UpdateSpec = build_spec(&live, &shape, &changes, current.as_deref())?;
    let cap: i64 = match &shape {
        Shape::Record { .. } => 1,
        Shape::Filter { max_rows, .. } => *max_rows,
    };
    let pending: i64 = match mutate::count_pending_read_only(&pool, &spec, cap).await {
        Ok(n) => n,
        Err(e) => return Ok((Plan::blocked(record, e.code()), None)),
    };
    if pending > cap {
        return Ok((
            Plan::blocked(record, format!("too_many_rows: more than {cap} rows match")),
            None,
        ));
    }
    if matches!(shape, Shape::Record { .. }) && pending == 0 {
        return Err(ApiError::validation(
            "changes",
            "the record already has these values",
        ));
    }
    Ok((
        Plan {
            record,
            blocked_reason: None,
            expected_rows: Some(pending),
            table_digest: Some(digest),
            spec: Some(spec),
        },
        Some(live),
    ))
}

fn validate_changes(changes: &BTreeMap<String, Value>) -> Result<(), ApiError> {
    if changes.is_empty() || changes.len() > MAX_CHANGES {
        return Err(ApiError::validation("changes", "1-32 columns"));
    }
    Ok(())
}

fn validate_table(table: &TableRef) -> Result<(), ApiError> {
    let ok = |s: &str| (1..=63).contains(&s.len()) && !s.chars().any(char::is_control);
    if ok(&table.schema) && ok(&table.name) {
        Ok(())
    } else {
        Err(ApiError::validation(
            "table",
            "schema and name are 1-63 characters",
        ))
    }
}

/// Preview a single-record update on one connection.
pub async fn preview_record_update(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    connection_id: Uuid,
    input: RecordUpdateInput,
) -> Result<OperationView, ApiError> {
    validate_changes(&input.changes)?;
    validate_table(&input.table)?;
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let record: ConnectionRecord = resolve_targets(
        state,
        principal,
        organization,
        &[connection_id],
        OperationKind::RecordUpdate,
    )
    .await?
    .pop()
    .ok_or(ApiError::NotFound)?;
    if let Some(reason) = eligibility(&record) {
        return Err(ApiError::conflict(reason, "Connection cannot be written"));
    }
    let snap: Arc<CachedSnapshot> = catalog::latest(state, principal.user_id, &record).await?;
    let table: &Table = snap.schema.table(&input.table).ok_or(ApiError::NotFound)?;
    // Validate before touching the customer database.
    if input.changes.keys().any(|c| table.column(c).is_none()) {
        return Err(ApiError::validation("changes", "unknown column"));
    }
    identity_values(table, &input.key)?;
    let (_, identity) = identity_of(table);
    let identity_cols: HashSet<&str> = identity.iter().map(|(c, _)| c.as_str()).collect();
    let pk_change: bool = input
        .changes
        .keys()
        .any(|c| identity_cols.contains(c.as_str()));
    let mut warnings: Vec<String> = Vec::new();
    let mut dependency_block: Option<String> = None;
    if pk_change {
        if !input.acknowledge_primary_key_change {
            return Err(ApiError::validation(
                "acknowledge_primary_key_change",
                "changing identity columns must be acknowledged explicitly",
            ));
        }
        warnings.push(PK_WARNING.to_owned());
        // Dependent rows through verified and configured relationships (one statement).
        let key_values: Vec<String> = identity_values(table, &input.key)?
            .into_iter()
            .map(|(_, _, v)| v)
            .collect();
        let incoming: Vec<&Edge> = snap.graph.dependents(&input.table);
        let pool = connections::pool(state, &record).await?;
        if let Some(found) = pg_records::lookup(&pool, table, &key_values, &[], &incoming).await? {
            for (edge, dep) in incoming.iter().zip(&found.dependents) {
                if dep.count == 0 {
                    continue;
                }
                let on_update: Option<&str> = snap
                    .schema
                    .table(&edge.from)
                    .and_then(|t| t.foreign_keys.iter().find(|fk| fk.name == edge.name))
                    .map(|fk| fk.on_update.as_str());
                match (edge.status, on_update) {
                    (EdgeStatus::Verified, Some("cascade")) => warnings.push(format!(
                        "{}{} dependent row(s) in {} will be updated by ON UPDATE CASCADE",
                        dep.count,
                        if dep.capped { "+" } else { "" },
                        edge.from
                    )),
                    (EdgeStatus::Verified, _) => {
                        dependency_block = Some(format!(
                            "referenced_by_dependents: {} row(s) in {} reference this key ({})",
                            dep.count, edge.from, edge.name
                        ));
                    }
                    _ => warnings.push(format!(
                        "{} row(s) in {} reference this key through a configured relationship and will no longer match",
                        dep.count, edge.from
                    )),
                }
            }
        }
    }
    let shape: Shape = Shape::Record {
        key: input.key.clone(),
    };
    let (mut plan, _) = plan_target(
        state.clone(),
        principal.user_id,
        record,
        input.table.clone(),
        shape,
        Arc::new(input.changes.clone()),
        None,
    )
    .await?;
    if let Some(block) = dependency_block {
        plan.blocked_reason = Some(block);
        plan.spec = None;
    }
    let changed: Vec<String> = input.changes.keys().cloned().collect();
    persist(
        state,
        principal,
        ctx,
        OperationKind::RecordUpdate,
        &input.table,
        changed,
        pk_change,
        warnings,
        vec![plan],
    )
    .await
}

/// Preview one change across several connections (multi-tenant bulk update).
pub async fn preview_bulk_update(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    input: BulkUpdateInput,
) -> Result<OperationView, ApiError> {
    validate_changes(&input.changes)?;
    validate_table(&input.table)?;
    if input.filter.is_empty() || input.filter.len() > MAX_CONDITIONS {
        return Err(ApiError::validation(
            "filter",
            "1-16 conditions (unfiltered updates are not allowed)",
        ));
    }
    let max_rows: i64 = input.max_rows_per_target.unwrap_or(DEFAULT_MAX_ROWS);
    if !(1..=MAX_ROWS_LIMIT).contains(&max_rows) {
        return Err(ApiError::validation("max_rows_per_target", "1-10000"));
    }
    let mut ids: Vec<Uuid> = input.connection_ids.clone();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() || ids.len() > MAX_TARGETS {
        return Err(ApiError::validation(
            "connection_ids",
            "1-50 distinct connections",
        ));
    }
    let baseline_id: Uuid = input.baseline_connection_id.unwrap_or(ids[0]);
    if !ids.contains(&baseline_id) {
        return Err(ApiError::validation(
            "baseline_connection_id",
            "must be one of connection_ids",
        ));
    }
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let records: Vec<ConnectionRecord> = resolve_targets(
        state,
        principal,
        organization,
        &ids,
        OperationKind::BulkUpdate,
    )
    .await?;
    let baseline_record: &ConnectionRecord = records
        .iter()
        .find(|r| r.id == baseline_id)
        .ok_or(ApiError::NotFound)?;

    // The baseline's live table defines the expected column types for every other target.
    let baseline_pool = connections::pool(state, baseline_record).await?;
    let baseline_table: Table =
        live_table(&baseline_pool, &input.table)
            .await?
            .ok_or_else(|| {
                ApiError::conflict(
                    "table_missing",
                    "Table not found on the baseline connection",
                )
            })?;
    let (_, identity) = identity_of(&baseline_table);
    if input
        .changes
        .keys()
        .any(|c| identity.iter().any(|(i, _)| i == c))
    {
        return Err(ApiError::validation(
            "changes",
            "identity (primary key) columns can only be changed by a single-record update",
        ));
    }
    for column in input
        .changes
        .keys()
        .chain(input.filter.iter().map(|f| &f.column))
    {
        if baseline_table.column(column).is_none() {
            return Err(ApiError::validation(
                "changes",
                "unknown column on the baseline table",
            ));
        }
    }
    let baseline: Arc<Table> = Arc::new(baseline_table);
    let changes: Arc<BTreeMap<String, Value>> = Arc::new(input.changes.clone());
    let shape: Shape = Shape::Filter {
        filter: input.filter.clone(),
        max_rows,
    };

    // Inspect targets concurrently, bounded by the configured bulk concurrency.
    let limit: Arc<Semaphore> = Arc::new(Semaphore::new(state.bulk_concurrency));
    let mut tasks: JoinSet<Result<(Plan, Option<Table>), ApiError>> = JoinSet::new();
    for record in records {
        let permit = Arc::clone(&limit);
        let (state, table, shape, changes, baseline) = (
            state.clone(),
            input.table.clone(),
            shape.clone(),
            Arc::clone(&changes),
            Some(Arc::clone(&baseline)),
        );
        let actor: Uuid = principal.user_id;
        tasks.spawn(async move {
            let _permit = permit
                .acquire_owned()
                .await
                .map_err(|_| ApiError::Internal("concurrency limiter closed".into()))?;
            plan_target(state, actor, record, table, shape, changes, baseline).await
        });
    }
    let mut plans: Vec<Plan> = Vec::with_capacity(ids.len());
    while let Some(joined) = tasks.join_next().await {
        let (plan, _) = joined.map_err(|_| ApiError::Internal("preview task failed".into()))??;
        plans.push(plan);
    }
    plans.sort_by_key(|p| p.record.id);
    let changed: Vec<String> = input.changes.keys().cloned().collect();
    persist(
        state,
        principal,
        ctx,
        OperationKind::BulkUpdate,
        &input.table,
        changed,
        false,
        Vec::new(),
        plans,
    )
    .await
}

/// Load and authorize every target (one query). Any unauthorized target fails the request.
async fn resolve_targets(
    state: &AppState,
    principal: &Principal,
    organization: Uuid,
    ids: &[Uuid],
    kind: OperationKind,
) -> Result<Vec<ConnectionRecord>, ApiError> {
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let records: Vec<ConnectionRecord> = load_records(&mut tx, organization, ids).await?;
    tx.commit().await?;
    if records.len() != ids.len() {
        return Err(ApiError::NotFound);
    }
    for record in &records {
        authorize_target(principal, record, kind)?;
    }
    Ok(records)
}

fn preview_digest(
    id: Uuid,
    kind: OperationKind,
    table: &TableRef,
    spec_json: &[u8],
    plans: &[Plan],
) -> [u8; 32] {
    let mut buf: Vec<u8> = Vec::with_capacity(256 + spec_json.len());
    buf.extend_from_slice(b"stacknerve.data_operation.preview.v1");
    buf.extend_from_slice(id.as_bytes());
    buf.extend_from_slice(kind.as_str().as_bytes());
    buf.extend_from_slice(table.to_string().as_bytes());
    buf.extend_from_slice(&sha256(spec_json));
    for p in plans {
        buf.extend_from_slice(p.record.id.as_bytes());
        buf.extend_from_slice(p.blocked_reason.as_deref().unwrap_or("ready").as_bytes());
        buf.extend_from_slice(&p.expected_rows.unwrap_or(-1).to_be_bytes());
        buf.extend_from_slice(p.table_digest.as_ref().map_or(&[0u8; 32][..], |d| &d[..]));
    }
    sha256(&buf)
}

#[allow(clippy::too_many_arguments)]
async fn persist(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    kind: OperationKind,
    table: &TableRef,
    changed: Vec<String>,
    primary_key_change: bool,
    warnings: Vec<String>,
    plans: Vec<Plan>,
) -> Result<OperationView, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let id: Uuid = Uuid::now_v7();
    let now: OffsetDateTime = state.clock.now();
    let stored: StoredSpec = StoredSpec {
        specs: plans
            .iter()
            .filter_map(|p| p.spec.clone().map(|s| (p.record.id, s)))
            .collect(),
    };
    let spec_json: Vec<u8> = serde_json::to_vec(&stored)
        .map_err(|e| ApiError::Internal(format!("spec serialization: {e}")))?;
    let sealed = state
        .keys
        .seal(&spec_json, &aad(OPERATION_SPEC_DOMAIN, &[id.as_bytes()]))
        .map_err(|e| ApiError::Internal(format!("spec encryption: {e}")))?;
    let digest: [u8; 32] = preview_digest(id, kind, table, &spec_json, &plans);

    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    sqlx::query(
        "INSERT INTO data_operations (id, organization_id, kind, status, schema_name, table_name, changed_columns, \
           spec_ciphertext, spec_nonce, spec_key_version, preview_digest, primary_key_change, created_at, created_by, expires_at) \
         VALUES ($1, $2, $3, 'previewed', $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(id)
    .bind(organization)
    .bind(kind.as_str())
    .bind(&table.schema)
    .bind(&table.name)
    .bind(&changed)
    .bind(&sealed.ciphertext)
    .bind(sealed.nonce.as_slice())
    .bind(sealed.key_version)
    .bind(digest.as_slice())
    .bind(primary_key_change)
    .bind(now)
    .bind(principal.user_id)
    .bind(now + PREVIEW_VALIDITY)
    .execute(&mut *tx)
    .await?;
    let n: usize = plans.len();
    let mut connection_ids: Vec<Uuid> = Vec::with_capacity(n);
    let mut projects: Vec<Uuid> = Vec::with_capacity(n);
    let mut environments: Vec<Uuid> = Vec::with_capacity(n);
    let mut keys: Vec<Vec<u8>> = Vec::with_capacity(n);
    let mut statuses: Vec<&str> = Vec::with_capacity(n);
    let mut reasons: Vec<Option<String>> = Vec::with_capacity(n);
    let mut digests: Vec<Option<Vec<u8>>> = Vec::with_capacity(n);
    let mut expected: Vec<Option<i64>> = Vec::with_capacity(n);
    for p in &plans {
        connection_ids.push(p.record.id);
        projects.push(p.record.project_id);
        environments.push(p.record.environment_id);
        // Per-target idempotency key: one execution claim per (operation, connection).
        keys.push(sha256(&[id.as_bytes().as_slice(), p.record.id.as_bytes()].concat()).to_vec());
        statuses.push(if p.blocked_reason.is_some() {
            "blocked"
        } else {
            "ready"
        });
        reasons.push(p.blocked_reason.clone());
        digests.push(p.table_digest.map(|d| d.to_vec()));
        expected.push(p.expected_rows);
    }
    sqlx::query(
        "INSERT INTO data_operation_targets (operation_id, organization_id, connection_id, project_id, environment_id, \
           target_key, status, blocked_reason, table_digest, expected_rows) \
         SELECT $1, $2, * FROM unnest($3::uuid[], $4::uuid[], $5::uuid[], $6::bytea[], $7::text[], $8::text[], $9::bytea[], $10::int8[])",
    )
    .bind(id)
    .bind(organization)
    .bind(&connection_ids)
    .bind(&projects)
    .bind(&environments)
    .bind(&keys)
    .bind(&statuses)
    .bind(&reasons)
    .bind(&digests)
    .bind(&expected)
    .execute(&mut *tx)
    .await?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::OperationPreviewed,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Operation, id)
        .context(ctx)
        .details(
            Details::new()
                .text("kind", kind.as_str())
                .int("targets", i64::try_from(n).unwrap_or(0))
                .int(
                    "blocked",
                    i64::try_from(reasons.iter().filter(|r| r.is_some()).count()).unwrap_or(0),
                )
                .flag("primary_key_change", primary_key_change),
        ),
    )
    .await?;
    let mut view: OperationView = load_view(&mut tx, organization, id).await?;
    tx.commit().await?;
    view.warnings
        .extend(warnings.into_iter().filter(|w| w != PK_WARNING));
    Ok(view)
}

// ---------------------------------------------------------------------------------------
// Read, approve, execute, reconcile
// ---------------------------------------------------------------------------------------

async fn load_view(
    conn: &mut PgConnection,
    organization: Uuid,
    id: Uuid,
) -> Result<OperationView, ApiError> {
    let op: PgRow = sqlx::query(
        "SELECT id, kind, status, schema_name, table_name, changed_columns, primary_key_change, preview_digest, \
                created_by, created_at, expires_at, approved_by, approved_at, executed_at, completed_at \
         FROM data_operations WHERE id = $1 AND organization_id = $2",
    )
    .bind(id)
    .bind(organization)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(ApiError::NotFound)?;
    let rows = sqlx::query(
        "SELECT connection_id, project_id, environment_id, status, blocked_reason, expected_rows, affected_rows, \
                error_code, attempts, finished_at \
         FROM data_operation_targets WHERE operation_id = $1 ORDER BY connection_id",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let mut summary: OperationSummary = OperationSummary::default();
    let mut targets: Vec<TargetView> = Vec::with_capacity(rows.len());
    for row in &rows {
        let t: TargetView = TargetView {
            connection_id: row.try_get("connection_id")?,
            project_id: row.try_get("project_id")?,
            environment_id: row.try_get("environment_id")?,
            status: row.try_get("status")?,
            blocked_reason: row.try_get("blocked_reason")?,
            expected_rows: row.try_get("expected_rows")?,
            affected_rows: row.try_get("affected_rows")?,
            error_code: row.try_get("error_code")?,
            attempts: row.try_get("attempts")?,
            finished_at: row.try_get("finished_at")?,
        };
        summary.targets += 1;
        match t.status.as_str() {
            "ready" => summary.ready += 1,
            "blocked" => summary.blocked += 1,
            "executing" => summary.executing += 1,
            "succeeded" => summary.succeeded += 1,
            "failed" => summary.failed += 1,
            "not_applied" => summary.not_applied += 1,
            _ => summary.uncertain += 1,
        }
        summary.expected_rows += t.expected_rows.unwrap_or(0);
        summary.affected_rows += t.affected_rows.unwrap_or(0);
        targets.push(t);
    }
    let kind: String = op.try_get("kind")?;
    let digest: Vec<u8> = op.try_get("preview_digest")?;
    let primary_key_change: bool = op.try_get("primary_key_change")?;
    let mut warnings: Vec<String> = Vec::new();
    if primary_key_change {
        warnings.push(PK_WARNING.to_owned());
    }
    Ok(OperationView {
        id: op.try_get("id")?,
        kind: OperationKind::parse(&kind)
            .ok_or_else(|| ApiError::Internal("unknown operation kind".into()))?,
        status: op.try_get("status")?,
        schema: op.try_get("schema_name")?,
        table: op.try_get("table_name")?,
        changed_columns: op.try_get("changed_columns")?,
        primary_key_change,
        warnings,
        preview_digest: HEXLOWER.encode(&digest),
        created_by: op.try_get("created_by")?,
        created_at: op.try_get("created_at")?,
        expires_at: op.try_get("expires_at")?,
        approved_by: op.try_get("approved_by")?,
        approved_at: op.try_get("approved_at")?,
        executed_at: op.try_get("executed_at")?,
        completed_at: op.try_get("completed_at")?,
        summary,
        targets,
    })
}

/// Operations are visible to their creator and to Organization Admins.
fn may_view(principal: &Principal, organization: Uuid, created_by: Uuid) -> bool {
    created_by == principal.user_id
        || principal.allows(
            Permission::ConnectionManage,
            &ResourcePath::organization(organization),
        )
}

pub async fn get_operation(
    state: &AppState,
    principal: &Principal,
    id: Uuid,
) -> Result<OperationView, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let view: OperationView = load_view(&mut tx, organization, id).await?;
    tx.commit().await?;
    if !may_view(principal, organization, view.created_by) {
        return Err(ApiError::NotFound);
    }
    Ok(view)
}

#[derive(Debug, Serialize)]
pub struct OperationListItem {
    pub id: Uuid,
    pub kind: String,
    pub status: String,
    pub schema: String,
    pub table: String,
    pub created_by: Uuid,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
}

pub async fn list_operations(
    state: &AppState,
    principal: &Principal,
    page: PageRequest,
) -> Result<Page<OperationListItem>, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let all: bool = principal.allows(
        Permission::ConnectionManage,
        &ResourcePath::organization(organization),
    );
    let (after_at, after_id) = page.after();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant_read_only(principal.user_id, organization),
    )
    .await?;
    let rows = sqlx::query(
        "SELECT id, kind, status, schema_name, table_name, created_by, created_at FROM data_operations \
         WHERE organization_id = $1 AND ($2 OR created_by = $3) \
           AND ($4::timestamptz IS NULL OR (created_at, id) < ($4, $5)) \
         ORDER BY created_at DESC, id DESC LIMIT $6",
    )
    .bind(organization)
    .bind(all)
    .bind(principal.user_id)
    .bind(after_at)
    .bind(after_id)
    .bind(page.fetch_limit())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let items: Vec<OperationListItem> = rows
        .iter()
        .map(|row| {
            Ok(OperationListItem {
                id: row.try_get("id")?,
                kind: row.try_get("kind")?,
                status: row.try_get("status")?,
                schema: row.try_get("schema_name")?,
                table: row.try_get("table_name")?,
                created_by: row.try_get("created_by")?,
                created_at: row.try_get("created_at")?,
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(page.finish(items, |i| (i.created_at, i.id)))
}

/// Lock an operation and re-authorize the caller on every non-blocked target.
async fn lock_for_action(
    conn: &mut PgConnection,
    principal: &Principal,
    organization: Uuid,
    id: Uuid,
) -> Result<(PgRow, OperationKind, Vec<ConnectionRecord>), ApiError> {
    let op: PgRow = sqlx::query(
        "SELECT kind, status, created_by, expires_at, preview_digest, spec_ciphertext, spec_nonce, spec_key_version \
         FROM data_operations WHERE id = $1 AND organization_id = $2 FOR UPDATE",
    )
    .bind(id)
    .bind(organization)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or(ApiError::NotFound)?;
    if !may_view(principal, organization, op.try_get("created_by")?) {
        return Err(ApiError::NotFound);
    }
    let kind: OperationKind = OperationKind::parse(&op.try_get::<String, _>("kind")?)
        .ok_or_else(|| ApiError::Internal("unknown operation kind".into()))?;
    let target_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT connection_id FROM data_operation_targets WHERE operation_id = $1 AND status <> 'blocked'",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let records: Vec<ConnectionRecord> = load_records(conn, organization, &target_ids).await?;
    if records.len() != target_ids.len() {
        return Err(ApiError::conflict(
            "target_missing",
            "A target connection no longer exists",
        ));
    }
    for record in &records {
        authorize_target(principal, record, kind)?;
    }
    Ok((op, kind, records))
}

pub async fn approve(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    id: Uuid,
    preview_digest_hex: &str,
) -> Result<OperationView, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    let (op, kind, records) = lock_for_action(&mut tx, principal, organization, id).await?;
    let status: String = op.try_get("status")?;
    if status != "previewed" {
        return Err(ApiError::conflict(
            "operation_not_previewed",
            "Only a previewed operation can be approved",
        ));
    }
    if op.try_get::<OffsetDateTime, _>("expires_at")? <= now {
        return Err(ApiError::conflict(
            "operation_expired",
            "The preview expired; preview again",
        ));
    }
    let digest: Vec<u8> = op.try_get("preview_digest")?;
    if HEXLOWER.encode(&digest) != preview_digest_hex.to_ascii_lowercase() {
        return Err(ApiError::conflict(
            "preview_digest_mismatch",
            "Approval does not match the current preview",
        ));
    }
    if records.is_empty() {
        return Err(ApiError::conflict(
            "nothing_to_execute",
            "Every target is blocked",
        ));
    }
    sqlx::query("UPDATE data_operations SET status = 'approved', approved_by = $1, approved_at = $2 WHERE id = $3")
        .bind(principal.user_id)
        .bind(now)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    chain::append(
        &mut tx,
        now,
        NewSecurityEvent::new(
            SecurityAction::OperationApproved,
            Outcome::Success,
            Some(organization),
        )
        .actor(principal.user_id)
        .target(TargetType::Operation, id)
        .context(ctx)
        .details(
            Details::new()
                .text("kind", kind.as_str())
                .int("targets", i64::try_from(records.len()).unwrap_or(0)),
        ),
    )
    .await?;
    let view: OperationView = load_view(&mut tx, organization, id).await?;
    tx.commit().await?;
    Ok(view)
}

fn open_spec(state: &AppState, id: Uuid, op: &PgRow) -> Result<StoredSpec, ApiError> {
    let ciphertext: Vec<u8> = op.try_get("spec_ciphertext")?;
    let nonce: Vec<u8> = op.try_get("spec_nonce")?;
    let plain = state
        .keys
        .open(
            &ciphertext,
            &nonce,
            op.try_get("spec_key_version")?,
            &aad(OPERATION_SPEC_DOMAIN, &[id.as_bytes()]),
        )
        .map_err(|_| ApiError::Internal("operation spec decryption failed".into()))?;
    serde_json::from_slice(plain.expose_secret())
        .map_err(|e| ApiError::Internal(format!("operation spec: {e}")))
}

struct Claimed {
    record: ConnectionRecord,
    spec: UpdateSpec,
    expected_rows: i64,
    table_digest: Vec<u8>,
}

/// Execute (or retry) an approved operation. Requires an `Idempotency-Key`.
pub async fn execute(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    key: &IdempotencyKey,
    id: Uuid,
) -> Result<OperationView, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let request: [u8; 32] = fingerprint(&[b"execute_operation", id.as_bytes()]);
    let now: OffsetDateTime = state.clock.now();

    // Phase A: durable claim (audit intent) before any customer database is touched.
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    idempotency_guard(&mut tx, principal.user_id, key, &request).await?;
    let (op, kind, records) = lock_for_action(&mut tx, principal, organization, id).await?;
    let status: String = op.try_get("status")?;
    if !matches!(
        status.as_str(),
        "approved" | "partially_completed" | "failed"
    ) {
        return Err(ApiError::conflict(
            "operation_not_executable",
            "The operation is not approved or already finished",
        ));
    }
    if op.try_get::<OffsetDateTime, _>("expires_at")? <= now {
        return Err(ApiError::conflict(
            "operation_expired",
            "The preview expired; preview again",
        ));
    }
    let claimed_rows: Vec<(Uuid, Option<i64>, Option<Vec<u8>>)> = sqlx::query_as(
        "UPDATE data_operation_targets SET status = 'executing', attempts = attempts + 1, started_at = $2, \
           error_code = NULL, finished_at = NULL \
         WHERE operation_id = $1 AND status IN ('ready', 'failed') \
         RETURNING connection_id, expected_rows, table_digest",
    )
    .bind(id)
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;
    if claimed_rows.is_empty() {
        return Err(ApiError::conflict(
            "nothing_to_execute",
            "No target is ready or retryable",
        ));
    }
    sqlx::query("UPDATE data_operations SET status = 'executing', executed_at = coalesce(executed_at, $2) WHERE id = $1")
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let mut specs: BTreeMap<Uuid, UpdateSpec> = open_spec(state, id, &op)?.specs;
    let mut by_id: HashMap<Uuid, ConnectionRecord> =
        records.into_iter().map(|r| (r.id, r)).collect();
    let mut claimed: Vec<Claimed> = Vec::with_capacity(claimed_rows.len());
    for (connection_id, expected, digest) in claimed_rows {
        let (Some(record), Some(spec), Some(expected_rows), Some(table_digest)) = (
            by_id.remove(&connection_id),
            specs.remove(&connection_id),
            expected,
            digest,
        ) else {
            return Err(ApiError::Internal("claimed target without plan".into()));
        };
        claimed.push(Claimed {
            record,
            spec,
            expected_rows,
            table_digest,
        });
    }
    idempotency_record(&mut tx, principal.user_id, key, &request, id, now).await?;
    tx.commit().await?;

    // Phase B: one transaction per target, bounded concurrency.
    let limit: Arc<Semaphore> = Arc::new(Semaphore::new(state.bulk_concurrency));
    let mut tasks: JoinSet<(Uuid, TargetOutcome, Duration)> = JoinSet::new();
    let mut pending: HashMap<Uuid, ConnectionRecord> = HashMap::with_capacity(claimed.len());
    for c in claimed {
        pending.insert(c.record.id, c.record.clone());
        let state: AppState = state.clone();
        let permit = Arc::clone(&limit);
        tasks.spawn(async move {
            let started: Instant = Instant::now();
            let _permit = permit.acquire_owned().await;
            let outcome: TargetOutcome = match connections::pool(&state, &c.record).await {
                Ok(pool) => mutate::execute(&pool, &c.spec, c.expected_rows, &c.table_digest).await,
                Err(ApiError::Connector(e)) => TargetOutcome::Failed { code: e.code() },
                Err(_) => TargetOutcome::Failed {
                    code: "connector_error",
                },
            };
            (c.record.id, outcome, started.elapsed())
        });
    }
    let mut results: Vec<(ConnectionRecord, TargetOutcome, Duration)> =
        Vec::with_capacity(pending.len());
    while let Some(joined) = tasks.join_next().await {
        if let Ok((connection_id, outcome, elapsed)) = joined
            && let Some(record) = pending.remove(&connection_id)
        {
            results.push((record, outcome, elapsed));
        }
    }
    // A task that died cannot tell whether it committed.
    for (_, record) in pending.drain() {
        results.push((
            record,
            TargetOutcome::Uncertain {
                code: "executor_failed",
            },
            Duration::ZERO,
        ));
    }

    // Phase C: record results (set-based), operation status and activity audit.
    let finished: OffsetDateTime = state.clock.now();
    let events: Vec<NewActivityEvent> = results
        .iter()
        .map(|(record, outcome, elapsed)| NewActivityEvent {
            organization_id: organization,
            project_id: Some(record.project_id),
            environment_id: Some(record.environment_id),
            connection_id: Some(record.id),
            actor_user_id: principal.user_id,
            category: kind.category(),
            occurred_at: finished,
            source_ip: Some(ctx.source_ip),
            result: match outcome {
                TargetOutcome::Succeeded { .. } => ActivityResult::Success,
                _ => ActivityResult::Failure,
            },
            duration_ms: u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX),
            affected_rows: match outcome {
                TargetOutcome::Succeeded { affected } => u64::try_from(*affected).ok(),
                _ => Some(0),
            },
            request_id: Some(ctx.request_id),
        })
        .collect();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    write_results(&mut tx, id, &results, finished).await?;
    activity::record_batch(&mut tx, &events).await?;
    let view: OperationView = load_view(&mut tx, organization, id).await?;
    tx.commit().await?;
    tracing::info!(operation_id = %id, targets = results.len(), status = %view.status, "data operation executed");
    Ok(view)
}

fn outcome_columns(outcome: &TargetOutcome) -> (&'static str, Option<i64>, Option<&'static str>) {
    match outcome {
        TargetOutcome::Succeeded { affected } => ("succeeded", Some(*affected), None),
        TargetOutcome::NotApplied { code, .. } => ("not_applied", Some(0), Some(code)),
        TargetOutcome::Failed { code } => ("failed", Some(0), Some(code)),
        TargetOutcome::Uncertain { code } => ("uncertain", None, Some(code)),
    }
}

async fn write_results(
    conn: &mut PgConnection,
    id: Uuid,
    results: &[(ConnectionRecord, TargetOutcome, Duration)],
    finished: OffsetDateTime,
) -> Result<(), ApiError> {
    let mut ids: Vec<Uuid> = Vec::with_capacity(results.len());
    let mut statuses: Vec<&str> = Vec::with_capacity(results.len());
    let mut affected: Vec<Option<i64>> = Vec::with_capacity(results.len());
    let mut codes: Vec<Option<&str>> = Vec::with_capacity(results.len());
    for (record, outcome, _) in results {
        let (status, rows, code) = outcome_columns(outcome);
        ids.push(record.id);
        statuses.push(status);
        affected.push(rows);
        codes.push(code);
    }
    sqlx::query(
        "UPDATE data_operation_targets t SET status = r.status, affected_rows = r.affected, error_code = r.code, \
           finished_at = $2 \
         FROM unnest($3::uuid[], $4::text[], $5::int8[], $6::text[]) AS r(connection_id, status, affected, code) \
         WHERE t.operation_id = $1 AND t.connection_id = r.connection_id",
    )
    .bind(id)
    .bind(finished)
    .bind(&ids)
    .bind(&statuses)
    .bind(&affected)
    .bind(&codes)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "UPDATE data_operations o SET status = CASE \
             WHEN s.uncertain > 0 OR s.executing > 0 THEN 'needs_reconciliation' \
             WHEN s.succeeded > 0 AND s.succeeded = s.eligible THEN 'completed' \
             WHEN s.succeeded > 0 THEN 'partially_completed' \
             ELSE 'failed' END, \
           completed_at = CASE WHEN s.uncertain > 0 OR s.executing > 0 THEN NULL ELSE $2 END \
         FROM (SELECT count(*) FILTER (WHERE status = 'uncertain') AS uncertain, \
                      count(*) FILTER (WHERE status = 'executing') AS executing, \
                      count(*) FILTER (WHERE status = 'succeeded') AS succeeded, \
                      count(*) FILTER (WHERE status <> 'blocked') AS eligible \
               FROM data_operation_targets WHERE operation_id = $1) s \
         WHERE o.id = $1",
    )
    .bind(id)
    .bind(finished)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Resolve targets whose commit outcome is unknown by re-counting the rows still pending.
pub async fn reconcile(
    state: &AppState,
    principal: &Principal,
    id: Uuid,
) -> Result<OperationView, ApiError> {
    let organization: Uuid = principal.organization_id.ok_or(ApiError::Forbidden)?;
    let now: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    let (op, _, records) = lock_for_action(&mut tx, principal, organization, id).await?;
    let rows: Vec<(Uuid, Option<i64>)> = sqlx::query_as(
        "SELECT connection_id, expected_rows FROM data_operation_targets WHERE operation_id = $1 \
           AND (status = 'uncertain' OR (status = 'executing' AND started_at < $2))",
    )
    .bind(id)
    .bind(now - STALE_EXECUTION)
    .fetch_all(&mut *tx)
    .await?;
    let mut specs: BTreeMap<Uuid, UpdateSpec> = open_spec(state, id, &op)?.specs;
    tx.commit().await?;
    if rows.is_empty() {
        return Err(ApiError::conflict(
            "nothing_to_reconcile",
            "No target has an unknown outcome",
        ));
    }
    let by_id: HashMap<Uuid, &ConnectionRecord> = records.iter().map(|r| (r.id, r)).collect();
    let mut results: Vec<(ConnectionRecord, TargetOutcome, Duration)> =
        Vec::with_capacity(rows.len());
    for (connection_id, expected) in rows {
        let (Some(record), Some(spec)) = (by_id.get(&connection_id), specs.remove(&connection_id))
        else {
            continue;
        };
        let expected: i64 = expected.unwrap_or(0);
        let outcome: TargetOutcome = match connections::pool(state, record).await {
            Ok(pool) => match mutate::count_pending_read_only(&pool, &spec, expected).await {
                Ok(0) => TargetOutcome::Succeeded { affected: expected },
                Ok(n) if n == expected => TargetOutcome::NotApplied {
                    code: "reconciled_not_applied",
                    observed: Some(n),
                },
                Ok(_) => TargetOutcome::Uncertain {
                    code: "manual_review_required",
                },
                Err(e) => TargetOutcome::Uncertain { code: e.code() },
            },
            Err(_) => TargetOutcome::Uncertain {
                code: "connector_error",
            },
        };
        results.push(((*record).clone(), outcome, Duration::ZERO));
    }
    let finished: OffsetDateTime = state.clock.now();
    let mut tx = db::begin(
        &state.db,
        DbScope::tenant(principal.user_id, Some(organization)),
    )
    .await?;
    write_results(&mut tx, id, &results, finished).await?;
    let view: OperationView = load_view(&mut tx, organization, id).await?;
    tx.commit().await?;
    Ok(view)
}
