//! Record Explorer: bounded, keyset-paginated reads and relationship-aware record lookup.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use data_encoding::BASE64URL_NOPAD;
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use super::value_to_text;
use crate::audit::RequestContext;
use crate::audit::activity::ActivityCategory;
use crate::authorization::{Permission, Principal};
use crate::catalog::{self, cache::CachedSnapshot};
use crate::connections::{
    self, ConnectionRecord, activity_event, connector_result, record_activity, require_capability,
    resolve,
};
use crate::connectors::Capability;
use crate::connectors::postgres::records::{self, BrowsePage, Lookup, RowIdentity, identity_of};
use crate::error::ApiError;
use crate::schema::graph::Edge;
use crate::schema::model::{Table, TableRef};
use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct RecordPage {
    pub snapshot_version: i32,
    pub row_identity: RowIdentity,
    pub identity_columns: Vec<String>,
    /// Row-level edits are possible only with a stable identity on a writable table.
    pub editable: bool,
    pub rows: Vec<Value>,
    pub next_cursor: Option<String>,
}

fn encode_cursor(key: &[String]) -> String {
    BASE64URL_NOPAD.encode(serde_json::to_string(key).unwrap_or_default().as_bytes())
}

fn decode_cursor(raw: &str) -> Option<Vec<String>> {
    let bytes: Vec<u8> = BASE64URL_NOPAD.decode(raw.as_bytes()).ok()?;
    serde_json::from_slice::<Vec<String>>(&bytes)
        .ok()
        .filter(|v| (1..=32).contains(&v.len()))
}

async fn table_of(
    state: &AppState,
    principal: &Principal,
    record: &ConnectionRecord,
    table: &TableRef,
) -> Result<Arc<CachedSnapshot>, ApiError> {
    let snap: Arc<CachedSnapshot> = catalog::latest(state, principal.user_id, record).await?;
    if snap.schema.table(table).is_none() {
        return Err(ApiError::NotFound);
    }
    Ok(snap)
}

pub async fn browse(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    connection_id: Uuid,
    table: &TableRef,
    cursor: Option<&str>,
    limit: Option<u32>,
) -> Result<RecordPage, ApiError> {
    let limit: u32 = limit.unwrap_or(50);
    if !(1..=records::MAX_PAGE_ROWS).contains(&limit) {
        return Err(ApiError::validation("limit", "must be between 1 and 200"));
    }
    let after: Option<Vec<String>> = match cursor {
        Some(raw) => Some(
            decode_cursor(raw).ok_or_else(|| ApiError::validation("cursor", "invalid cursor"))?,
        ),
        None => None,
    };
    let record: ConnectionRecord = resolve(
        state,
        principal,
        connection_id,
        Permission::QueryExecuteRead,
    )
    .await?;
    require_capability(&record, Capability::RecordBrowse)?;
    let snap: Arc<CachedSnapshot> = table_of(state, principal, &record, table).await?;
    let Some(t) = snap.schema.table(table) else {
        return Err(ApiError::NotFound);
    };
    let pool = connections::pool(state, &record).await?;
    let started: Instant = Instant::now();
    let outcome = records::browse(&pool, t, after.as_deref(), limit).await;
    let returned: Option<u64> = outcome
        .as_ref()
        .ok()
        .map(|p| u64::try_from(p.rows.len()).unwrap_or(0));
    record_activity(
        state,
        principal,
        &[activity_event(
            &record,
            principal,
            ctx,
            ActivityCategory::QueryReadExecuted,
            connector_result(&outcome),
            started,
            returned,
            state.clock.now(),
        )],
    )
    .await?;
    let page: BrowsePage = outcome?;
    Ok(RecordPage {
        snapshot_version: snap.version,
        row_identity: page.identity,
        editable: page.identity == RowIdentity::Key && t.kind.is_writable(),
        identity_columns: page.identity_columns,
        rows: page.rows,
        next_cursor: page.next_key.as_deref().map(encode_cursor),
    })
}

/// Identity values (as text) in identity-column order, validated against the table.
pub(crate) fn identity_values(
    t: &Table,
    key: &BTreeMap<String, Value>,
) -> Result<Vec<(String, String, String)>, ApiError> {
    let (identity, cols) = identity_of(t);
    if identity != RowIdentity::Key {
        return Err(ApiError::conflict(
            "no_stable_identity",
            "This table has no primary key or NOT NULL unique key; rows cannot be addressed individually",
        ));
    }
    if key.len() != cols.len() {
        return Err(ApiError::validation(
            "key",
            "must contain exactly the identity columns",
        ));
    }
    cols.into_iter()
        .map(|(column, data_type)| {
            let value: &Value = key.get(&column).ok_or_else(|| {
                ApiError::validation("key", "must contain exactly the identity columns")
            })?;
            let text: String = value_to_text(value, &data_type)
                .map_err(|m| ApiError::validation("key", m))?
                .ok_or_else(|| ApiError::validation("key", "identity values cannot be null"))?;
            Ok((column, data_type, text))
        })
        .collect()
}

#[derive(Debug, Serialize)]
pub struct RecordLookup {
    pub snapshot_version: i32,
    #[serde(flatten)]
    pub lookup: Lookup,
}

pub async fn lookup(
    state: &AppState,
    principal: &Principal,
    ctx: &RequestContext,
    connection_id: Uuid,
    table: &TableRef,
    key: &BTreeMap<String, Value>,
) -> Result<RecordLookup, ApiError> {
    let record: ConnectionRecord = resolve(
        state,
        principal,
        connection_id,
        Permission::QueryExecuteRead,
    )
    .await?;
    require_capability(&record, Capability::RecordBrowse)?;
    let snap: Arc<CachedSnapshot> = table_of(state, principal, &record, table).await?;
    let Some(t) = snap.schema.table(table) else {
        return Err(ApiError::NotFound);
    };
    let values: Vec<String> = identity_values(t, key)?
        .into_iter()
        .map(|(_, _, v)| v)
        .collect();
    let incoming: Vec<&Edge> = snap.graph.dependents(table);
    let pool = connections::pool(state, &record).await?;
    let started: Instant = Instant::now();
    let outcome = records::lookup(&pool, t, &values, &t.foreign_keys, &incoming).await;
    record_activity(
        state,
        principal,
        &[activity_event(
            &record,
            principal,
            ctx,
            ActivityCategory::QueryReadExecuted,
            connector_result(&outcome),
            started,
            outcome
                .as_ref()
                .ok()
                .map(|found| u64::from(found.is_some())),
            state.clock.now(),
        )],
    )
    .await?;
    let found: Lookup = outcome?.ok_or(ApiError::NotFound)?;
    Ok(RecordLookup {
        snapshot_version: snap.version,
        lookup: found,
    })
}
