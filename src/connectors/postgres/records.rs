//! Bounded record reads: keyset-paginated browsing and a single-statement record lookup with
//! its parent rows and dependent-row counts. Read-only transactions only.

use serde::Serialize;
use serde_json::Value;
use sqlx::Row;
use sqlx::postgres::PgPool;

use super::{err, qualified, quote_ident};
use crate::connectors::ConnectorError;
use crate::schema::graph::Edge;
use crate::schema::model::{ForeignKey, Table};

pub const MAX_PAGE_ROWS: u32 = 200;
/// Stop filling a page once its rows exceed this many bytes of JSON.
pub const MAX_PAGE_BYTES: usize = 4 * 1024 * 1024;
/// Dependent rows are counted up to this bound ("1000 or more").
pub const CHILD_COUNT_CAP: i64 = 1_000;
pub const MAX_LOOKUP_EDGES: usize = 32;

/// How rows of a table are identified for paging and editing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RowIdentity {
    /// Primary key or NOT NULL unique key: keyset paging, row-level edits allowed.
    Key,
    /// Physical row location (`ctid`): paging only, edits refused (not a stable identity).
    RowLocation,
    /// Views and foreign tables without a key: first page only, read-only.
    None,
}

#[derive(Debug, Serialize)]
pub struct BrowsePage {
    pub identity: RowIdentity,
    pub identity_columns: Vec<String>,
    pub rows: Vec<Value>,
    /// Opaque position after the last returned row (key values as text).
    pub next_key: Option<Vec<String>>,
}

fn cast(n: usize, data_type: &str) -> String {
    format!("${n}::text::{data_type}")
}

pub fn identity_of(table: &Table) -> (RowIdentity, Vec<(String, String)>) {
    match table.identity_columns() {
        Some(cols) => (
            RowIdentity::Key,
            cols.iter()
                .filter_map(|c| {
                    table
                        .column(c)
                        .map(|col| (c.clone(), col.data_type.clone()))
                })
                .collect(),
        ),
        None if matches!(
            table.kind,
            crate::schema::model::TableKind::Table
                | crate::schema::model::TableKind::PartitionedTable
                | crate::schema::model::TableKind::MaterializedView
        ) =>
        {
            (
                RowIdentity::RowLocation,
                vec![("ctid".to_owned(), "tid".to_owned())],
            )
        }
        None => (RowIdentity::None, Vec::new()),
    }
}

pub async fn browse(
    pool: &PgPool,
    table: &Table,
    after: Option<&[String]>,
    limit: u32,
) -> Result<BrowsePage, ConnectorError> {
    let limit: u32 = limit.clamp(1, MAX_PAGE_ROWS);
    let (identity, key) = identity_of(table);
    let source: String = qualified(&table.table_ref());
    let key_exprs: Vec<String> = key
        .iter()
        .map(|(c, _)| {
            if identity == RowIdentity::RowLocation {
                "t.ctid".to_owned()
            } else {
                format!("t.{}", quote_ident(c))
            }
        })
        .collect();
    let mut sql: String = format!(
        "SELECT to_jsonb(t) AS row, ARRAY[{}]::text[] AS key FROM {source} AS t",
        if key_exprs.is_empty() {
            String::new()
        } else {
            key_exprs
                .iter()
                .map(|e| format!("{e}::text"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    let mut binds: Vec<String> = Vec::new();
    if let Some(after) = after.filter(|_| identity != RowIdentity::None) {
        if after.len() != key.len() {
            return Err(ConnectorError::InvalidValue);
        }
        let params: Vec<String> = key
            .iter()
            .enumerate()
            .map(|(i, (_, ty))| cast(i + 1, ty))
            .collect();
        sql.push_str(&format!(
            " WHERE ({}) > ({})",
            key_exprs.join(", "),
            params.join(", ")
        ));
        binds.extend(after.iter().cloned());
    }
    if !key_exprs.is_empty() {
        sql.push_str(&format!(" ORDER BY {}", key_exprs.join(", ")));
    }
    sql.push_str(&format!(" LIMIT {}", i64::from(limit) + 1));

    let mut tx = pool.begin_with("BEGIN READ ONLY").await.map_err(err)?;
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for b in &binds {
        query = query.bind(b);
    }
    let rows = query.fetch_all(&mut *tx).await.map_err(err)?;
    tx.commit().await.map_err(err)?;

    let max: usize = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut out: Vec<Value> = Vec::with_capacity(rows.len().min(max));
    let mut last_key: Option<Vec<String>> = None;
    let mut bytes: usize = 0;
    let mut more: bool = rows.len() > max;
    for row in rows.into_iter().take(max) {
        let value: Value = row.try_get("row").map_err(err)?;
        bytes += value.to_string().len();
        let k: Vec<String> = row.try_get("key").map_err(err)?;
        out.push(value);
        last_key = Some(k);
        if bytes > MAX_PAGE_BYTES {
            more = true;
            break;
        }
    }
    Ok(BrowsePage {
        identity,
        identity_columns: key.into_iter().map(|(c, _)| c).collect(),
        rows: out,
        next_key: if more && identity != RowIdentity::None {
            last_key
        } else {
            None
        },
    })
}

#[derive(Debug, Serialize)]
pub struct ParentRow {
    pub relationship: String,
    pub table: String,
    pub row: Option<Value>,
}

#[derive(Debug, Serialize)]
pub struct DependentCount {
    pub relationship: String,
    pub table: String,
    pub count: i64,
    /// True when `count` reached the cap (there may be more).
    pub capped: bool,
}

#[derive(Debug, Serialize)]
pub struct Lookup {
    pub row: Value,
    pub parents: Vec<ParentRow>,
    pub dependents: Vec<DependentCount>,
}

/// The row with `key` (identity values as text), its parent rows through outgoing foreign
/// keys and counts of dependent rows through incoming relationships, in one statement.
pub async fn lookup(
    pool: &PgPool,
    table: &Table,
    key: &[String],
    outgoing: &[ForeignKey],
    incoming: &[&Edge],
) -> Result<Option<Lookup>, ConnectorError> {
    let (identity, cols) = identity_of(table);
    if identity != RowIdentity::Key || cols.len() != key.len() {
        return Err(ConnectorError::InvalidValue);
    }
    let source: String = qualified(&table.table_ref());
    let predicate: String = format!(
        "({}) = ({})",
        cols.iter()
            .map(|(c, _)| format!("t.{}", quote_ident(c)))
            .collect::<Vec<_>>()
            .join(", "),
        cols.iter()
            .enumerate()
            .map(|(i, (_, ty))| cast(i + 1, ty))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut sql: String = format!(
        "WITH target AS MATERIALIZED (SELECT * FROM {source} AS t WHERE {predicate} LIMIT 2) \
         SELECT 0 AS part, 0 AS idx, to_jsonb(target) AS data, NULL::int8 AS n FROM target"
    );
    let outgoing: &[ForeignKey] = &outgoing[..outgoing.len().min(MAX_LOOKUP_EDGES)];
    let incoming: &[&Edge] = &incoming[..incoming.len().min(MAX_LOOKUP_EDGES)];
    let tuple = |alias: &str, columns: &[String]| -> String {
        columns
            .iter()
            .map(|c| format!("{alias}.{}", quote_ident(c)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    for (i, fk) in outgoing.iter().enumerate() {
        sql.push_str(&format!(
            " UNION ALL SELECT 1, {i}, (SELECT to_jsonb(p) FROM {} AS p WHERE ({}) = (SELECT {} FROM target LIMIT 1) LIMIT 1), NULL",
            qualified(&fk.referenced),
            tuple("p", &fk.referenced_columns),
            tuple("target", &fk.columns),
        ));
    }
    for (i, edge) in incoming.iter().enumerate() {
        sql.push_str(&format!(
            " UNION ALL SELECT 2, {i}, NULL, (SELECT count(*) FROM (SELECT 1 FROM {} AS c WHERE ({}) = (SELECT {} FROM target LIMIT 1) LIMIT {}) x)",
            qualified(&edge.from),
            tuple("c", &edge.columns),
            tuple("target", &edge.referenced_columns),
            CHILD_COUNT_CAP + 1,
        ));
    }

    let mut tx = pool.begin_with("BEGIN READ ONLY").await.map_err(err)?;
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for k in key {
        query = query.bind(k);
    }
    let rows = query.fetch_all(&mut *tx).await.map_err(err)?;
    tx.commit().await.map_err(err)?;

    let mut found: Vec<Value> = Vec::new();
    let mut parents: Vec<ParentRow> = Vec::new();
    let mut dependents: Vec<DependentCount> = Vec::new();
    for row in rows {
        let part: i32 = row.try_get("part").map_err(err)?;
        let idx: usize = usize::try_from(row.try_get::<i32, _>("idx").map_err(err)?).unwrap_or(0);
        match part {
            0 => found.push(row.try_get("data").map_err(err)?),
            1 => {
                if let Some(fk) = outgoing.get(idx) {
                    parents.push(ParentRow {
                        relationship: fk.name.clone(),
                        table: fk.referenced.to_string(),
                        row: row.try_get("data").map_err(err)?,
                    });
                }
            }
            _ => {
                if let Some(edge) = incoming.get(idx) {
                    let n: i64 = row
                        .try_get::<Option<i64>, _>("n")
                        .map_err(err)?
                        .unwrap_or(0);
                    dependents.push(DependentCount {
                        relationship: edge.name.clone(),
                        table: edge.from.to_string(),
                        count: n.min(CHILD_COUNT_CAP),
                        capped: n > CHILD_COUNT_CAP,
                    });
                }
            }
        }
    }
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.pop().map(|row| Lookup {
            row,
            parents,
            dependents,
        })),
        _ => Err(ConnectorError::Internal(
            "identity matched more than one row".into(),
        )),
    }
}
