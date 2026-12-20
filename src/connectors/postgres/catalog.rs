//! Set-based PostgreSQL catalog discovery.
//!
//! A whole database is read with a fixed number of statements (schemas, tables, columns,
//! constraints, indexes) inside one REPEATABLE READ READ ONLY transaction, so the snapshot is
//! consistent and the query count does not grow with the number of tables. Assembly uses
//! hash maps keyed by relation OID and runs on the blocking thread pool for large catalogs.

use std::collections::HashMap;

use sqlx::postgres::{PgConnection, PgPool};

use super::err;
use crate::connectors::{ConnectorError, DiscoveryScope};
use crate::schema::model::{
    Column, Constraint, ForeignKey, Index, Key, RelationalSchema, Table, TableKind, TableRef,
};

/// Catalogs larger than this are assembled off the async worker threads.
const BLOCKING_ASSEMBLY_THRESHOLD: usize = 200;
const MAX_SCHEMAS: i64 = 1_000;

const SYSTEM_SCHEMA_FILTER: &str =
    "n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'";

#[derive(Debug, sqlx::FromRow)]
struct TableRow {
    rel: i64,
    schema: String,
    name: String,
    kind: String,
    estimated_rows: i64,
}

#[derive(Debug, sqlx::FromRow)]
struct ColumnRow {
    rel: i64,
    num: i16,
    name: String,
    data_type: String,
    nullable: bool,
    default_expr: Option<String>,
    identity: bool,
    generated: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct ConstraintRow {
    rel: i64,
    name: String,
    kind: String,
    cols: Vec<String>,
    ref_schema: Option<String>,
    ref_table: Option<String>,
    ref_cols: Vec<String>,
    on_update: String,
    on_delete: String,
    definition: String,
}

#[derive(Debug, sqlx::FromRow)]
struct IndexRow {
    rel: i64,
    name: String,
    is_unique: bool,
    is_primary: bool,
    method: String,
    definition: String,
}

struct Raw {
    version: String,
    database: String,
    schemas: Vec<String>,
    tables: Vec<TableRow>,
    columns: Vec<ColumnRow>,
    constraints: Vec<ConstraintRow>,
    indexes: Vec<IndexRow>,
    truncated: bool,
}

/// Discover with a consistent read-only snapshot on a pooled connection.
pub async fn discover(
    pool: &PgPool,
    scope: DiscoveryScope<'_>,
) -> Result<RelationalSchema, ConnectorError> {
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(err)?;
    let raw: Raw = read(&mut tx, scope).await?;
    tx.commit().await.map_err(err)?;
    if raw.tables.len() > BLOCKING_ASSEMBLY_THRESHOLD {
        tokio::task::spawn_blocking(move || assemble(raw))
            .await
            .map_err(|_| ConnectorError::Internal("catalog assembly task failed".into()))
    } else {
        Ok(assemble(raw))
    }
}

/// Live metadata of one table in a read-only transaction (preview-time verification).
pub async fn live_table(pool: &PgPool, table: &TableRef) -> Result<Option<Table>, ConnectorError> {
    let mut tx = pool.begin_with("BEGIN READ ONLY").await.map_err(err)?;
    let found: Option<Table> = discover_table(&mut tx, table).await?;
    tx.commit().await.map_err(err)?;
    Ok(found)
}

/// Discover one table inside the caller's transaction (write-time metadata verification).
pub async fn discover_table(
    conn: &mut PgConnection,
    table: &TableRef,
) -> Result<Option<Table>, ConnectorError> {
    let raw: Raw = read(conn, DiscoveryScope::Table(table)).await?;
    Ok(assemble(raw).tables.into_iter().next())
}

async fn read(conn: &mut PgConnection, scope: DiscoveryScope<'_>) -> Result<Raw, ConnectorError> {
    let (version, database): (String, String) =
        sqlx::query_as("SELECT current_setting('server_version'), current_database()::text")
            .fetch_one(&mut *conn)
            .await
            .map_err(err)?;
    let (schema_filter, table_filter, limit): (Option<&str>, Option<&str>, i64) = match scope {
        DiscoveryScope::Database { max_tables } => (None, None, i64::from(max_tables) + 1),
        DiscoveryScope::Table(t) => (Some(t.schema.as_str()), Some(t.name.as_str()), 1),
    };
    let schemas: Vec<String> = match scope {
        DiscoveryScope::Database { .. } => sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT n.nspname::text FROM pg_namespace n WHERE {SYSTEM_SCHEMA_FILTER} ORDER BY 1 LIMIT {MAX_SCHEMAS}"
        )))
        .fetch_all(&mut *conn)
        .await
        .map_err(err)?,
        DiscoveryScope::Table(t) => vec![t.schema.clone()],
    };
    let mut tables: Vec<TableRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.oid::int8 AS rel, n.nspname::text AS schema, c.relname::text AS name, c.relkind::text AS kind, \
                greatest(c.reltuples, -1)::int8 AS estimated_rows \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition AND {SYSTEM_SCHEMA_FILTER} \
           AND ($1::text IS NULL OR (n.nspname = $1 AND c.relname = $2)) \
         ORDER BY n.nspname, c.relname LIMIT $3"
    )))
    .bind(schema_filter)
    .bind(table_filter)
    .bind(limit)
    .fetch_all(&mut *conn)
    .await
    .map_err(err)?;
    let truncated: bool = match scope {
        DiscoveryScope::Database { max_tables } => {
            let max: usize = usize::try_from(max_tables).unwrap_or(usize::MAX);
            let over: bool = tables.len() > max;
            tables.truncate(max);
            over
        }
        DiscoveryScope::Table(_) => false,
    };
    let rels: Vec<i64> = tables.iter().map(|t| t.rel).collect();
    if rels.is_empty() {
        return Ok(Raw {
            version,
            database,
            schemas,
            tables,
            columns: Vec::new(),
            constraints: Vec::new(),
            indexes: Vec::new(),
            truncated,
        });
    }
    let columns: Vec<ColumnRow> = sqlx::query_as(
        "SELECT a.attrelid::int8 AS rel, a.attnum AS num, a.attname::text AS name, \
                format_type(a.atttypid, a.atttypmod) AS data_type, NOT a.attnotnull AS nullable, \
                pg_get_expr(d.adbin, d.adrelid) AS default_expr, a.attidentity <> '' AS identity, \
                a.attgenerated <> '' AS generated \
         FROM pg_attribute a LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
         WHERE a.attrelid = ANY ($1::int8[]::oid[]) AND a.attnum > 0 AND NOT a.attisdropped",
    )
    .bind(&rels)
    .fetch_all(&mut *conn)
    .await
    .map_err(err)?;
    let constraints: Vec<ConstraintRow> = sqlx::query_as(
        "SELECT con.conrelid::int8 AS rel, con.conname::text AS name, con.contype::text AS kind, \
                ARRAY(SELECT a.attname::text FROM unnest(con.conkey) WITH ORDINALITY k(num, ord) \
                      JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.num ORDER BY k.ord) AS cols, \
                rn.nspname::text AS ref_schema, rc.relname::text AS ref_table, \
                ARRAY(SELECT a.attname::text FROM unnest(con.confkey) WITH ORDINALITY k(num, ord) \
                      JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.num ORDER BY k.ord) AS ref_cols, \
                con.confupdtype::text AS on_update, con.confdeltype::text AS on_delete, \
                pg_get_constraintdef(con.oid) AS definition \
         FROM pg_constraint con \
         LEFT JOIN pg_class rc ON rc.oid = con.confrelid \
         LEFT JOIN pg_namespace rn ON rn.oid = rc.relnamespace \
         WHERE con.conrelid = ANY ($1::int8[]::oid[]) AND con.contype IN ('p', 'u', 'f', 'c', 'x')",
    )
    .bind(&rels)
    .fetch_all(&mut *conn)
    .await
    .map_err(err)?;
    let indexes: Vec<IndexRow> = sqlx::query_as(
        "SELECT i.indrelid::int8 AS rel, ic.relname::text AS name, i.indisunique AS is_unique, \
                i.indisprimary AS is_primary, am.amname::text AS method, pg_get_indexdef(i.indexrelid) AS definition \
         FROM pg_index i JOIN pg_class ic ON ic.oid = i.indexrelid JOIN pg_am am ON am.oid = ic.relam \
         WHERE i.indrelid = ANY ($1::int8[]::oid[])",
    )
    .bind(&rels)
    .fetch_all(&mut *conn)
    .await
    .map_err(err)?;
    Ok(Raw {
        version,
        database,
        schemas,
        tables,
        columns,
        constraints,
        indexes,
        truncated,
    })
}

fn kind(relkind: &str) -> TableKind {
    match relkind {
        "p" => TableKind::PartitionedTable,
        "v" => TableKind::View,
        "m" => TableKind::MaterializedView,
        "f" => TableKind::ForeignTable,
        _ => TableKind::Table,
    }
}

fn action(code: &str) -> String {
    match code {
        "r" => "restrict",
        "c" => "cascade",
        "n" => "set_null",
        "d" => "set_default",
        _ => "no_action",
    }
    .to_owned()
}

fn assemble(raw: Raw) -> RelationalSchema {
    let mut by_rel: HashMap<i64, usize> = HashMap::with_capacity(raw.tables.len());
    let mut tables: Vec<Table> = Vec::with_capacity(raw.tables.len());
    for (i, t) in raw.tables.into_iter().enumerate() {
        by_rel.insert(t.rel, i);
        tables.push(Table {
            kind: kind(&t.kind),
            schema: t.schema,
            name: t.name,
            estimated_rows: t.estimated_rows,
            columns: Vec::new(),
            primary_key: None,
            unique_keys: Vec::new(),
            foreign_keys: Vec::new(),
            indexes: Vec::new(),
            constraints: Vec::new(),
        });
    }
    for c in raw.columns {
        if let Some(t) = by_rel.get(&c.rel).and_then(|&i| tables.get_mut(i)) {
            t.columns.push(Column {
                name: c.name,
                position: c.num,
                data_type: c.data_type,
                nullable: c.nullable,
                default: c.default_expr,
                identity: c.identity,
                generated: c.generated,
            });
        }
    }
    for c in raw.constraints {
        let Some(t) = by_rel.get(&c.rel).and_then(|&i| tables.get_mut(i)) else {
            continue;
        };
        match c.kind.as_str() {
            "p" => {
                t.primary_key = Some(Key {
                    name: c.name,
                    columns: c.cols,
                })
            }
            "u" => t.unique_keys.push(Key {
                name: c.name,
                columns: c.cols,
            }),
            "f" => t.foreign_keys.push(ForeignKey {
                name: c.name,
                columns: c.cols,
                referenced: TableRef {
                    schema: c.ref_schema.unwrap_or_default(),
                    name: c.ref_table.unwrap_or_default(),
                },
                referenced_columns: c.ref_cols,
                on_update: action(&c.on_update),
                on_delete: action(&c.on_delete),
            }),
            other => t.constraints.push(Constraint {
                name: c.name,
                kind: if other == "x" { "exclusion" } else { "check" }.to_owned(),
                definition: c.definition,
            }),
        }
    }
    for i in raw.indexes {
        if let Some(t) = by_rel.get(&i.rel).and_then(|&n| tables.get_mut(n)) {
            t.indexes.push(Index {
                name: i.name,
                unique: i.is_unique,
                primary: i.is_primary,
                method: i.method,
                definition: i.definition,
            });
        }
    }
    let mut schema: RelationalSchema = RelationalSchema {
        engine: "postgresql".to_owned(),
        engine_version: raw.version,
        database: raw.database,
        schemas: raw.schemas,
        tables,
        truncated: raw.truncated,
    };
    schema.canonicalize();
    schema
}
