//! Parameterized updates with write-time verification.
//!
//! An [`UpdateSpec`] is a structured change (assignments plus conditions), never SQL text from
//! a client. The rows it still has to change are `conditions AND NOT (assignments already
//! hold)`; preview counts them, execution changes exactly them, verification proves none are
//! left, and reconciliation of an uncertain commit re-counts them. One transaction per target.

use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnection, PgPool};

use super::{catalog, err, qualified, quote_ident};
use crate::connectors::ConnectorError;
use crate::schema::model::TableRef;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assignment {
    pub column: String,
    pub data_type: String,
    /// Value as text (`None` = SQL NULL), cast to `data_type` by the server.
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Condition {
    Equals {
        column: String,
        data_type: String,
        value: String,
    },
    In {
        column: String,
        data_type: String,
        values: Vec<String>,
    },
    IsNull {
        column: String,
    },
    IsNotNull {
        column: String,
    },
    /// Optimistic concurrency: the column still holds the value read at preview time.
    Unchanged {
        column: String,
        data_type: String,
        value: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSpec {
    pub table: TableRef,
    pub assignments: Vec<Assignment>,
    pub conditions: Vec<Condition>,
}

enum Param<'a> {
    Text(Option<&'a str>),
    List(&'a [String]),
}

struct Sql<'a> {
    text: String,
    params: Vec<Param<'a>>,
}

impl<'a> Sql<'a> {
    fn value(&mut self, value: Option<&'a str>, data_type: &str) -> String {
        self.params.push(Param::Text(value));
        format!("${}::text::{data_type}", self.params.len())
    }

    fn list(&mut self, values: &'a [String], data_type: &str) -> String {
        self.params.push(Param::List(values));
        format!("${}::text[]::{data_type}[]", self.params.len())
    }

    fn query(&self) -> sqlx::query::Query<'_, sqlx::Postgres, sqlx::postgres::PgArguments> {
        let mut q = sqlx::query(sqlx::AssertSqlSafe(self.text.as_str()));
        for p in &self.params {
            q = match p {
                Param::Text(v) => q.bind(*v),
                Param::List(v) => q.bind(*v),
            };
        }
        q
    }
}

impl UpdateSpec {
    /// `WHERE` clause selecting the rows that still need this change.
    fn pending<'a>(&'a self, sql: &mut Sql<'a>) -> String {
        let mut parts: Vec<String> = Vec::with_capacity(self.conditions.len() + 1);
        for c in &self.conditions {
            parts.push(match c {
                Condition::Equals {
                    column,
                    data_type,
                    value,
                } => {
                    format!(
                        "t.{} = {}",
                        quote_ident(column),
                        sql.value(Some(value), data_type)
                    )
                }
                Condition::In {
                    column,
                    data_type,
                    values,
                } => {
                    format!(
                        "t.{} = ANY ({})",
                        quote_ident(column),
                        sql.list(values, data_type)
                    )
                }
                Condition::IsNull { column } => format!("t.{} IS NULL", quote_ident(column)),
                Condition::IsNotNull { column } => format!("t.{} IS NOT NULL", quote_ident(column)),
                Condition::Unchanged {
                    column,
                    data_type,
                    value,
                } => format!(
                    "t.{} IS NOT DISTINCT FROM {}",
                    quote_ident(column),
                    sql.value(value.as_deref(), data_type)
                ),
            });
        }
        let already: Vec<String> = self
            .assignments
            .iter()
            .map(|a| {
                format!(
                    "t.{} IS NOT DISTINCT FROM {}",
                    quote_ident(&a.column),
                    sql.value(a.value.as_deref(), &a.data_type)
                )
            })
            .collect();
        parts.push(format!("NOT ({})", already.join(" AND ")));
        parts.join(" AND ")
    }
}

/// Rows still pending, counted up to `cap + 1`.
pub async fn count_pending(
    conn: &mut PgConnection,
    spec: &UpdateSpec,
    cap: i64,
) -> Result<i64, ConnectorError> {
    let mut sql: Sql<'_> = Sql {
        text: String::new(),
        params: Vec::new(),
    };
    let predicate: String = spec.pending(&mut sql);
    sql.text = format!(
        "SELECT count(*) FROM (SELECT 1 FROM {} AS t WHERE {predicate} LIMIT {}) x",
        qualified(&spec.table),
        cap.saturating_add(1)
    );
    use sqlx::Row;
    let row: sqlx::postgres::PgRow = sql.query().fetch_one(conn).await.map_err(err)?;
    row.try_get::<i64, _>(0).map_err(err)
}

async fn apply(conn: &mut PgConnection, spec: &UpdateSpec) -> Result<u64, ConnectorError> {
    let mut sql: Sql<'_> = Sql {
        text: String::new(),
        params: Vec::new(),
    };
    let sets: Vec<String> = spec
        .assignments
        .iter()
        .map(|a| {
            format!(
                "{} = {}",
                quote_ident(&a.column),
                sql.value(a.value.as_deref(), &a.data_type)
            )
        })
        .collect();
    let predicate: String = spec.pending(&mut sql);
    sql.text = format!(
        "UPDATE {} AS t SET {} WHERE {predicate}",
        qualified(&spec.table),
        sets.join(", ")
    );
    Ok(sql
        .query()
        .execute(conn)
        .await
        .map_err(err)?
        .rows_affected())
}

/// Current values (as text) of `columns` for the row matching identity `key`.
pub async fn current_values(
    pool: &PgPool,
    table: &TableRef,
    key: &[(String, String, String)],
    columns: &[String],
) -> Result<Option<Vec<Option<String>>>, ConnectorError> {
    let mut sql: Sql<'_> = Sql {
        text: String::new(),
        params: Vec::new(),
    };
    let predicate: Vec<String> = key
        .iter()
        .map(|(c, ty, v)| format!("t.{} = {}", quote_ident(c), sql.value(Some(v), ty)))
        .collect();
    sql.text = format!(
        "SELECT ARRAY[{}]::text[] FROM {} AS t WHERE {} LIMIT 2",
        columns
            .iter()
            .map(|c| format!("t.{}::text", quote_ident(c)))
            .collect::<Vec<_>>()
            .join(", "),
        qualified(table),
        predicate.join(" AND ")
    );
    let mut tx = pool.begin_with("BEGIN READ ONLY").await.map_err(err)?;
    use sqlx::Row;
    let fetched: Vec<sqlx::postgres::PgRow> = sql.query().fetch_all(&mut *tx).await.map_err(err)?;
    tx.commit().await.map_err(err)?;
    let mut rows: Vec<Vec<Option<String>>> = fetched
        .iter()
        .map(|row| row.try_get::<Vec<Option<String>>, _>(0))
        .collect::<Result<_, _>>()
        .map_err(err)?;
    match rows.len() {
        0 => Ok(None),
        1 => Ok(rows.pop()),
        _ => Err(ConnectorError::Internal(
            "identity matched more than one row".into(),
        )),
    }
}

/// Count pending rows in a read-only transaction (preview and reconciliation).
pub async fn count_pending_read_only(
    pool: &PgPool,
    spec: &UpdateSpec,
    cap: i64,
) -> Result<i64, ConnectorError> {
    let mut tx = pool.begin_with("BEGIN READ ONLY").await.map_err(err)?;
    let n: i64 = count_pending(&mut tx, spec, cap).await?;
    tx.commit().await.map_err(err)?;
    Ok(n)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetOutcome {
    Succeeded {
        affected: i64,
    },
    /// Nothing was changed (preconditions no longer hold); safe to preview again.
    NotApplied {
        code: &'static str,
        observed: Option<i64>,
    },
    Failed {
        code: &'static str,
    },
    /// The commit was sent but its result is unknown; reconcile before any retry.
    Uncertain {
        code: &'static str,
    },
}

/// Execute one target in its own transaction:
/// verify metadata digest → verify expected rows → update → verify none left → commit.
pub async fn execute(
    pool: &PgPool,
    spec: &UpdateSpec,
    expected_rows: i64,
    table_digest: &[u8],
) -> TargetOutcome {
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(e) => return TargetOutcome::Failed { code: map(&e) },
    };
    let outcome: Result<Option<TargetOutcome>, ConnectorError> = async {
        let live = catalog::discover_table(&mut tx, &spec.table).await?;
        match live {
            Some(table) if table.digest().as_slice() == table_digest => {}
            _ => {
                return Ok(Some(TargetOutcome::NotApplied {
                    code: "metadata_changed",
                    observed: None,
                }));
            }
        }
        let pending: i64 = count_pending(&mut tx, spec, expected_rows).await?;
        if pending != expected_rows {
            return Ok(Some(TargetOutcome::NotApplied {
                code: "expected_rows_changed",
                observed: Some(pending),
            }));
        }
        let affected: i64 = i64::try_from(apply(&mut tx, spec).await?).unwrap_or(i64::MAX);
        if affected != expected_rows {
            return Ok(Some(TargetOutcome::NotApplied {
                code: "affected_rows_mismatch",
                observed: Some(affected),
            }));
        }
        if count_pending(&mut tx, spec, 0).await? != 0 {
            return Ok(Some(TargetOutcome::NotApplied {
                code: "verification_failed",
                observed: None,
            }));
        }
        Ok(None)
    }
    .await;
    match outcome {
        Ok(Some(not_applied)) => {
            let _ = tx.rollback().await;
            not_applied
        }
        Err(e) => {
            let _ = tx.rollback().await;
            TargetOutcome::Failed { code: e.code() }
        }
        Ok(None) => match tx.commit().await {
            Ok(()) => TargetOutcome::Succeeded {
                affected: expected_rows,
            },
            Err(e) => TargetOutcome::Uncertain { code: map(&e) },
        },
    }
}

fn map(error: &sqlx::Error) -> &'static str {
    super::map_error(error).code()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_predicate_is_fully_parameterized() {
        let spec = UpdateSpec {
            table: TableRef::new("public", "orders"),
            assignments: vec![Assignment {
                column: "status".into(),
                data_type: "text".into(),
                value: Some("x'; DROP TABLE orders; --".into()),
            }],
            conditions: vec![
                Condition::Equals {
                    column: "id".into(),
                    data_type: "bigint".into(),
                    value: "7".into(),
                },
                Condition::In {
                    column: "region".into(),
                    data_type: "integer".into(),
                    values: vec!["1".into(), "2".into()],
                },
                Condition::IsNull {
                    column: "deleted_at".into(),
                },
            ],
        };
        let mut sql = Sql {
            text: String::new(),
            params: Vec::new(),
        };
        let predicate = spec.pending(&mut sql);
        assert_eq!(
            predicate,
            "t.\"id\" = $1::text::bigint AND t.\"region\" = ANY ($2::text[]::integer[]) AND t.\"deleted_at\" IS NULL \
             AND NOT (t.\"status\" IS NOT DISTINCT FROM $3::text::text)"
        );
        assert!(!predicate.contains("DROP"));
        assert_eq!(sql.params.len(), 3);
    }
}
