//! Relational schema metadata model (PostgreSQL today). Metadata only: never row data.
//!
//! Every collection is kept in a canonical order (schemas, tables and constraints by name,
//! columns by position), so the serialized form, and therefore the SHA-256 digest, is
//! deterministic for the same catalog state.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Schema-qualified table name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TableRef {
    pub schema: String,
    pub name: String,
}

impl TableRef {
    pub fn new(schema: &str, name: &str) -> Self {
        Self {
            schema: schema.to_owned(),
            name: name.to_owned(),
        }
    }
}

impl std::fmt::Display for TableRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.schema, self.name)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TableKind {
    Table,
    PartitionedTable,
    View,
    MaterializedView,
    ForeignTable,
}

impl TableKind {
    /// Kinds whose rows can be updated in place by StackNerve.
    pub fn is_writable(self) -> bool {
        matches!(self, Self::Table | Self::PartitionedTable)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Column {
    pub name: String,
    pub position: i16,
    pub data_type: String,
    pub nullable: bool,
    pub default: Option<String>,
    pub identity: bool,
    pub generated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Key {
    pub name: String,
    pub columns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKey {
    pub name: String,
    pub columns: Vec<String>,
    pub referenced: TableRef,
    pub referenced_columns: Vec<String>,
    pub on_update: String,
    pub on_delete: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Index {
    pub name: String,
    pub unique: bool,
    pub primary: bool,
    pub method: String,
    pub definition: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constraint {
    pub name: String,
    /// `check` or `exclusion` (keys are modelled separately).
    pub kind: String,
    pub definition: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Table {
    pub schema: String,
    pub name: String,
    pub kind: TableKind,
    /// Planner estimate (`reltuples`); -1 when never analyzed. Not an exact count.
    pub estimated_rows: i64,
    pub columns: Vec<Column>,
    pub primary_key: Option<Key>,
    pub unique_keys: Vec<Key>,
    pub foreign_keys: Vec<ForeignKey>,
    pub indexes: Vec<Index>,
    pub constraints: Vec<Constraint>,
}

impl Table {
    pub fn table_ref(&self) -> TableRef {
        TableRef::new(&self.schema, &self.name)
    }

    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|c| c.name == name)
    }

    /// Columns that identify a row unambiguously: the primary key, else the first unique key
    /// whose columns are all NOT NULL. `None` means row-level edits are not allowed.
    pub fn identity_columns(&self) -> Option<&[String]> {
        if let Some(pk) = &self.primary_key {
            return Some(&pk.columns);
        }
        self.unique_keys
            .iter()
            .find(|k| {
                k.columns
                    .iter()
                    .all(|c| self.column(c).is_some_and(|col| !col.nullable))
            })
            .map(|k| k.columns.as_slice())
    }

    /// Digest of this table's structure (columns, keys, indexes, constraints). Used to prove
    /// at write time that the metadata a preview relied on is still current.
    /// The planner's row estimate is excluded: `ANALYZE` is not a schema change.
    pub fn digest(&self) -> [u8; 32] {
        #[derive(Serialize)]
        struct Structure<'a> {
            schema: &'a str,
            name: &'a str,
            kind: TableKind,
            columns: &'a [Column],
            primary_key: &'a Option<Key>,
            unique_keys: &'a [Key],
            foreign_keys: &'a [ForeignKey],
            indexes: &'a [Index],
            constraints: &'a [Constraint],
        }
        let view: Structure<'_> = Structure {
            schema: &self.schema,
            name: &self.name,
            kind: self.kind,
            columns: &self.columns,
            primary_key: &self.primary_key,
            unique_keys: &self.unique_keys,
            foreign_keys: &self.foreign_keys,
            indexes: &self.indexes,
            constraints: &self.constraints,
        };
        let mut h: Sha256 = Sha256::new();
        h.update(b"stacknerve.schema.table.v1");
        h.update(serde_json::to_vec(&view).unwrap_or_default());
        h.finalize().into()
    }
}

/// A relational database's metadata at one point in time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationalSchema {
    pub engine: String,
    pub engine_version: String,
    pub database: String,
    pub schemas: Vec<String>,
    pub tables: Vec<Table>,
    /// True when discovery stopped at its table limit.
    pub truncated: bool,
}

impl RelationalSchema {
    /// Digest of the whole document. `engine_version` is excluded so a minor server upgrade
    /// alone does not create a new snapshot version.
    pub fn digest(&self) -> [u8; 32] {
        let mut h: Sha256 = Sha256::new();
        h.update(b"stacknerve.schema.relational.v1");
        h.update(self.database.as_bytes());
        h.update([0]);
        for schema in &self.schemas {
            h.update(schema.as_bytes());
            h.update([0]);
        }
        h.update([u8::from(self.truncated)]);
        for table in &self.tables {
            h.update(table.digest());
        }
        h.finalize().into()
    }

    pub fn relationship_count(&self) -> usize {
        self.tables.iter().map(|t| t.foreign_keys.len()).sum()
    }

    /// Binary search: tables are sorted by (schema, name).
    pub fn table(&self, table: &TableRef) -> Option<&Table> {
        self.tables
            .binary_search_by(|t| {
                (t.schema.as_str(), t.name.as_str())
                    .cmp(&(table.schema.as_str(), table.name.as_str()))
            })
            .ok()
            .and_then(|i| self.tables.get(i))
    }

    /// Restore canonical order (after assembly from catalog rows).
    pub fn canonicalize(&mut self) {
        self.schemas.sort();
        self.schemas.dedup();
        for table in &mut self.tables {
            table.columns.sort_by_key(|c| c.position);
            table.unique_keys.sort_by(|a, b| a.name.cmp(&b.name));
            table.foreign_keys.sort_by(|a, b| a.name.cmp(&b.name));
            table.indexes.sort_by(|a, b| a.name.cmp(&b.name));
            table.constraints.sort_by(|a, b| a.name.cmp(&b.name));
        }
        self.tables.sort_by(|a, b| {
            (a.schema.as_str(), a.name.as_str()).cmp(&(b.schema.as_str(), b.name.as_str()))
        });
    }
}

/// Stored snapshot document. Tagged by model so document databases can add their own model
/// (observed field profiles) without pretending to be relational.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "model", rename_all = "snake_case")]
pub enum SnapshotDocument {
    Relational(RelationalSchema),
}

impl SnapshotDocument {
    pub fn relational(&self) -> &RelationalSchema {
        match self {
            Self::Relational(schema) => schema,
        }
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;

    pub fn column(name: &str, position: i16, data_type: &str, nullable: bool) -> Column {
        Column {
            name: name.into(),
            position,
            data_type: data_type.into(),
            nullable,
            default: None,
            identity: false,
            generated: false,
        }
    }

    pub fn table(schema: &str, name: &str, columns: Vec<Column>, pk: &[&str]) -> Table {
        Table {
            schema: schema.into(),
            name: name.into(),
            kind: TableKind::Table,
            estimated_rows: 0,
            columns,
            primary_key: (!pk.is_empty()).then(|| Key {
                name: format!("{name}_pkey"),
                columns: pk.iter().map(|c| (*c).to_owned()).collect(),
            }),
            unique_keys: Vec::new(),
            foreign_keys: Vec::new(),
            indexes: Vec::new(),
            constraints: Vec::new(),
        }
    }

    pub fn fk(name: &str, cols: &[&str], to: (&str, &str), to_cols: &[&str]) -> ForeignKey {
        ForeignKey {
            name: name.into(),
            columns: cols.iter().map(|c| (*c).to_owned()).collect(),
            referenced: TableRef::new(to.0, to.1),
            referenced_columns: to_cols.iter().map(|c| (*c).to_owned()).collect(),
            on_update: "no_action".into(),
            on_delete: "no_action".into(),
        }
    }

    pub fn schema(mut tables: Vec<Table>) -> RelationalSchema {
        let mut schemas: Vec<String> = tables.iter().map(|t| t.schema.clone()).collect();
        schemas.dedup();
        tables.sort_by(|a, b| {
            (a.schema.as_str(), a.name.as_str()).cmp(&(b.schema.as_str(), b.name.as_str()))
        });
        let mut s = RelationalSchema {
            engine: "postgresql".into(),
            engine_version: "18".into(),
            database: "db".into(),
            schemas,
            tables,
            truncated: false,
        };
        s.canonicalize();
        s
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    #[test]
    fn digest_is_deterministic_and_sensitive_to_structure() {
        let a = schema(vec![
            table(
                "public",
                "b",
                vec![column("id", 1, "integer", false)],
                &["id"],
            ),
            table(
                "public",
                "a",
                vec![column("id", 1, "integer", false)],
                &["id"],
            ),
        ]);
        let b = schema(vec![
            table(
                "public",
                "a",
                vec![column("id", 1, "integer", false)],
                &["id"],
            ),
            table(
                "public",
                "b",
                vec![column("id", 1, "integer", false)],
                &["id"],
            ),
        ]);
        assert_eq!(a.digest(), b.digest());
        let mut c = b.clone();
        c.tables[0].columns[0].nullable = true;
        assert_ne!(a.digest(), c.digest());
        let mut d = b.clone();
        d.engine_version = "18.1".into();
        d.tables[0].estimated_rows = 42;
        assert_eq!(a.digest(), d.digest());
        assert!(a.table(&TableRef::new("public", "b")).is_some());
        assert!(a.table(&TableRef::new("public", "z")).is_none());
    }

    #[test]
    fn identity_prefers_primary_key_then_not_null_unique() {
        let mut t = table(
            "public",
            "t",
            vec![
                column("a", 1, "integer", true),
                column("b", 2, "integer", false),
            ],
            &[],
        );
        assert!(t.identity_columns().is_none());
        t.unique_keys.push(Key {
            name: "u_a".into(),
            columns: vec!["a".into()],
        });
        assert!(
            t.identity_columns().is_none(),
            "nullable unique key is not an identity"
        );
        t.unique_keys.push(Key {
            name: "u_b".into(),
            columns: vec!["b".into()],
        });
        assert_eq!(t.identity_columns(), Some(&["b".to_owned()][..]));
    }
}
