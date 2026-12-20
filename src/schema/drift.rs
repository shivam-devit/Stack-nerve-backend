//! Schema comparison: a baseline schema against a target (another connection, or another
//! snapshot version of the same connection).
//!
//! Every difference has a stable key (accepted variations are matched by key), a kind and a
//! severity. `breaking` differences make the target incompatible for operations written
//! against the baseline unless an administrator has accepted them. Nothing here modifies a
//! customer schema.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use super::model::{RelationalSchema, Table, TableRef};

/// Upper bound on reported differences (the summary still counts all of them).
pub const MAX_DIFFERENCES: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DifferenceKind {
    MissingTable,
    ExtraTable,
    TableKindChanged,
    MissingColumn,
    ExtraColumn,
    TypeChanged,
    NullabilityChanged,
    DefaultChanged,
    PrimaryKeyChanged,
    UniqueKeyMissing,
    UniqueKeyExtra,
    UniqueKeyChanged,
    ForeignKeyMissing,
    ForeignKeyExtra,
    ForeignKeyChanged,
    IndexMissing,
    IndexExtra,
    IndexChanged,
    ConstraintMissing,
    ConstraintExtra,
    ConstraintChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Breaking,
}

#[derive(Debug, Clone, Serialize)]
pub struct Difference {
    pub key: String,
    pub kind: DifferenceKind,
    pub severity: Severity,
    pub table: TableRef,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub accepted: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DriftSummary {
    pub breaking: usize,
    pub warning: usize,
    pub info: usize,
    pub accepted: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriftReport {
    /// No unaccepted breaking difference.
    pub compatible: bool,
    pub summary: DriftSummary,
    /// Human-readable reasons the target is incompatible (unaccepted breaking differences).
    pub blocking_reasons: Vec<String>,
    pub differences: Vec<Difference>,
    pub truncated: bool,
}

struct Collector<'a> {
    accepted: &'a HashSet<String>,
    out: Vec<Difference>,
    summary: DriftSummary,
    blocking: Vec<String>,
}

impl Collector<'_> {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        kind: DifferenceKind,
        severity: Severity,
        table: &TableRef,
        object: Option<&str>,
        baseline: Option<String>,
        target: Option<String>,
    ) {
        let key: String = format!(
            "{}:{}{}",
            serde_json::to_value(kind)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default(),
            table,
            object.map(|o| format!(".{o}")).unwrap_or_default()
        );
        let accepted: bool = self.accepted.contains(&key);
        if accepted {
            self.summary.accepted += 1;
        }
        match severity {
            Severity::Breaking => {
                self.summary.breaking += 1;
                if !accepted && self.blocking.len() < 50 {
                    self.blocking.push(match object {
                        Some(o) => format!("{key}: {table} {o}"),
                        None => format!("{key}: {table}"),
                    });
                }
            }
            Severity::Warning => self.summary.warning += 1,
            Severity::Info => self.summary.info += 1,
        }
        if self.out.len() < MAX_DIFFERENCES {
            self.out.push(Difference {
                key,
                kind,
                severity,
                table: table.clone(),
                object: object.map(str::to_owned),
                baseline,
                target,
                accepted,
            });
        }
    }
}

/// Compare `target` against `baseline`. Tables are matched by (schema, name).
pub fn compare(
    baseline: &RelationalSchema,
    target: &RelationalSchema,
    accepted: &HashSet<String>,
) -> DriftReport {
    let mut c: Collector<'_> = Collector {
        accepted,
        out: Vec::new(),
        summary: DriftSummary::default(),
        blocking: Vec::new(),
    };
    let target_tables: HashMap<TableRef, &Table> =
        target.tables.iter().map(|t| (t.table_ref(), t)).collect();
    let baseline_refs: HashSet<TableRef> = baseline.tables.iter().map(Table::table_ref).collect();

    for b in &baseline.tables {
        let r: TableRef = b.table_ref();
        match target_tables.get(&r) {
            None => c.add(
                DifferenceKind::MissingTable,
                Severity::Breaking,
                &r,
                None,
                None,
                None,
            ),
            Some(t) => compare_table(&mut c, &r, b, t),
        }
    }
    for t in &target.tables {
        let r: TableRef = t.table_ref();
        if !baseline_refs.contains(&r) {
            c.add(
                DifferenceKind::ExtraTable,
                Severity::Info,
                &r,
                None,
                None,
                None,
            );
        }
    }
    let truncated: bool = c.out.len() < c.summary.breaking + c.summary.warning + c.summary.info;
    let Collector {
        out,
        summary,
        blocking,
        ..
    } = c;
    DriftReport {
        compatible: blocking.is_empty(),
        summary,
        blocking_reasons: blocking,
        differences: out,
        truncated,
    }
}

fn compare_table(c: &mut Collector<'_>, r: &TableRef, b: &Table, t: &Table) {
    if b.kind != t.kind {
        c.add(
            DifferenceKind::TableKindChanged,
            Severity::Breaking,
            r,
            None,
            Some(format!("{:?}", b.kind)),
            Some(format!("{:?}", t.kind)),
        );
    }
    let target_cols: HashMap<&str, &crate::schema::model::Column> = t
        .columns
        .iter()
        .map(|col| (col.name.as_str(), col))
        .collect();
    let baseline_cols: HashSet<&str> = b.columns.iter().map(|col| col.name.as_str()).collect();
    for bc in &b.columns {
        let Some(tc) = target_cols.get(bc.name.as_str()) else {
            c.add(
                DifferenceKind::MissingColumn,
                Severity::Breaking,
                r,
                Some(&bc.name),
                Some(bc.data_type.clone()),
                None,
            );
            continue;
        };
        if bc.data_type != tc.data_type {
            c.add(
                DifferenceKind::TypeChanged,
                Severity::Breaking,
                r,
                Some(&bc.name),
                Some(bc.data_type.clone()),
                Some(tc.data_type.clone()),
            );
        }
        if bc.nullable != tc.nullable {
            c.add(
                DifferenceKind::NullabilityChanged,
                Severity::Warning,
                r,
                Some(&bc.name),
                Some(nullability(bc.nullable)),
                Some(nullability(tc.nullable)),
            );
        }
        if bc.default != tc.default {
            c.add(
                DifferenceKind::DefaultChanged,
                Severity::Info,
                r,
                Some(&bc.name),
                bc.default.clone(),
                tc.default.clone(),
            );
        }
    }
    for tc in &t.columns {
        if !baseline_cols.contains(tc.name.as_str()) {
            let severity: Severity =
                if !tc.nullable && tc.default.is_none() && !tc.identity && !tc.generated {
                    Severity::Warning
                } else {
                    Severity::Info
                };
            c.add(
                DifferenceKind::ExtraColumn,
                severity,
                r,
                Some(&tc.name),
                None,
                Some(tc.data_type.clone()),
            );
        }
    }
    let pk = |table: &Table| table.primary_key.as_ref().map(|k| k.columns.join(","));
    if pk(b) != pk(t) {
        c.add(
            DifferenceKind::PrimaryKeyChanged,
            Severity::Breaking,
            r,
            None,
            pk(b),
            pk(t),
        );
    }
    diff_named(
        c,
        r,
        b.unique_keys
            .iter()
            .map(|k| (k.name.as_str(), k.columns.join(","))),
        t.unique_keys
            .iter()
            .map(|k| (k.name.as_str(), k.columns.join(","))),
        (
            DifferenceKind::UniqueKeyMissing,
            DifferenceKind::UniqueKeyExtra,
            DifferenceKind::UniqueKeyChanged,
        ),
        (Severity::Warning, Severity::Warning, Severity::Warning),
    );
    diff_named(
        c,
        r,
        b.foreign_keys
            .iter()
            .map(|k| (k.name.as_str(), fk_signature(k))),
        t.foreign_keys
            .iter()
            .map(|k| (k.name.as_str(), fk_signature(k))),
        (
            DifferenceKind::ForeignKeyMissing,
            DifferenceKind::ForeignKeyExtra,
            DifferenceKind::ForeignKeyChanged,
        ),
        (Severity::Warning, Severity::Info, Severity::Warning),
    );
    diff_named(
        c,
        r,
        b.indexes
            .iter()
            .map(|i| (i.name.as_str(), i.definition.clone())),
        t.indexes
            .iter()
            .map(|i| (i.name.as_str(), i.definition.clone())),
        (
            DifferenceKind::IndexMissing,
            DifferenceKind::IndexExtra,
            DifferenceKind::IndexChanged,
        ),
        (Severity::Warning, Severity::Info, Severity::Warning),
    );
    diff_named(
        c,
        r,
        b.constraints
            .iter()
            .map(|k| (k.name.as_str(), k.definition.clone())),
        t.constraints
            .iter()
            .map(|k| (k.name.as_str(), k.definition.clone())),
        (
            DifferenceKind::ConstraintMissing,
            DifferenceKind::ConstraintExtra,
            DifferenceKind::ConstraintChanged,
        ),
        (Severity::Warning, Severity::Warning, Severity::Warning),
    );
}

fn nullability(nullable: bool) -> String {
    if nullable {
        "nullable".into()
    } else {
        "not null".into()
    }
}

fn fk_signature(k: &crate::schema::model::ForeignKey) -> String {
    format!(
        "({}) -> {}({}) on update {} on delete {}",
        k.columns.join(","),
        k.referenced,
        k.referenced_columns.join(","),
        k.on_update,
        k.on_delete
    )
}

fn diff_named<'a>(
    c: &mut Collector<'_>,
    r: &TableRef,
    baseline: impl Iterator<Item = (&'a str, String)>,
    target: impl Iterator<Item = (&'a str, String)>,
    (missing, extra, changed): (DifferenceKind, DifferenceKind, DifferenceKind),
    (missing_sev, extra_sev, changed_sev): (Severity, Severity, Severity),
) {
    let target: HashMap<&str, String> = target.collect();
    let mut seen: HashSet<&str> = HashSet::with_capacity(target.len());
    for (name, sig) in baseline {
        seen.insert(name);
        match target.get(name) {
            None => c.add(missing, missing_sev, r, Some(name), Some(sig), None),
            Some(t) if *t != sig => c.add(
                changed,
                changed_sev,
                r,
                Some(name),
                Some(sig),
                Some(t.clone()),
            ),
            Some(_) => {}
        }
    }
    let mut extras: Vec<(&&str, &String)> =
        target.iter().filter(|(n, _)| !seen.contains(**n)).collect();
    extras.sort_by(|a, b| a.0.cmp(b.0));
    for (name, sig) in extras {
        c.add(extra, extra_sev, r, Some(name), None, Some(sig.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::model::fixtures::*;

    fn base() -> RelationalSchema {
        let mut orders = table(
            "public",
            "orders",
            vec![
                column("id", 1, "bigint", false),
                column("total", 2, "numeric(10,2)", false),
                column("note", 3, "text", true),
            ],
            &["id"],
        );
        orders.foreign_keys.push(fk(
            "orders_customer_fk",
            &["id"],
            ("public", "customers"),
            &["id"],
        ));
        schema(vec![
            orders,
            table(
                "public",
                "customers",
                vec![column("id", 1, "bigint", false)],
                &["id"],
            ),
        ])
    }

    #[test]
    fn identical_schemas_are_compatible() {
        let report = compare(&base(), &base(), &HashSet::new());
        assert!(report.compatible);
        assert!(report.differences.is_empty());
    }

    #[test]
    fn classifies_and_honours_accepted_variations() {
        let mut target = base();
        target.tables.retain(|t| t.name != "customers");
        let orders = &mut target.tables[0];
        orders.columns[1].data_type = "integer".into();
        orders.columns[2].nullable = false;
        orders.columns.push(column("extra", 4, "text", true));
        orders.foreign_keys.clear();

        let report = compare(&base(), &target, &HashSet::new());
        assert!(!report.compatible);
        let kinds: HashSet<DifferenceKind> = report.differences.iter().map(|d| d.kind).collect();
        for k in [
            DifferenceKind::MissingTable,
            DifferenceKind::TypeChanged,
            DifferenceKind::NullabilityChanged,
            DifferenceKind::ExtraColumn,
            DifferenceKind::ForeignKeyMissing,
        ] {
            assert!(kinds.contains(&k), "{k:?}");
        }
        assert_eq!(report.summary.breaking, 2);

        let accepted: HashSet<String> = report
            .differences
            .iter()
            .filter(|d| d.severity == Severity::Breaking)
            .map(|d| d.key.clone())
            .collect();
        assert!(accepted.contains("type_changed:public.orders.total"));
        let again = compare(&base(), &target, &accepted);
        assert!(again.compatible);
        assert_eq!(again.summary.accepted, 2);
    }
}
