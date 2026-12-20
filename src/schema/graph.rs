//! Relationship graph over a schema snapshot.
//!
//! Nodes are tables (indexed by `HashMap<TableRef, usize>`), edges live in one arena with
//! per-node outgoing and incoming adjacency lists. Edges come from three sources with explicit
//! status: verified native foreign keys, administrator-configured logical relationships, and
//! name-based inferences with a confidence score (never treated as verified). Traversal is
//! lazy (a neighbourhood around one table), breadth-first, bounded by depth and node count,
//! with a visited set; cycles are detected and reported rather than followed forever.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};

use serde::Serialize;

use super::model::{RelationalSchema, Table, TableRef};

pub const MAX_DEPTH: u8 = 4;
pub const MAX_NODES: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeStatus {
    /// Native foreign key enforced by the database.
    Verified,
    /// Logical relationship configured by an administrator.
    Configured,
    /// Suggested from naming conventions; not enforced, not verified.
    Inferred,
}

/// A configured logical relationship (stored in the platform database).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalRelationship {
    pub from: TableRef,
    pub columns: Vec<String>,
    pub to: TableRef,
    pub referenced_columns: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Edge {
    pub name: String,
    pub status: EdgeStatus,
    pub from: TableRef,
    pub columns: Vec<String>,
    pub to: TableRef,
    pub referenced_columns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
    #[serde(skip)]
    from_node: usize,
    #[serde(skip)]
    to_node: usize,
}

#[derive(Debug, Default)]
pub struct RelationshipGraph {
    nodes: Vec<TableRef>,
    index: HashMap<TableRef, usize>,
    edges: Vec<Edge>,
    outgoing: Vec<Vec<usize>>,
    incoming: Vec<Vec<usize>>,
}

#[derive(Debug, Serialize)]
pub struct NodeView {
    pub table: TableRef,
    pub depth: u8,
    /// More relationships exist beyond the returned neighbourhood (expand from this node).
    pub expandable: bool,
}

#[derive(Debug, Serialize)]
pub struct Neighborhood {
    pub root: TableRef,
    pub depth: u8,
    pub nodes: Vec<NodeView>,
    pub edges: Vec<Edge>,
    pub truncated: bool,
    pub cycles_detected: bool,
}

impl RelationshipGraph {
    pub fn build(schema: &RelationalSchema, logical: &[LogicalRelationship]) -> Self {
        let mut graph: Self = Self {
            nodes: Vec::with_capacity(schema.tables.len()),
            index: HashMap::with_capacity(schema.tables.len()),
            ..Self::default()
        };
        for table in &schema.tables {
            graph.node(table.table_ref());
        }
        // Columns already covered by a native or configured relationship: no inference there.
        let mut covered: HashSet<(usize, &str)> = HashSet::new();
        for table in &schema.tables {
            let from: usize = graph.node(table.table_ref());
            for fk in &table.foreign_keys {
                let to: usize = graph.node(fk.referenced.clone());
                if let [single] = fk.columns.as_slice() {
                    covered.insert((from, single.as_str()));
                }
                graph.push(Edge {
                    name: fk.name.clone(),
                    status: EdgeStatus::Verified,
                    from: table.table_ref(),
                    columns: fk.columns.clone(),
                    to: fk.referenced.clone(),
                    referenced_columns: fk.referenced_columns.clone(),
                    confidence: None,
                    from_node: from,
                    to_node: to,
                });
            }
        }
        for rel in logical {
            let from: usize = graph.node(rel.from.clone());
            let to: usize = graph.node(rel.to.clone());
            if let [single] = rel.columns.as_slice() {
                covered.insert((from, single.as_str()));
            }
            graph.push(Edge {
                name: format!("configured:{}({})", rel.from, rel.columns.join(",")),
                status: EdgeStatus::Configured,
                from: rel.from.clone(),
                columns: rel.columns.clone(),
                to: rel.to.clone(),
                referenced_columns: rel.referenced_columns.clone(),
                confidence: None,
                from_node: from,
                to_node: to,
            });
        }
        let inferred: Vec<Edge> = infer(schema, &graph.index, &covered);
        for edge in inferred {
            graph.push(edge);
        }
        graph
    }

    fn node(&mut self, table: TableRef) -> usize {
        if let Some(&i) = self.index.get(&table) {
            return i;
        }
        let i: usize = self.nodes.len();
        self.index.insert(table.clone(), i);
        self.nodes.push(table);
        self.outgoing.push(Vec::new());
        self.incoming.push(Vec::new());
        i
    }

    fn push(&mut self, edge: Edge) {
        let id: usize = self.edges.len();
        if let Some(list) = self.outgoing.get_mut(edge.from_node) {
            list.push(id);
        }
        if let Some(list) = self.incoming.get_mut(edge.to_node) {
            list.push(id);
        }
        self.edges.push(edge);
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Verified and configured edges pointing at `table` (rows elsewhere that depend on it).
    pub fn dependents(&self, table: &TableRef) -> Vec<&Edge> {
        self.index
            .get(table)
            .and_then(|&i| self.incoming.get(i))
            .map(|ids| {
                ids.iter()
                    .filter_map(|&e| self.edges.get(e))
                    .filter(|e| e.status != EdgeStatus::Inferred)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Bounded breadth-first neighbourhood (both directions) around `root`.
    pub fn neighborhood(
        &self,
        root: &TableRef,
        depth: u8,
        max_nodes: usize,
    ) -> Option<Neighborhood> {
        let depth: u8 = depth.min(MAX_DEPTH);
        let max_nodes: usize = max_nodes.clamp(1, MAX_NODES);
        let start: usize = *self.index.get(root)?;
        let mut depth_of: HashMap<usize, u8> = HashMap::from([(start, 0)]);
        let mut order: Vec<usize> = vec![start];
        let mut queue: VecDeque<usize> = VecDeque::from([start]);
        let mut edge_ids: HashSet<usize> = HashSet::new();
        let mut truncated: bool = false;

        while let Some(node) = queue.pop_front() {
            let d: u8 = depth_of.get(&node).copied().unwrap_or(0);
            if d >= depth {
                continue;
            }
            for &e in self.adjacent(node) {
                let Some(edge) = self.edges.get(e) else {
                    continue;
                };
                let other: usize = if edge.from_node == node {
                    edge.to_node
                } else {
                    edge.from_node
                };
                if let Entry::Vacant(slot) = depth_of.entry(other) {
                    if order.len() >= max_nodes {
                        truncated = true;
                        continue;
                    }
                    slot.insert(d + 1);
                    order.push(other);
                    queue.push_back(other);
                }
                edge_ids.insert(e);
            }
        }

        let members: HashSet<usize> = order.iter().copied().collect();
        let mut edges: Vec<usize> = edge_ids.into_iter().collect();
        edges.sort_unstable();
        let nodes: Vec<NodeView> = order
            .iter()
            .filter_map(|&n| {
                let table: TableRef = self.nodes.get(n)?.clone();
                let expandable: bool = self.adjacent(n).any(|&e| {
                    self.edges.get(e).is_some_and(|edge| {
                        !members.contains(&edge.to_node) || !members.contains(&edge.from_node)
                    })
                });
                Some(NodeView {
                    table,
                    depth: depth_of.get(&n).copied().unwrap_or(0),
                    expandable,
                })
            })
            .collect();
        Some(Neighborhood {
            root: root.clone(),
            depth,
            cycles_detected: self.has_cycle(&members),
            nodes,
            edges: edges
                .iter()
                .filter_map(|&e| self.edges.get(e).cloned())
                .collect(),
            truncated,
        })
    }

    fn adjacent(&self, node: usize) -> impl Iterator<Item = &usize> {
        self.outgoing
            .get(node)
            .into_iter()
            .flatten()
            .chain(self.incoming.get(node).into_iter().flatten())
    }

    /// Directed cycle among `members` (iterative three-colour DFS; self-references count).
    fn has_cycle(&self, members: &HashSet<usize>) -> bool {
        const WHITE: u8 = 0;
        const GREY: u8 = 1;
        const BLACK: u8 = 2;
        let mut colour: HashMap<usize, u8> = members.iter().map(|&n| (n, WHITE)).collect();
        for &start in members {
            if colour.get(&start) != Some(&WHITE) {
                continue;
            }
            let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
            colour.insert(start, GREY);
            while let Some(&mut (node, ref mut next)) = stack.last_mut() {
                let out: &[usize] = self.outgoing.get(node).map_or(&[], Vec::as_slice);
                if let Some(&e) = out.get(*next) {
                    *next += 1;
                    let Some(target) = self.edges.get(e).map(|edge| edge.to_node) else {
                        continue;
                    };
                    match colour.get(&target) {
                        Some(&GREY) => return true,
                        Some(&WHITE) => {
                            colour.insert(target, GREY);
                            stack.push((target, 0));
                        }
                        _ => {}
                    }
                } else {
                    colour.insert(node, BLACK);
                    stack.pop();
                }
            }
        }
        false
    }
}

/// `<name>_id` → table `<name>`, `<name>s`, `<name>es` or `<nam>ies` in the same schema with a
/// single-column primary key. Confidence 0.8 when the column types match, else 0.4.
fn infer(
    schema: &RelationalSchema,
    index: &HashMap<TableRef, usize>,
    covered: &HashSet<(usize, &str)>,
) -> Vec<Edge> {
    let mut out: Vec<Edge> = Vec::new();
    for table in &schema.tables {
        let Some(&from) = index.get(&table.table_ref()) else {
            continue;
        };
        for column in &table.columns {
            let Some(base) = column.name.strip_suffix("_id") else {
                continue;
            };
            if base.is_empty() || covered.contains(&(from, column.name.as_str())) {
                continue;
            }
            let mut candidates: Vec<String> =
                vec![base.to_owned(), format!("{base}s"), format!("{base}es")];
            if let Some(stem) = base.strip_suffix('y') {
                candidates.push(format!("{stem}ies"));
            }
            let target: Option<(&Table, usize)> = candidates.iter().find_map(|name| {
                let r: TableRef = TableRef::new(&table.schema, name);
                let t: &Table = schema.table(&r)?;
                let pk: &[String] = &t.primary_key.as_ref()?.columns;
                (pk.len() == 1).then_some(())?;
                Some((t, *index.get(&r)?))
            });
            let Some((target, to)) = target else { continue };
            if to == from {
                continue;
            }
            let Some(pk) = target.primary_key.as_ref().and_then(|k| k.columns.first()) else {
                continue;
            };
            let same_type: bool = target
                .column(pk)
                .is_some_and(|c| c.data_type == column.data_type);
            out.push(Edge {
                name: format!("inferred:{}.{}", table.table_ref(), column.name),
                status: EdgeStatus::Inferred,
                from: table.table_ref(),
                columns: vec![column.name.clone()],
                to: target.table_ref(),
                referenced_columns: vec![pk.clone()],
                confidence: Some(if same_type { 0.8 } else { 0.4 }),
                from_node: from,
                to_node: to,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::model::fixtures::*;

    fn sample() -> RelationalSchema {
        let mut orders = table(
            "public",
            "orders",
            vec![
                column("id", 1, "bigint", false),
                column("customer_id", 2, "bigint", false),
                column("region_id", 3, "integer", true),
            ],
            &["id"],
        );
        orders.foreign_keys.push(fk(
            "orders_customer_fk",
            &["customer_id"],
            ("public", "customers"),
            &["id"],
        ));
        let mut lines = table(
            "public",
            "order_lines",
            vec![
                column("order_id", 1, "bigint", false),
                column("line_no", 2, "integer", false),
            ],
            &["order_id", "line_no"],
        );
        lines.foreign_keys.push(fk(
            "lines_order_fk",
            &["order_id"],
            ("public", "orders"),
            &["id"],
        ));
        let mut employees = table(
            "public",
            "employees",
            vec![
                column("id", 1, "integer", false),
                column("manager_id", 2, "integer", true),
            ],
            &["id"],
        );
        employees.foreign_keys.push(fk(
            "employees_manager_fk",
            &["manager_id"],
            ("public", "employees"),
            &["id"],
        ));
        schema(vec![
            table(
                "public",
                "customers",
                vec![column("id", 1, "bigint", false)],
                &["id"],
            ),
            table(
                "public",
                "regions",
                vec![column("id", 1, "integer", false)],
                &["id"],
            ),
            orders,
            lines,
            employees,
        ])
    }

    #[test]
    fn neighborhood_is_bounded_and_classifies_edges() {
        let graph = RelationshipGraph::build(&sample(), &[]);
        let n = graph
            .neighborhood(&TableRef::new("public", "orders"), 1, 50)
            .unwrap();
        let names: HashSet<String> = n.nodes.iter().map(|v| v.table.to_string()).collect();
        assert_eq!(
            names,
            HashSet::from(
                [
                    "public.orders",
                    "public.customers",
                    "public.order_lines",
                    "public.regions"
                ]
                .map(String::from)
            )
        );
        let inferred: Vec<&Edge> = n
            .edges
            .iter()
            .filter(|e| e.status == EdgeStatus::Inferred)
            .collect();
        assert_eq!(inferred.len(), 1);
        assert_eq!(inferred[0].to.name, "regions");
        assert_eq!(inferred[0].confidence, Some(0.8));
        // Native FK columns are never re-inferred.
        assert!(
            !n.edges
                .iter()
                .any(|e| e.status == EdgeStatus::Inferred && e.columns == ["customer_id"])
        );
        assert!(!n.cycles_detected);

        let limited = graph
            .neighborhood(&TableRef::new("public", "orders"), 3, 2)
            .unwrap();
        assert_eq!(limited.nodes.len(), 2);
        assert!(limited.truncated);
        assert!(
            graph
                .neighborhood(&TableRef::new("public", "missing"), 1, 10)
                .is_none()
        );
    }

    #[test]
    fn self_reference_is_a_detected_cycle_and_dependents_exclude_inferred() {
        let graph = RelationshipGraph::build(&sample(), &[]);
        let n = graph
            .neighborhood(&TableRef::new("public", "employees"), 2, 10)
            .unwrap();
        assert!(n.cycles_detected);
        let deps = graph.dependents(&TableRef::new("public", "orders"));
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "lines_order_fk");
        assert!(
            graph
                .dependents(&TableRef::new("public", "regions"))
                .is_empty()
        );
    }

    #[test]
    fn configured_relationships_are_edges_and_suppress_inference() {
        let rel = LogicalRelationship {
            from: TableRef::new("public", "orders"),
            columns: vec!["region_id".into()],
            to: TableRef::new("public", "regions"),
            referenced_columns: vec!["id".into()],
        };
        let graph = RelationshipGraph::build(&sample(), &[rel]);
        let n = graph
            .neighborhood(&TableRef::new("public", "regions"), 1, 10)
            .unwrap();
        assert_eq!(n.edges.len(), 1);
        assert_eq!(n.edges[0].status, EdgeStatus::Configured);
        assert_eq!(
            graph.dependents(&TableRef::new("public", "regions")).len(),
            1
        );
    }
}
