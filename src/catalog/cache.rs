//! In-process cache of the latest schema snapshot and relationship graph per connection.
//!
//! Invalidation is validated, not time-based: every use first reads a small stamp from the
//! platform database (latest snapshot id and the configured-relationship count/last change,
//! one indexed query) and reuses the cached document and graph only when the stamp matches.
//! A refresh or relationship change made by any API instance is therefore seen immediately,
//! while the large JSON document is parsed and the graph built at most once per version.
//! Writes never trust this cache alone: they re-read live catalog metadata.

use std::sync::Arc;

use dashmap::DashMap;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::schema::graph::RelationshipGraph;
use crate::schema::model::RelationalSchema;

/// Upper bound on cached connections (bounded memory).
pub const MAX_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    pub snapshot_id: Uuid,
    pub relationship_count: i64,
    pub relationships_changed_at: Option<OffsetDateTime>,
}

#[derive(Debug)]
pub struct CachedSnapshot {
    pub stamp: Stamp,
    pub version: i32,
    pub captured_at: OffsetDateTime,
    pub digest: Vec<u8>,
    pub schema: RelationalSchema,
    pub graph: RelationshipGraph,
}

#[derive(Debug, Default)]
pub struct SnapshotCache {
    entries: DashMap<Uuid, Arc<CachedSnapshot>>,
}

impl SnapshotCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, connection_id: Uuid, stamp: &Stamp) -> Option<Arc<CachedSnapshot>> {
        self.entries
            .get(&connection_id)
            .filter(|e| e.stamp == *stamp)
            .map(|e| Arc::clone(e.value()))
    }

    pub fn put(&self, connection_id: Uuid, entry: Arc<CachedSnapshot>) {
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&connection_id) {
            // Evict the oldest captured snapshot (bounded scan of at most MAX_ENTRIES).
            let oldest: Option<Uuid> = self
                .entries
                .iter()
                .min_by_key(|e| e.captured_at)
                .map(|e| *e.key());
            if let Some(key) = oldest {
                self.entries.remove(&key);
            }
        }
        self.entries.insert(connection_id, entry);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
