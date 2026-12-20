//! Customer database connection pools.
//!
//! One pool per (registered connection, credential version, endpoint settings digest): pools
//! are never shared across endpoints, credential versions or logical databases. Every pool
//! reserves its maximum size from a global semaphore budget when created, so the total number
//! of customer connections can never exceed `CONNECTOR_POOL_GLOBAL_MAX`. When the budget is
//! exhausted the least recently used idle pool is closed. The map is sharded (`DashMap`), so
//! lookups for different connections do not contend on a global lock.
//!
//! Credential rotation and configuration changes invalidate affected pools: they are removed
//! from the map at once (new requests build a pool with the new settings) and closed in the
//! background, which waits for in-flight connections to be returned (drain).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use sqlx::postgres::{PgPool, PgPoolOptions};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

use super::{ConnectTarget, ConnectorError, postgres};
use crate::security::token::sha256;

const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const POOL_MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub connection_id: Uuid,
    pub credential_version: i32,
    /// SHA-256 of host, port, database, username and TLS mode (never the password).
    pub settings: [u8; 32],
}

impl PoolKey {
    pub fn new(connection_id: Uuid, credential_version: i32, target: &ConnectTarget) -> Self {
        let mut buf: Vec<u8> = Vec::with_capacity(128);
        for part in [
            target.host.as_bytes(),
            &target.port.to_be_bytes(),
            target.database.as_bytes(),
            target.username.as_bytes(),
            target.tls.as_str().as_bytes(),
        ] {
            buf.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
            buf.extend_from_slice(part);
        }
        Self {
            connection_id,
            credential_version,
            settings: sha256(&buf),
        }
    }
}

#[derive(Debug)]
struct Entry {
    pool: PgPool,
    profile_id: Uuid,
    last_used_ms: AtomicU64,
    /// Budget reserved for this pool; returned when the entry is dropped.
    _permits: OwnedSemaphorePermit,
}

#[derive(Debug, Clone, Copy)]
pub struct PoolLimits {
    pub global_max: u32,
    pub per_connection: u32,
    pub statement_timeout: Duration,
    pub acquire_timeout: Duration,
}

#[derive(Debug)]
pub struct PoolRegistry {
    pools: DashMap<PoolKey, Arc<Entry>>,
    budget: Arc<Semaphore>,
    limits: PoolLimits,
    epoch: Instant,
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct PoolStats {
    pub pools: usize,
    pub budget_total: u32,
    pub budget_available: usize,
}

impl PoolRegistry {
    pub fn new(limits: PoolLimits) -> Self {
        Self {
            pools: DashMap::new(),
            budget: Arc::new(Semaphore::new(
                usize::try_from(limits.global_max).unwrap_or(usize::MAX),
            )),
            limits,
            epoch: Instant::now(),
        }
    }

    pub fn limits(&self) -> PoolLimits {
        self.limits
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The pool for `key`, created lazily (no connection is opened until first use).
    pub async fn get(
        &self,
        key: PoolKey,
        profile_id: Uuid,
        target: &ConnectTarget,
    ) -> Result<PgPool, ConnectorError> {
        if let Some(entry) = self.pools.get(&key) {
            entry.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
            return Ok(entry.pool.clone());
        }
        let permits: OwnedSemaphorePermit = match self.reserve() {
            Some(p) => p,
            None => {
                self.evict_idle().await;
                self.reserve().ok_or(ConnectorError::CapacityExhausted)?
            }
        };
        let pool: PgPool = PgPoolOptions::new()
            .max_connections(self.limits.per_connection)
            .min_connections(0)
            .acquire_timeout(self.limits.acquire_timeout)
            .idle_timeout(POOL_IDLE_TIMEOUT)
            .max_lifetime(POOL_MAX_LIFETIME)
            .test_before_acquire(false)
            .connect_lazy_with(postgres::connect_options(
                target,
                self.limits.statement_timeout,
            ));
        // A concurrent request may have created the same pool: keep the first, drop ours
        // (its permits return to the budget immediately; it never opened a connection).
        let entry: Arc<Entry> = self
            .pools
            .entry(key)
            .or_insert_with(|| {
                Arc::new(Entry {
                    pool,
                    profile_id,
                    last_used_ms: AtomicU64::new(0),
                    _permits: permits,
                })
            })
            .clone();
        entry.last_used_ms.store(self.now_ms(), Ordering::Relaxed);
        tracing::debug!(connection_id = %key.connection_id, credential_version = key.credential_version, "connector pool ready");
        Ok(entry.pool.clone())
    }

    fn reserve(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.budget)
            .try_acquire_many_owned(self.limits.per_connection)
            .ok()
    }

    /// Close the least recently used pool that has no connection checked out.
    async fn evict_idle(&self) {
        let victim: Option<PoolKey> = self
            .pools
            .iter()
            .filter(|e| e.pool.size() == u32::try_from(e.pool.num_idle()).unwrap_or(u32::MAX))
            .min_by_key(|e| e.last_used_ms.load(Ordering::Relaxed))
            .map(|e| *e.key());
        if let Some(key) = victim
            && let Some((_, entry)) = self.pools.remove(&key)
        {
            entry.pool.close().await;
            tracing::debug!(connection_id = %key.connection_id, "evicted idle connector pool");
        }
    }

    fn drain(&self, predicate: impl Fn(&PoolKey, &Entry) -> bool) -> usize {
        let keys: Vec<PoolKey> = self
            .pools
            .iter()
            .filter(|e| predicate(e.key(), e.value()))
            .map(|e| *e.key())
            .collect();
        let mut removed: usize = 0;
        for key in keys {
            if let Some((_, entry)) = self.pools.remove(&key) {
                removed += 1;
                tokio::spawn(async move {
                    entry.pool.close().await;
                });
            }
        }
        removed
    }

    /// Credential rotation: drain every pool built from `profile_id`.
    pub fn invalidate_profile(&self, profile_id: Uuid) -> usize {
        self.drain(|_, e| e.profile_id == profile_id)
    }

    /// Connection reconfiguration or deactivation.
    pub fn invalidate_connection(&self, connection_id: Uuid) -> usize {
        self.drain(|k, _| k.connection_id == connection_id)
    }

    pub fn stats(&self) -> PoolStats {
        PoolStats {
            pools: self.pools.len(),
            budget_total: self.limits.global_max,
            budget_available: self.budget.available_permits(),
        }
    }

    /// Graceful shutdown: close every pool.
    pub async fn close_all(&self) {
        let keys: Vec<PoolKey> = self.pools.iter().map(|e| *e.key()).collect();
        for key in keys {
            if let Some((_, entry)) = self.pools.remove(&key) {
                entry.pool.close().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectors::TlsMode;
    use secrecy::SecretString;

    fn target(db: &str) -> ConnectTarget {
        ConnectTarget {
            host: "127.0.0.1".into(),
            port: 1,
            database: db.into(),
            username: "u".into(),
            password: SecretString::from("p"),
            tls: TlsMode::Disable,
        }
    }

    fn registry(global: u32, per: u32) -> PoolRegistry {
        PoolRegistry::new(PoolLimits {
            global_max: global,
            per_connection: per,
            statement_timeout: Duration::from_secs(1),
            acquire_timeout: Duration::from_millis(200),
        })
    }

    #[test]
    fn keys_separate_versions_and_settings() {
        let id = Uuid::now_v7();
        assert_eq!(
            PoolKey::new(id, 1, &target("a")),
            PoolKey::new(id, 1, &target("a"))
        );
        assert_ne!(
            PoolKey::new(id, 1, &target("a")),
            PoolKey::new(id, 2, &target("a"))
        );
        assert_ne!(
            PoolKey::new(id, 1, &target("a")),
            PoolKey::new(id, 1, &target("b"))
        );
    }

    #[tokio::test]
    async fn budget_bounds_pools_and_evicts_idle_ones() {
        let reg = registry(4, 2);
        let profile = Uuid::now_v7();
        let (a, b, c) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        reg.get(PoolKey::new(a, 1, &target("a")), profile, &target("a"))
            .await
            .unwrap();
        reg.get(PoolKey::new(a, 1, &target("a")), profile, &target("a"))
            .await
            .unwrap();
        assert_eq!(reg.stats().pools, 1);
        reg.get(PoolKey::new(b, 1, &target("b")), profile, &target("b"))
            .await
            .unwrap();
        assert_eq!(reg.stats().budget_available, 0);
        // Budget exhausted: the least recently used idle pool (a) is evicted for c.
        reg.get(PoolKey::new(c, 1, &target("c")), profile, &target("c"))
            .await
            .unwrap();
        assert_eq!(reg.stats().pools, 2);
        assert_eq!(reg.invalidate_profile(profile), 2);
        tokio::task::yield_now().await;
        assert_eq!(reg.stats().pools, 0);
    }

    #[tokio::test]
    async fn invalidation_is_scoped_to_the_connection() {
        let reg = registry(10, 2);
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        reg.get(
            PoolKey::new(a, 1, &target("a")),
            Uuid::now_v7(),
            &target("a"),
        )
        .await
        .unwrap();
        reg.get(
            PoolKey::new(b, 1, &target("b")),
            Uuid::now_v7(),
            &target("b"),
        )
        .await
        .unwrap();
        assert_eq!(reg.invalidate_connection(a), 1);
        assert_eq!(reg.stats().pools, 1);
    }
}
