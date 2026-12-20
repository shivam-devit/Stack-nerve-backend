//! Database activity audit contract (emitted by future connector operations).
//!
//! One compact event per completed operation; never query text, parameters, results or
//! records. Higher volume than security events, so inserts take no lock: each event carries
//! its own digest, and a periodic checkpoint chains the digests of newly ingested events
//! (`ingest_seq` order). Checkpoints only cover events older than a settle delay so that
//! in-flight transactions cannot be skipped; verification also detects events that appear
//! inside an already-checkpointed range later (count mismatch).

use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::PlatformAuditScope;
use super::chain::{GENESIS, micros};
use crate::db::{self, DbScope};
use crate::net::canonical;

const EVENT_DOMAIN: &[u8] = b"stacknerve.audit.activity.v1";
const CHECKPOINT_DOMAIN: &[u8] = b"stacknerve.audit.activity.checkpoint.v1";
/// Maximum events folded into one checkpoint (bounded memory and transaction time).
pub const MAX_EVENTS_PER_CHECKPOINT: i64 = 10_000;

macro_rules! closed_set {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($variant),+ }
        impl $name {
            pub fn as_str(self) -> &'static str { match self { $($name::$variant => $text),+ } }
        }
        impl FromStr for $name {
            type Err = ();
            fn from_str(value: &str) -> Result<Self, ()> {
                match value { $($text => Ok($name::$variant),)+ _ => Err(()) }
            }
        }
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(self.as_str())
            }
        }
    };
}

closed_set!(ActivityCategory {
    SchemaViewed => "database.schema.viewed",
    QueryReadExecuted => "database.query.read_executed",
    QueryWriteExecuted => "database.query.write_executed",
    DataUpdated => "database.data.updated",
    DataBulkUpdated => "database.data.bulk_updated",
    ConnectionTested => "database.connection.tested",
    ConnectionDisconnected => "database.connection.disconnected",
});

closed_set!(ActivityResult {
    Success => "success",
    Failure => "failure",
    Denied => "denied",
    Cancelled => "cancelled",
});

#[derive(Debug, Clone)]
pub struct NewActivityEvent {
    pub organization_id: Uuid,
    pub project_id: Option<Uuid>,
    pub environment_id: Option<Uuid>,
    pub connection_id: Option<Uuid>,
    pub actor_user_id: Uuid,
    pub category: ActivityCategory,
    pub occurred_at: OffsetDateTime,
    pub source_ip: Option<IpAddr>,
    pub result: ActivityResult,
    pub duration_ms: u32,
    pub affected_rows: Option<u64>,
    pub request_id: Option<Uuid>,
}

fn opt_uuid(h: &mut Sha256, v: Option<Uuid>) {
    match v {
        Some(id) => {
            h.update([1]);
            h.update(id.as_bytes());
        }
        None => h.update([0]),
    }
}

#[allow(clippy::too_many_arguments)]
fn event_digest(
    id: Uuid,
    organization_id: Uuid,
    project_id: Option<Uuid>,
    environment_id: Option<Uuid>,
    connection_id: Option<Uuid>,
    actor: Uuid,
    category: &str,
    occurred_at: OffsetDateTime,
    source_ip: Option<IpAddr>,
    result: &str,
    duration_ms: i32,
    affected_rows: Option<i64>,
    request_id: Option<Uuid>,
) -> [u8; 32] {
    let mut h: Sha256 = Sha256::new();
    h.update(EVENT_DOMAIN);
    h.update(id.as_bytes());
    h.update(organization_id.as_bytes());
    opt_uuid(&mut h, project_id);
    opt_uuid(&mut h, environment_id);
    opt_uuid(&mut h, connection_id);
    h.update(actor.as_bytes());
    h.update(
        u32::try_from(category.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    h.update(category.as_bytes());
    h.update(micros(occurred_at).to_be_bytes());
    let ip: String = source_ip
        .map(|ip| canonical(ip).to_string())
        .unwrap_or_default();
    h.update(u32::try_from(ip.len()).unwrap_or(u32::MAX).to_be_bytes());
    h.update(ip.as_bytes());
    h.update(
        u32::try_from(result.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    h.update(result.as_bytes());
    h.update(duration_ms.to_be_bytes());
    h.update(affected_rows.unwrap_or(-1).to_be_bytes());
    opt_uuid(&mut h, request_id);
    h.finalize().into()
}

/// Record one activity event inside the caller's organization-scoped transaction.
pub async fn record(
    conn: &mut PgConnection,
    event: &NewActivityEvent,
) -> Result<Uuid, sqlx::Error> {
    let id: Uuid = Uuid::now_v7();
    let duration: i32 = i32::try_from(event.duration_ms).unwrap_or(i32::MAX);
    let rows: Option<i64> = event
        .affected_rows
        .map(|r| i64::try_from(r).unwrap_or(i64::MAX));
    let ip: Option<IpAddr> = event.source_ip.map(canonical);
    let digest: [u8; 32] = event_digest(
        id,
        event.organization_id,
        event.project_id,
        event.environment_id,
        event.connection_id,
        event.actor_user_id,
        event.category.as_str(),
        event.occurred_at,
        ip,
        event.result.as_str(),
        duration,
        rows,
        event.request_id,
    );
    sqlx::query(
        "INSERT INTO audit_database_activity (id, organization_id, project_id, environment_id, connection_id, \
           actor_user_id, category, occurred_at, source_ip, result, duration_ms, affected_rows, request_id, digest) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(id)
    .bind(event.organization_id)
    .bind(event.project_id)
    .bind(event.environment_id)
    .bind(event.connection_id)
    .bind(event.actor_user_id)
    .bind(event.category.as_str())
    .bind(event.occurred_at)
    .bind(ip)
    .bind(event.result.as_str())
    .bind(duration)
    .bind(rows)
    .bind(event.request_id)
    .bind(digest.as_slice())
    .execute(conn)
    .await?;
    Ok(id)
}

/// Record several activity events with one INSERT (set-based; e.g. one event per target of a
/// multi-database operation). All events must belong to the transaction's organization.
pub async fn record_batch(
    conn: &mut PgConnection,
    events: &[NewActivityEvent],
) -> Result<(), sqlx::Error> {
    if events.is_empty() {
        return Ok(());
    }
    let n: usize = events.len();
    let mut ids: Vec<Uuid> = Vec::with_capacity(n);
    let mut orgs: Vec<Uuid> = Vec::with_capacity(n);
    let mut projects: Vec<Option<Uuid>> = Vec::with_capacity(n);
    let mut environments: Vec<Option<Uuid>> = Vec::with_capacity(n);
    let mut connections: Vec<Option<Uuid>> = Vec::with_capacity(n);
    let mut actors: Vec<Uuid> = Vec::with_capacity(n);
    let mut categories: Vec<&'static str> = Vec::with_capacity(n);
    let mut occurred: Vec<OffsetDateTime> = Vec::with_capacity(n);
    let mut ips: Vec<Option<String>> = Vec::with_capacity(n);
    let mut results: Vec<&'static str> = Vec::with_capacity(n);
    let mut durations: Vec<i32> = Vec::with_capacity(n);
    let mut rows: Vec<Option<i64>> = Vec::with_capacity(n);
    let mut requests: Vec<Option<Uuid>> = Vec::with_capacity(n);
    let mut digests: Vec<Vec<u8>> = Vec::with_capacity(n);
    for event in events {
        let id: Uuid = Uuid::now_v7();
        let duration: i32 = i32::try_from(event.duration_ms).unwrap_or(i32::MAX);
        let affected: Option<i64> = event
            .affected_rows
            .map(|r| i64::try_from(r).unwrap_or(i64::MAX));
        let ip: Option<IpAddr> = event.source_ip.map(canonical);
        digests.push(
            event_digest(
                id,
                event.organization_id,
                event.project_id,
                event.environment_id,
                event.connection_id,
                event.actor_user_id,
                event.category.as_str(),
                event.occurred_at,
                ip,
                event.result.as_str(),
                duration,
                affected,
                event.request_id,
            )
            .to_vec(),
        );
        ids.push(id);
        orgs.push(event.organization_id);
        projects.push(event.project_id);
        environments.push(event.environment_id);
        connections.push(event.connection_id);
        actors.push(event.actor_user_id);
        categories.push(event.category.as_str());
        occurred.push(event.occurred_at);
        ips.push(ip.map(|a| a.to_string()));
        results.push(event.result.as_str());
        durations.push(duration);
        rows.push(affected);
        requests.push(event.request_id);
    }
    sqlx::query(
        "INSERT INTO audit_database_activity (id, organization_id, project_id, environment_id, connection_id, \
           actor_user_id, category, occurred_at, source_ip, result, duration_ms, affected_rows, request_id, digest) \
         SELECT * FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[], $5::uuid[], $6::uuid[], $7::text[], \
           $8::timestamptz[], $9::text[]::inet[], $10::text[], $11::int4[], $12::int8[], $13::uuid[], $14::bytea[])",
    )
    .bind(&ids)
    .bind(&orgs)
    .bind(&projects)
    .bind(&environments)
    .bind(&connections)
    .bind(&actors)
    .bind(&categories)
    .bind(&occurred)
    .bind(&ips)
    .bind(&results)
    .bind(&durations)
    .bind(&rows)
    .bind(&requests)
    .bind(&digests)
    .execute(conn)
    .await?;
    Ok(())
}

fn fold_events(events: &[(i64, Vec<u8>)]) -> [u8; 32] {
    let mut h: Sha256 = Sha256::new();
    for (seq, digest) in events {
        h.update(seq.to_be_bytes());
        h.update(digest);
    }
    h.finalize().into()
}

fn checkpoint_digest(
    organization: Uuid,
    checkpoint_seq: i64,
    from: i64,
    to: i64,
    count: i32,
    events_digest: &[u8],
    prev: &[u8],
) -> [u8; 32] {
    let mut h: Sha256 = Sha256::new();
    h.update(CHECKPOINT_DOMAIN);
    h.update(organization.as_bytes());
    h.update(checkpoint_seq.to_be_bytes());
    h.update(from.to_be_bytes());
    h.update(to.to_be_bytes());
    h.update(count.to_be_bytes());
    h.update(events_digest);
    h.update(prev);
    h.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointSummary {
    pub checkpoint_seq: i64,
    pub event_count: i32,
    pub to_ingest_seq: i64,
}

/// Fold settled, not yet checkpointed events of one organization into a new checkpoint.
/// Serialized per organization with a transaction-scoped advisory lock (no global lock).
pub async fn checkpoint(
    pool: &PgPool,
    organization: Uuid,
    settle: Duration,
    now: OffsetDateTime,
) -> Result<Option<CheckpointSummary>, sqlx::Error> {
    let mut tx = db::begin(pool, DbScope::organization_task(organization)).await?;
    let lock_key: i64 =
        i64::from_be_bytes(organization.as_bytes()[..8].try_into().unwrap_or([0u8; 8]));
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(lock_key)
        .execute(&mut *tx)
        .await?;

    let last = sqlx::query(
        "SELECT checkpoint_seq, to_ingest_seq, digest FROM audit_activity_checkpoints \
         WHERE organization_id = $1 ORDER BY checkpoint_seq DESC LIMIT 1",
    )
    .bind(organization)
    .fetch_optional(&mut *tx)
    .await?;
    let (last_seq, last_to, prev): (i64, i64, Vec<u8>) = match last {
        Some(row) => (
            row.try_get("checkpoint_seq")?,
            row.try_get("to_ingest_seq")?,
            row.try_get("digest")?,
        ),
        None => (0, 0, GENESIS.to_vec()),
    };

    let settle_ms: i64 = i64::try_from(settle.as_millis()).unwrap_or(i64::MAX);
    let rows = sqlx::query(
        "SELECT ingest_seq, digest FROM audit_database_activity \
         WHERE organization_id = $1 AND ingest_seq > $2 \
           AND recorded_at < clock_timestamp() - make_interval(secs => $3::double precision / 1000) \
         ORDER BY ingest_seq LIMIT $4",
    )
    .bind(organization)
    .bind(last_to)
    .bind(settle_ms)
    .bind(MAX_EVENTS_PER_CHECKPOINT)
    .fetch_all(&mut *tx)
    .await?;
    if rows.is_empty() {
        tx.commit().await?;
        return Ok(None);
    }
    let mut events: Vec<(i64, Vec<u8>)> = Vec::with_capacity(rows.len());
    for row in rows {
        events.push((row.try_get("ingest_seq")?, row.try_get("digest")?));
    }
    let from: i64 = last_to + 1;
    let to: i64 = events.last().map(|(s, _)| *s).unwrap_or(last_to);
    let count: i32 = i32::try_from(events.len()).unwrap_or(i32::MAX);
    let folded: [u8; 32] = fold_events(&events);
    let seq: i64 = last_seq + 1;
    let digest: [u8; 32] = checkpoint_digest(organization, seq, from, to, count, &folded, &prev);

    sqlx::query(
        "INSERT INTO audit_activity_checkpoints (organization_id, checkpoint_seq, from_ingest_seq, to_ingest_seq, \
           event_count, events_digest, prev_digest, digest, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(organization)
    .bind(seq)
    .bind(from)
    .bind(to)
    .bind(count)
    .bind(folded.as_slice())
    .bind(&prev)
    .bind(digest.as_slice())
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Some(CheckpointSummary {
        checkpoint_seq: seq,
        event_count: count,
        to_ingest_seq: to,
    }))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityReport {
    pub organization_id: Uuid,
    pub checkpoints_verified: u64,
    pub events_verified: u64,
    pub failure: Option<String>,
}

/// Verify every checkpoint of an organization: recompute each event digest from its fields,
/// the folded digest, the checkpoint chain, and the event count of each covered range.
pub async fn verify(
    pool: &PgPool,
    scope: PlatformAuditScope,
    organization: Uuid,
) -> Result<ActivityReport, sqlx::Error> {
    let mut tx = db::begin(pool, scope.db_scope()).await?;
    let checkpoints = sqlx::query(
        "SELECT checkpoint_seq, from_ingest_seq, to_ingest_seq, event_count, events_digest, prev_digest, digest \
         FROM audit_activity_checkpoints WHERE organization_id = $1 ORDER BY checkpoint_seq",
    )
    .bind(organization)
    .fetch_all(&mut *tx)
    .await?;

    let mut report = ActivityReport {
        organization_id: organization,
        checkpoints_verified: 0,
        events_verified: 0,
        failure: None,
    };
    let mut prev: Vec<u8> = GENESIS.to_vec();
    for (expected_seq, cp) in (1_i64..).zip(checkpoints.iter()) {
        let seq: i64 = cp.try_get("checkpoint_seq")?;
        let from: i64 = cp.try_get("from_ingest_seq")?;
        let to: i64 = cp.try_get("to_ingest_seq")?;
        let count: i32 = cp.try_get("event_count")?;
        let stored_events: Vec<u8> = cp.try_get("events_digest")?;
        let stored_prev: Vec<u8> = cp.try_get("prev_digest")?;
        let stored: Vec<u8> = cp.try_get("digest")?;
        if seq != expected_seq || stored_prev != prev {
            report.failure = Some(format!("checkpoint chain broken at {seq}"));
            break;
        }
        let rows = sqlx::query(
            "SELECT id, ingest_seq, project_id, environment_id, connection_id, actor_user_id, category, occurred_at, \
               source_ip, result, duration_ms, affected_rows, request_id, digest \
             FROM audit_database_activity WHERE organization_id = $1 AND ingest_seq BETWEEN $2 AND $3 ORDER BY ingest_seq",
        )
        .bind(organization)
        .bind(from)
        .bind(to)
        .fetch_all(&mut *tx)
        .await?;
        if i32::try_from(rows.len()).unwrap_or(i32::MAX) != count {
            report.failure = Some(format!(
                "checkpoint {seq}: expected {count} events, found {} (inserted late or deleted)",
                rows.len()
            ));
            break;
        }
        let mut events: Vec<(i64, Vec<u8>)> = Vec::with_capacity(rows.len());
        for row in &rows {
            let category: String = row.try_get("category")?;
            let result: String = row.try_get("result")?;
            let computed: [u8; 32] = event_digest(
                row.try_get("id")?,
                organization,
                row.try_get("project_id")?,
                row.try_get("environment_id")?,
                row.try_get("connection_id")?,
                row.try_get("actor_user_id")?,
                &category,
                row.try_get("occurred_at")?,
                row.try_get("source_ip")?,
                &result,
                row.try_get("duration_ms")?,
                row.try_get("affected_rows")?,
                row.try_get("request_id")?,
            );
            let stored_digest: Vec<u8> = row.try_get("digest")?;
            let ingest: i64 = row.try_get("ingest_seq")?;
            if stored_digest != computed {
                report.failure = Some(format!("event at ingest_seq {ingest} was altered"));
                return Ok(report);
            }
            events.push((ingest, stored_digest));
        }
        let folded: [u8; 32] = fold_events(&events);
        let recomputed: [u8; 32] =
            checkpoint_digest(organization, seq, from, to, count, &folded, &prev);
        if folded.as_slice() != stored_events.as_slice()
            || recomputed.as_slice() != stored.as_slice()
        {
            report.failure = Some(format!("checkpoint {seq} digest mismatch"));
            break;
        }
        report.checkpoints_verified += 1;
        report.events_verified += u64::try_from(events.len()).unwrap_or(0);
        prev = stored;
    }
    tx.commit().await?;
    Ok(report)
}
