//! Tamper-evident append and verification for security events.
//!
//! Each organization (and the platform) has an independent stream. Appending locks only that
//! stream's head row (`SELECT ... FOR UPDATE`), so organizations never contend with each other
//! and there is no global lock. Each event's digest is
//! `SHA-256(domain || stream || seq || prev_digest || canonical(event))`, so insertion is O(1):
//! nothing historical is recomputed. Verification walks a stream in bounded batches.
//!
//! Limitation: an attacker with owner/superuser rights on the database can rewrite a whole
//! stream and its head consistently. Production integrity requires periodically signing stream
//! heads and anchoring those signed checkpoints outside the database.

use std::net::IpAddr;

use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{NewSecurityEvent, PLATFORM_STREAM, PlatformAuditScope};
use crate::db;
use crate::net::canonical;

const DOMAIN: &[u8] = b"stacknerve.audit.security.v1";
const VERIFY_BATCH: i64 = 1_000;
pub const GENESIS: [u8; 32] = [0u8; 32];

/// Canonical byte encoding of one event (length-prefixed, fixed field order).
#[derive(Debug)]
struct Canonical<'a> {
    stream_id: Uuid,
    seq: i64,
    prev_digest: &'a [u8],
    id: Uuid,
    occurred_at_micros: i64,
    organization_id: Option<Uuid>,
    action: &'a str,
    outcome: &'a str,
    actor_user_id: Option<Uuid>,
    target_type: Option<&'a str>,
    target_id: Option<Uuid>,
    source_ip: Option<IpAddr>,
    request_id: Option<Uuid>,
    details: &'a serde_json::Value,
}

fn put_bytes(h: &mut Sha256, bytes: &[u8]) {
    h.update(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    h.update(bytes);
}

fn put_opt_uuid(h: &mut Sha256, value: Option<Uuid>) {
    match value {
        Some(id) => {
            h.update([1]);
            h.update(id.as_bytes());
        }
        None => h.update([0]),
    }
}

fn put_opt_str(h: &mut Sha256, value: Option<&str>) {
    match value {
        Some(s) => {
            h.update([1]);
            put_bytes(h, s.as_bytes());
        }
        None => h.update([0]),
    }
}

/// Details canonicalized independently of JSON text formatting: keys sorted, scalar values typed.
fn put_details(h: &mut Sha256, details: &serde_json::Value) {
    let Some(map) = details.as_object() else {
        h.update([0xff]);
        return;
    };
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    h.update(u32::try_from(keys.len()).unwrap_or(u32::MAX).to_be_bytes());
    for key in keys {
        put_bytes(h, key.as_bytes());
        match &map[key] {
            serde_json::Value::String(s) => {
                h.update(b"s");
                put_bytes(h, s.as_bytes());
            }
            serde_json::Value::Bool(b) => h.update([b'b', u8::from(*b)]),
            serde_json::Value::Number(n) => match n.as_i64() {
                Some(i) => {
                    h.update(b"i");
                    h.update(i.to_be_bytes());
                }
                None => {
                    h.update(b"n");
                    put_bytes(h, n.to_string().as_bytes());
                }
            },
            other => {
                h.update(b"x");
                put_bytes(h, other.to_string().as_bytes());
            }
        }
    }
}

impl Canonical<'_> {
    fn digest(&self) -> [u8; 32] {
        let mut h: Sha256 = Sha256::new();
        put_bytes(&mut h, DOMAIN);
        h.update(self.stream_id.as_bytes());
        h.update(self.seq.to_be_bytes());
        put_bytes(&mut h, self.prev_digest);
        h.update(self.id.as_bytes());
        h.update(self.occurred_at_micros.to_be_bytes());
        put_opt_uuid(&mut h, self.organization_id);
        put_bytes(&mut h, self.action.as_bytes());
        put_bytes(&mut h, self.outcome.as_bytes());
        put_opt_uuid(&mut h, self.actor_user_id);
        put_opt_str(&mut h, self.target_type);
        put_opt_uuid(&mut h, self.target_id);
        let ip: Option<String> = self.source_ip.map(|ip| canonical(ip).to_string());
        put_opt_str(&mut h, ip.as_deref());
        put_opt_uuid(&mut h, self.request_id);
        put_details(&mut h, self.details);
        h.finalize().into()
    }
}

pub(crate) fn micros(t: OffsetDateTime) -> i64 {
    i64::try_from(t.unix_timestamp_nanos() / 1_000).unwrap_or(i64::MAX)
}

/// Append events in one transaction. All events must belong to the same stream (organization),
/// which is the transaction's RLS organization. Inserts are set-based (one statement).
pub async fn append_all(
    conn: &mut PgConnection,
    now: OffsetDateTime,
    events: &[NewSecurityEvent],
) -> Result<(), sqlx::Error> {
    let Some(first) = events.first() else {
        return Ok(());
    };
    let organization: Option<Uuid> = first.organization_id;
    if events.iter().any(|e| e.organization_id != organization) {
        return Err(sqlx::Error::Protocol(
            "audit events in one append must share a stream".into(),
        ));
    }
    let stream: Uuid = organization.unwrap_or(PLATFORM_STREAM);

    let head = sqlx::query(
        "SELECT last_seq, last_digest FROM audit_stream_heads WHERE stream_id = $1 FOR UPDATE",
    )
    .bind(stream)
    .fetch_one(&mut *conn)
    .await?;
    let mut seq: i64 = head.try_get("last_seq")?;
    let mut prev: Vec<u8> = head.try_get("last_digest")?;

    let len: usize = events.len();
    let mut ids: Vec<Uuid> = Vec::with_capacity(len);
    let mut seqs: Vec<i64> = Vec::with_capacity(len);
    let mut orgs: Vec<Option<Uuid>> = Vec::with_capacity(len);
    let mut actions: Vec<&str> = Vec::with_capacity(len);
    let mut outcomes: Vec<&str> = Vec::with_capacity(len);
    let mut actors: Vec<Option<Uuid>> = Vec::with_capacity(len);
    let mut target_types: Vec<Option<&str>> = Vec::with_capacity(len);
    let mut target_ids: Vec<Option<Uuid>> = Vec::with_capacity(len);
    let mut ips: Vec<Option<IpAddr>> = Vec::with_capacity(len);
    let mut request_ids: Vec<Option<Uuid>> = Vec::with_capacity(len);
    let mut details: Vec<serde_json::Value> = Vec::with_capacity(len);
    let mut prevs: Vec<Vec<u8>> = Vec::with_capacity(len);
    let mut digests: Vec<Vec<u8>> = Vec::with_capacity(len);

    for event in events {
        seq += 1;
        let id: Uuid = Uuid::now_v7();
        let detail_json: serde_json::Value = event.details.to_json();
        let ip: Option<IpAddr> = event.source_ip.map(canonical);
        let digest: [u8; 32] = Canonical {
            stream_id: stream,
            seq,
            prev_digest: &prev,
            id,
            occurred_at_micros: micros(now),
            organization_id: organization,
            action: event.action.as_str(),
            outcome: event.outcome.as_str(),
            actor_user_id: event.actor_user_id,
            target_type: event.target.map(|(t, _)| t.as_str()),
            target_id: event.target.map(|(_, id)| id),
            source_ip: ip,
            request_id: event.request_id,
            details: &detail_json,
        }
        .digest();

        ids.push(id);
        seqs.push(seq);
        orgs.push(organization);
        actions.push(event.action.as_str());
        outcomes.push(event.outcome.as_str());
        actors.push(event.actor_user_id);
        target_types.push(event.target.map(|(t, _)| t.as_str()));
        target_ids.push(event.target.map(|(_, id)| id));
        ips.push(ip);
        request_ids.push(event.request_id);
        details.push(detail_json);
        prevs.push(std::mem::replace(&mut prev, digest.to_vec()));
        digests.push(digest.to_vec());
    }

    sqlx::query(
        "INSERT INTO audit_security_events (id, stream_id, seq, organization_id, occurred_at, action, outcome, \
           actor_user_id, target_type, target_id, source_ip, request_id, details, prev_digest, digest) \
         SELECT u.id, $2, u.seq, u.org, $3, u.action, u.outcome, u.actor, u.target_type, u.target_id, u.ip, \
           u.request_id, u.details, u.prev, u.digest \
         FROM UNNEST($1::uuid[], $4::bigint[], $5::uuid[], $6::text[], $7::text[], $8::uuid[], $9::text[], \
           $10::uuid[], $11::inet[], $12::uuid[], $13::jsonb[], $14::bytea[], $15::bytea[]) \
           AS u(id, seq, org, action, outcome, actor, target_type, target_id, ip, request_id, details, prev, digest)",
    )
    .bind(&ids)
    .bind(stream)
    .bind(now)
    .bind(&seqs)
    .bind(&orgs)
    .bind(&actions)
    .bind(&outcomes)
    .bind(&actors)
    .bind(&target_types)
    .bind(&target_ids)
    .bind(&ips)
    .bind(&request_ids)
    .bind(&details)
    .bind(&prevs)
    .bind(&digests)
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "UPDATE audit_stream_heads SET last_seq = $2, last_digest = $3 WHERE stream_id = $1",
    )
    .bind(stream)
    .bind(seq)
    .bind(&prev)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn append(
    conn: &mut PgConnection,
    now: OffsetDateTime,
    event: NewSecurityEvent,
) -> Result<(), sqlx::Error> {
    append_all(conn, now, std::slice::from_ref(&event)).await
}

/// Create the (empty) stream head for a new organization. Called in the same transaction
/// that creates the organization.
pub async fn create_stream(conn: &mut PgConnection, organization: Uuid) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO audit_stream_heads (stream_id, last_seq, last_digest) VALUES ($1, 0, $2)",
    )
    .bind(organization)
    .bind(GENESIS.as_slice())
    .execute(conn)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    pub stream_id: Uuid,
    pub events_verified: u64,
    pub head_seq: i64,
    pub failure: Option<String>,
}

impl ChainReport {
    pub fn is_intact(&self) -> bool {
        self.failure.is_none()
    }
}

/// Stream ids present (platform stream plus one per organization).
pub async fn list_streams(
    pool: &PgPool,
    scope: PlatformAuditScope,
) -> Result<Vec<Uuid>, sqlx::Error> {
    let mut tx = db::begin(pool, scope.db_scope()).await?;
    let streams: Vec<Uuid> =
        sqlx::query_scalar("SELECT stream_id FROM audit_stream_heads ORDER BY stream_id")
            .fetch_all(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(streams)
}

/// Recompute every digest of a stream in batches and compare with the stored chain and head.
pub async fn verify_stream(
    pool: &PgPool,
    scope: PlatformAuditScope,
    stream: Uuid,
) -> Result<ChainReport, sqlx::Error> {
    let mut tx = db::begin(pool, scope.db_scope()).await?;
    let head =
        sqlx::query("SELECT last_seq, last_digest FROM audit_stream_heads WHERE stream_id = $1")
            .bind(stream)
            .fetch_optional(&mut *tx)
            .await?;
    let Some(head) = head else {
        return Ok(ChainReport {
            stream_id: stream,
            events_verified: 0,
            head_seq: 0,
            failure: Some("stream head not found".into()),
        });
    };
    let head_seq: i64 = head.try_get("last_seq")?;
    let head_digest: Vec<u8> = head.try_get("last_digest")?;

    let mut expected_seq: i64 = 1;
    let mut prev: Vec<u8> = GENESIS.to_vec();
    let mut verified: u64 = 0;
    let fail = |verified: u64, reason: String| ChainReport {
        stream_id: stream,
        events_verified: verified,
        head_seq,
        failure: Some(reason),
    };

    loop {
        let rows = sqlx::query(
            "SELECT id, seq, organization_id, occurred_at, action, outcome, actor_user_id, target_type, \
               target_id, source_ip, request_id, details, prev_digest, digest \
             FROM audit_security_events WHERE stream_id = $1 AND seq >= $2 ORDER BY seq LIMIT $3",
        )
        .bind(stream)
        .bind(expected_seq)
        .bind(VERIFY_BATCH)
        .fetch_all(&mut *tx)
        .await?;
        if rows.is_empty() {
            break;
        }
        for row in &rows {
            let seq: i64 = row.try_get("seq")?;
            if seq != expected_seq {
                return Ok(fail(
                    verified,
                    format!("sequence gap: expected {expected_seq}, found {seq}"),
                ));
            }
            let stored_prev: Vec<u8> = row.try_get("prev_digest")?;
            if stored_prev != prev {
                return Ok(fail(verified, format!("broken link at seq {seq}")));
            }
            let occurred_at: OffsetDateTime = row.try_get("occurred_at")?;
            let details: serde_json::Value = row.try_get("details")?;
            let action: String = row.try_get("action")?;
            let outcome: String = row.try_get("outcome")?;
            let target_type: Option<String> = row.try_get("target_type")?;
            let computed: [u8; 32] = Canonical {
                stream_id: stream,
                seq,
                prev_digest: &prev,
                id: row.try_get("id")?,
                occurred_at_micros: micros(occurred_at),
                organization_id: row.try_get("organization_id")?,
                action: &action,
                outcome: &outcome,
                actor_user_id: row.try_get("actor_user_id")?,
                target_type: target_type.as_deref(),
                target_id: row.try_get("target_id")?,
                source_ip: row.try_get("source_ip")?,
                request_id: row.try_get("request_id")?,
                details: &details,
            }
            .digest();
            let stored: Vec<u8> = row.try_get("digest")?;
            if stored != computed {
                return Ok(fail(
                    verified,
                    format!("digest mismatch at seq {seq} (event altered)"),
                ));
            }
            prev = stored;
            expected_seq += 1;
            verified += 1;
        }
    }
    tx.commit().await?;

    if expected_seq - 1 != head_seq || prev != head_digest {
        return Ok(fail(
            verified,
            format!(
                "stream head mismatch: head seq {head_seq}, last event seq {}",
                expected_seq - 1
            ),
        ));
    }
    Ok(ChainReport {
        stream_id: stream,
        events_verified: verified,
        head_seq,
        failure: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base<'a>(prev: &'a [u8], details: &'a serde_json::Value) -> Canonical<'a> {
        Canonical {
            stream_id: Uuid::nil(),
            seq: 1,
            prev_digest: prev,
            id: Uuid::from_u128(1),
            occurred_at_micros: 1_700_000_000_000_000,
            organization_id: None,
            action: "auth.login.failed",
            outcome: "failure",
            actor_user_id: None,
            target_type: None,
            target_id: None,
            source_ip: Some("127.0.0.1".parse().unwrap()),
            request_id: None,
            details,
        }
    }

    #[test]
    fn digest_is_deterministic_and_independent_of_json_key_order() {
        let a = json!({"reason": "bad_password", "attempt": 3});
        let b: serde_json::Value =
            serde_json::from_str(r#"{"attempt":3,"reason":"bad_password"}"#).unwrap();
        assert_eq!(base(&GENESIS, &a).digest(), base(&GENESIS, &b).digest());
    }

    #[test]
    fn digest_changes_with_any_field_or_link() {
        let d = json!({"reason": "x"});
        let original = base(&GENESIS, &d).digest();
        let other_prev = [1u8; 32];
        assert_ne!(original, base(&other_prev, &d).digest());
        let mut changed = base(&GENESIS, &d);
        changed.outcome = "success";
        assert_ne!(original, changed.digest());
        let mut changed = base(&GENESIS, &d);
        changed.source_ip = Some("127.0.0.2".parse().unwrap());
        assert_ne!(original, changed.digest());
        let d2 = json!({"reason": "y"});
        assert_ne!(original, base(&GENESIS, &d2).digest());
        // IPv4-mapped IPv6 is canonicalized to IPv4.
        let mut mapped = base(&GENESIS, &d);
        mapped.source_ip = Some("::ffff:127.0.0.1".parse().unwrap());
        assert_eq!(original, mapped.digest());
    }
}
