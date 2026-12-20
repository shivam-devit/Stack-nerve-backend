//! Login throttling: fixed windows per username and per source address, stored in the platform
//! database (atomic upserts; no in-process locks; works across API instances).
//! Bucket keys are SHA-256 hashes, so attempted usernames are never stored in clear.

use std::net::IpAddr;

use sqlx::{PgConnection, Row};
use time::{Duration, OffsetDateTime};

use crate::net::canonical;
use crate::security::token::sha256;

pub const WINDOW: Duration = Duration::minutes(15);
pub const MAX_FAILURES_PER_USERNAME: i32 = 10;
pub const MAX_FAILURES_PER_IP: i32 = 100;

#[derive(Debug, Clone, Copy)]
pub struct Buckets {
    user: [u8; 32],
    ip: [u8; 32],
}

impl Buckets {
    pub fn new(username: &str, ip: IpAddr) -> Self {
        Self {
            user: sha256(format!("u:{username}").as_bytes()),
            ip: sha256(format!("ip:{}", canonical(ip)).as_bytes()),
        }
    }
}

/// Seconds until the caller may retry, if either bucket is exhausted.
pub async fn retry_after(
    conn: &mut PgConnection,
    buckets: &Buckets,
    now: OffsetDateTime,
) -> Result<Option<u64>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT bucket, window_started_at, failures FROM login_throttle WHERE bucket = ANY($1)",
    )
    .bind(vec![buckets.user.to_vec(), buckets.ip.to_vec()])
    .fetch_all(conn)
    .await?;
    let mut wait: Option<u64> = None;
    for row in rows {
        let bucket: Vec<u8> = row.try_get("bucket")?;
        let started: OffsetDateTime = row.try_get("window_started_at")?;
        let failures: i32 = row.try_get("failures")?;
        let limit: i32 = if bucket.as_slice() == buckets.user.as_slice() {
            MAX_FAILURES_PER_USERNAME
        } else {
            MAX_FAILURES_PER_IP
        };
        let window_end: OffsetDateTime = started + WINDOW;
        if failures >= limit && window_end > now {
            let secs: u64 = u64::try_from((window_end - now).whole_seconds().max(1)).unwrap_or(1);
            wait = Some(wait.map_or(secs, |w| w.max(secs)));
        }
    }
    Ok(wait)
}

pub async fn record_failure(
    conn: &mut PgConnection,
    buckets: &Buckets,
    now: OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO login_throttle (bucket, window_started_at, failures) \
         SELECT b, $2, 1 FROM UNNEST($1::bytea[]) AS b \
         ON CONFLICT (bucket) DO UPDATE SET \
           failures = CASE WHEN login_throttle.window_started_at + $3 <= $2 THEN 1 ELSE login_throttle.failures + 1 END, \
           window_started_at = CASE WHEN login_throttle.window_started_at + $3 <= $2 THEN $2 ELSE login_throttle.window_started_at END",
    )
    .bind(vec![buckets.user.to_vec(), buckets.ip.to_vec()])
    .bind(now)
    .bind(WINDOW)
    .execute(conn)
    .await?;
    Ok(())
}

/// A successful authentication clears the username bucket (not the address bucket).
pub async fn clear_user(conn: &mut PgConnection, buckets: &Buckets) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM login_throttle WHERE bucket = $1")
        .bind(buckets.user.as_slice())
        .execute(conn)
        .await?;
    Ok(())
}
